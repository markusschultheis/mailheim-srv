// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// TLS-ALPN-01 (RFC 8737): die Zertifizierungsstelle baut zu jedem Namen eine
// TLS-Verbindung auf Port 443 auf und verlangt dabei das Protokoll "acme-tls/1".
// Geantwortet wird mit einem Prüfzertifikat, das den erwarteten Wert enthält;
// danach endet die Verbindung, Nutzdaten fließen nie.
//
// Dafür gibt es zwei Wege. Im Regelfall öffnet mailheim für die Dauer der Prüfung
// einen eigenen kleinen Server (alpnServer). Lauscht mailheim auf dieser Adresse
// schon selbst mit TLS (etwa die Weboberfläche auf Port 443), beantwortet dieser
// Dienst die Prüfung nebenbei (alpnHook); seine übrigen Verbindungen laufen weiter.

const (
	alpnProto         = "acme-tls/1"
	alpnDefaultListen = ":443"
)

// Variablen, damit die Tests sie verkürzen können.
var (
	alpnMaxOpen          = 10 * time.Minute // spätestens dann schließt der Prüfserver von selbst
	alpnHandshakeTimeout = 5 * time.Second  // Höchstdauer einer Verbindung
	alpnMaxConns         = 512              // offene Verbindungen; darüber weicht die älteste
)

// alpnOID kennzeichnet die Erweiterung acmeIdentifier (id-pe 31).
var alpnOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

var errALPNRefused = errors.New("keine Prüfanfrage")

// alpnCert erzeugt das selbstsignierte Prüfzertifikat zu einem Namen: genau ein
// Name und die als kritisch markierte Erweiterung mit dem erwarteten Wert.
func alpnCert(domain string, digest [32]byte) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	val, err := asn1.Marshal(digest[:])
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ACME-Pruefung"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{domain},
		ExtraExtensions:       []pkix.Extension{{Id: alpnOID, Critical: true, Value: val}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// isALPNHello erkennt eine Prüfanfrage: "acme-tls/1" ist das einzige angebotene Protokoll.
func isALPNHello(h *tls.ClientHelloInfo) bool {
	return len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == alpnProto
}

// alpnHook verbindet die laufende Prüfung mit den TLS-Diensten, die mailheim
// ohnehin betreibt.
type alpnHook struct {
	cur   atomic.Pointer[alpnServer] // laufende Prüfung; nil = keine
	mu    sync.Mutex
	addrs []string // Lauschadressen der Dienste, deren TLS-Einstellungen durch wrap gingen
}

// wrap ergänzt die TLS-Einstellungen eines Dienstes: Prüfanfragen beantwortet die
// laufende Prüfung, alle anderen Verbindungen bleiben, wie sie waren.
func (h *alpnHook) wrap(base *tls.Config) *tls.Config {
	c := base.Clone()
	prev := base.GetConfigForClient
	c.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		if s := h.cur.Load(); s != nil && isALPNHello(hi) {
			if cfg := s.configFor(hi); cfg != nil {
				return cfg, nil
			}
		}
		if prev != nil {
			return prev(hi)
		}
		return nil, nil
	}
	return c
}

// attach meldet, dass ein Dienst mit Einstellungen aus wrap auf addr lauscht.
func (h *alpnHook) attach(addr string) {
	h.mu.Lock()
	h.addrs = append(h.addrs, addr)
	h.mu.Unlock()
}

// covers liefert die Adresse eines eigenen Dienstes, der Verbindungen an addr
// annimmt. Ein Dienst, der nur auf dem Rechner selbst lauscht, zählt nicht: die
// Zertifizierungsstelle erreicht ihn nicht.
func (h *alpnHook) covers(addr string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.addrs {
		if listenConflict(a, addr) && (!loopbackAddr(a) || loopbackAddr(addr)) {
			return a
		}
	}
	return ""
}

func loopbackAddr(addr string) bool {
	ip, _, wild, ok := listenKey(addr)
	return ok && wild == 0 && ip.IsLoopback()
}

// alpnServer beantwortet die Prüfungen eines Laufs. Er wird mit Open erreichbar
// und mit Close wieder geschlossen; ein geschlossener öffnet nicht noch einmal.
type alpnServer struct {
	addr string
	hook *alpnHook
	logf func(format string, a ...any)

	mu     sync.Mutex
	certs  map[string]*tls.Certificate // Name → Prüfzertifikat
	seen   map[string]int              // Name → eingegangene Prüfanfragen
	conns  []net.Conn                  // offene Verbindungen, älteste zuerst
	ln     net.Listener
	timer  *time.Timer
	closed bool
	wg     sync.WaitGroup // Annahmeschleife
}

func newALPNServer(addr string, hook *alpnHook, logf func(format string, a ...any)) *alpnServer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &alpnServer{addr: addr, hook: hook, logf: logf, certs: map[string]*tls.Certificate{},
		seen: map[string]int{}}
}

// Present hinterlegt die Antwort zu einem Namen.
func (s *alpnServer) Present(domain string, digest [32]byte) error {
	crt, err := alpnCert(domain, digest)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.certs[domain] = crt
	s.mu.Unlock()
	return nil
}

// Seen meldet, wie viele Prüfanfragen zu einem Namen angekommen sind.
func (s *alpnServer) Seen(domain string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[domain]
}

// configFor liefert die TLS-Einstellungen zu einer Prüfanfrage oder nil, wenn der
// Name gerade nicht geprüft wird.
func (s *alpnServer) configFor(h *tls.ClientHelloInfo) *tls.Config {
	name := strings.ToLower(h.ServerName)
	s.mu.Lock()
	crt := s.certs[name]
	first := false
	if crt != nil && !s.closed {
		s.seen[name]++
		first = s.seen[name] == 1
	}
	closed := s.closed
	s.mu.Unlock()
	if crt == nil || closed {
		return nil
	}
	if first {
		s.logf("acme: erste Prüfanfrage für %s eingegangen", name)
	}
	cfg := newTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return crt, nil })
	cfg.NextProtos = []string{alpnProto}
	cfg.SessionTicketsDisabled = true
	return cfg
}

// Open macht die hinterlegten Antworten erreichbar: über einen eigenen Dienst, der
// auf der Adresse schon lauscht, sonst über einen eigenen kleinen Server.
func (s *alpnServer) Open(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.timer != nil {
		return errors.New("der Prüfserver wurde bereits geöffnet")
	}
	if a := s.hook.covers(s.addr); a != "" {
		s.hook.cur.Store(s)
		s.logf("acme: mailheim lauscht bereits auf %s und beantwortet die Prüfung dort", a)
	} else {
		l, err := net.Listen("tcp", s.addr)
		if err != nil {
			return alpnListenError(s.addr, err)
		}
		s.ln = l
		s.wg.Add(1)
		go s.accept(l)
		s.logf("acme: Prüfserver auf %s geöffnet", s.addr)
	}
	s.timer = time.AfterFunc(alpnMaxOpen, s.Close)
	return nil
}

// Close beendet die Prüfung: Port frei, offene Verbindungen getrennt, Antworten
// gelöscht. Mehrfacher Aufruf ist erlaubt.
func (s *alpnServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.hook.cur.CompareAndSwap(s, nil)
	clear(s.certs)
	if s.timer != nil {
		s.timer.Stop()
	}
	ln := s.ln
	if ln != nil {
		ln.Close()
	}
	for _, c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	if ln != nil {
		s.wg.Wait()
		s.logf("acme: Prüfserver auf %s geschlossen", s.addr)
	}
}

// accept nimmt Verbindungen an. Anders als bei den Maildiensten gibt es keine Grenze
// je Adresse: hinter einem Proxy kommen alle Prüfanfragen von derselben. Sind zu viele
// Verbindungen offen, weicht die älteste, damit Fremde mit stillen Verbindungen die
// Prüfung nicht aussperren; eine echte Prüfanfrage ist in Sekundenbruchteilen erledigt.
func (s *alpnServer) accept(l net.Listener) {
	defer s.wg.Done()
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return
		}
		if len(s.conns) >= alpnMaxConns {
			s.conns[0].Close()
			s.conns = slices.Delete(s.conns, 0, 1)
		}
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		go s.handle(c)
	}
}

// handle führt den TLS-Aufbau einer Prüfanfrage durch und trennt. Alles andere
// – anderes Protokoll, unbekannter Name, kein TLS – wird ohne Auskunft abgewiesen.
func (s *alpnServer) handle(c net.Conn) {
	defer func() {
		if r := recover(); r != nil { // darf den Server nicht beenden
			s.logf("acme: interner Fehler im Prüfserver: %v", r)
		}
		c.Close()
		s.mu.Lock()
		if i := slices.Index(s.conns, c); i >= 0 {
			s.conns = slices.Delete(s.conns, i, i+1)
		}
		s.mu.Unlock()
	}()
	tc := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if isALPNHello(h) {
				if cfg := s.configFor(h); cfg != nil {
					return cfg, nil
				}
			}
			return nil, errALPNRefused
		}})
	tc.SetDeadline(time.Now().Add(alpnHandshakeTimeout))
	if tc.Handshake() == nil {
		tc.Close()
	}
}

// alpnListenError erklärt, warum sich die Adresse für die Prüfung nicht belegen ließ.
func alpnListenError(addr string, err error) error {
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Errorf("Prüfserver: %s ist auf diesem Rechner schon belegt, von einem anderen Programm (Webserver, Reverse Proxy) oder einem anderen Dienst von mailheim. "+
			"Das Programm während der Prüfung anhalten, für die Prüfung einen anderen Port eintragen und den Router Port 443 dorthin weiterleiten lassen, oder die Prüfung über DNS wählen (%w)", addr, err)
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return fmt.Errorf("Prüfserver: mailheim darf %s nicht öffnen. Ports unter 1024 brauchen das Recht CAP_NET_BIND_SERVICE; "+
			"der mitgelieferte Dienst mailheim.service hat es (%w)", addr, err)
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return fmt.Errorf("Prüfserver: die Adresse %s gibt es auf diesem Rechner nicht (%w)", addr, err)
	}
	return fmt.Errorf("Prüfserver: %s lässt sich nicht öffnen: %w", addr, err)
}

// alpnHint übersetzt den Grund einer gescheiterten Prüfung in eine Handlungsanweisung.
// typ und detail nennt die Zertifizierungsstelle, seen ist die Zahl der Prüfanfragen,
// die tatsächlich bei mailheim ankamen.
func alpnHint(typ, detail, domain, addr string, seen int) string {
	const p = "urn:ietf:params:acme:error:"
	fwd := "Am Router muss Port 443 (TCP) auf diesen Rechner zeigen"
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "443" {
		fwd += ", Port " + port
	}
	fwd += ". Hat der Name einen AAAA-Eintrag, muss Port 443 auch über IPv6 erreichbar sein"
	switch strings.TrimPrefix(typ, p) {
	case "dns":
		if seen > 0 || strings.Contains(detail, "CAA") {
			return "Die DNS-Server der Domäne haben Let's Encrypt für " + domain + " falsch oder gar nicht geantwortet (oft bei CAA-Abfragen oder DNSSEC). Später erneut versuchen, sonst beim DNS-Anbieter nachsehen"
		}
		return "Der Name " + domain + " lässt sich im öffentlichen DNS nicht auflösen. Er braucht einen A- oder AAAA-Eintrag mit der Adresse dieses Anschlusses"
	case "caa":
		return "Ein CAA-Eintrag im DNS erlaubt Let's Encrypt für " + domain + " keine Zertifikate"
	case "connection":
		if seen == 0 {
			return "Bei mailheim kam keine Prüfanfrage an: Port 443 ist aus dem Internet nicht erreichbar oder der Name zeigt auf eine andere Adresse. " + fwd
		}
		return "Bei mailheim kam eine Prüfanfrage an, aber nicht alle erreichten ihr Ziel. Let's Encrypt prüft von mehreren Orten der Welt aus; eine Firewall oder Ländersperre kann das verhindern"
	case "tls", "unauthorized":
		if seen == 0 {
			return "Auf Port 443 hat ein anderes Gerät oder Programm geantwortet, bei mailheim kam keine Prüfanfrage an. " + fwd
		}
	}
	return ""
}
