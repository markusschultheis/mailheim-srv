// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- Prüfung wie bei der Zertifizierungsstelle

// validateALPN prüft einen Namen, wie es RFC 8737 der Zertifizierungsstelle
// vorschreibt, unabhängig vom Code in alpn.go. nil = bestanden.
func (ca *mockCA) validateALPN(domain string, want [32]byte) map[string]any {
	problem := func(typ, format string, a ...any) map[string]any {
		return map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": fmt.Sprintf(format, a...), "status": 403}
	}
	raw, err := net.DialTimeout("tcp", ca.alpnAddr, 3*time.Second)
	if err != nil {
		return problem("connection", "192.0.2.1: Connection refused")
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	c := tls.Client(raw, &tls.Config{ServerName: domain, NextProtos: []string{"acme-tls/1"}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := c.Handshake(); err != nil {
		if strings.Contains(err.Error(), "no application protocol") {
			return problem("unauthorized", "Cannot negotiate ALPN protocol \"acme-tls/1\" for tls-alpn-01 challenge")
		}
		return problem("tls", "remote error: %v", err)
	}
	st := c.ConnectionState()
	if st.NegotiatedProtocol != "acme-tls/1" {
		return problem("unauthorized", "Cannot negotiate ALPN protocol \"acme-tls/1\" for tls-alpn-01 challenge")
	}
	crt := st.PeerCertificates[0]
	if len(st.PeerCertificates) != 1 || !bytes.Equal(crt.RawIssuer, crt.RawSubject) ||
		crt.CheckSignature(crt.SignatureAlgorithm, crt.RawTBSCertificate, crt.Signature) != nil {
		return problem("unauthorized", "certificate is not self-signed")
	}
	if len(crt.DNSNames) != 1 || crt.DNSNames[0] != domain || len(crt.IPAddresses)+len(crt.EmailAddresses)+len(crt.URIs) != 0 {
		return problem("unauthorized", "wrong subjectAltName %v", crt.DNSNames)
	}
	for _, e := range crt.Extensions {
		if e.Id.String() != "1.3.6.1.5.5.7.1.31" {
			continue
		}
		var got []byte
		rest, err := asn1.Unmarshal(e.Value, &got)
		if !e.Critical || err != nil || len(rest) != 0 || !bytes.Equal(got, want[:]) {
			return problem("unauthorized", "incorrect acmeIdentifier extension")
		}
		return nil
	}
	return problem("unauthorized", "missing acmeIdentifier extension")
}

// ---------------------------------------------------------------- Hilfen

// freeAddr liefert eine gerade freie Adresse auf 127.0.0.1.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// assertClosed: die Adresse nimmt nichts mehr an und lässt sich sofort neu belegen.
func assertClosed(t *testing.T, addr string) {
	t.Helper()
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatalf("auf %s nimmt noch jemand Verbindungen an", addr)
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("%s ist nicht wieder frei: %v", addr, err)
	}
	l.Close()
}

func alpnOpts(t *testing.T, ca *mockCA, addr string, hook *alpnHook, domains ...string) ACMEOptions {
	t.Helper()
	o := testOpts(t, ca, nil, domains...)
	o.DNS = nil
	o.TLSALPN = newALPNServer(addr, hook, o.Logf)
	return o
}

// alpnDial baut eine TLS-Verbindung mit den genannten Protokollen auf.
func alpnDial(addr, name string, protos ...string) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	return tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: name, NextProtos: protos, InsecureSkipVerify: true})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("Zeitablauf: %s", what)
}

// ---------------------------------------------------------------- eigener Prüfserver

func TestALPNObtainOwnServer(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr, ca.authzPolls = freeAddr(t), 2
	names := []string{"mail.example.org", "imap.example.org", "smtp.example.org"}
	o := alpnOpts(t, ca, ca.alpnAddr, &alpnHook{}, names...)
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	checkIssued(t, ca, certPEM, keyPEM, names...)
	ca.assertClean(t)
	for _, n := range names {
		if o.TLSALPN.Seen(n) != 1 {
			t.Errorf("%s: %d Prüfanfragen gezählt, erwartet 1", n, o.TLSALPN.Seen(n))
		}
	}
	assertClosed(t, ca.alpnAddr)
}

// Der Server ist nur offen, solange die Prüfung läuft: vorher und schon beim
// Abschluss der Bestellung ist er zu.
func TestALPNServerOpenOnlyDuringValidation(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr = freeAddr(t)
	var openAtFinalize atomic.Bool
	inner := ca.srv.Config.Handler
	ca.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/finalize/") || strings.HasPrefix(r.URL.Path, "/new-order") {
			if c, err := net.Dial("tcp", ca.alpnAddr); err == nil {
				c.Close()
				openAtFinalize.Store(true)
			}
		}
		inner.ServeHTTP(w, r)
	})
	if _, _, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, ca.alpnAddr, &alpnHook{}, "mail.example.org")); err != nil {
		t.Fatal(err)
	}
	if openAtFinalize.Load() {
		t.Fatal("Prüfserver war außerhalb der Prüfung offen")
	}
	assertClosed(t, ca.alpnAddr)
}

// Ist der Name noch autorisiert, wird kein Port geöffnet.
func TestALPNAlreadyAuthorized(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	busy, err := net.Listen("tcp", "127.0.0.1:0") // Öffnen würde scheitern
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ca.alpnAddr, ca.authzValid = busy.Addr().String(), true
	if _, _, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, ca.alpnAddr, &alpnHook{}, "mail.example.org")); err != nil {
		t.Fatal(err)
	}
}

func TestALPNPortBusy(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ca.alpnAddr = busy.Addr().String()
	_, _, err = ObtainCertificate(context.Background(), alpnOpts(t, ca, ca.alpnAddr, &alpnHook{}, "mail.example.org"))
	if err == nil || !strings.Contains(err.Error(), "schon belegt") || !strings.Contains(err.Error(), ca.alpnAddr) {
		t.Fatalf("Fehlertext bei belegtem Port: %v", err)
	}
	for _, az := range ca.authzs {
		if az.result != "" {
			t.Fatal("Prüfung trotz belegtem Port angestoßen (zählt bei Let's Encrypt als Fehlversuch)")
		}
	}
}

func TestALPNFailuresAreExplained(t *testing.T) {
	// a) Port 443 ist von außen zu.
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr = freeAddr(t)
	own := freeAddr(t)
	_, _, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, own, &alpnHook{}, "mail.example.org"))
	for _, want := range []string{"kam keine Prüfanfrage an", "Am Router muss Port 443 (TCP)", "AAAA", "error:connection"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("nicht erreichbar: %q fehlt in %v", want, err)
		}
	}
	assertClosed(t, own)

	// b) Von außen antwortet ein anderer Webserver.
	other := newMockCA(t, newFakeDNS())
	pair, _ := alpnCert("anderer.example.org", [32]byte{})
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*pair}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(l)
	defer srv.Close()
	other.alpnAddr = l.Addr().String()
	_, _, err = ObtainCertificate(context.Background(), alpnOpts(t, other, own, &alpnHook{}, "mail.example.org"))
	if err == nil || !strings.Contains(err.Error(), "anderes Gerät oder Programm geantwortet") {
		t.Errorf("fremder Webserver: %v", err)
	}
	assertClosed(t, own)

	// c) Einzelne Hinweise.
	const p = "urn:ietf:params:acme:error:"
	for typ, want := range map[string]string{"dns": "nicht auflösen", "caa": "CAA-Eintrag"} {
		if h := alpnHint(p+typ, "", "mail.example.org", ":443", 0); !strings.Contains(h, want) {
			t.Errorf("%s: %q", typ, h)
		}
	}
	if h := alpnHint(p+"connection", "", "mail.example.org", ":443", 2); !strings.Contains(h, "nicht alle erreichten") {
		t.Errorf("teilweise erreichbar: %q", h)
	}
	for _, h := range []string{alpnHint(p+"dns", "DNS problem: SERVFAIL looking up CAA for example.org", "mail.example.org", ":443", 0), alpnHint(p+"dns", "", "mail.example.org", ":443", 3)} {
		if strings.Contains(h, "AAAA") || !strings.Contains(h, "DNS-Server der Domäne") {
			t.Errorf("DNS-Störung falsch gedeutet: %q", h)
		}
	}
	if h := alpnHint(p+"connection", "", "mail.example.org", ":8444", 0); !strings.Contains(h, "diesen Rechner zeigen, Port 8444.") {
		t.Errorf("anderer Port fehlt im Hinweis: %q", h)
	}
	if h := alpnHint(p+"serverInternal", "", "mail.example.org", ":443", 0); h != "" {
		t.Errorf("unbekannter Fehler darf nicht gedeutet werden: %q", h)
	}
}

// Abbruch von außen, während die Zertifizierungsstelle noch prüft.
func TestALPNCancelledContextCloses(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr, ca.authzPolls = freeAddr(t), 1<<30
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := alpnOpts(t, ca, ca.alpnAddr, &alpnHook{}, "mail.example.org")
	done := make(chan error, 1)
	go func() { _, _, err := ObtainCertificate(ctx, o); done <- err }()
	waitFor(t, "Prüfanfrage", func() bool { return o.TLSALPN.Seen("mail.example.org") > 0 })
	cancel()
	if err := <-done; err == nil {
		t.Fatal("Fehler erwartet")
	}
	assertClosed(t, ca.alpnAddr)
}

// Die Zertifizierungsstelle antwortet nie abschließend: das Zeitlimit greift.
func TestALPNPollTimeoutCloses(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	acmePollLimit = 100 * time.Millisecond // fastACME stellt den Wert wieder her
	ca.alpnAddr, ca.authzPolls = freeAddr(t), 1<<30
	_, _, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, ca.alpnAddr, &alpnHook{}, "mail.example.org"))
	if err == nil || !strings.Contains(err.Error(), "Zeitlimit") {
		t.Fatalf("Zeitlimit erwartet: %v", err)
	}
	assertClosed(t, ca.alpnAddr)
}

// Selbst wenn der Ablauf hängt, schließt der Prüfserver nach seiner Höchstdauer.
func TestALPNServerClosesByItself(t *testing.T) {
	old := alpnMaxOpen
	alpnMaxOpen = 150 * time.Millisecond
	defer func() { alpnMaxOpen = old }()
	addr := freeAddr(t)
	s := newALPNServer(addr, &alpnHook{}, nil)
	if err := s.Present("mail.example.org", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "Prüfserver schließt", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err != nil
	})
	s.Close()
	s.Close() // mehrfach erlaubt
	if err := s.Open(context.Background()); err == nil {
		t.Fatal("geschlossener Prüfserver ließ sich wieder öffnen")
	}
	assertClosed(t, addr)
}

// Wer keine passende Prüfanfrage stellt, erhält nichts: kein Zertifikat, keine Auskunft.
func TestALPNServerRefusesEverythingElse(t *testing.T) {
	old := alpnHandshakeTimeout
	alpnHandshakeTimeout = 300 * time.Millisecond
	defer func() { alpnHandshakeTimeout = old }()
	addr := freeAddr(t)
	s := newALPNServer(addr, &alpnHook{}, nil)
	if err := s.Present("mail.example.org", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := s.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, c := range map[string]struct {
		sni    string
		protos []string
	}{
		"ohne ALPN":         {"mail.example.org", nil},
		"HTTP":              {"mail.example.org", []string{"http/1.1"}},
		"mehrere Verfahren": {"mail.example.org", []string{"acme-tls/1", "h2"}},
		"fremder Name":      {"anderer.example.org", []string{"acme-tls/1"}},
		"ohne Name":         {"", []string{"acme-tls/1"}},
	} {
		got := false
		cfg := &tls.Config{ServerName: c.sni, NextProtos: c.protos, InsecureSkipVerify: true,
			VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { got = true; return nil }}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, cfg)
		if err == nil {
			conn.Close()
			t.Errorf("%s: Verbindung angenommen", name)
		}
		if got {
			t.Errorf("%s: Zertifikat herausgegeben", name)
		}
	}
	if s.Seen("mail.example.org") != 0 {
		t.Error("abgewiesene Verbindungen als Prüfanfrage gezählt")
	}
	// Kein TLS bzw. gar nichts: die Verbindung endet ohne lesbare Antwort nach kurzer Zeit.
	for name, send := range map[string]string{"HTTP im Klartext": "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "schweigend": ""} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, send)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, err := io.ReadAll(c)
		if err != nil && errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: Verbindung bleibt offen", name)
		}
		if bytes.Contains(b, []byte("HTTP/")) || len(b) > 16 {
			t.Errorf("%s: Antwort %q", name, b)
		}
		c.Close()
	}
	// Eine echte Prüfanfrage gelingt danach weiterhin; Großschreibung im Namen stört nicht.
	c, err := alpnDial(addr, "MAIL.example.org", "acme-tls/1")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// Beim Schließen enden auch Verbindungen, die noch mitten im Aufbau stehen.
func TestALPNCloseDropsOpenConnections(t *testing.T) {
	addr := freeAddr(t)
	s := newALPNServer(addr, &alpnHook{}, nil)
	if err := s.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitFor(t, "Verbindung angenommen", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.conns) == 1 })
	s.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Verbindung blieb nach Close offen: %v", err)
	}
	assertClosed(t, addr)
}

// Viele Verbindungen von einer einzigen Adresse, wie hinter einem Proxy oder bei einem
// Angriff mit stillen Verbindungen: die Prüfung gelingt trotzdem.
func TestALPNSurvivesIdleFlood(t *testing.T) {
	old := alpnMaxConns
	alpnMaxConns = 40
	defer func() { alpnMaxConns = old }()
	ca := newMockCA(t, newFakeDNS())
	addr := freeAddr(t)
	ca.alpnAddr = addr
	o := alpnOpts(t, ca, addr, &alpnHook{}, "mail.example.org", "imap.example.org")
	inner := ca.srv.Config.Handler
	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	ca.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/chal/") {
			for range 3 * 40 {
				if c, err := net.Dial("tcp", addr); err == nil {
					idle = append(idle, c)
				}
			}
			if c, err := alpnDial(addr, "x.example.org", "h2"); err == nil { // alle vorigen sind angenommen
				c.Close()
			}
			o.TLSALPN.mu.Lock()
			if n := len(o.TLSALPN.conns); n > 40 {
				t.Errorf("%d offene Verbindungen, erlaubt sind 40", n)
			}
			o.TLSALPN.mu.Unlock()
		}
		inner.ServeHTTP(w, r)
	})
	if _, _, err := ObtainCertificate(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(idle) < 200 {
		t.Fatalf("nur %d stille Verbindungen aufgebaut", len(idle))
	}
	assertClosed(t, addr)
}

// Scheitert ein Name, werden die übrigen zu Ende geprüft und alle Fehler genannt.
func TestALPNReportsAllFailedNames(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr, ca.authzPolls = freeAddr(t), 2
	own := freeAddr(t)
	_, _, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, own, &alpnHook{}, "eins.example.org", "zwei.example.org"))
	if err == nil || !strings.Contains(err.Error(), "2 von 2 Namen") || !strings.Contains(err.Error(), "für eins.example.org") || !strings.Contains(err.Error(), "für zwei.example.org") {
		t.Fatalf("Sammelmeldung: %v", err)
	}
	for _, az := range ca.authzs {
		if az.status != "invalid" {
			t.Errorf("%s nicht bis zum Ergebnis abgewartet: %s", az.domain, az.status)
		}
	}
	assertClosed(t, own)
}

// ---------------------------------------------------------------- eigener Dienst auf Port 443

// Die echte Weboberfläche liegt auf der Adresse des Prüfservers und beantwortet die
// Prüfung mit; an ihrer Zugangsprüfung ändert das nichts.
func TestALPNThroughWebInterface(t *testing.T) {
	e := newITWeb(t, true)
	addr := freeAddr(t)
	cfg := e.cfg.clone()
	cfg.ListenAdmin = addr
	srv := startWeb(&webServer{store: e.store, cfg: cfg, acc: e.acc, lim: newLimiter(), cm: e.ws.cm, queue: e.ws.queue, ring: e.ring})
	if srv == nil {
		t.Fatal("Weboberfläche startet nicht")
	}
	defer srv.Close()
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr = addr
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, addr, &e.ws.cm.alpn, "mail.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	checkIssued(t, ca, certPEM, keyPEM, "mail.example.org")
	if c, err := alpnDial(addr, "mail.example.org", "acme-tls/1"); err == nil {
		c.Close()
		t.Fatal("Weboberfläche beantwortet Prüfanfragen auch ohne laufende Prüfung")
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get("https://" + addr + "/tls")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("Zugangsprüfung verändert: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// wrap reicht andere Verbindungen an eine schon vorhandene Auswahl des Dienstes weiter.
func TestALPNWrapKeepsExistingSelection(t *testing.T) {
	want := &tls.Config{}
	c := (&alpnHook{}).wrap(&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return want, nil }})
	if got, err := c.GetConfigForClient(&tls.ClientHelloInfo{SupportedProtos: []string{"h2"}}); err != nil || got != want {
		t.Fatalf("vorhandene Auswahl übergangen: %v %v", got, err)
	}
}

// Das Formular der Seite Zertifikat schaltet das Verfahren um; Dateien älterer
// Fassungen bleiben unverändert, solange niemand umschaltet.
func TestALPNSaveForm(t *testing.T) {
	e := newITWeb(t, true)
	if err := e.store.Update(func(c *Config) error {
		c.ACME = ACMEConfig{Email: "admin@example.org", INWXUser: "kunde", INWXPassword: "geheim-geheim"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	save := func(extra url.Values) ACMEConfig {
		t.Helper()
		f := url.Values{"tls_mode": {"acme"}, "acme_email": {"admin@example.org"}, "acme_names": {"mail.example.org"}, "inwx_user": {"kunde"}, "confirm_password": {itAdminPW}}
		for k, v := range extra {
			f[k] = v
		}
		if w := e.do(itReq{method: "POST", path: "/tls/save", form: f, sess: e.admin}); w.Code != http.StatusSeeOther {
			t.Fatalf("Speichern: Status %d", w.Code)
		}
		c, err := loadConfig(e.cfg.file)
		if err != nil {
			t.Fatal(err)
		}
		return c.ACME
	}
	page := func() string { return e.do(itReq{method: "GET", path: "/tls", sess: e.admin}).Body.String() }
	if a := save(url.Values{"acme_challenge": {"dns-01"}, "acme_listen": {""}}); a.Challenge != "" || a.Listen != "" {
		t.Errorf("Datei einer älteren Fassung verändert: %+v", a)
	}
	if b := page(); !strings.Contains(b, "Verbindung zu INWX testen") || strings.Contains(b, "muss Port 443 (TCP)") {
		t.Error("Seite zeigt bei INWX die falschen Angaben")
	}
	if a := save(url.Values{"acme_challenge": {"tls-alpn-01"}, "acme_listen": {":8444"}}); a.Challenge != "tls-alpn-01" || a.Listen != ":8444" || a.INWXPassword != "geheim-geheim" {
		t.Errorf("Umschalten auf Port 443: %+v", a)
	}
	if b := page(); strings.Contains(b, "Verbindung zu INWX testen") || !strings.Contains(b, "auf :8444 dieses Rechners") || strings.Contains(b, "lauscht selbst auf Port 443") {
		t.Error("Seite zeigt bei Port 443 die falschen Angaben")
	}
	if a := save(nil); a.Challenge != "tls-alpn-01" || a.Listen != ":8444" {
		t.Errorf("fehlende Felder haben etwas verändert: %+v", a)
	}
	if a := save(url.Values{"acme_challenge": {"http-01"}}); a.Challenge != "tls-alpn-01" {
		t.Errorf("unbekanntes Verfahren gespeichert: %+v", a)
	}
	if a := save(url.Values{"acme_challenge": {"dns-01"}}); a.Challenge != "dns-01" {
		t.Errorf("zurück auf INWX: %+v", a)
	}
	if err := e.store.Update(func(c *Config) error {
		c.ACME.Challenge, c.ACME.Listen, c.ListenAdmin = "tls-alpn-01", "", ":443"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page(), "lauscht selbst auf Port 443") {
		t.Error("Warnung fehlt, wenn die Weboberfläche auf Port 443 liegt")
	}
}

// Auf Port 443 läuft schon ein TLS-Dienst von mailheim: er beantwortet die Prüfung
// nebenbei, seine Verbindungen (hier eine lange offen gehaltene) brechen nicht ab.
func TestALPNThroughRunningService(t *testing.T) {
	hook := &alpnHook{}
	pair, _ := alpnCert("mail.example.org", [32]byte{}) // irgendein Zertifikat für den Dienst
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: hook.wrap(newTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return pair, nil })),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/lang" {
				started <- struct{}{}
				<-release
			}
			io.WriteString(w, "dienst")
		})}
	go srv.ServeTLS(l, "", "")
	defer srv.Close()
	addr := l.Addr().String()
	hook.attach(addr)

	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	long := make(chan string, 1)
	go func() {
		resp, err := hc.Get("https://" + addr + "/lang")
		if err != nil {
			long <- err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		long <- string(b)
	}()
	<-started

	refused := func(when string) {
		t.Helper()
		if c, err := alpnDial(addr, "mail.example.org", "acme-tls/1"); err == nil {
			c.Close()
			t.Fatalf("%s: Prüfanfrage beantwortet, obwohl keine Prüfung läuft", when)
		}
	}
	refused("vor der Prüfung")
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr = addr
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, addr, hook, "mail.example.org", "imap.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	checkIssued(t, ca, certPEM, keyPEM, "mail.example.org", "imap.example.org")
	refused("nach der Prüfung")
	if hook.cur.Load() != nil {
		t.Fatal("Prüfung bleibt am Dienst angemeldet")
	}
	close(release)
	if got := <-long; got != "dienst" {
		t.Fatalf("offene Verbindung des Dienstes wurde gestört: %q", got)
	}
	resp, err := hc.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("Dienst antwortet nach der Prüfung nicht mehr: %v", err)
	}
	resp.Body.Close()
}

func TestALPNHookCovers(t *testing.T) {
	for _, c := range []struct {
		service, listen string
		want            bool
	}{
		{":443", ":443", true}, {"0.0.0.0:443", ":443", true}, {"192.168.1.5:443", ":443", true},
		{":8443", ":443", false}, {"127.0.0.1:443", ":443", false}, {"[::1]:443", ":443", false},
		{"127.0.0.1:443", "127.0.0.1:443", true}, {"192.168.1.5:443", "192.168.1.6:443", false},
	} {
		h := &alpnHook{}
		h.attach(c.service)
		if got := h.covers(c.listen) != ""; got != c.want {
			t.Errorf("Dienst %s, Prüfserver %s: %v", c.service, c.listen, got)
		}
	}
	if (&alpnHook{}).covers(":443") != "" {
		t.Error("ohne Dienst darf nichts abgedeckt sein")
	}
}

// ---------------------------------------------------------------- Zertifikatsverwaltung

// alpnManager: Verwaltung ohne jede INWX-Angabe, die gegen die nachgebaute
// Zertifizierungsstelle läuft.
func alpnManager(t *testing.T, ca *mockCA) (*certManager, *cfgStore) {
	t.Helper()
	useTestRoots(t, ca.caCert)
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Hostname = "mail.example.org"
	cfg.ACME.Email, cfg.ACME.Listen = "admin@example.org", ca.alpnAddr
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	store := newCfgStore(cfg)
	m, err := newCertManager(store)
	if err != nil {
		t.Fatal(err)
	}
	orig := obtainCert
	t.Cleanup(func() { obtainCert = orig })
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		if o.DNS != nil || o.TLSALPN == nil {
			t.Error("Prüfung über Port 443 erwartet, INWX verwendet")
		}
		if o.DirectoryURL != leProduction && o.DirectoryURL != leStaging {
			t.Errorf("Verzeichnis %q", o.DirectoryURL)
		}
		o.DirectoryURL = ca.url("/dir")
		return ObtainCertificate(ctx, o)
	}
	return m, store
}

func TestALPNManagerObtainAndRenewWithoutINWX(t *testing.T) {
	ca := newMockCA(t, newFakeDNS())
	ca.alpnAddr = freeAddr(t)
	m, store := alpnManager(t, ca)
	cfg := store.Running()
	if !cfg.ACME.alpn() || cfg.ACME.INWXUser != "" {
		t.Fatal("neue Konfiguration sollte ohne INWX auskommen")
	}
	// Erst der Testmodus, dann echt.
	store.Update(func(c *Config) error { c.ACME.Staging = true; return nil })
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st := waitRun(t, m); st.LastErr != "" || !st.LastStaging {
		t.Fatalf("Testmodus: %+v", st)
	}
	store.Update(func(c *Config) error { c.ACME.Staging = false; return nil })
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	st := waitRun(t, m)
	if st.LastErr != "" || !st.RestartNeeded || m.active().Kind != "acme" {
		t.Fatalf("Ausstellung: %+v, aktiv %+v", st, m.active())
	}
	assertClosed(t, ca.alpnAddr)

	// Automatische Verlängerung: das Zertifikat der Test-CA läuft binnen 30 Tagen ab.
	before, err := os.ReadFile(cfg.path("tls", "acme-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	started, err := m.renew(time.Now())
	if err != nil || !started {
		t.Fatalf("Verlängerung nicht gestartet: %v %v", started, err)
	}
	if st := waitRun(t, m); st.LastErr != "" {
		t.Fatalf("Verlängerung: %s", st.LastErr)
	}
	after, _ := os.ReadFile(cfg.path("tls", "acme-cert.pem"))
	if bytes.Equal(before, after) {
		t.Fatal("Zertifikat wurde nicht erneuert")
	}
	assertClosed(t, ca.alpnAddr)
	ca.assertClean(t)

	// Scheitert die nächste Verlängerung, bleibt das alte Zertifikat und der Port ist frei.
	busy, err := net.Listen("tcp", ca.alpnAddr)
	if err != nil {
		t.Fatal(err)
	}
	m.renew(time.Now())
	if st := waitRun(t, m); !strings.Contains(st.LastErr, "schon belegt") {
		t.Fatalf("belegter Port nicht gemeldet: %q", st.LastErr)
	}
	busy.Close()
	if now, _ := os.ReadFile(cfg.path("tls", "acme-cert.pem")); !bytes.Equal(now, after) {
		t.Fatal("gescheiterte Verlängerung hat das Zertifikat verändert")
	}
	// Danach klappt es ohne Neustart wieder.
	m.renew(time.Now())
	if st := waitRun(t, m); st.LastErr != "" {
		t.Fatalf("Wiederholung: %s", st.LastErr)
	}
}

// Dateien älterer Fassungen nennen kein Verfahren: sie bleiben bei INWX, auch
// wenn die Weboberfläche andere Einstellungen speichert.
func TestALPNOldConfigStaysWithINWX(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mailheim.json")
	os.WriteFile(path, []byte(`{"hostname":"mail.example.org","data_dir":"`+filepath.Join(dir, "data")+`","tls_mode":"acme",
 "acme":{"email":"admin@example.org","names":["*.example.org","mail.example.org"],"inwx_user":"kunde","inwx_password":"geheim-geheim"}}`), 0o600)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.validateSettings(); err != nil {
		t.Fatalf("bestehende Konfiguration abgelehnt: %v", err)
	}
	if cfg.ACME.alpn() || acmeReady(cfg) != nil {
		t.Fatal("bestehende INWX-Einrichtung wird nicht weiterverwendet")
	}
	store := newCfgStore(cfg)
	if err := store.Update(func(c *Config) error { c.MaxMessageMB = 40; return nil }); err != nil {
		t.Fatal(err)
	}
	var raw struct{ ACME map[string]any }
	b, _ := os.ReadFile(path)
	json.Unmarshal(b, &raw)
	if _, ok := raw.ACME["challenge"]; ok {
		t.Fatal("Verfahren ungefragt in die Datei geschrieben")
	}
	m, err := newCertManager(store)
	if err != nil {
		t.Fatal(err)
	}
	orig := obtainCert
	defer func() { obtainCert = orig }()
	var got ACMEOptions
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		got = o
		return nil, nil, errors.New("ende")
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	waitRun(t, m)
	if _, ok := got.DNS.(*INWXProvider); !ok || got.TLSALPN != nil || got.Propagation == nil {
		t.Fatalf("INWX-Weg verändert: %+v", got)
	}
}

func TestALPNConfigValidate(t *testing.T) {
	dir := t.TempDir()
	base := func() *Config {
		c := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
		c.ACME.Email = "admin@example.org"
		return c
	}
	good := map[string]func(c *Config){
		"Voreinstellung":                  func(c *Config) {},
		"anderer Port":                    func(c *Config) { c.ACME.Listen = ":8444" },
		"Weboberfläche auf 443":           func(c *Config) { c.ListenAdmin = ":443" },
		"Platzhalter mit INWX":            func(c *Config) { c.ACME.Challenge = "dns-01"; c.ACME.Names = []string{"*.example.org"} },
		"INWX: Prüfserver ohne Bedeutung": func(c *Config) { c.ACME.Challenge = "dns-01"; c.ListenIMAPS = ":443" },
	}
	for name, fn := range good {
		c := base()
		fn(c)
		if err := c.validateSettings(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]func(c *Config){
		"unbekanntes Verfahren": func(c *Config) { c.ACME.Challenge = "http-01" },
		"Platzhalter":           func(c *Config) { c.ACME.Names = []string{"*.example.org"} },
		"Adresse":               func(c *Config) { c.ACME.Listen = "443" },
		"abgeschaltet":          func(c *Config) { c.ACME.Listen = "off" },
		"Oberfläche nur lokal":  func(c *Config) { c.ListenAdmin = "127.0.0.1:443" },
		"IMAPS auf 443":         func(c *Config) { c.ListenIMAPS = "0.0.0.0:443" },
	}
	for name, fn := range bad {
		c := base()
		fn(c)
		if err := c.validateSettings(); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	ca := newMockCA(t, newFakeDNS())
	for name, o := range map[string]ACMEOptions{
		"Platzhalter": alpnOpts(t, ca, ":443", &alpnHook{}, "*.example.org"),
		"beide Verfahren": func() ACMEOptions {
			o := alpnOpts(t, ca, ":443", &alpnHook{}, "mail.example.org")
			o.DNS = ca.dns
			return o
		}(),
	} {
		if _, _, err := ObtainCertificate(context.Background(), o); err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	if ca.posts != 0 {
		t.Error("ungültige Angaben erreichten die Zertifizierungsstelle")
	}
	// Bietet die Zertifizierungsstelle das Verfahren nicht an, endet der Lauf mit klarer Meldung.
	if _, _, err := ObtainCertificate(context.Background(), alpnOpts(t, ca, freeAddr(t), &alpnHook{}, "mail.example.org")); err == nil || !strings.Contains(err.Error(), "TLS-ALPN-01") {
		t.Errorf("nicht angebotenes Verfahren: %v", err)
	}
}
