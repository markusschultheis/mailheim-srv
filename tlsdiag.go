// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// TLS-Aufbau der Maildienste mit Protokollierung. Scheitert ein Aufbau, steht im
// Protokoll, wie weit er gekommen ist; daraus lässt sich meist ablesen, ob die
// Gegenstelle, mailheim oder das Netz dazwischen die Ursache ist.

// tlsHandshakeTimeout: so lange darf der TLS-Aufbau dauern. Echte Clients brauchen
// Millisekunden bis wenige Sekunden; längere Fristen ließen Angreifer Verbindungen
// ohne Gegenleistung belegen (Slowloris).
var tlsHandshakeTimeout = 15 * time.Second

// countConn zählt die übertragenen Bytes einer Verbindung.
type countConn struct {
	net.Conn
	in, out atomic.Int64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.Add(int64(n))
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.Add(int64(n))
	return n, err
}

// Höchstens eine Protokollzeile je Adresse und Minute für gescheiterte Aufbauten,
// damit Scanner das Protokoll nicht fluten.
var tlsLogThrottle = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

func tlsLogAllowed(ip string) bool {
	tlsLogThrottle.Lock()
	defer tlsLogThrottle.Unlock()
	now := time.Now()
	if len(tlsLogThrottle.last) > 10000 {
		for k, t := range tlsLogThrottle.last {
			if now.Sub(t) > time.Minute {
				delete(tlsLogThrottle.last, k)
			}
		}
	}
	key := limKey(ip)
	if t, ok := tlsLogThrottle.last[key]; ok && now.Sub(t) < time.Minute {
		return false
	}
	tlsLogThrottle.last[key] = now
	return true
}

// tlsHandshake führt den TLS-Aufbau auf raw durch. svc ist der Dienst fürs Protokoll;
// logOK protokolliert auch erfolgreiche Aufbauten (für eingehende Mail von anderen Servern).
func tlsHandshake(svc string, raw net.Conn, cfg *tls.Config, ip string, logOK bool) (*tls.Conn, bool) {
	cc := &countConn{Conn: raw}
	tc := tls.Server(cc, cfg)
	tc.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	start := time.Now()
	err := tc.Handshake()
	if err == nil {
		if logOK {
			st := tc.ConnectionState()
			log.Printf("%s: TLS aufgebaut ip=%s %s %s (%d ms)", svc, ip,
				tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), time.Since(start).Milliseconds())
		}
		return tc, true
	}
	if (svc == "smtps" || svc == "imaps") && cc.in.Load() == 0 && cc.out.Load() == 0 && tlsHint(err, 0, 0) == hintSilent {
		// Verbindung geöffnet, aber kein TLS begonnen. Meist wartet das Mailprogramm auf eine
		// Klartext-Begrüßung, weil dort für diesen Port SSL/TLS ausgeschaltet ist; seltener
		// hat es nur vorab verbunden. Höchstens einmal je Stunde und Adresse melden.
		if idleLogAllowed(ip) {
			port := "465"
			if svc == "imaps" {
				port = "993"
			}
			log.Printf("%s: Verbindung von ip=%s ohne TLS-Aufbau nach %.0f s geschlossen – im Mailprogramm ist für Port %s vermutlich „SSL/TLS verwenden“ aus (der Port verlangt TLS von Anfang an); kommt das regelmäßig, dort einschalten. Wiederholungen von dieser Adresse werden eine Stunde lang nicht gemeldet.",
				svc, ip, time.Since(start).Seconds(), port)
		}
		return tc, false
	}
	if tlsLogAllowed(ip) {
		log.Printf("%s: TLS-Aufbau gescheitert ip=%s nach %.0f s, empfangen %d Byte, gesendet %d Byte: %s – %s",
			svc, ip, time.Since(start).Seconds(), cc.in.Load(), cc.out.Load(),
			sanitizeRemote(err.Error()), tlsHint(err, cc.in.Load(), cc.out.Load()))
	}
	return tc, false
}

// tlsHint deutet einen gescheiterten Aufbau.
func tlsHint(err error, in, out int64) string {
	timeout := errors.Is(err, os.ErrDeadlineExceeded)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		timeout = true
	}
	switch {
	case timeout && in == 0:
		return hintSilent
	case timeout && out > 0:
		return "mailheim hat Zertifikat und Schlüsselaustausch gesendet, die Gegenstelle hat nicht mehr geantwortet; " +
			"typisch, wenn große Pakete unterwegs verloren gehen (MTU/MSS am Router prüfen)"
	case timeout:
		return "Zeitablauf während des Aufbaus"
	case errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET):
		return "die Gegenstelle hat die Verbindung während des Aufbaus beendet (oft: sie lehnt das Zertifikat ab)"
	case strings.Contains(err.Error(), "remote error"):
		return "die Gegenstelle hat den Aufbau abgelehnt (Grund im Fehlertext)"
	}
	return "keine Einigung über TLS-Version, Verfahren oder Zertifikat (siehe Fehlertext)"
}

const hintSilent = "die Gegenstelle hat keinen TLS-Aufbau begonnen (bei STARTTLS: nach dem Befehl nichts mehr geschickt; Gegenstelle oder Netz)"

var (
	idleLogMu   sync.Mutex
	idleLogLast = map[string]time.Time{}
)

func idleLogAllowed(ip string) bool {
	idleLogMu.Lock()
	defer idleLogMu.Unlock()
	if len(idleLogLast) > 1000 {
		idleLogLast = map[string]time.Time{}
	}
	if time.Since(idleLogLast[ip]) < time.Hour {
		return false
	}
	idleLogLast[ip] = time.Now()
	return true
}
