// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Prüfungen gegen das Belegen von Verbindungen ohne Gegenleistung (Slowloris u. Ä.).

func pipePair(t *testing.T, ip string) (server net.Conn, client net.Conn) {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return addrConn{a, &net.TCPAddr{IP: net.ParseIP(ip), Port: 4000}}, b
}

// readUntilClosed liest alles bis zum Verbindungsende (oder bis zur Höchstdauer).
func readUntilClosed(c net.Conn, d time.Duration) (string, time.Duration) {
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(d))
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			return sb.String(), time.Since(start)
		}
	}
}

func TestIMAPPreAuthTimeout(t *testing.T) {
	oldIdle, oldMax := imapPreAuthIdle, imapPreAuthMax
	imapPreAuthIdle, imapPreAuthMax = 300*time.Millisecond, 800*time.Millisecond
	var wg sync.WaitGroup
	// Erst alle Sitzungen beenden lassen, dann die Fristen zurücksetzen (sonst Datenwettlauf).
	t.Cleanup(func() { wg.Wait(); imapPreAuthIdle, imapPreAuthMax = oldIdle, oldMax })
	e := newTestEnv(t)
	srv := &imapServer{cfg: e.cfg, acc: e.acc, store: e.store, lim: newLimiter()}
	serve := func(s net.Conn) {
		wg.Add(1)
		go func() { defer wg.Done(); srv.handle(s, false) }()
	}

	// Völlig still: nach der Frist je Befehl geschlossen.
	s, c := pipePair(t, "192.0.2.10")
	serve(s)
	out, d := readUntilClosed(c, 5*time.Second)
	if !strings.Contains(out, "* OK") || !strings.Contains(out, "* BYE Login timeout") || d > 2*time.Second {
		t.Fatalf("stille Verbindung: nach %v geschlossen, %q", d, out)
	}
	// Tröpfchenweise NOOPs: nach der Gesamtfrist geschlossen, obwohl jeder Befehl rechtzeitig kommt.
	s, c = pipePair(t, "192.0.2.11")
	serve(s)
	r := bufio.NewReader(c)
	r.ReadString('\n')
	start := time.Now()
	closed := false
	for i := 0; i < 20 && !closed; i++ {
		time.Sleep(200 * time.Millisecond)
		c.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("a NOOP\r\n")); err != nil {
			closed = true
			break
		}
		c.SetReadDeadline(time.Now().Add(time.Second))
		for {
			l, err := r.ReadString('\n')
			if err != nil || strings.HasPrefix(l, "* BYE") {
				closed = true
				break
			}
			if strings.HasPrefix(l, "a ") {
				break
			}
		}
	}
	if !closed || time.Since(start) > 3*time.Second {
		t.Fatalf("NOOP-Tröpfeln nicht begrenzt (offen=%t nach %v)", !closed, time.Since(start))
	}
}

func TestSMTPSlowSessions(t *testing.T) {
	oldPA, oldPM := smtpPreAuthLimit, smtpPreMailLimit
	smtpPreAuthLimit, smtpPreMailLimit = 600*time.Millisecond, 600*time.Millisecond
	t.Cleanup(func() { smtpPreAuthLimit, smtpPreMailLimit = oldPA, oldPM })
	e := newTestEnv(t)
	sm := &smtpServer{cfg: e.cfg, acc: e.acc, lim: newLimiter(), local: e.local}

	// Submission ohne Anmeldung: nach der Frist 421, auch wenn der Client still bleibt.
	s, c := pipePair(t, "10.0.0.5")
	go sm.handle(s, true, false)
	out, d := readUntilClosed(c, 5*time.Second)
	if !strings.Contains(out, "220") || !strings.Contains(out, "421 4.4.2") || d > 2*time.Second {
		t.Fatalf("stille Submission: %v, %q", d, out)
	}
	// Port 25: 21 NOOPs ohne Fortschritt -> 421.
	s, c = pipePair(t, "10.0.0.6")
	go sm.handle(s, false, false)
	r := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r.ReadString('\n')
	var last string
	for i := 0; i < 25; i++ {
		if _, err := c.Write([]byte("NOOP\r\n")); err != nil {
			break
		}
		l, err := r.ReadString('\n')
		if err != nil {
			break
		}
		last = l
		if strings.HasPrefix(l, "421") {
			break
		}
	}
	if !strings.HasPrefix(last, "421") {
		t.Fatalf("NOOP-Flut nicht begrenzt, letzte Antwort %q", last)
	}
}

func TestTLSHandshakeTimeoutShort(t *testing.T) {
	if tlsHandshakeTimeout > 20*time.Second {
		t.Fatalf("TLS-Aufbau darf %v dauern", tlsHandshakeTimeout)
	}
}
