// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests zu den Befunden der Code-Sicherheitsprüfung (Dezember 2026).

// Befund 1: gleichzeitige DATA-Übertragungen sind begrenzt (Speichererschöpfung).
func TestDataGateLimits(t *testing.T) {
	var rel []func()
	defer func() {
		for _, r := range rel {
			r()
		}
	}()
	take := func(ip string, auth bool) bool {
		r, ok := acquireData(ip, auth)
		if ok {
			rel = append(rel, r)
		}
		return ok
	}
	// je Adresse höchstens smtpDataMaxPerIP
	for i := 0; i < smtpDataMaxPerIP; i++ {
		if !take("198.51.100.1", false) {
			t.Fatalf("Platz %d verweigert", i+1)
		}
	}
	if take("198.51.100.1", false) {
		t.Fatal("dritte Übertragung derselben Adresse angenommen")
	}
	// IPv6: dasselbe /64 zählt als eine Adresse
	if !take("2001:db8::1", false) || !take("2001:db8::2", false) || take("2001:db8::3", false) {
		t.Fatal("IPv6 /64 nicht gemeinsam gezählt")
	}
	// insgesamt höchstens smtpDataMax
	n := 2 * smtpDataMaxPerIP
	for i := 0; n < smtpDataMax; i++ {
		if !take("203.0.113."+string(rune('1'+i)), false) {
			t.Fatalf("Gesamtplatz %d verweigert", n+1)
		}
		n++
	}
	if take("192.0.2.200", false) {
		t.Fatal("Gesamtgrenze ohne Anmeldung überschritten")
	}
	// Angemeldete Nutzer haben eigene Plätze und werden dadurch nicht blockiert.
	for i := 0; i < smtpDataMaxAuth; i++ {
		if !take("198.51.100.1", true) {
			t.Fatalf("angemeldeter Platz %d verweigert", i+1)
		}
	}
	if take("198.51.100.9", true) {
		t.Fatal("Grenze für Angemeldete überschritten")
	}
	// Freigeben gibt Plätze zurück.
	for _, r := range rel {
		r()
	}
	rel = nil
	if !take("192.0.2.200", false) {
		t.Fatal("nach Freigabe kein Platz")
	}
	dataGate.Lock()
	defer dataGate.Unlock()
	if dataGate.unauth != 1 || dataGate.auth != 0 || len(dataGate.perIP) != 1 {
		t.Fatalf("Zähler nach Freigabe: %d/%d/%v", dataGate.unauth, dataGate.auth, dataGate.perIP)
	}
}

// Befund 1 im Protokoll: ohne freien Platz antwortet DATA mit 452, die Verbindung bleibt nutzbar.
func TestSMTPDataGateReply(t *testing.T) {
	old := smtpDataMaxPerIP
	smtpDataMaxPerIP = 0
	t.Cleanup(func() { smtpDataMaxPerIP = old })
	e := newTestEnv(t)
	sm := &smtpServer{cfg: e.cfg, acc: e.acc, lim: newLimiter(), local: e.local}
	s, c := pipePair(t, "10.0.0.7")
	go sm.handle(s, false, false)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	read := func() string {
		var last string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatalf("lesen: %v (bisher %q)", err, last)
			}
			last = l
			if len(l) >= 4 && l[3] == ' ' {
				return l
			}
		}
	}
	read()
	for _, cmd := range []string{"EHLO test.example", "MAIL FROM:<a@example.org>", "RCPT TO:<" + e.user + ">"} {
		c.Write([]byte(cmd + "\r\n"))
		if l := read(); !strings.HasPrefix(l, "250") {
			t.Fatalf("%s: %q", cmd, l)
		}
	}
	c.Write([]byte("DATA\r\n"))
	if l := read(); !strings.HasPrefix(l, "452 4.3.1") {
		t.Fatalf("DATA ohne freien Platz: %q", l)
	}
	c.Write([]byte("QUIT\r\n"))
	if l := read(); !strings.HasPrefix(l, "221") {
		t.Fatalf("QUIT: %q", l)
	}
}

// Befund 5: ein unbekannter Befehl (BDAT) setzt den Zähler für Befehle ohne Fortschritt nicht zurück.
func TestSMTPIdleNotResetByBDAT(t *testing.T) {
	e := newTestEnv(t)
	sm := &smtpServer{cfg: e.cfg, acc: e.acc, lim: newLimiter(), local: e.local}
	s, c := pipePair(t, "10.0.0.8")
	go sm.handle(s, false, false)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	r.ReadString('\n')
	cmds := 0
	var last string
	for i := 0; i < 100; i++ {
		cmd := "NOOP\r\n"
		if i%smtpMaxIdleCmds == smtpMaxIdleCmds-1 {
			cmd = "BDAT 1\r\n"
		}
		if _, err := c.Write([]byte(cmd)); err != nil {
			break
		}
		cmds++
		l, err := r.ReadString('\n')
		if err != nil {
			break
		}
		if last = l; strings.HasPrefix(l, "421") {
			break
		}
	}
	if !strings.HasPrefix(last, "421") || cmds > smtpMaxIdleCmds+3 {
		t.Fatalf("nach %d Befehlen nicht beendet (letzte Antwort %q)", cmds, last)
	}
}

// Befund 4: IMAP-Schlüsselwörter nur aus Atom-Zeichen.
func TestIMAPKeywordValidation(t *testing.T) {
	got := canonFlags([]string{`\seen`, "$Forwarded", "a\rb", "{5}", "x]", "ä", "a b", `x"y`, "%", "*", "", strings.Repeat("k", 65), "Junk", `\Custom`})
	want := []string{`\Seen`, "$Forwarded", "Junk"}
	if !slices.Equal(got, want) {
		t.Fatalf("canonFlags = %q, erwartet %q", got, want)
	}
}
