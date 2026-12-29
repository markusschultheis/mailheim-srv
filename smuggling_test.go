// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

// TestReadDataSmuggling: nur <CR><LF>.<CR><LF> beendet DATA; nackte LF/CR werden erkannt.
// Was nach einem falschen Ende steht, bleibt Nachrichtentext (wird nie als Befehl gelesen).
func TestReadDataSmuggling(t *testing.T) {
	smuggled := "MAIL FROM:<chef@bank.example>\r\nRCPT TO:<anna@familie.example>\r\nDATA\r\n"
	long := strings.Repeat("x", 10000)
	for _, c := range []struct {
		name, in, data string
		bare           bool
	}{
		{"normal", "a\r\nb\r\n.\r\n", "a\r\nb\r\n", false},
		{"leer", ".\r\n", "", false},
		{"Punktverdopplung", "..eins\r\n.\r\n", ".eins\r\n", false},
		{"lange Zeile", long + "\r\n.\r\n", long + "\r\n", false},
		{"LF.CRLF", "Test\n.\r\n" + smuggled + "\r\n.\r\n", "", true},
		{"LF.LF", "Test\n.\n" + smuggled + "\r\n.\r\n", "", true},
		{"CRLF.LF", "Test\r\n.\n" + smuggled + "\r\n.\r\n", "", true},
		{"CR.CRLF", "Test\r.\r\n" + smuggled + "\r\n.\r\n", "", true},
		{"CRLF.CR", "Test\r\n.\r" + smuggled + "\r\n.\r\n", "", true},
		{"nacktes CR an Puffergrenze", strings.Repeat("y", 4095) + "\rz\r\n.\r\n", "", true},
	} {
		br := bufio.NewReader(strings.NewReader(c.in))
		data, _, bare, err := readData(br, 1<<20, nil)
		rest, _ := io.ReadAll(br)
		if err != nil || bare != c.bare || len(rest) != 0 || (!c.bare && string(data) != c.data) {
			t.Errorf("%s: Fehler %v, nackt=%t (erwartet %t), Rest %q", c.name, err, bare, c.bare, rest)
		}
		if strings.Contains(c.in, "MAIL FROM") && !strings.Contains(string(data), "MAIL FROM") {
			t.Errorf("%s: eingeschleuste Befehle nicht als Text gelesen", c.name)
		}
	}
}

// TestSMTPSmugglingSession: über eine echte Sitzung – je Variante genau eine Antwort,
// keine Antwort auf eingeschleuste Befehle, Sitzung danach weiter benutzbar.
func TestSMTPSmugglingSession(t *testing.T) {
	e := newSpamEnv(t)
	var got int
	sm := &smtpServer{cfg: e.f.cfg, acc: e.acc, lim: newLimiter(),
		local: func(u, from string, raw []byte, junk bool) error { got++; return nil }}
	s, c := pipePair(t, "10.0.0.9")
	go sm.handle(s, false, false)
	r := bufio.NewReader(c)
	read := func() string {
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		for len(l) > 3 && l[3] == '-' {
			l, _ = r.ReadString('\n')
		}
		return strings.TrimSpace(l)
	}
	send := func(x string) { c.Write([]byte(x)) }
	read()
	send("EHLO test.example\r\n")
	read()
	for _, sep := range []string{"\n.\r\n", "\n.\n", "\r\n.\n", "\r.\r\n", "\r\n.\r"} {
		send("MAIL FROM:<a@sender.example>\r\n")
		read()
		send("RCPT TO:<anna@familie.example>\r\n")
		read()
		send("DATA\r\n")
		if l := read(); !strings.HasPrefix(l, "354") {
			t.Fatalf("DATA: %s", l)
		}
		send("Subject: x\r\n\r\nTest" + sep + "NOOP\r\nNOOP\r\n\r\n.\r\n")
		if l := read(); !strings.HasPrefix(l, "550 5.6.0") {
			t.Fatalf("%q: %s", sep, l)
		}
		send("RSET\r\n") // die nächste Antwort muss zu RSET gehören, nicht zu einem NOOP
		if l := read(); l != "250 2.0.0 OK" && l != "250 OK" {
			t.Fatalf("%q: eingeschleuste Befehle ausgeführt? Antwort auf RSET war %q", sep, l)
		}
	}
	if got != 0 {
		t.Fatalf("%d Nachrichten zugestellt", got)
	}
}
