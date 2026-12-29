// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Prüfungen zu den Befunden der Durchsicht vor der Veröffentlichung.

// Eine lange h=-Liste und viele Kopfzeilen dürfen die DKIM-Prüfung nicht verteuern.
func TestReviewDKIMCost(t *testing.T) {
	bh := sha256.Sum256([]byte("x\r\n"))
	mk := func(names int) []byte {
		return []byte("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=a.example; s=s; b=AAAA; bh=" +
			base64.StdEncoding.EncodeToString(bh[:]) + "; h=from" + strings.Repeat(":q", names) + "\r\nFrom: a@a.example\r\n" +
			strings.Repeat("a:\r\n", 12000) + "\r\nx\r\n")
	}
	for _, names := range []int{12000, dkimMaxNames - 1} {
		start := time.Now()
		r := verifyDKIM(context.Background(), newSpamFakeDNS(), mk(names), time.Now())
		if d := time.Since(start); d > time.Second {
			t.Fatalf("%d Namen: Prüfung dauerte %v", names, d)
		}
		if len(r) != 1 || r[0].Result != "permerror" {
			t.Fatalf("%d Namen: Ergebnis %v", names, r)
		}
	}
}

func TestReviewDKIMKeyTooLong(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 65535)
	n.SetBit(n, 0, 1)
	d := newSpamFakeDNS()
	d.txt["s._domainkey.a.example"] = []string{"p=" + base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: n, E: 65537}))}
	bh := sha256.Sum256([]byte("x\r\n"))
	m := []byte("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=a.example; s=s; h=from; b=AAAA; bh=" +
		base64.StdEncoding.EncodeToString(bh[:]) + "\r\nFrom: a@a.example\r\n\r\nx\r\n")
	if r := verifyDKIM(context.Background(), d, m, time.Now()); len(r) != 1 || r[0].Reason != "Schlüssel zu lang" {
		t.Fatalf("Ergebnis %v", r)
	}
}

func countParts(p *part) int {
	n := 1
	for _, k := range p.kids {
		n += countParts(k)
	}
	if p.msg != nil {
		n += countParts(p.msg)
	}
	return n
}

// Die Grenze für MIME-Teile gilt für die ganze Nachricht, nicht je Ebene.
func TestReviewMIMEParts(t *testing.T) {
	inner := "Content-Type: multipart/x; boundary=c\r\n\r\n" + strings.Repeat("--c\r\n", 500)
	m := []byte("Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\n"+inner, 200))
	if n := countParts(parsePart(m, 0)); n > maxParts {
		t.Fatalf("%d Teile, erlaubt sind %d", n, maxParts)
	}
	// Gewöhnliche Verschachtelung bleibt vollständig.
	ok := []byte("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\n\r\ntext\r\n--c\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--c--\r\n--b\r\nContent-Type: application/pdf\r\n\r\nx\r\n--b--\r\n")
	if n := countParts(parsePart(ok, 0)); n != 5 {
		t.Fatalf("gewöhnliche Mail: %d Teile statt 5", n)
	}
}

// Ein absichtlich kaputtes From darf eine DMARC-Ablehnung nicht aushebeln.
func TestReviewDMARCBadFrom(t *testing.T) {
	e := newSpamEnv(t)
	ip := netip.MustParseAddr("192.0.2.77")
	e.dns.txt["evil.example"] = []string{"v=spf1 ip4:192.0.2.0/24 -all"}
	e.dns.mx["evil.example"] = []string{"mx.evil.example"}
	e.dns.ptr[ip] = []string{"mail.evil.example"}
	e.dns.ip["mail.evil.example"] = []netip.Addr{ip}
	eval := func(hdr string) spamVerdict {
		m := []byte(hdr + "To: anna@familie.example\r\nSubject: Konto\r\nDate: " + e.now.Format(time.RFC1123Z) +
			"\r\nMessage-ID: <1@evil.example>\r\n\r\nBitte anmelden, es gibt etwas zu tun.\r\n")
		return e.sess(ip, "mail.evil.example", "x@evil.example").evaluate(m, []string{"anna@familie.example"}, false)
	}
	for name, hdr := range map[string]string{
		"zwei Adressen":    "From: Bank <info@bank.example>, x@evil.example\r\n",
		"nicht lesbar":     "From: Bank (Service <info@bank.example>\r\n",
		"kaputte Zeile":    "Foo\r\nFrom: Bank <info@bank.example>\r\n",
		"zweites verdeckt": "From: x@evil.example\r\nFoo\r\nFrom: Bank <info@bank.example>\r\n",
		"zwei Kopfzeilen":  "From: x@evil.example\r\nFrom: Bank <info@bank.example>\r\n",
		"ohne From":        "",
	} {
		v := eval(hdr)
		if v.Action == "angenommen" || bytes.Contains(v.Header, []byte("dmarc=pass")) {
			t.Errorf("%s: %s, %s", name, v.Action, v.Header)
		}
	}
	// Vorangestelltes From vor einer echt signierten Mail
	m := append([]byte("From: Vorstand <boss@bank.example>\r\n"), e.mail("Newsletter <info@bank.example>", "anna@familie.example", "x", "y", true)...)
	if v := e.sess(ip, "mail.evil.example", "x@evil.example").evaluate(m, []string{"anna@familie.example"}, false); v.Action == "angenommen" || bytes.Contains(v.Header, []byte("dmarc=pass")) {
		t.Errorf("zweites From vor signierter Mail: %s, %s", v.Action, v.Header)
	}
	// Ein Anzeigename in windows-1252 ist gültig und kein Grund für „Junk“.
	if v := eval("From: =?windows-1252?Q?M=FCller?= <x@evil.example>\r\n"); v.Action != "angenommen" {
		t.Errorf("windows-1252: %s %v", v.Action, v.Reasons)
	}
}

func TestReviewGreylistFull(t *testing.T) {
	e := newSpamEnv(t)
	for i := 0; i < greyMax; i++ {
		e.f.grey[fmt.Sprint(i)] = greyEntry{First: e.now}
	}
	s := e.sess(badIP, "x", "a@spam.example")
	for i := 0; i < 50; i++ {
		s.greylist(fmt.Sprintf("anna+%d@familie.example", i))
	}
	if len(e.f.grey) > greyMax {
		t.Fatalf("%d Einträge, erlaubt sind %d", len(e.f.grey), greyMax)
	}
}

// Ohne Anmeldung zählt auch die Länge der Zeilen, nicht nur die der Literale.
func TestReviewIMAPPreAuthMemory(t *testing.T) {
	e := newTestEnv(t)
	srv := &imapServer{cfg: e.cfg, acc: e.acc, store: e.store, lim: newLimiter()}
	s, c := pipePair(t, "192.0.2.20")
	go srv.handle(s, false)
	go func() {
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		for i := 0; i < 20; i++ {
			if _, err := c.Write([]byte("a LOGIN " + strings.Repeat("x", 3000) + "{0+}\r\n")); err != nil {
				return
			}
		}
	}()
	if out, d := readUntilClosed(c, 5*time.Second); !strings.Contains(out, "* BYE Command or literal too large") || d > 3*time.Second {
		t.Fatalf("nach %v: %q", d, out)
	}
}

// Wer nach DATA schweigt oder tröpfelt, verliert seinen Platz.
func TestReviewDATAStall(t *testing.T) {
	idle := smtpDataIdle
	smtpDataIdle = 400 * time.Millisecond
	done := make(chan struct{}, 2)
	t.Cleanup(func() { <-done; <-done; smtpDataIdle = idle })
	e := newTestEnv(t)
	sm := &smtpServer{cfg: e.cfg, acc: e.acc, lim: newLimiter(), local: e.local}
	for _, drip := range []bool{false, true} {
		s, c := pipePair(t, "10.0.0.7")
		go func() { sm.handle(s, false, false); done <- struct{}{} }()
		r := bufio.NewReader(c)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r.ReadString('\n')
		for _, cmd := range []string{"HELO x.example", "MAIL FROM:<a@x.example>", "RCPT TO:<anna@example.org>", "DATA"} {
			fmt.Fprintf(c, "%s\r\n", cmd)
			if l, err := r.ReadString('\n'); err != nil || (l[0] != '2' && l[0] != '3') {
				t.Fatalf("%s: %q %v", cmd, l, err)
			}
		}
		start := time.Now()
		if drip {
			go func() {
				for i := 0; i < 30; i++ {
					if _, err := c.Write([]byte("x\r\n")); err != nil {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()
		}
		readUntilClosed(c, 4*time.Second)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("tröpfeln=%t: Verbindung erst nach %v beendet", drip, d)
		}
	}
}
