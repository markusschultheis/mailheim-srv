// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func shortPause(t *testing.T) {
	old := limPause
	limPause = 20 * time.Millisecond
	t.Cleanup(func() { limPause = old })
}

// loginServer ist ein Versandserver für Anmeldeversuche (ohne TLS, nur für Tests).
func loginServer(e *testEnv) *smtpServer {
	e.cfg.AllowInsecureAuth = true
	return &smtpServer{cfg: e.cfg, acc: e.acc, lim: newLimiter(), local: e.local}
}

// loginAttempt meldet sich einmal per SMTP von ip an und liefert den Antwortcode
// (235 angenommen, 535 abgewiesen, 421 Adresse schon beim Verbinden gesperrt).
func loginAttempt(srv *smtpServer, ip, user, pw string) int {
	a, b := net.Pipe()
	defer b.Close()
	go srv.handle(addrConn{a, &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}, true, false)
	b.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(b)
	read := func() int {
		for {
			l, err := r.ReadString('\n')
			if err != nil || len(l) < 4 {
				return 0
			}
			if l[3] == ' ' {
				n, _ := strconv.Atoi(l[:3])
				return n
			}
		}
	}
	if code := read(); code != 220 {
		return code
	}
	b.Write([]byte("EHLO test.example\r\n"))
	read()
	b.Write([]byte("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+pw)) + "\r\n"))
	return read()
}

// TestBruteForceParallel: viele gleichzeitige Versuche einer Adresse (wie ein
// Prüfwerkzeug mit vielen Verbindungen) dürfen nicht mehr als die zulässigen
// Fehlversuche auslösen; danach wird das Passwort nicht mehr geprüft.
func TestBruteForceParallel(t *testing.T) {
	shortPause(t)
	e := newTestEnv(t)
	srv := loginServer(e)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code := loginAttempt(srv, "198.51.100.7", e.user, fmt.Sprintf("falsch-%02d", i))
			mu.Lock()
			codes[code]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	srv.lim.mu.Lock()
	n := len(srv.lim.fails["198.51.100.7"])
	srv.lim.mu.Unlock()
	if n != limMax || codes[535] < limMax || codes[535]+codes[421] != 60 {
		t.Fatalf("%d Passwortprüfungen, Antworten %v – erwartet genau %d geprüft, alle abgewiesen", n, codes, limMax)
	}
	// Auch das richtige Passwort wird jetzt nicht geprüft.
	if code := loginAttempt(srv, "198.51.100.7", e.user, e.pw); code != 421 {
		t.Fatalf("gesperrt mit richtigem Passwort: %d", code)
	}
	// Eine andere Adresse ist nicht betroffen.
	if code := loginAttempt(srv, "198.51.100.8", e.user, e.pw); code != 235 {
		t.Fatalf("andere Adresse: %d", code)
	}
}

// TestLimiterEscalation: wiederholte Sperren derselben Adresse dauern länger.
func TestLimiterEscalation(t *testing.T) {
	shortPause(t)
	l := newLimiter()
	ip := "203.0.113.9"
	lockOnce := func() time.Duration {
		for i := 0; i < limMax; i++ {
			l.fail(ip)
		}
		d, ok := l.blockedFor(ip)
		if !ok {
			t.Fatal("nicht gesperrt")
		}
		// Sperre ablaufen lassen (Zeit vorstellen geht nicht; Einträge zurückdatieren).
		l.mu.Lock()
		delete(l.until, limKey(ip))
		delete(l.fails, limKey(ip))
		l.mu.Unlock()
		return d
	}
	var got []time.Duration
	for i := 0; i < 5; i++ {
		got = append(got, lockOnce().Round(time.Minute))
	}
	want := []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour, 24 * time.Hour}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Sperrdauern %v, erwartet %v", got, want)
		}
	}
}

// TestAccountLockDistributed: ein verteilter Angriff aus vielen Adressen (jede unter der
// Adressgrenze) sperrt das Konto für fremde Adressen – nicht aber für die eigenen Geräte.
func TestAccountLockDistributed(t *testing.T) {
	shortPause(t)
	e := newTestEnv(t)
	srv := loginServer(e)
	// Das iPhone der Familie hat sich vorher von zu Hause angemeldet.
	if code := loginAttempt(srv, "198.51.100.61", e.user, e.pw); code != 235 {
		t.Fatalf("Ausgangslage: %d", code)
	}
	var wg sync.WaitGroup
	for i := 0; i < accMax; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			loginAttempt(srv, fmt.Sprintf("192.0.2.%d", i+1), e.user, "geraten")
		}(i)
	}
	wg.Wait()
	// Neue fremde Adresse mit dem RICHTIGEN Passwort: abgewiesen, wie bei falschem Passwort.
	if code := loginAttempt(srv, "198.51.100.50", e.user, e.pw); code != 535 {
		t.Fatalf("fremde Adresse während Kontosperre: %d", code)
	}
	// Bekannte Adresse und eigenes Netz: weiter möglich.
	if code := loginAttempt(srv, "198.51.100.61", e.user, e.pw); code != 235 {
		t.Fatalf("eigenes Gerät während Kontosperre: %d", code)
	}
	if code := loginAttempt(srv, "10.0.0.206", e.user, e.pw); code != 235 {
		t.Fatalf("Heimnetz während Kontosperre: %d", code)
	}
	// Ein anderes Konto ist nicht betroffen.
	if code := loginAttempt(srv, "198.51.100.51", "ben@example.org", e.pw); code != 235 {
		t.Fatalf("anderes Konto: %d", code)
	}
	// Unbekannte Konten erzeugen keine Kontosperre (keine Tabelle für erfundene Namen).
	for i := 0; i < accMax; i++ {
		srv.lim.failLogin(fmt.Sprintf("192.0.2.%d", 100+i), "", "x")
	}
	// In der Übersicht erscheint die Sperre und lässt sich aufheben.
	var found bool
	for _, li := range srv.lim.locked() {
		if li.Key == accountLockPrefix+e.user {
			found = true
		}
	}
	if !found || !srv.lim.unlock(accountLockPrefix+e.user) {
		t.Fatal("Kontosperre nicht in der Übersicht oder nicht aufhebbar")
	}
	if code := loginAttempt(srv, "198.51.100.50", e.user, e.pw); code != 235 {
		t.Fatalf("nach Entsperren: %d", code)
	}
}

// TestLimiterSlotSerializes: Prüfungen derselben Adresse laufen nie gleichzeitig.
func TestLimiterSlotSerializes(t *testing.T) {
	l := newLimiter()
	var cur, peak int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel := l.slot("2001:db8::1")
			if c := atomic.AddInt32(&cur, 1); c > atomic.LoadInt32(&peak) {
				atomic.StoreInt32(&peak, c)
			}
			time.Sleep(2 * time.Millisecond)
			atomic.AddInt32(&cur, -1)
			rel()
		}()
	}
	wg.Wait()
	l.mu.Lock()
	left := len(l.slots)
	l.mu.Unlock()
	if peak != 1 || left != 0 {
		t.Fatalf("gleichzeitig %d, übrig %d", peak, left)
	}
}
