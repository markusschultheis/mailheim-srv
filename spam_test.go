// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type spamFakeDNS struct {
	txt map[string][]string
	ip  map[string][]netip.Addr
	mx  map[string][]string
	ptr map[netip.Addr][]string
}

func nf(name string) error { return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true} }

func (d *spamFakeDNS) TXT(_ context.Context, n string) ([]string, error) {
	if v, ok := d.txt[strings.ToLower(n)]; ok {
		return v, nil
	}
	return nil, nf(n)
}
func (d *spamFakeDNS) IP(_ context.Context, n string) ([]netip.Addr, error) {
	if v, ok := d.ip[strings.ToLower(n)]; ok {
		return v, nil
	}
	return nil, nf(n)
}
func (d *spamFakeDNS) MX(_ context.Context, n string) ([]string, error) {
	if v, ok := d.mx[strings.ToLower(n)]; ok {
		return v, nil
	}
	return nil, nf(n)
}
func (d *spamFakeDNS) PTR(_ context.Context, a netip.Addr) ([]string, error) {
	if v, ok := d.ptr[a]; ok {
		return v, nil
	}
	return nil, nf(a.String())
}

func newSpamFakeDNS() *spamFakeDNS {
	return &spamFakeDNS{txt: map[string][]string{}, ip: map[string][]netip.Addr{}, mx: map[string][]string{}, ptr: map[netip.Addr][]string{}}
}

var (
	goodIP = netip.MustParseAddr("203.0.113.10")
	badIP  = netip.MustParseAddr("198.51.100.66")
)

func TestSPF(t *testing.T) {
	d := newSpamFakeDNS()
	d.txt["good.example"] = []string{"v=spf1 ip4:203.0.113.0/24 include:_spf.partner.example -all"}
	d.txt["_spf.partner.example"] = []string{"v=spf1 ip6:2001:db8::/32 a:mail.partner.example ~all"}
	d.ip["mail.partner.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.5")}
	d.txt["mx.example"] = []string{"v=spf1 mx/24 -all"}
	d.mx["mx.example"] = []string{"in.mx.example"}
	d.ip["in.mx.example"] = []netip.Addr{netip.MustParseAddr("192.0.2.200")}
	d.txt["soft.example"] = []string{"v=spf1 ~all"}
	d.txt["redir.example"] = []string{"v=spf1 redirect=good.example"}
	d.txt["two.example"] = []string{"v=spf1 -all", "v=spf1 +all"}
	d.txt["macro.example"] = []string{"v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d} -all"}
	d.ip["10.113.0.203.alice._spf.macro.example"] = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	loop := []string{"v=spf1 include:loop.example -all"}
	d.txt["loop.example"] = loop
	ctx := context.Background()
	for _, c := range []struct {
		ip, from, want string
	}{
		{"203.0.113.10", "a@good.example", "pass"},
		{"198.51.100.66", "a@good.example", "fail"},
		{"192.0.2.5", "a@good.example", "pass"},
		{"2001:db8::1", "a@good.example", "pass"},
		{"192.0.2.17", "a@mx.example", "pass"},
		{"192.0.3.17", "a@mx.example", "fail"},
		{"198.51.100.66", "a@soft.example", "softfail"},
		{"203.0.113.10", "x@redir.example", "pass"},
		{"203.0.113.10", "x@two.example", "permerror"},
		{"203.0.113.10", "x@none.example", "none"},
		{"203.0.113.10", "alice@macro.example", "pass"},
		{"203.0.113.11", "alice@macro.example", "fail"},
		{"203.0.113.10", "x@loop.example", "permerror"},
	} {
		if got := checkSPF(ctx, d, netip.MustParseAddr(c.ip), c.from, "helo.example"); got != c.want {
			t.Errorf("SPF %s von %s: %s, erwartet %s", c.from, c.ip, got, c.want)
		}
	}
}

func dkimKeyRecord(t testing.TB, key *rsa.PrivateKey) string {
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)
}

func TestDKIMVerify(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	d := newSpamFakeDNS()
	d.txt["sel._domainkey.sender.example"] = []string{dkimKeyRecord(t, key)}
	msg := []byte("From: Erika <erika@sender.example>\r\nTo: a@b.example\r\nSubject: Hallo  Welt\r\nDate: Thu, 26 Nov 2026 10:00:00 +0000\r\nMessage-ID: <1@sender.example>\r\n\r\nZeile 1  \r\nZeile 2\r\n\r\n\r\n")
	signed, err := dkimSign(msg, "sender.example", "sel", key)
	if err != nil {
		t.Fatal(err)
	}
	// Ein vorgeschalteter Server fügt Kopfzeilen oben an: Signatur bleibt gültig.
	relayed := append([]byte("Received: from x by y\r\n"), signed...)
	r := verifyDKIM(context.Background(), d, relayed, time.Now())
	if len(r) != 1 || r[0].Result != "pass" || r[0].Domain != "sender.example" {
		t.Fatalf("gültige Signatur: %+v", r)
	}
	bad := []byte(strings.Replace(string(signed), "Zeile 2", "Zeile 3", 1))
	if r := verifyDKIM(context.Background(), d, bad, time.Now()); r[0].Result != "fail" {
		t.Fatalf("veränderter Text: %+v", r)
	}
	bad = []byte(strings.Replace(string(signed), "Subject: Hallo", "Subject: Hallo!", 1))
	if r := verifyDKIM(context.Background(), d, bad, time.Now()); r[0].Result != "fail" {
		t.Fatalf("veränderter Betreff: %+v", r)
	}
	// Ein zusätzliches From oberhalb (Angriff auf die Anzeige) ändert die signierte Zeile nicht,
	// aber DMARC/Inhaltsprüfung erkennen mehrere From. Hier: falscher Schlüssel.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	d.txt["sel._domainkey.sender.example"] = []string{dkimKeyRecord(t, other)}
	if r := verifyDKIM(context.Background(), d, signed, time.Now()); r[0].Result != "fail" {
		t.Fatalf("falscher Schlüssel: %+v", r)
	}
	delete(d.txt, "sel._domainkey.sender.example")
	if r := verifyDKIM(context.Background(), d, signed, time.Now()); r[0].Result != "permerror" {
		t.Fatalf("Schlüssel fehlt: %+v", r)
	}
}

func TestOrgDomain(t *testing.T) {
	for in, want := range map[string]string{"mail.example.org": "example.org", "a.b.example.co.uk": "example.co.uk", "example.de": "example.de"} {
		if got := orgDomain(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

type spamEnv struct {
	f    *spamFilter
	dns  *spamFakeDNS
	now  time.Time
	acc  *Accounts
	key  *rsa.PrivateKey
	user *UserStore
}

func newSpamEnv(t testing.TB) *spamEnv {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.DataDir, cfg.Hostname = dir, "mail.familie.example"
	acc, err := openAccounts(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	opAddDomain(acc, "familie.example")
	opAddUser(acc, "anna@familie.example", "Anna", "sehr-geheimes-passwort")
	opAddAlias(acc, "@familie.example", "anna@familie.example")
	store := newMailStore(cfg.path("mail"))
	d := newSpamFakeDNS()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	d.txt["sel._domainkey.bank.example"] = []string{dkimKeyRecord(t, key)}
	d.txt["bank.example"] = []string{"v=spf1 ip4:203.0.113.0/24 -all"}
	d.txt["_dmarc.bank.example"] = []string{"v=DMARC1; p=reject"}
	d.ptr[goodIP] = []string{"mail.bank.example"}
	for _, dom := range []string{"bank.example", "tierwerbung.example", "mailheim-testfall-werbung.solutions", "spam.example"} {
		d.mx[dom] = []string{"mx." + dom}
	}
	d.ip["mail.bank.example"] = []netip.Addr{goodIP}
	// badIP: ohne Reverse-DNS, auf zwei Sperrlisten
	d.ip["66.100.51.198.zen.spamhaus.org"] = []netip.Addr{netip.MustParseAddr("127.0.0.4")}
	d.ip["66.100.51.198.bl.spamcop.net"] = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	f := newSpamFilter(cfg, acc, store, d)
	e := &spamEnv{f: f, dns: d, now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), acc: acc, key: key}
	f.now = func() time.Time { return e.now }
	e.user, _ = store.User("anna@familie.example")
	return e
}

func (e *spamEnv) sess(ip netip.Addr, helo, from string) *spamSession {
	s := e.f.session(ip.String())
	s.mailFrom(helo, from)
	return s
}

func (e *spamEnv) mail(from, to, subject, body string, sign bool) []byte {
	m := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d@x.example>\r\n\r\n%s\r\n",
		from, to, subject, e.now.Format(time.RFC1123Z), time.Now().UnixNano(), body))
	if sign {
		m, _ = dkimSign(m, "bank.example", "sel", e.key)
	}
	return m
}

func TestSpamEvaluate(t *testing.T) {
	e := newSpamEnv(t)
	// Echte Mail der Bank: SPF, DKIM, DMARC bestanden.
	s := e.sess(goodIP, "mail.bank.example", "info@bank.example")
	v := s.evaluate(e.mail("Bank <info@bank.example>", "anna@familie.example", "Kontoauszug", "Ihr Auszug liegt bereit.", true), []string{"anna@familie.example"}, false)
	if v.Action != "angenommen" || v.Score > 0 || !strings.Contains(string(v.Header), "dmarc=pass") {
		t.Fatalf("echte Mail: %s %.1f %+v\n%s", v.Action, v.Score, v.Reasons, v.Header)
	}
	// Gefälschte Bank von einer gelisteten IP: DMARC p=reject -> abgelehnt.
	s = e.sess(badIP, "localhost", "info@bank.example")
	v = s.evaluate(e.mail("Bank <info@bank.example>", "anna@familie.example", "Konto gesperrt", "Bitte anmelden", false), []string{"anna@familie.example"}, false)
	if v.Action != "abgelehnt" || !strings.Contains(v.Message, "DMARC") {
		t.Fatalf("gefälschte Bank: %s %.1f %+v", v.Action, v.Score, v.Reasons)
	}
	// Werbung wie im Bildschirmfoto: fremder To-Empfänger, über Catch-all, Bild ohne Text,
	// von einer IP ohne Reverse-DNS auf Sperrlisten -> abgelehnt; ohne Sperrlisten -> Junk.
	spam := []byte("From: Tierwerbung <news@tierwerbung.example>\r\nTo: kontakt@praxis.example\r\nSubject: Sanfte Krallenpflege\r\nDate: " +
		e.now.Format(time.RFC1123Z) + "\r\nMessage-ID: <9@tierwerbung.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Jetzt kaufen</p><img src=\"https://cdn.tierwerbung.example/a.jpg\">\r\n")
	s = e.sess(badIP, "tierwerbung.example", "news@tierwerbung.example")
	v = s.evaluate(spam, []string{"info@familie.example"}, true)
	if v.Action != "abgelehnt" {
		t.Fatalf("Spam von Sperrliste: %s %.1f %+v", v.Action, v.Score, v.Reasons)
	}
	other := netip.MustParseAddr("192.0.2.99")
	s = e.sess(other, "tierwerbung.example", "news@tierwerbung.example")
	v = s.evaluate(spam, []string{"info@familie.example"}, true)
	if v.Action != "Junk" || !strings.Contains(string(v.Header), "X-Mailheim-Spam: yes") {
		t.Fatalf("Spam ohne Sperrliste: %s %.1f %+v", v.Action, v.Score, v.Reasons)
	}
	// Erlaubt-Liste greift nur mit Bestätigung durch SPF/DKIM.
	e.f.cfg.Spam.Allow = []string{"tierwerbung.example"}
	if v = s.evaluate(spam, []string{"info@familie.example"}, true); v.Action != "Junk" {
		t.Fatal("Erlaubt-Liste ohne Bestätigung angewandt")
	}
	e.dns.txt["tierwerbung.example"] = []string{"v=spf1 ip4:192.0.2.0/24 -all"}
	s = e.sess(other, "tierwerbung.example", "news@tierwerbung.example")
	if v = s.evaluate(spam, []string{"info@familie.example"}, true); v.Action != "angenommen" {
		t.Fatalf("Erlaubt-Liste mit SPF: %s %+v", v.Action, v.Reasons)
	}
	e.f.cfg.Spam.Allow = nil
	// Eigene Domäne gefälscht.
	s = e.sess(other, "x.example", "anna@familie.example")
	if v = s.evaluate(e.mail("anna@familie.example", "anna@familie.example", "Rechnung", "siehe Anhang", false), []string{"anna@familie.example"}, false); v.Action == "angenommen" {
		t.Fatalf("gefälschte eigene Domäne angenommen: %.1f %+v", v.Score, v.Reasons)
	}
	// Aus dem eigenen Netz (z. B. Tests, interne Geräte): keine IP-Prüfungen.
	s = e.sess(netip.MustParseAddr("10.0.0.50"), "drucker", "scan@familie.example")
	if v = s.evaluate(e.mail("scan@familie.example", "anna@familie.example", "Scan", "Dokument", false), []string{"anna@familie.example"}, false); v.Action != "angenommen" {
		t.Fatalf("interner Absender: %s %+v", v.Action, v.Reasons)
	}
}

func TestStripSpamHeaders(t *testing.T) {
	in := []byte("X-Mailheim-Spam: no\r\nAuthentication-Results: mail.familie.example; spf=pass\r\nAuthentication-Results: other.example; spf=fail\r\nSubject: x\r\n\r\nText\r\n")
	out := string(stripSpamHeaders(in, "mail.familie.example"))
	if strings.Contains(out, "X-Mailheim") || strings.Contains(out, "mail.familie.example") || !strings.Contains(out, "other.example") || !strings.HasSuffix(out, "Subject: x\r\n\r\nText\r\n") {
		t.Fatalf("%q", out)
	}
}

func TestGreylist(t *testing.T) {
	e := newSpamEnv(t)
	s := e.sess(badIP, "x", "a@spam.example")
	if !s.greylist("anna@familie.example") {
		t.Fatal("auffälliger Absender nicht verzögert")
	}
	e.now = e.now.Add(time.Minute)
	if !s.greylist("anna@familie.example") {
		t.Fatal("zu früher zweiter Versuch angenommen")
	}
	e.now = e.now.Add(6 * time.Minute)
	if s.greylist("anna@familie.example") {
		t.Fatal("Wiederholung nach Wartezeit abgelehnt")
	}
	// Derselbe Server und dieselbe Domäne an einen anderen Empfänger: sofort durch.
	s2 := e.sess(badIP, "x", "b@spam.example")
	if s2.greylist("info@familie.example") {
		t.Fatal("bekannter Server erneut verzögert")
	}
	// Unauffälliger Absender wird gar nicht verzögert.
	if e.sess(goodIP, "mail.bank.example", "info@bank.example").greylist("anna@familie.example") {
		t.Fatal("unauffälliger Absender verzögert")
	}
	e.f.saveGrey()
	f2 := newSpamFilter(e.f.cfg, e.acc, e.f.store, e.dns)
	f2.now = e.f.now
	s3 := f2.session(badIP.String())
	s3.mailFrom("x", "c@spam.example")
	if s3.greylist("anna@familie.example") {
		t.Fatal("Greylisting-Liste nach Neustart vergessen")
	}
}

func TestBayesLearnsFromJunk(t *testing.T) {
	e := newSpamEnv(t)
	junk, inbox := e.user.Get("Junk"), e.user.Get("INBOX")
	old := e.now.Add(-48 * time.Hour)
	for i := 0; i < 25; i++ {
		junk.Append([]byte(fmt.Sprintf("From: shop%d@angebot.example\r\nSubject: Sonderpreis Gelenke Krallenschleifer %d\r\nMessage-ID: <s%d@a>\r\n\r\nJetzt bestellen Sonderpreis Rabatt Linderung Opt Out https://track.angebot.example/x\r\n", i, i, i)), nil, old)
		inbox.Append([]byte(fmt.Sprintf("From: oma@familie.example\r\nSubject: Besuch am Sonntag %d\r\nMessage-ID: <h%d@a>\r\n\r\nWir kommen gegen drei, ich bringe Kuchen mit. Grüße an die Kinder.\r\n", i, i)), []string{`\Seen`}, old)
	}
	// ungelesen: noch nicht als erwünscht lernen
	inbox.Append([]byte("Subject: neu\r\nMessage-ID: <u@a>\r\n\r\nx\r\n"), nil, old)
	// vom Filter selbst nach Junk sortiert: nicht als Spam lernen
	junk.Append([]byte("X-Mailheim-Spam: yes\r\nSubject: auto\r\nMessage-ID: <auto@a>\r\n\r\nx\r\n"), nil, old)
	if n := e.f.train(); n != 50 {
		t.Fatalf("%d gelernt, erwartet 50", n)
	}
	if n := e.f.train(); n != 0 {
		t.Fatalf("zweiter Lauf lernt erneut: %d", n)
	}
	p := e.f.bayes.classify([]byte("From: x@angebot.example\r\nSubject: Sonderpreis Krallenschleifer\r\n\r\nJetzt bestellen mit Rabatt https://track.angebot.example/y\r\n"))
	q := e.f.bayes.classify([]byte("From: oma@familie.example\r\nSubject: Besuch\r\n\r\nWir kommen Sonntag mit Kuchen.\r\n"))
	if p < 0.95 || q > 0.2 {
		t.Fatalf("Spam %.2f, erwünscht %.2f", p, q)
	}
	// Zurückholen aus Junk: eine automatisch einsortierte Mail im Posteingang wird erwünscht.
	inbox.Append([]byte("X-Mailheim-Spam: yes\r\nSubject: doch wichtig\r\nMessage-ID: <auto2@a>\r\n\r\nRechnung Handwerker\r\n"), []string{`\Seen`}, old)
	if n := e.f.train(); n != 1 {
		t.Fatalf("zurückgeholte Mail nicht gelernt: %d", n)
	}
	// Lerndaten überstehen einen Neustart.
	db := openBayes(e.f.cfg.path("spam", "bayes.gob"))
	if s, h, _, _ := db.stats(); s != 25 || h != 26 {
		t.Fatalf("nach Neustart: %d/%d", s, h)
	}
}

func TestCatchAll(t *testing.T) {
	e := newSpamEnv(t)
	if !e.acc.viaCatchAll("irgendwer@familie.example") || e.acc.viaCatchAll("anna@familie.example") || e.acc.viaCatchAll("anna+tag@familie.example") {
		t.Fatal("Catch-all-Erkennung falsch")
	}
}

func TestLimiterUnlock(t *testing.T) {
	l := newLimiter()
	for i := 0; i < limMax; i++ {
		l.mu.Lock()
		l.fails["192.0.2.1"] = append(l.fails["192.0.2.1"], time.Now())
		l.mu.Unlock()
	}
	if !l.blocked("192.0.2.1") || len(l.locked()) != 1 {
		t.Fatal("nicht gesperrt")
	}
	if !l.unlock("192.0.2.1") || l.blocked("192.0.2.1") {
		t.Fatal("Entsperren wirkungslos")
	}
}

func TestSpamConfigValidate(t *testing.T) {
	c := defaultSpam()
	if errs := c.validate(); len(errs) != 0 {
		t.Fatal(errs)
	}
	c.DNSBL = append(c.DNSBL, "evil zone", "bl.example=999")
	c.Allow = []string{"10.0.0.0/8"}
	c.Block = []string{"@", "192.0.2.0/24", "spammer@x.example"}
	c.RejectScore = 3
	if errs := c.validate(); len(errs) != 5 {
		t.Fatalf("%d Fehler: %v", len(errs), errs)
	}
}

type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

// TestSMTPPregreetAndJunk: Frühstarter werden abgewiesen; wer wartet, wird bedient und
// auffällige Mail landet in „Junk“ ohne Push.
func TestSMTPPregreetAndJunk(t *testing.T) {
	e := newSpamEnv(t)
	var delivered []bool
	sm := &smtpServer{cfg: e.f.cfg, acc: e.acc, lim: newLimiter(), spam: e.f,
		local: func(u, from string, raw []byte, junk bool) error { delivered = append(delivered, junk); return nil }}
	pub := &net.TCPAddr{IP: net.ParseIP("192.0.2.99"), Port: 4000}
	// Frühstarter
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { sm.handle(addrConn{a, pub}, false, false); close(done) }()
	go b.Write([]byte("EHLO spam\r\n"))
	buf := make([]byte, 200)
	b.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _ := b.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "554") {
		t.Fatalf("Frühstarter: %q", buf[:n])
	}
	<-done
	b.Close()
	// Geduldiger Client
	a, b = net.Pipe()
	go sm.handle(addrConn{a, pub}, false, false)
	b.SetDeadline(time.Now().Add(30 * time.Second))
	rd := make([]byte, 4096)
	expect := func(code string) {
		t.Helper()
		n, err := b.Read(rd)
		if err != nil || !strings.Contains(string(rd[:n]), code) {
			t.Fatalf("erwartet %s, erhalten %q (%v)", code, rd[:n], err)
		}
	}
	send := func(s string) { b.Write([]byte(s + "\r\n")) }
	expect("220")
	send("EHLO tierwerbung.example")
	expect("250")
	send("MAIL FROM:<news@tierwerbung.example>")
	expect("250")
	send("RCPT TO:<info@familie.example>")
	expect("451") // Greylisting: kein Reverse-DNS
	e.now = e.now.Add(6 * time.Minute)
	send("RCPT TO:<info@familie.example>")
	expect("250")
	send("DATA")
	expect("354")
	send("From: Tierwerbung <news@tierwerbung.example>\r\nTo: kontakt@praxis.example\r\nSubject: Krallenpflege\r\nContent-Type: text/html\r\n\r\n<img src=x>Opt Out\r\n.")
	expect("250")
	send("QUIT")
	if len(delivered) != 1 || !delivered[0] {
		t.Fatalf("Zustellung: %v", delivered)
	}
	if _, st, _ := e.f.recent(); st.Pregreet != 1 || st.Junk != 1 || st.Greylisted != 1 {
		t.Fatalf("Zähler: %+v", st)
	}
}

func FuzzSpamEvaluate(f *testing.F) {
	f.Add([]byte("From: a@b.example\r\nDKIM-Signature: v=1; a=rsa-sha256; d=b.example; s=x; h=from; bh=; b=\r\n\r\nx"))
	f.Add([]byte("From: \"x@y\" <a@b>\r\nFrom: c\r\nContent-Type: text/html\r\n\r\n<img>"))
	e := newSpamEnv(f)
	f.Fuzz(func(t *testing.T, msg []byte) {
		s := e.sess(goodIP, "mail.bank.example", "info@bank.example")
		stripSpamHeaders(msg, "mail.familie.example")
		s.evaluate(msg, []string{"anna@familie.example"}, false)
		e.f.bayes.classify(msg)
	})
}

// TestSnowshoeSpam: Werbung über frisch registrierte Domänen mit gültigem SPF, ohne DKIM,
// an eine fremde Adresse im To (wie die „Sleep Patches“- und „Christmas Gift“-Mails).
func TestSnowshoeSpam(t *testing.T) {
	e := newSpamEnv(t)
	ip := netip.MustParseAddr("203.0.113.69")
	e.dns.txt["mailheim-testfall-werbung.solutions"] = []string{"v=spf1 ip4:203.0.113.69 -all"}
	e.dns.ptr[ip] = []string{"mail.massenversand.example"}
	e.dns.ip["mail.massenversand.example"] = []netip.Addr{ip}
	mail := func(msgid, text string) []byte {
		return []byte("From: Sleep Patches <news@mailheim-testfall-werbung.solutions>\r\nTo: info@autohaus.example\r\nSubject: Schlafen Sie besser\r\nDate: " +
			e.now.Format(time.RFC1123Z) + "\r\nMessage-ID: " + msgid + "\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n" + text + "\r\n")
	}
	body := "<p>" + strings.Repeat("Schlafen Sie besser mit Musterpflaster. ", 20) + "</p><a href=\"https://go.mailheim-testfall-werbung.solutions/x\">Jetzt</a><img src=x>"
	s := e.sess(ip, "mail.massenversand.example", "bounce@mailheim-testfall-werbung.solutions")
	v := s.evaluate(mail("<2082887@mailheim-testfall-werbung.solutions>", body), []string{"anna@familie.example"}, false)
	if v.Action != "Junk" {
		t.Fatalf("Snowshoe-Spam: %s %.1f %+v", v.Action, v.Score, v.Reasons)
	}
	v = s.evaluate(mail("<5066@idywmunkw>", body), []string{"anna@familie.example"}, false)
	if !hasReason(v.Reasons, "MSGID_BAD") {
		t.Fatal("Message-ID ohne Domäne nicht erkannt")
	}
	// Linkdomäne auf der Domänen-Sperrliste: deutlich mehr Punkte.
	e.dns.ip["mailheim-testfall-werbung.solutions.dbl.spamhaus.org"] = []netip.Addr{netip.MustParseAddr("127.0.1.2")}
	if v = s.evaluate(mail("<1@mailheim-testfall-werbung.solutions>", body), []string{"anna@familie.example"}, false); !hasReason(v.Reasons, "URIBL_DBL") || v.Score < 9 {
		t.Fatalf("Domänen-Sperrliste: %s %.1f %+v", v.Action, v.Score, v.Reasons)
	}
	// Verweigerte Abfrage zählt nicht als Treffer.
	e.dns.ip["mailheim-testfall-werbung.solutions.dbl.spamhaus.org"] = []netip.Addr{netip.MustParseAddr("127.255.255.254")}
	if v = s.evaluate(mail("<2@mailheim-testfall-werbung.solutions>", body), []string{"anna@familie.example"}, false); hasReason(v.Reasons, "URIBL_DBL") {
		t.Fatal("verweigerte Abfrage als Treffer gewertet")
	}
	// Ein normaler Absender mit DKIM und DMARC bleibt unauffällig, auch an eine Familienadresse in Bcc.
	g := e.sess(goodIP, "mail.bank.example", "info@bank.example")
	if v = g.evaluate(e.mail("Bank <info@bank.example>", "info@bank.example", "Newsletter", "Hallo", true), []string{"anna@familie.example"}, false); v.Action != "angenommen" {
		t.Fatalf("Bank in Bcc: %s %.1f %+v", v.Action, v.Score, v.Reasons)
	}
}

func TestUnknownSenderDomain(t *testing.T) {
	e := newSpamEnv(t)
	s := e.sess(netip.MustParseAddr("192.0.2.77"), "x.example", "a@gibtesnicht.example")
	v := s.evaluate([]byte("From: a@gibtesnicht.example\r\nTo: anna@familie.example\r\nMessage-ID: <1@x.example>\r\nDate: "+e.now.Format(time.RFC1123Z)+"\r\n\r\nx\r\n"), []string{"anna@familie.example"}, false)
	if !hasReason(v.Reasons, "DOMAIN_UNKNOWN") {
		t.Fatalf("%+v", v.Reasons)
	}
}
