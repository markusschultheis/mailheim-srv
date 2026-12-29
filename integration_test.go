// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

// Integrationstests: acme.go + inwx.go + certmgr.go zusammen, ohne Netz.
//
// Teil 1 fährt das echte ObtainCertificate mit dem echten INWXProvider gegen
// die nachgebaute CA (acme_test.go) und die nachgebaute INWX-Schnittstelle
// (inwx_test.go). Die CA prüft die Challenge anhand der Einträge, die in der
// nachgebauten INWX-Zone liegen.
//
// Teil 2 (TestFixed…/TestReview…) gehört zur Durchsicht. Die Tests mit dem
// Namen TestFixed… hießen zuvor TestFinding… und waren grün, solange der
// jeweilige Mangel bestand; nach der Korrektur prüfen sie das berichtigte
// Verhalten (die Kennung des Befunds steht im Kommentar).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ------------------------------------------------------------------ Hilfen

const itSecret = "JBSWY3DPEHPK3PXP"

// itBridge ist der HTTP-Transport des ACME-Clients im Test. Unmittelbar bevor
// eine Challenge bei der CA angestoßen wird, überträgt er den Stand der
// nachgebauten INWX-Zone in das "öffentliche DNS" der CA. Damit entscheidet
// allein, was wirklich bei INWX angelegt wurde, über das Ergebnis der Prüfung.
type itBridge struct {
	base http.RoundTripper
	inwx *mockINWX
	dns  *fakeDNS
	mu   sync.Mutex
	seen [][]string // TXT-Werte am Challenge-Namen je Anstoß
}

func (b *itBridge) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/chal/") {
		b.publish()
	}
	return b.base.RoundTrip(r)
}

func (b *itBridge) publish() {
	recs := map[string]map[string]bool{}
	var all []string
	b.inwx.mu.Lock()
	for _, r := range b.inwx.records {
		if r.typ != "TXT" {
			continue
		}
		if recs[r.name] == nil {
			recs[r.name] = map[string]bool{}
		}
		recs[r.name][r.content] = true
		if strings.HasPrefix(r.name, "_acme-challenge.") {
			all = append(all, r.name+"="+r.content)
		}
	}
	b.inwx.mu.Unlock()
	b.dns.mu.Lock()
	b.dns.recs = recs
	b.dns.mu.Unlock()
	b.mu.Lock()
	b.seen = append(b.seen, all)
	b.mu.Unlock()
}

type itEnv struct {
	ca     *mockCA
	inwx   *mockINWX
	bridge *itBridge
	client *http.Client
	logMu  sync.Mutex
	logs   []string
}

func newITEnv(t *testing.T, zones ...string) *itEnv {
	t.Helper()
	dns := newFakeDNS()
	e := &itEnv{ca: newMockCA(t, dns), inwx: newMockINWX(t)}
	e.inwx.zones = zones
	e.bridge = &itBridge{base: http.DefaultTransport, inwx: e.inwx, dns: dns}
	e.client = &http.Client{Transport: e.bridge, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("keine Weiterleitung") }}
	itUseINWXDNS(t, e.inwx)
	return e
}

// itUseINWXDNS lässt waitForTXT (echter Code) die "Nameserver" der Zone
// befragen; die Antworten kommen aus der nachgebauten INWX-Zone.
func itUseINWXDNS(t *testing.T, inwx *mockINWX) {
	t.Helper()
	oldNS, oldHost, oldTXT, oldInt := dnsLookupNS, dnsLookupHost, dnsLookupTXTAt, waitTXTInterval
	t.Cleanup(func() { dnsLookupNS, dnsLookupHost, dnsLookupTXTAt, waitTXTInterval = oldNS, oldHost, oldTXT, oldInt })
	waitTXTInterval = 5 * time.Millisecond
	dnsLookupNS = func(ctx context.Context, zone string) ([]string, error) {
		inwx.mu.Lock()
		defer inwx.mu.Unlock()
		for _, z := range inwx.zones {
			if z == zone {
				return []string{"ns1.inwx.test", "ns2.inwx.test"}, nil
			}
		}
		return nil, &net.DNSError{Err: "no such host", Name: zone, IsNotFound: true}
	}
	dnsLookupHost = func(ctx context.Context, host string) ([]string, error) {
		if strings.HasSuffix(host, ".inwx.test") {
			return []string{"192.0.2.53"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	dnsLookupTXTAt = func(ctx context.Context, ip, fqdn string) ([]string, error) {
		if v := inwx.txt(fqdn); len(v) > 0 {
			return v, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
	}
}

func (e *itEnv) opts(t *testing.T, domains ...string) ACMEOptions {
	t.Helper()
	return ACMEOptions{
		DirectoryURL: e.ca.url("/dir"), Email: "admin@example.org", Domains: domains,
		AccountKeyPath: filepath.Join(t.TempDir(), "tls", "account.pem"),
		DNS:            e.inwx.provider(), // der echte INWXProvider
		Propagation:    waitForTXT,        // der echte Warteschritt
		HTTPClient:     e.client,
		Logf: func(format string, a ...any) {
			e.logMu.Lock()
			e.logs = append(e.logs, fmt.Sprintf(format, a...))
			e.logMu.Unlock()
		},
	}
}

func (e *itEnv) recordCount() int {
	e.inwx.mu.Lock()
	defer e.inwx.mu.Unlock()
	return len(e.inwx.records)
}

func (e *itEnv) challengeRecords() []string {
	e.inwx.mu.Lock()
	defer e.inwx.mu.Unlock()
	var out []string
	for _, r := range e.inwx.records {
		if strings.HasPrefix(r.name, "_acme-challenge.") {
			out = append(out, r.name+"="+r.content)
		}
	}
	return out
}

// assertNoSecrets prüft, dass weder Protokoll noch Fehlertext Zugangsdaten enthalten.
func (e *itEnv) assertNoSecrets(t *testing.T, extra ...string) {
	t.Helper()
	e.logMu.Lock()
	text := strings.Join(e.logs, "\n") + "\n" + strings.Join(extra, "\n")
	e.logMu.Unlock()
	for _, s := range []string{e.inwx.pass, itSecret, "PRIVATE KEY"} {
		if strings.Contains(text, s) {
			t.Errorf("Geheimnis %q in Protokoll oder Fehlertext", s)
		}
	}
}

func itModeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// ------------------------------------------------------------------ Teil 1: ACME + INWX

func TestIntegrationSingleName(t *testing.T) {
	e := newITEnv(t, "example.org", "example.net")
	// Fremde Einträge in der Zone dürfen den Lauf weder stören noch verschwinden.
	e.inwx.records = []mockRecord{
		{id: 1, domain: "example.org", name: "example.org", typ: "TXT", content: "v=spf1 mx -all", ttl: 3600},
		{id: 2, domain: "example.org", name: "_acme-challenge.mail.example.org", typ: "TXT", content: "fremder-wert", ttl: 300},
		{id: 3, domain: "example.org", name: "mail.example.org", typ: "A", content: "192.0.2.10", ttl: 3600},
	}
	e.ca.authzPolls, e.ca.orderPolls = 2, 1
	o := e.opts(t, "mail.example.org")
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), o)
	if err != nil {
		t.Fatalf("ObtainCertificate: %v", err)
	}
	e.ca.assertClean(t)
	checkIssued(t, e.ca, certPEM, keyPEM, "mail.example.org")

	// Die CA hat beim Anstoßen genau den bei INWX angelegten Wert (plus den fremden) gesehen.
	if len(e.bridge.seen) != 1 || len(e.bridge.seen[0]) != 2 {
		t.Fatalf("Einträge bei INWX zum Zeitpunkt der Prüfung: %v", e.bridge.seen)
	}
	if n := e.inwx.methodCalls("nameserver.createRecord"); n != 1 {
		t.Fatalf("createRecord %d-mal aufgerufen", n)
	}
	if n := e.inwx.methodCalls("nameserver.deleteRecord"); n != 1 {
		t.Fatalf("deleteRecord %d-mal aufgerufen", n)
	}
	// Nach dem Lauf: eigener Eintrag weg, fremde Einträge unverändert, keine offene Sitzung.
	if got := e.inwx.txt("_acme-challenge.mail.example.org"); len(got) != 1 || got[0] != "fremder-wert" {
		t.Fatalf("Einträge am Challenge-Namen nach dem Lauf: %v", got)
	}
	if e.recordCount() != 3 {
		t.Fatalf("Zone hat %d Einträge, erwartet die 3 fremden", e.recordCount())
	}
	if e.inwx.openSessions() != 0 {
		t.Fatalf("%d INWX-Sitzungen nicht abgemeldet", e.inwx.openSessions())
	}
	if itModeOf(t, o.AccountKeyPath) != 0o600 || itModeOf(t, filepath.Dir(o.AccountKeyPath)) != 0o700 {
		t.Fatal("Kontoschlüssel/Verzeichnis haben falsche Rechte")
	}
	e.assertNoSecrets(t)

	// Zweiter Lauf mit demselben Kontoschlüssel: vorhandenes Konto, wieder sauber.
	if _, _, err := ObtainCertificate(context.Background(), o); err != nil {
		t.Fatalf("zweiter Lauf: %v", err)
	}
	if e.ca.acctCreated != 1 || e.ca.acctExisting != 1 {
		t.Fatalf("Konto angelegt=%d wiederverwendet=%d", e.ca.acctCreated, e.ca.acctExisting)
	}
	if e.recordCount() != 3 || e.inwx.openSessions() != 0 {
		t.Fatal("zweiter Lauf hinterlässt Einträge oder Sitzungen")
	}
	e.ca.assertClean(t)
}

func TestIntegrationWildcardAndBase(t *testing.T) {
	e := newITEnv(t, "example.org")
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), e.opts(t, "example.org", "*.example.org"))
	if err != nil {
		t.Fatalf("ObtainCertificate: %v", err)
	}
	e.ca.assertClean(t)
	checkIssued(t, e.ca, certPEM, keyPEM, "example.org", "*.example.org")
	// Zwei verschiedene Werte auf demselben Namen, beide vor der ersten Prüfung bei INWX vorhanden.
	if len(e.bridge.seen) != 2 {
		t.Fatalf("Prüfungen angestoßen: %d", len(e.bridge.seen))
	}
	for i, s := range e.bridge.seen {
		if len(s) != 2 || s[0] == s[1] ||
			!strings.HasPrefix(s[0], "_acme-challenge.example.org=") || !strings.HasPrefix(s[1], "_acme-challenge.example.org=") {
			t.Fatalf("Anstoß %d: Einträge bei INWX %v, erwartet zwei Werte auf _acme-challenge.example.org", i, s)
		}
	}
	if got := e.ca.triggerCounts; len(got) != 2 || got[0] != 2 || got[1] != 2 {
		t.Fatalf("TXT-Werte aus Sicht der CA: %v", got)
	}
	if c, d := e.inwx.methodCalls("nameserver.createRecord"), e.inwx.methodCalls("nameserver.deleteRecord"); c != 2 || d != 2 {
		t.Fatalf("createRecord=%d deleteRecord=%d", c, d)
	}
	if e.recordCount() != 0 || e.inwx.openSessions() != 0 {
		t.Fatalf("nach dem Lauf: %d Einträge, %d offene Sitzungen", e.recordCount(), e.inwx.openSessions())
	}
	e.assertNoSecrets(t)
}

func TestIntegrationTOTPAccount(t *testing.T) {
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	e := newITEnv(t, "example.org")
	e.inwx.now = clock.now
	e.inwx.totpSecret = itSecret
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), e.opts(t, "example.org", "*.example.org"))
	if err != nil {
		t.Fatalf("ObtainCertificate mit Zwei-Faktor-Konto: %v", err)
	}
	e.ca.assertClean(t)
	checkIssued(t, e.ca, certPEM, keyPEM, "example.org", "*.example.org")
	// Angepasst (M3): eine einzige Anmeldung für den ganzen Lauf (2× Present, 2× CleanUp),
	// also eine TAN und kein Warten auf ein weiteres TAN-Fenster.
	if n := e.inwx.methodCalls("account.unlock"); n != 1 {
		t.Fatalf("account.unlock %d-mal, erwartet 1", n)
	}
	if n := e.inwx.methodCalls("account.login"); n != 1 {
		t.Fatalf("account.login %d-mal, erwartet 1", n)
	}
	e.inwx.mu.Lock()
	tans := len(e.inwx.usedTANs)
	e.inwx.mu.Unlock()
	if tans != 1 {
		t.Fatalf("%d verschiedene TANs verbraucht, erwartet 1", tans)
	}
	if len(clock.slept) != 0 {
		t.Fatalf("Wartezeiten auf das nächste TAN-Fenster: %v, erwartet keine", clock.slept)
	}
	if e.recordCount() != 0 || e.inwx.openSessions() != 0 {
		t.Fatalf("nach dem Lauf: %d Einträge, %d offene Sitzungen", e.recordCount(), e.inwx.openSessions())
	}
	e.assertNoSecrets(t)
}

// Schlägt das Anlegen des zweiten Eintrags fehl, wird der erste wieder entfernt
// und die Fehlermeldung verrät keine Zugangsdaten.
func TestIntegrationFailureCleansUp(t *testing.T) {
	e := newITEnv(t, "example.org") // example.net gehört nicht zum Konto
	_, _, err := ObtainCertificate(context.Background(), e.opts(t, "mail.example.org", "mail.example.net"))
	if err == nil || !strings.Contains(err.Error(), "keine Zone") {
		t.Fatalf("Fehler wegen fehlender Zone erwartet, erhalten: %v", err)
	}
	if n := e.inwx.methodCalls("nameserver.createRecord"); n != 1 {
		t.Fatalf("createRecord %d-mal", n)
	}
	if e.recordCount() != 0 || e.inwx.openSessions() != 0 {
		t.Fatalf("nach dem Fehlschlag: Einträge %v, %d offene Sitzungen", e.challengeRecords(), e.inwx.openSessions())
	}
	if len(e.bridge.seen) != 0 {
		t.Fatal("Prüfung wurde trotz fehlendem Eintrag angestoßen")
	}
	e.assertNoSecrets(t, err.Error())

	// INWX lehnt das Anlegen ab und wiederholt dabei die Anfrage im Fehlertext.
	e2 := newITEnv(t, "example.org")
	e2.inwx.fail["nameserver.createRecord"] = [2]string{"2400", "Command failed"}
	e2.inwx.echoBody = true
	_, _, err = ObtainCertificate(context.Background(), e2.opts(t, "mail.example.org"))
	if err == nil || !strings.Contains(err.Error(), "2400") {
		t.Fatalf("INWX-Fehlercode erwartet, erhalten: %v", err)
	}
	if e2.recordCount() != 0 || e2.inwx.openSessions() != 0 {
		t.Fatal("Fehlschlag hinterlässt Einträge oder Sitzungen")
	}
	e2.assertNoSecrets(t, err.Error())

	// Die CA findet den Wert nicht (Eintrag wurde zwischenzeitlich entfernt): invalid, aufgeräumt.
	e3 := newITEnv(t, "example.org")
	o := e3.opts(t, "mail.example.org")
	o.Propagation = func(ctx context.Context, fqdn, value string) error {
		e3.inwx.mu.Lock()
		e3.inwx.records = nil
		e3.inwx.mu.Unlock()
		return nil
	}
	_, _, err = ObtainCertificate(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "Domainprüfung") {
		t.Fatalf("fehlgeschlagene Domainprüfung erwartet, erhalten: %v", err)
	}
	if e3.inwx.openSessions() != 0 {
		t.Fatal("Sitzung nach fehlgeschlagener Prüfung offen")
	}
}

// ------------------------------------------------------------------ Teil 1b: über certManager

// itServedLeaf baut eine echte TLS-Verbindung zu einem Listener mit den
// TLS-Einstellungen des Servers auf und liefert das ausgelieferte Blatt.
func itServedLeaf(t *testing.T, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error), roots *x509.CertPool, name string) (*x509.Certificate, error) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", newTLSConfig(getCert))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.(*tls.Conn).Handshake()
		io.Copy(io.Discard, c)
		c.Close()
	}()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: name})
	if err != nil {
		l.Close()
		<-done
		return nil, err
	}
	leaf := conn.ConnectionState().PeerCertificates[0]
	conn.Close()
	<-done
	return leaf, nil
}

func TestIntegrationCertManager(t *testing.T) {
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	e := newITEnv(t, "example.org")
	e.inwx.now = clock.now
	e.inwx.totpSecret = itSecret
	// Angepasst (H1): die Maildienste erhalten nur Zertifikate, die sich bis zu einem
	// Vertrauensanker prüfen lassen; im Test ist das die nachgebaute CA.
	useTestRoots(t, e.ca.caCert)

	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Hostname = "mail.example.org"
	cfg.ACME = ACMEConfig{Email: "admin@example.org", Staging: true,
		INWXUser: e.inwx.user, INWXPassword: e.inwx.pass, INWXTOTPSecret: itSecret}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cfg.save(); err != nil {
		t.Fatal(err)
	}
	store := newCfgStore(cfg)
	m, err := newCertManager(store)
	if err != nil {
		t.Fatal(err)
	}

	// Die Haken des Zertifikatsverwalters: der Produktivcode gibt die festen
	// Adressen von Let's Encrypt und INWX vor (nicht einstellbar). Der Test prüft
	// genau das und lenkt erst dann auf die Nachbauten um; alles Weitere ist echt.
	var (
		hookMu  sync.Mutex
		gotDirs []string
		hookErr []string
	)
	origObtain, origCheck := obtainCert, inwxCheck
	defer func() { obtainCert, inwxCheck = origObtain, origCheck }()
	redirect := func(p *INWXProvider) *INWXProvider {
		hookMu.Lock()
		defer hookMu.Unlock()
		if p.Endpoint != inwxProduction {
			hookErr = append(hookErr, "INWX-Endpunkt aus certmgr ist "+p.Endpoint)
		}
		q := *p
		q.Endpoint = e.inwx.srv.URL + "/jsonrpc/"
		return &q
	}
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		p, ok := o.DNS.(*INWXProvider)
		hookMu.Lock()
		gotDirs = append(gotDirs, o.DirectoryURL)
		if !ok {
			hookErr = append(hookErr, fmt.Sprintf("DNS-Anbieter ist %T", o.DNS))
		}
		if o.Propagation == nil || o.HTTPClient != nil {
			hookErr = append(hookErr, "Propagation fehlt oder HTTPClient gesetzt")
		}
		hookMu.Unlock()
		if !ok {
			return nil, nil, errors.New("kein INWXProvider")
		}
		o.DNS = redirect(p)
		o.DirectoryURL = e.ca.url("/dir")
		o.HTTPClient = e.client
		return ObtainCertificate(ctx, o)
	}
	inwxCheck = func(ctx context.Context, p *INWXProvider) ([]string, error) { return redirect(p).Check(ctx) }

	// Knopf "Verbindung testen"
	zones, err := m.testINWX(testCtx(t))
	if err != nil || len(zones) != 1 || zones[0] != "example.org" {
		t.Fatalf("testINWX: %v %v", zones, err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(e.ca.caCert)
	tlsDir := cfg.path("tls")

	// --- Testmodus (Staging) ---
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	st := waitRun(t, m)
	if st.LastErr != "" || !st.LastStaging || st.RestartNeeded || len(st.LastNames) != 1 || st.LastNames[0] != "mail.example.org" {
		t.Fatalf("Status nach Testlauf: %+v", st)
	}
	for _, f := range []string{"acme-staging-cert.pem", "acme-staging-key.pem", "acme-account-staging.pem"} {
		if p := itModeOf(t, filepath.Join(tlsDir, f)); p != 0o600 {
			t.Errorf("%s hat Rechte %o", f, p)
		}
	}
	if p := itModeOf(t, tlsDir); p != 0o700 {
		t.Errorf("Verzeichnis tls hat Rechte %o", p)
	}
	if _, err := os.Stat(filepath.Join(tlsDir, "acme-cert.pem")); err == nil {
		t.Fatal("Testzertifikat liegt unter dem Namen des Produktivzertifikats")
	}
	if ci := m.active(); ci.Kind != "staging" {
		t.Fatalf("Weboberfläche liefert %q statt des Testzertifikats", ci.Kind)
	}
	if leaf, err := itServedLeaf(t, m.webCert, roots, "mail.example.org"); err != nil || leaf.DNSNames[0] != "mail.example.org" {
		t.Fatalf("Weboberfläche liefert das Testzertifikat nicht über TLS aus: %v", err)
	}
	// Maildienste: mit einem Testzertifikat gibt es kein Zertifikat, der Handshake scheitert.
	if _, err := m.mailCert(nil); err == nil {
		t.Fatal("Maildienste erhalten das Testzertifikat")
	}
	if _, err := itServedLeaf(t, m.mailCert, roots, "mail.example.org"); err == nil {
		t.Fatal("TLS-Handshake der Maildienste gelingt mit Testzertifikat")
	}
	if m2, err := newCertManager(newCfgStore(store.Saved())); err != nil || m2.mailTLS {
		t.Fatalf("nach einem Neustart mit Testzertifikat: mailTLS=%v err=%v", m2 != nil && m2.mailTLS, err)
	}

	// --- Produktiv, Wildcard + Basisname ---
	if err := store.Update(func(c *Config) error {
		c.ACME.Staging = false
		c.ACME.Names = []string{"example.org", "*.example.org"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if p := itModeOf(t, cfg.file); p != 0o600 {
		t.Errorf("mailheim.json hat Rechte %o", p)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	st = waitRun(t, m)
	if st.LastErr != "" || st.LastStaging || !st.RestartNeeded || len(st.LastNames) != 2 {
		t.Fatalf("Status nach Produktivlauf: %+v", st)
	}
	for _, f := range []string{"acme-cert.pem", "acme-key.pem", "acme-account-prod.pem"} {
		if p := itModeOf(t, filepath.Join(tlsDir, f)); p != 0o600 {
			t.Errorf("%s hat Rechte %o", f, p)
		}
	}
	certPEM, _ := os.ReadFile(filepath.Join(tlsDir, "acme-cert.pem"))
	keyPEM, _ := os.ReadFile(filepath.Join(tlsDir, "acme-key.pem"))
	onDisk := checkIssued(t, e.ca, certPEM, keyPEM, "example.org", "*.example.org")
	if ci := m.active(); ci.Kind != "acme" {
		t.Fatalf("Weboberfläche liefert %q statt des neuen Zertifikats", ci.Kind)
	}
	// Der TLS-Lader liefert das neue Zertifikat samt Kette aus, ohne Neustart.
	leaf, err := itServedLeaf(t, m.mailCert, roots, "imap.example.org")
	if err != nil {
		t.Fatalf("TLS mit dem neuen Zertifikat: %v", err)
	}
	if leaf.SerialNumber.Cmp(onDisk.SerialNumber) != 0 {
		t.Fatal("ausgeliefertes Zertifikat ist nicht das gespeicherte")
	}
	// "Neustart": ein neuer Verwalter findet das Zertifikat, die Maildienste dürfen starten.
	m2, err := newCertManager(newCfgStore(store.Saved()))
	if err != nil || !m2.mailTLS || m2.self != nil {
		t.Fatalf("nach Neustart: mailTLS=%v err=%v", m2 != nil && m2.mailTLS, err)
	}

	// --- Verlängerung: das Zertifikat der Test-CA läuft in 1 h ab, also fällig ---
	if !m.renewDue(time.Now()) {
		t.Fatal("Verlängerung nicht als fällig erkannt")
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st = waitRun(t, m); st.LastErr != "" {
		t.Fatalf("Verlängerung: %s", st.LastErr)
	}
	leaf2, err := itServedLeaf(t, m.mailCert, roots, "example.org")
	if err != nil || leaf2.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Fatalf("nach der Verlängerung wird nicht das neue Zertifikat ausgeliefert (err=%v)", err)
	}
	// Auch der schon vor der Verlängerung gestartete zweite Verwalter lädt nach
	// (spätestens nach einer Minute; hier erzwungen).
	m2.primary.invalidate()
	if c, err := m2.mailCert(nil); err != nil || leafOf(c).SerialNumber.Cmp(leaf2.SerialNumber) != 0 {
		t.Fatalf("Lader erkennt die geänderte Datei nicht: %v", err)
	}

	// --- Gesamtbild ---
	e.ca.assertClean(t)
	hookMu.Lock()
	if len(hookErr) > 0 {
		t.Errorf("Haken: %v", hookErr)
	}
	if len(gotDirs) != 3 || gotDirs[0] != leStaging || gotDirs[1] != leProduction || gotDirs[2] != leProduction {
		t.Errorf("Verzeichnis-URLs aus certmgr: %v", gotDirs)
	}
	hookMu.Unlock()
	if e.ca.acctCreated != 2 {
		t.Errorf("ACME-Konten: %d, erwartet 2 (Testmodus und Produktiv getrennt)", e.ca.acctCreated)
	}
	if e.recordCount() != 0 || e.inwx.openSessions() != 0 {
		t.Errorf("am Ende: Einträge %v, %d offene INWX-Sitzungen", e.challengeRecords(), e.inwx.openSessions())
	}
	// Angepasst (M3): je Lauf genau eine Anmeldung (Testmodus, Produktiv, Verlängerung)
	// plus der Verbindungstest; certmgr meldet jede davon wieder ab.
	if n := e.inwx.methodCalls("account.unlock"); n != 4 {
		t.Errorf("account.unlock %d-mal, erwartet 4", n)
	}
	if in, out := e.inwx.methodCalls("account.login"), e.inwx.methodCalls("account.logout"); in != 4 || out != 4 {
		t.Errorf("account.login %d-mal, account.logout %d-mal, erwartet je 4", in, out)
	}
	all := strings.Join(m.status().Log, "\n") + st.LastErr
	for _, s := range []string{e.inwx.pass, itSecret, "PRIVATE KEY"} {
		if strings.Contains(all, s) {
			t.Errorf("Geheimnis %q im Protokoll des Laufs", s)
		}
	}
	e.assertNoSecrets(t)
}

// ------------------------------------------------------------------ Teil 2: Durchsicht

// --- INWX / TOTP ---

// BEHOBEN (M3): Ein TAN-Zeitfenster, das reserviert, aber wegen eines
// Zeitlimits nie benutzt wurde, wird wieder freigegeben. Zuvor schob jeder
// abgebrochene Versuch die Reservierung 30 s weiter in die Zukunft: wer den
// Knopf "Verbindung zu INWX testen" wiederholt drückte, kam nie mehr durch, und
// die Wartezeit wuchs über die Aufräumfrist von acme.go hinaus.
// Der Test stellt den Knopf mit einer bewusst knappen Frist von 20 s nach
// (webadmin.go räumt inzwischen 45 s ein): je Klick eine Anmeldung und eine
// Abmeldung, wie certmgr.testINWX es tut.
func TestFixedTOTPReservationRollsBack(t *testing.T) {
	const budget = 20 * time.Second
	now := time.Unix(1700000010, 0) // Beginn eines 30-s-Fensters
	var mu sync.Mutex
	var wanted []time.Duration
	oldNow, oldSleep := inwxNow, inwxSleep
	resetINWXTANs()
	t.Cleanup(func() { inwxNow, inwxSleep = oldNow, oldSleep; resetINWXTANs() })
	inwxNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	inwxSleep = func(ctx context.Context, d time.Duration) error { // wie das Original, nur mit künstlicher Uhr
		mu.Lock()
		defer mu.Unlock()
		wanted = append(wanted, d)
		if d > budget {
			now = now.Add(budget)
			return context.DeadlineExceeded
		}
		now = now.Add(d)
		return nil
	}
	m := newMockINWX(t)
	m.now = inwxNow
	m.totpSecret = itSecret
	m.zones = []string{"example.org"}
	p := m.provider()
	click := func() error {
		_, err := p.Check(context.Background())
		p.Close(context.Background())
		return err
	}
	if err := click(); err != nil {
		t.Fatalf("erste Anmeldung: %v", err)
	}
	fails, streak, maxStreak := 0, 0, 0
	for i := 0; i < 8; i++ { // acht weitere Klicks, jeder direkt nach dem vorigen
		if err := click(); err != nil {
			fails++
			streak++
			maxStreak = max(maxStreak, streak)
		} else {
			streak = 0
		}
	}
	t.Logf("verlangte Wartezeiten: %v; gescheitert %d von 8", wanted, fails)
	if maxStreak > 1 {
		t.Fatalf("%d Fehlschläge in Folge: die Reservierung läuft weiter voraus (Wartezeiten %v)", maxStreak, wanted)
	}
	if fails > 4 {
		t.Fatalf("%d von 8 Wiederholungen gescheitert", fails)
	}
	for _, d := range wanted {
		if d > (inwxTOTPStep+1)*time.Second {
			t.Fatalf("Wartezeit %s übersteigt ein TAN-Fenster (%v)", d, wanted)
		}
		if d >= acmeCleanupTimeout {
			t.Fatalf("Wartezeit %s erreicht die Aufräumfrist %s", d, acmeCleanupTimeout)
		}
	}
	// Jede TAN wurde höchstens einmal benutzt (sonst hätte der Nachbau abgelehnt), keine Sitzung bleibt offen.
	if m.openSessions() != 0 {
		t.Error("eine INWX-Sitzung blieb offen")
	}
	// Die Rücknahme gilt nur der eigenen Reservierung: ein inzwischen vergebenes späteres Fenster bleibt.
	id := m.srv.URL + "/jsonrpc/\x00" + m.user
	inwxTANMu.Lock()
	last := inwxTANLast[id]
	inwxTANMu.Unlock()
	mu.Lock()
	cur := now.Unix() / inwxTOTPStep
	mu.Unlock()
	if last > cur+1 {
		t.Fatalf("Reservierung %d liegt mehr als ein Fenster vor der Uhr (%d)", last, cur)
	}
}

// BEHOBEN (M3): Present und CleanUp teilen sich eine Anmeldung. Zuvor meldete
// sich jeder Aufruf neu an; mit Zwei-Faktor-Konto brauchte jede Anmeldung ein
// eigenes 30-s-Fenster, und ab drei bis vier Namen reichte die Aufräumfrist
// (acmeCleanupTimeout) nicht: TXT-Einträge blieben stehen.
// Jetzt: vier Namen, ein Zwei-Faktor-Konto, eine Anmeldung, kein Warten, alles aufgeräumt.
func TestFixedTOTPCleanupWithinBudget(t *testing.T) {
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	e := newITEnv(t, "example.org")
	e.inwx.now = clock.now
	e.inwx.totpSecret = itSecret
	names := []string{"mail.example.org", "imap.example.org", "smtp.example.org", "www.example.org"}
	// Die Uhr des Aufräumens: jede Anmeldung, die auf ein TAN-Fenster warten müsste,
	// würde hier sichtbar (clock.slept) und gegen die Frist gerechnet.
	if _, _, err := ObtainCertificate(context.Background(), e.opts(t, names...)); err != nil {
		t.Fatal(err)
	}
	clock.mu.Lock()
	slept := append([]time.Duration(nil), clock.slept...)
	clock.mu.Unlock()
	var total time.Duration
	for _, d := range slept {
		total += d
	}
	if len(slept) != 0 || total >= acmeCleanupTimeout {
		t.Fatalf("Warten auf TAN-Fenster: %v (zusammen %s, Frist %s)", slept, total, acmeCleanupTimeout)
	}
	if in, un, out := e.inwx.methodCalls("account.login"), e.inwx.methodCalls("account.unlock"), e.inwx.methodCalls("account.logout"); in != 1 || un != 1 || out != 1 {
		t.Fatalf("login=%d unlock=%d logout=%d, erwartet je 1", in, un, out)
	}
	if c, d := e.inwx.methodCalls("nameserver.createRecord"), e.inwx.methodCalls("nameserver.deleteRecord"); c != len(names) || d != len(names) {
		t.Fatalf("createRecord=%d deleteRecord=%d, erwartet je %d", c, d, len(names))
	}
	if e.recordCount() != 0 || e.inwx.openSessions() != 0 {
		t.Fatalf("nach dem Lauf: Einträge %v, %d offene Sitzungen", e.challengeRecords(), e.inwx.openSessions())
	}
	e.assertNoSecrets(t)
}

// M3: Läuft die Sitzung bei INWX mitten im Lauf ab (Code 2200), meldet sich der
// Provider genau einmal neu an und wiederholt den Aufruf; Close meldet ab.
func TestFixedINWXSessionExpiryRelogin(t *testing.T) {
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	m := newMockINWX(t)
	m.now = clock.now
	m.totpSecret = itSecret
	m.zones = []string{"example.org"}
	p := m.provider()
	ctx := testCtx(t)
	if err := p.Present(ctx, "_acme-challenge.example.org", "wert"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	for _, s := range m.sessions { // INWX hat die Sitzung inzwischen beendet
		s.closed = true
	}
	m.mu.Unlock()
	if err := p.CleanUp(ctx, "_acme-challenge.example.org", "wert"); err != nil {
		t.Fatalf("CleanUp nach abgelaufener Sitzung: %v", err)
	}
	if n := m.methodCalls("account.login"); n != 2 {
		t.Fatalf("account.login %d-mal, erwartet 2 (eine Neuanmeldung)", n)
	}
	if len(m.txt("_acme-challenge.example.org")) != 0 {
		t.Fatal("Eintrag nach der Neuanmeldung nicht entfernt")
	}
	if len(clock.slept) != 1 { // die Neuanmeldung braucht ein neues TAN-Fenster
		t.Fatalf("Wartezeiten %v", clock.slept)
	}
	if err := p.Close(ctx); err != nil || m.openSessions() != 0 {
		t.Fatalf("Close: %v, offene Sitzungen %d", err, m.openSessions())
	}
	// Falsche Zugangsdaten sind kein Fall für eine Wiederholung: genau ein Anmeldeversuch.
	m2 := newMockINWX(t)
	q := m2.provider()
	q.Password = "falsch"
	if _, err := q.Check(ctx); err == nil || m2.methodCalls("account.login") != 1 {
		t.Fatalf("falsches Passwort: err=%v, Anmeldeversuche %d", err, m2.methodCalls("account.login"))
	}
	// Lehnt INWX auch nach der Neuanmeldung ab, bleibt es bei einer Wiederholung.
	m3 := newMockINWX(t)
	m3.zones = []string{"example.org"}
	m3.fail["nameserver.list"] = [2]string{"2200", "Authentication error"}
	r := m3.provider()
	if _, err := r.Check(ctx); err == nil || m3.methodCalls("account.login") != 2 {
		t.Fatalf("dauerhafte Ablehnung: err=%v, Anmeldungen %d (erwartet 2)", err, m3.methodCalls("account.login"))
	}
	r.Close(ctx)
}

// --- Zertifikatsverwalter ---

func itSelfSigned(t *testing.T, name string) (certPEM, keyPEM []byte, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), cert, key
}

// BEHOBEN (H1): In der Betriebsart "eigene Zertifikatsdateien" genügte es, dass
// Zertifikat und Schlüssel zusammenpassen; ein selbstsigniertes, ein abgelaufenes
// oder ein Testzertifikat schaltete die Maildienste frei. Jetzt wird das Blatt
// gegen die Vertrauensanker des Systems geprüft (Name = Hostname, Zeit = jetzt):
// beim Speichern lehnt validate() ab, beim Start bleiben die Maildienste aus.
func TestFixedFilesModeRejectsUntrustedCert(t *testing.T) {
	m, store := testManager(t) // Vertrauensanker im Test: nur Zertifikate aus testPair
	if m.mailTLS || m.self == nil {
		t.Fatal("Ausgangslage: kein Zertifikat, selbstsigniert für die Weboberfläche")
	}
	base := store.Running()
	write := func(name string, names []string, notAfter time.Time) (string, string) {
		c, k := testPair(t, names, notAfter)
		cf, kf := base.path("tls", name+"-cert.pem"), base.path("tls", name+"-key.pem")
		if err := os.WriteFile(cf, c, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, k, 0o600); err != nil {
			t.Fatal(err)
		}
		return cf, kf
	}
	files := func(cf, kf string) *Config {
		cfg := base.clone()
		cfg.TLSMode, cfg.TLSCert, cfg.TLSKey = "files", cf, kf
		return cfg
	}
	// Ein Zertifikat einer fremden, nicht vertrauenswürdigen Stelle für den richtigen Namen.
	strangerCert, strangerKey, _, _ := itSelfSigned(t, "mail.example.org")
	sc, sk := base.path("tls", "fremd-cert.pem"), base.path("tls", "fremd-key.pem")
	os.WriteFile(sc, strangerCert, 0o600)
	os.WriteFile(sk, strangerKey, 0o600)
	wrongC, wrongK := write("falscher-name", []string{"anders.example.org"}, time.Now().Add(90*24*time.Hour))
	oldC, oldK := write("abgelaufen", []string{"mail.example.org"}, time.Now().Add(-time.Hour))
	goodC, goodK := write("gut", []string{"mail.example.org"}, time.Now().Add(90*24*time.Hour))

	for _, tc := range []struct{ name, cert, key, want string }{
		{"selbstsigniertes Zertifikat der Weboberfläche", base.path("tls", "selfsigned-cert.pem"), base.path("tls", "selfsigned-key.pem"), "nicht vertrauenswürdig"},
		{"Zertifikat einer fremden Stelle", sc, sk, "nicht vertrauenswürdig"},
		{"falscher Name", wrongC, wrongK, "gilt nicht für den Hostnamen mail.example.org"},
		{"abgelaufen", oldC, oldK, "abgelaufen"},
	} {
		cfg := files(tc.cert, tc.key)
		err := cfg.validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: validate liefert %v, erwartet eine Ablehnung mit %q", tc.name, err, tc.want)
		}
		// Steht eine solche Konfiguration trotzdem in der Datei (von Hand bearbeitet,
		// oder das Zertifikat ist inzwischen abgelaufen): Start ohne Maildienste.
		m2, err := newCertManager(newCfgStore(cfg))
		if err != nil {
			t.Fatal(err)
		}
		if m2.mailTLS || m2.self == nil || !strings.Contains(m2.mailWhy, tc.want) {
			t.Errorf("%s: mailTLS=%v, selbstsigniert vorhanden=%v, Grund %q", tc.name, m2.mailTLS, m2.self != nil, m2.mailWhy)
		}
		if _, err := m2.mailCert(nil); err == nil {
			t.Errorf("%s: Maildienste erhalten das Zertifikat", tc.name)
		}
		if c, kind := m2.pick(); kind != "selfsigned" || c == nil {
			t.Errorf("%s: Weboberfläche nutzt %q statt des selbstsignierten Zertifikats", tc.name, kind)
		}
		// Nur der Testbetrieb (allow_insecure_auth) lässt es zu.
		cfg.AllowInsecureAuth = true
		if err := cfg.validate(); err != nil {
			t.Errorf("%s im Testbetrieb: %v", tc.name, err)
		}
		if m3, err := newCertManager(newCfgStore(cfg)); err != nil || !m3.mailTLS {
			t.Errorf("%s im Testbetrieb: mailTLS=%v err=%v", tc.name, m3 != nil && m3.mailTLS, err)
		}
	}
	// Ein vertrauenswürdiges, gültiges Zertifikat für den Hostnamen wird angenommen.
	cfg := files(goodC, goodK)
	if err := cfg.validate(); err != nil {
		t.Fatalf("gültiges Zertifikat abgelehnt: %v", err)
	}
	m2, err := newCertManager(newCfgStore(cfg))
	if err != nil || !m2.mailTLS || m2.mailWhy != "" || m2.self != nil {
		t.Fatalf("gültiges Zertifikat: mailTLS=%v Grund=%q err=%v", m2 != nil && m2.mailTLS, m2.mailWhy, err)
	}
	if c, err := m2.mailCert(nil); err != nil || leafOf(c).DNSNames[0] != "mail.example.org" {
		t.Fatalf("Maildienste erhalten das gültige Zertifikat nicht: %v", err)
	}
	// Wird die Datei im Betrieb gegen ein nicht vertrauenswürdiges Zertifikat getauscht,
	// liefert der Lader weiter das bisherige aus, nie das neue.
	before, _ := m2.mailCert(nil)
	os.WriteFile(goodC, strangerCert, 0o600)
	os.WriteFile(goodK, strangerKey, 0o600)
	os.Chtimes(goodC, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	m2.primary.invalidate()
	if c, err := m2.mailCert(nil); err != nil || leafOf(c).SerialNumber.Cmp(leafOf(before).SerialNumber) != 0 {
		t.Fatalf("Lader liefert nach dem Tausch ein anderes Zertifikat aus (err=%v)", err)
	}

	// Dieselbe Prüfung gilt für ein Zertifikat von Let's Encrypt (Produktiv): ist es
	// abgelaufen, starten die Maildienste nicht damit – es zählt aber als "Verlängerung fällig".
	acme := base.clone()
	acme.ACME.Staging = false
	ec, ek := testPair(t, []string{"mail.example.org"}, time.Now().Add(-time.Hour))
	cf, kf := acmeFiles(acme, false)
	os.WriteFile(kf, ek, 0o600)
	os.WriteFile(cf, ec, 0o600)
	m4, err := newCertManager(newCfgStore(acme))
	if err != nil {
		t.Fatal(err)
	}
	if m4.mailTLS || !strings.Contains(m4.mailWhy, "abgelaufen") {
		t.Fatalf("abgelaufenes Zertifikat von Let's Encrypt: mailTLS=%v Grund=%q", m4.mailTLS, m4.mailWhy)
	}
	if _, err := m4.mailCert(nil); err == nil {
		t.Fatal("Maildienste erhalten das abgelaufene Zertifikat")
	}
	if !m4.renewDue(time.Now()) {
		t.Fatal("abgelaufenes Zertifikat gilt nicht als fällig")
	}
	// Die echten Vertrauensanker des Systems (ohne Test-Ersatz) kennen keines dieser Zertifikate.
	certRoots = x509.SystemCertPool
	if err := files(goodC, goodK).validate(); err == nil {
		t.Fatal("mit den Vertrauensankern des Systems wird ein Testzertifikat angenommen")
	}
}

// BEHOBEN (N5): Schlüssel und Zertifikat werden nacheinander ersetzt. Endet der
// Prozess dazwischen (Stromausfall), passen die Dateien nicht zusammen. Zuvor
// blieben die Maildienste dann aus und renewDue meldete "nicht fällig" – keine
// selbsttätige Erholung. Jetzt gilt ein solches Paar als fällig; es wird nie
// ausgeliefert, und die nächste Prüfung stellt ein neues Zertifikat aus.
func TestFixedTornKeyCertPairHeals(t *testing.T) {
	m, store := testManager(t)
	if err := store.Update(func(c *Config) error { c.ACME.Staging = false; return nil }); err != nil {
		t.Fatal(err)
	}
	orig := obtainCert
	defer func() { obtainCert = orig }()
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		c, k := testPair(t, o.Domains, time.Now().Add(80*24*time.Hour)) // frisch: von sich aus nicht fällig
		return c, k, nil
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st := waitRun(t, m); st.LastErr != "" {
		t.Fatal(st.LastErr)
	}
	if m.renewDue(time.Now()) {
		t.Fatal("Ausgangslage: frisches Zertifikat, Verlängerung nicht fällig")
	}
	good, err := m.mailCert(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Zustand nach einem Abbruch zwischen den beiden Umbenennungen: neuer Schlüssel, altes Zertifikat.
	_, newKey := testPair(t, []string{"mail.example.org"}, time.Now().Add(time.Hour))
	certFile, keyFile := acmeFiles(store.Saved(), false)
	if err := writeFileAtomic(keyFile, newKey, 0o600); err != nil {
		t.Fatal(err)
	}
	// Der laufende Verwalter liefert weiter das geladene, passende Paar aus.
	m.primary.invalidate()
	os.Chtimes(certFile, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	if c, err := m.mailCert(nil); err != nil || leafOf(c).SerialNumber.Cmp(leafOf(good).SerialNumber) != 0 || c.PrivateKey != good.PrivateKey {
		t.Fatalf("laufender Verwalter liefert nicht mehr das passende Paar aus (err=%v)", err)
	}
	// Nach einem Neustart: das unpassende Paar wird nicht ausgeliefert …
	m2, err := newCertManager(newCfgStore(store.Saved()))
	if err != nil {
		t.Fatal(err)
	}
	if m2.mailTLS || m2.mailWhy == "" {
		t.Fatalf("Maildienste starten trotz unpassendem Schlüssel (Grund %q)", m2.mailWhy)
	}
	if _, err := m2.mailCert(nil); err == nil {
		t.Fatal("unpassendes Paar wird an Mailprogramme ausgeliefert")
	}
	if _, kind := m2.pick(); kind != "selfsigned" {
		t.Fatalf("Weboberfläche nutzt %q", kind)
	}
	// … gilt aber als fällig, und die nächste Prüfung heilt es ohne Zutun.
	if !m2.renewDue(time.Now()) {
		t.Fatal("unpassendes Paar gilt nicht als fällig")
	}
	if started, err := m2.renew(time.Now()); !started || err != nil {
		t.Fatalf("Verlängerung nicht gestartet: %v", err)
	}
	if st := waitRun(t, m2); st.LastErr != "" || st.LastStaging || !st.RestartNeeded {
		t.Fatalf("Status nach der Heilung: %+v", st)
	}
	if m2.renewDue(time.Now()) {
		t.Fatal("nach der Heilung weiterhin fällig")
	}
	if m3, err := newCertManager(newCfgStore(store.Saved())); err != nil || !m3.mailTLS {
		t.Fatalf("nach Heilung und Neustart: mailTLS=%v err=%v", m3 != nil && m3.mailTLS, err)
	}
	// Auch der andere Rest eines Abbruchs zählt: Schlüssel vorhanden, Zertifikat fehlt.
	os.Remove(certFile)
	if !m2.renewDue(time.Now()) {
		t.Fatal("Schlüssel ohne Zertifikat gilt nicht als fällig")
	}
}

// Einordnung der Kettenprüfung in acme.go (N11): Schlüssel, Namen und Gültigkeit
// sind harte Fehler; die Verkettung der weiteren Zertifikate ist rein formal
// (kein Vertrauensanker) und wird deshalb nur als Warnung protokolliert.
func TestReviewChainCheckStrictness(t *testing.T) {
	_, _, caCert, caKey := itSelfSigned(t, "Test-Root")
	_, _, other, _ := itSelfSigned(t, "Fremde-Root")
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "mail.example.org"},
		DNSNames: []string{"mail.example.org"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}) }
	names := []string{"mail.example.org"}

	var warnings []string
	warnf := func(format string, a ...any) { warnings = append(warnings, fmt.Sprintf(format, a...)) }
	linear := append(enc(der), enc(caCert.Raw)...)
	if _, err := acmeCheckChain(linear, &leafKey.PublicKey, names, time.Now(), warnf); err != nil || len(warnings) != 0 {
		t.Fatalf("lineare Kette: err=%v Warnungen=%v", err, warnings)
	}
	// Angepasst (N11): die Verkettung wird nur noch als Warnung gemeldet. Zuvor wurden
	// beide folgenden Ketten abgelehnt, obwohl Go, Browser und Mailprogramme sie annehmen.
	// Zusätzliches, nicht verkettetes Zertifikat am Ende (z. B. eine zweite Wurzel).
	extra := append(append([]byte{}, linear...), enc(other.Raw)...)
	outExtra, errExtra := acmeCheckChain(extra, &leafKey.PublicKey, names, time.Now(), warnf)
	// Zwischenzertifikate in anderer Reihenfolge.
	reordered := append(append(enc(der), enc(other.Raw)...), enc(caCert.Raw)...)
	_, errOrder := acmeCheckChain(reordered, &leafKey.PublicKey, names, time.Now(), warnf)
	if errExtra != nil || errOrder != nil {
		t.Fatalf("Kette mit zusätzlichem bzw. umsortiertem Zertifikat abgelehnt (extra=%v, umsortiert=%v)", errExtra, errOrder)
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "WARNUNG") || !strings.Contains(warnings[0], "Position 1") || !strings.Contains(warnings[1], "Position 0") {
		t.Fatalf("erwartet je eine Warnung mit der Position, erhalten: %q", warnings)
	}
	if !bytes.Equal(outExtra, extra) {
		t.Fatal("die Kette wird nicht unverändert (als bereinigtes PEM) übernommen")
	}
	if _, err := acmeCheckChain(extra, &leafKey.PublicKey, names, time.Now(), nil); err != nil { // ohne Protokollfunktion
		t.Fatal(err)
	}
	// Harte Fehler bleiben: fremder Schlüssel, fehlender Name, abgelaufen, noch nicht gültig.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := acmeCheckChain(linear, &otherKey.PublicKey, names, time.Now(), warnf); err == nil || !strings.Contains(err.Error(), "passt nicht zum erzeugten Schlüssel") {
		t.Fatalf("fremder Schlüssel: %v", err)
	}
	if _, err := acmeCheckChain(linear, &leafKey.PublicKey, []string{"mail.example.org", "imap.example.org"}, time.Now(), warnf); err == nil || !strings.Contains(err.Error(), "deckt imap.example.org nicht ab") {
		t.Fatalf("fehlender Name: %v", err)
	}
	if _, err := acmeCheckChain(linear, &leafKey.PublicKey, []string{"*.example.org"}, time.Now(), warnf); err == nil {
		t.Fatal("fehlender Wildcard-Name angenommen")
	}
	for _, at := range []time.Time{time.Now().Add(2 * time.Hour), time.Now().Add(-time.Hour)} {
		if _, err := acmeCheckChain(linear, &leafKey.PublicKey, names, at, warnf); err == nil || !strings.Contains(err.Error(), "zeitlich nicht gültig") {
			t.Fatalf("Zeitpunkt %s: %v", at.Format(time.RFC3339), err)
		}
	}
	// Go selbst (und damit der TLS-Lader) kommt mit der umsortierten Kette zurecht:
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(caCert)
	inter.AddCert(other)
	leaf, _ := x509.ParseCertificate(der)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "mail.example.org"}); err != nil {
		t.Fatalf("Gegenprobe: %v", err)
	}
	// Ob dem Zertifikat vertraut wird, entscheidet nicht diese Prüfung (sie hat keinen
	// Vertrauensanker), sondern verifyMailCert beim Start – siehe TestFixedFilesModeRejectsUntrustedCert.
}

// --- Konfiguration ---

// itFreePort liefert eine Adresse auf 127.0.0.1, die gerade frei ist.
func itFreePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// BEHOBEN (M2, N8): validate() prüfte Lauschadressen nur der Form nach. Zwei
// Dienste durften dieselbe Adresse tragen, eine nicht belegbare Adresse wurde
// gespeichert, und beim nächsten Start beendete startWeb den ganzen Server mit
// fatal(). Ebenso ließ sich die Oberfläche ohne Rückfrage für das ganze
// Internet öffnen. Jetzt: doppelte Adressen lehnt die Prüfung ab, neue Adressen
// werden beim Speichern probeweise belegt, öffentliche Netze verlangen den
// Bestätigungshaken, und startWeb beendet den Server nicht mehr.
func TestFixedListenConflictsBindProbeAndPublicAllow(t *testing.T) {
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	if err := cfg.validate(); err != nil {
		t.Fatalf("Voreinstellung: %v", err)
	}
	// (1) doppelte Adressen, auch in abweichender Schreibweise
	for _, tc := range []struct {
		a, b string
		dup  bool
	}{
		{":25", ":25", true}, {":25", "0.0.0.0:25", true}, {":25", "127.0.0.1:25", true}, {"0.0.0.0:25", "127.0.0.1:25", true},
		{"localhost:25", "127.0.0.1:25", true}, {"[::]:25", "192.168.1.2:25", true}, {":25", "[::1]:25", true}, {"[::1]:25", "[0:0:0:0:0:0:0:1]:25", true},
		{"127.0.0.1:25", "192.168.1.2:25", false}, {"0.0.0.0:25", "[::1]:25", false}, {":25", ":26", false}, {":25", "off", false}, {"off", "off", false},
	} {
		c := cfg.clone()
		c.ListenSMTP, c.ListenAdmin = tc.a, tc.b
		err := c.validate()
		if tc.dup && (err == nil || !strings.Contains(err.Error(), "dieselbe Adresse")) {
			t.Errorf("%s und %s: als doppelt erwartet, validate liefert %v", tc.a, tc.b, err)
		}
		if !tc.dup && err != nil {
			t.Errorf("%s und %s: %v", tc.a, tc.b, err)
		}
		if listenConflict(tc.a, tc.b) != tc.dup || listenConflict(tc.b, tc.a) != tc.dup {
			t.Errorf("listenConflict(%s, %s) ist nicht %v (in beiden Richtungen)", tc.a, tc.b, tc.dup)
		}
	}

	// Über die Oberfläche, mit richtigem Passwort.
	e := newITWeb(t, true)
	run := e.cfg // laufende Konfiguration: Maildienste auf :25 usw. (im Test nicht belegt), Oberfläche auf 127.0.0.1:0
	var probed []string
	origProbe := probeListen
	t.Cleanup(func() { probeListen = origProbe })
	probeListen = func(addr string) error { probed = append(probed, addr); return origProbe(addr) }
	form := func(over map[string]string) url.Values {
		f := url.Values{"hostname": {"mail.example.org"}, "listen_smtp": {run.ListenSMTP}, "listen_submission": {run.ListenSubmission},
			"listen_smtps": {run.ListenSMTPS}, "listen_imap": {run.ListenIMAP}, "listen_imaps": {run.ListenIMAPS},
			"listen_admin": {"127.0.0.1:8443"}, "max_message_mb": {"35"}, "admin_allow": {strings.Join(defaultAdminAllow(), "\n")},
			"confirm_password": {itAdminPW}, "confirm_lockout": {"1"}}
		for k, v := range over {
			f.Set(k, v)
		}
		return f
	}
	save := func(over map[string]string) (string, bool) {
		probed = nil
		if w := e.do(itReq{method: "POST", path: "/server/save", sess: e.admin, form: form(over)}); w.Code != http.StatusSeeOther {
			t.Fatalf("server/save: Status %d", w.Code)
		}
		return e.flash(e.admin)
	}
	before, _ := os.ReadFile(e.cfg.file)
	unchanged := func(what string) {
		t.Helper()
		if now, _ := os.ReadFile(e.cfg.file); !bytes.Equal(before, now) {
			t.Fatalf("%s: Konfiguration wurde trotzdem geändert", what)
		}
	}
	free := itFreePort(t)
	// doppelte Adresse
	if msg, isErr := save(map[string]string{"listen_admin": free, "listen_imap": free}); !isErr || !strings.Contains(msg, "dieselbe Adresse") {
		t.Fatalf("doppelte Adresse: %q", msg)
	}
	unchanged("doppelte Adresse")
	// (2) Adresse, die dieser Rechner nicht hat
	if l, err := net.Listen("tcp", "192.0.2.77:8443"); err == nil {
		l.Close()
		t.Log("192.0.2.77 ist hier wider Erwarten belegbar – Probe mit fremder Adresse übersprungen")
	} else {
		if msg, isErr := save(map[string]string{"listen_admin": "192.0.2.77:8443"}); !isErr || !strings.Contains(msg, "lässt sich auf diesem Rechner nicht belegen") || !strings.Contains(msg, "192.0.2.77:8443") {
			t.Fatalf("nicht belegbare Adresse: %q", msg)
		}
		unchanged("nicht belegbare Adresse")
	}
	// Adresse, die ein anderes Programm belegt
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if msg, isErr := save(map[string]string{"listen_admin": free, "listen_imaps": busy.Addr().String()}); !isErr || !strings.Contains(msg, "IMAPS") || !strings.Contains(msg, "nicht belegen") {
		t.Fatalf("belegter Port: %q", msg)
	}
	unchanged("belegter Port")
	// Unveränderte Adressen der laufenden Dienste werden nicht geprobt (der Server belegt sie selbst),
	// ebenso wenig solche, die sich mit einer laufenden überschneiden (":25" läuft, "127.0.0.1:25" neu).
	if msg, isErr := save(map[string]string{"listen_admin": free, "listen_smtp": "127.0.0.1:25"}); isErr {
		t.Fatalf("gültige Änderung abgelehnt: %q", msg)
	}
	if len(probed) != 1 || probed[0] != free {
		t.Fatalf("geprobt wurden %v, erwartet nur %s", probed, free)
	}
	if got := e.store.Saved(); got.ListenAdmin != free || got.ListenSMTP != "127.0.0.1:25" {
		t.Fatalf("gespeichert: %+v", got)
	}
	before, _ = os.ReadFile(e.cfg.file)

	// (N8) Netze außerhalb privater Bereiche nur mit Bestätigungshaken
	for _, allow := range []string{"0.0.0.0/0", "::/0", "192.168.0.0/16\n8.8.8.8", "10.0.0.0/7", "2001:db8::/32", "172.16.0.0/11"} {
		msg, isErr := save(map[string]string{"listen_admin": free, "admin_allow": allow + "\n192.168.0.0/16", "confirm_lockout": ""})
		if !isErr || !strings.Contains(msg, "außerhalb privater Netze") {
			t.Errorf("admin_allow %q ohne Haken: %q", allow, msg)
		}
		unchanged("öffentliches Netz ohne Haken")
	}
	for _, allow := range []string{"192.168.1.0/24", "10.1.2.3", "100.64.0.0/10", "fd00:1234::/48", "fe80::/10", "127.0.0.1", "::1", "172.16.0.0/12\n192.168.0.0/16"} {
		if pub := publicAllow(lines(allow)); len(pub) != 0 {
			t.Errorf("admin_allow %q gilt als öffentlich: %v", allow, pub)
		}
	}
	if msg, isErr := save(map[string]string{"listen_admin": free, "admin_allow": "192.168.0.0/16\n0.0.0.0/0"}); isErr {
		t.Fatalf("mit Haken abgelehnt: %q", msg)
	}
	if got := e.store.Saved().AdminAllow; len(got) != 2 || got[1] != "0.0.0.0/0" {
		t.Fatalf("admin_allow gespeichert: %v", got)
	}
	// Die Serverseite warnt, solange ein öffentliches Netz eingetragen ist.
	if w := e.do(itReq{method: "GET", path: "/server", sess: e.admin}); !strings.Contains(w.Body.String(), "Achtung: 0.0.0.0/0 liegt außerhalb privater Netze") {
		t.Error("Serverseite warnt nicht vor dem öffentlichen Netz")
	}
	// Der Aussperrschutz selbst ist unverändert.
	r := httptest.NewRequest("POST", "https://192.168.1.20:8443/server/save", nil)
	r.RemoteAddr = "192.168.1.7:50000"
	if why := lockout(":8443", []string{"0.0.0.0/0", "::/0"}, r); why != "" {
		t.Fatalf("unerwartete Warnung: %s", why)
	}

	// (3) startWeb beendet den Server nicht mehr, wenn die Adresse nicht belegbar ist.
	ring := newLogRing(50)
	oldW := log.Writer()
	log.SetOutput(ring)
	c2 := e.cfg.clone()
	c2.ListenAdmin = busy.Addr().String()
	srv := startWeb(&webServer{store: e.store, cfg: c2, acc: e.acc, lim: newLimiter(), cm: e.ws.cm, queue: e.ws.queue, ring: ring})
	log.SetOutput(oldW)
	if srv != nil {
		srv.Close()
		t.Fatal("startWeb meldet Erfolg auf einer belegten Adresse")
	}
	if out := strings.Join(ring.newestFirst(), "\n"); !strings.Contains(out, "FEHLER: die Weboberfläche kann nicht auf "+c2.ListenAdmin+" lauschen") || !strings.Contains(out, "OHNE Weboberfläche") {
		t.Fatalf("Protokoll nennt den Fehlstart nicht deutlich: %q", out)
	}
}

// BEHOBEN (N1): Der Pfad der eigenen Zertifikatsdatei wurde ungeprüft geöffnet,
// während cfgStore.Update die Sperre hielt. Zeigte er auf eine Pipe (oder
// /dev/zero), hing die Anfrage und mit ihr jede Seite, die Saved() aufruft.
// Jetzt werden nur gewöhnliche Dateien bis 1 MiB gelesen, und die Prüfung läuft
// außerhalb der Sperre.
func TestFixedCertPathOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.pem")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	store := newCfgStore(cfg)
	big := filepath.Join(dir, "gross.pem")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), maxCertFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	okCert, okKey := testPair(t, []string{"mail.example.org"}, time.Now().Add(time.Hour))
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(certFile, okCert, 0o600)
	os.WriteFile(keyFile, okKey, 0o600)
	for _, tc := range []struct{ name, cert, key, want string }{
		{"Pipe als Zertifikat", fifo, keyFile, "keine gewöhnliche Datei"},
		{"Pipe als Schlüssel", certFile, fifo, "keine gewöhnliche Datei"},
		{"/dev/zero", "/dev/zero", keyFile, "keine gewöhnliche Datei"},
		{"Verzeichnis", dir, keyFile, "keine gewöhnliche Datei"},
		{"Datei über 1 MiB", big, keyFile, "größer als 1 MiB"},
		{"fehlende Datei", filepath.Join(dir, "fehlt.pem"), keyFile, "no such file"},
	} {
		updated := make(chan error, 1)
		go func() {
			updated <- store.Update(func(c *Config) error {
				c.TLSMode, c.TLSCert, c.TLSKey = "files", tc.cert, tc.key
				return nil
			})
		}()
		select {
		case err := <-updated:
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: Fehler %v, erwartet %q", tc.name, err, tc.want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: Speichern hängt", tc.name)
		}
	}
	if store.Saved().TLSMode != "acme" {
		t.Fatal("abgelehnte Konfiguration wurde übernommen")
	}
	if _, err := readSmallFile(fifo); err == nil {
		t.Fatal("readSmallFile liest eine Pipe")
	}
	// Der Lader des laufenden Servers liest solche Pfade ebenfalls nicht.
	if _, err := (&certLoader{certFile: fifo, keyFile: fifo}).get(nil); err == nil {
		t.Fatal("certLoader lädt aus einer Pipe")
	}

	// Die Prüfung läuft außerhalb der Sperre: während fn bzw. validate arbeitet,
	// bleibt Saved() bedienbar, und eine gleichzeitige Änderung geht nicht verloren.
	inFn, release := make(chan struct{}), make(chan struct{})
	first := true
	done := make(chan error, 1)
	go func() {
		done <- store.Update(func(c *Config) error {
			if first {
				first = false
				close(inFn)
				<-release
			}
			c.MaxMessageMB = 50
			return nil
		})
	}()
	<-inFn
	read := make(chan struct{})
	go func() { store.Saved(); close(read) }()
	select {
	case <-read:
	case <-time.After(2 * time.Second):
		t.Fatal("Saved() ist blockiert, solange ein Update prüft")
	}
	if err := store.Update(func(c *Config) error { c.DKIMSelector = "zwischendurch"; return nil }); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := store.Saved(); got.MaxMessageMB != 50 || got.DKIMSelector != "zwischendurch" {
		t.Fatalf("gleichzeitige Änderungen: %d MB, Selektor %q", got.MaxMessageMB, got.DKIMSelector)
	}
	if back, err := loadConfig(cfg.file); err != nil || back.MaxMessageMB != 50 || back.DKIMSelector != "zwischendurch" {
		t.Fatalf("auf der Platte: %+v %v", back, err)
	}
}

// BEHOBEN (N6): renewDue richtete sich nach dem GESPEICHERTEN Testmodus. Blieb
// er angekreuzt (oder war eine andere Betriebsart gespeichert, aber noch nicht
// neu gestartet), wurde das laufende Produktivzertifikat nie verlängert. Jetzt
// entscheidet das Zertifikat, das in Gebrauch ist, und verlängert wird in der
// Produktivumgebung – was auch immer der Haken sagt.
func TestFixedRenewalFollowsCertificateInUse(t *testing.T) {
	m, store := testManager(t)
	if err := store.Update(func(c *Config) error { c.ACME.Staging = false; return nil }); err != nil {
		t.Fatal(err)
	}
	orig := obtainCert
	defer func() { obtainCert = orig }()
	var mu sync.Mutex
	var dirs []string
	days := 5
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		mu.Lock()
		dirs = append(dirs, o.DirectoryURL)
		d := days
		mu.Unlock()
		c, k := testPair(t, o.Domains, time.Now().Add(time.Duration(d)*24*time.Hour))
		return c, k, nil
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st := waitRun(t, m); st.LastErr != "" {
		t.Fatal(st.LastErr)
	}
	if _, kind := m.pick(); kind != "acme" || !m.renewDue(time.Now()) {
		t.Fatal("Ausgangslage: Produktivzertifikat aktiv und fällig")
	}
	old, _ := m.mailCert(nil)
	// Testmodus ankreuzen und speichern.
	if err := store.Update(func(c *Config) error { c.ACME.Staging = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if due, staging := m.renewTarget(time.Now()); !due || staging {
		t.Fatalf("mit gespeichertem Testmodus: fällig=%v, Testumgebung=%v – erwartet: fällig, Produktiv", due, staging)
	}
	mu.Lock()
	days = 80
	mu.Unlock()
	if started, err := m.renew(time.Now()); !started || err != nil {
		t.Fatalf("Verlängerung nicht gestartet: %v", err)
	}
	st := waitRun(t, m)
	if st.LastErr != "" || st.LastStaging {
		t.Fatalf("Status nach der Verlängerung: %+v", st)
	}
	mu.Lock()
	if len(dirs) != 2 || dirs[1] != leProduction {
		t.Fatalf("Verzeichnis-URLs: %v – die Verlängerung muss in der Produktivumgebung laufen", dirs)
	}
	mu.Unlock()
	if c, err := m.mailCert(nil); err != nil || leafOf(c).SerialNumber.Cmp(leafOf(old).SerialNumber) == 0 {
		t.Fatalf("ausgeliefert wird nicht das verlängerte Produktivzertifikat (err=%v)", err)
	}
	if _, err := os.Stat(store.Saved().path("tls", "acme-staging-cert.pem")); err == nil {
		t.Fatal("die Verlängerung hat ein Testzertifikat abgelegt")
	}
	if m.renewDue(time.Now()) {
		t.Fatal("nach der Verlängerung weiterhin fällig")
	}
	// Der Knopf "Zertifikat jetzt anfordern" folgt weiterhin dem Haken (Testmodus).
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st := waitRun(t, m); st.LastErr != "" || !st.LastStaging {
		t.Fatalf("manueller Lauf im Testmodus: %+v", st)
	}
	// Ein fälliges Testzertifikat neben einem frischen Produktivzertifikat löst nichts aus.
	c, k := testPair(t, []string{"mail.example.org"}, time.Now().Add(24*time.Hour))
	sc, sk := acmeFiles(store.Saved(), true)
	os.WriteFile(sk, k, 0o600)
	os.WriteFile(sc, c, 0o600)
	if m.renewDue(time.Now()) {
		t.Fatal("fälliges Testzertifikat neben frischem Produktivzertifikat gilt als fällig")
	}
	// Andere Betriebsart gespeichert, aber noch nicht neu gestartet: das Produktivzertifikat
	// ist weiter in Gebrauch und wird weiter verlängert.
	if err := store.Update(func(c *Config) error { c.TLSMode = "none"; return nil }); err != nil {
		t.Fatal(err)
	}
	if due, staging := m.renewTarget(time.Now().Add(70 * 24 * time.Hour)); !due || staging {
		t.Fatalf("gespeicherte andere Betriebsart: fällig=%v Testumgebung=%v", due, staging)
	}
	// Ohne Zugangsdaten kann nicht verlängert werden.
	if err := store.Update(func(c *Config) error { c.ACME.INWXPassword, c.ACME.INWXTOTPSecret = "", ""; return nil }); err != nil {
		t.Fatal(err)
	}
	if m.renewDue(time.Now().Add(70 * 24 * time.Hour)) {
		t.Fatal("ohne INWX-Zugangsdaten als fällig gemeldet")
	}
}

// BEHOBEN (M4): waitForTXT verlangte die Antwort ALLER Nameserver. War einer
// vom Server aus nicht erreichbar (Ausfall, gesperrter Port 53, nur IPv6),
// scheiterte die Ausstellung nach waitTXTMax, obwohl der Eintrag bei den
// übrigen sichtbar war. Jetzt hält ein unerreichbarer Nameserver den Erfolg
// nicht auf, solange mindestens einer bestätigt und keiner widerspricht.
func TestFixedWaitForTXTToleratesDeadNameserver(t *testing.T) {
	const name, val = "_acme-challenge.mail.example.co.uk", "wert"
	if waitTXTMax > 3*time.Minute || waitTXTMax < time.Minute {
		t.Fatalf("Obergrenze %s, erwartet etwa 3 Minuten", waitTXTMax)
	}
	f := newWaitFakeDNS()
	useFakeDNS(t, f)
	waitTXTMax = 2 * time.Second
	f.txt["192.0.2.1"][name] = []string{val} // ns1 liefert den Eintrag
	f.down["192.0.2.2"] = true               // ns2 ist gar nicht erreichbar
	if err := waitForTXT(context.Background(), name, val); err != nil {
		t.Fatalf("ein nicht erreichbarer Nameserver blockiert weiterhin: %v", err)
	}
	f.mu.Lock()
	rounds := f.queries / 3 // je Durchlauf: ns1, ns2 über IPv6, ns2 über IPv4
	f.mu.Unlock()
	if rounds < waitTXTGrace {
		t.Fatalf("Erfolg schon nach %d Durchläufen, erwartet erst nach der Schonfrist von %d", rounds, waitTXTGrace)
	}
	// Ein Nameserver, dessen Adresse sich nicht auflösen lässt, zählt ebenso als unerreichbar.
	f.mu.Lock()
	delete(f.ips, "ns2.inwx.example")
	f.mu.Unlock()
	if err := waitForTXT(context.Background(), name, val); err != nil {
		t.Fatalf("nicht auflösbarer Nameserver blockiert: %v", err)
	}
	// Antwortet ein Nameserver ohne den Wert, bleibt es beim Warten und beim Fehler – mit Benennung.
	f.mu.Lock()
	f.ips["ns2.inwx.example"] = []string{"192.0.2.2"}
	f.down["192.0.2.2"] = false
	f.mu.Unlock()
	waitTXTMax = 150 * time.Millisecond
	err := waitForTXT(context.Background(), name, val)
	if err == nil || !strings.Contains(err.Error(), "ns1.inwx.example: sichtbar") || !strings.Contains(err.Error(), "ns2.inwx.example: kein TXT-Eintrag") {
		t.Fatalf("Nameserver ohne den Wert: %v", err)
	}
	// Bestätigt keiner (alle unerreichbar), gibt es keinen Erfolg.
	f.mu.Lock()
	f.down["192.0.2.1"], f.down["192.0.2.2"] = true, true
	f.mu.Unlock()
	err = waitForTXT(context.Background(), name, val)
	if err == nil || !strings.Contains(err.Error(), "ns1.inwx.example: nicht erreichbar") {
		t.Fatalf("alle Nameserver unerreichbar: %v", err)
	}
}

// M4: Lässt sich die Verteilung im DNS von hier aus gar nicht bestätigen (DNS im
// lokalen Netz umgeleitet oder gesperrt), scheitert der Lauf nicht daran: certmgr
// schreibt eine deutliche Warnung ins Protokoll des Laufs, wartet eine feste
// Zeit und überlässt die Entscheidung der Zertifizierungsstelle.
func TestFixedPropagationFailureContinuesWithWarning(t *testing.T) {
	m, store := testManager(t)
	f := newWaitFakeDNS()
	useFakeDNS(t, f)
	f.mu.Lock()
	f.ns = map[string][]string{} // keine Nameserver auffindbar
	f.mu.Unlock()
	waitTXTMax = 60 * time.Millisecond
	oldWait := propagationExtraWait
	propagationExtraWait = 40 * time.Millisecond
	defer func() { propagationExtraWait = oldWait }()
	orig := obtainCert
	defer func() { obtainCert = orig }()
	var propErrs []error
	var took []time.Duration
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		for _, n := range []string{"_acme-challenge.mail.example.org", "_acme-challenge.imap.example.org"} {
			start := time.Now()
			propErrs = append(propErrs, o.Propagation(ctx, n, "wert"))
			took = append(took, time.Since(start))
		}
		// Ein abgebrochener Lauf wird nicht zum Erfolg umgedeutet.
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		propErrs = append(propErrs, o.Propagation(cctx, "_acme-challenge.mail.example.org", "wert"))
		c, k := testPair(t, o.Domains, time.Now().Add(80*24*time.Hour))
		return c, k, nil
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	st := waitRun(t, m)
	if st.LastErr != "" {
		t.Fatalf("Lauf gescheitert: %s", st.LastErr)
	}
	if propErrs[0] != nil || propErrs[1] != nil {
		t.Fatalf("Propagation meldet Fehler statt fortzufahren: %v", propErrs)
	}
	if propErrs[2] == nil {
		t.Fatal("abgebrochener Kontext wird als Erfolg gemeldet")
	}
	if took[0] < 90*time.Millisecond {
		t.Fatalf("erster Eintrag: nur %s gewartet, erwartet Prüfung und feste Wartezeit", took[0])
	}
	if took[1] > 30*time.Millisecond {
		t.Fatalf("zweiter Eintrag: erneut %s gewartet", took[1])
	}
	logText := strings.Join(st.Log, "\n")
	if strings.Count(logText, "DNS-Verteilung konnte nicht bestätigt werden") != 1 || !strings.Contains(logText, "fahre fort, die Zertifizierungsstelle prüft selbst") || !strings.Contains(logText, "WARNUNG") {
		t.Fatalf("Warnung fehlt oder steht mehrfach im Protokoll des Laufs:\n%s", logText)
	}
	_ = store
}

// --- Protokoll ---

// BEHOBEN (M5): Fehlertexte fremder Mailserver gelangten ungefiltert in
// log.Printf (queue.go: process). Mit mehrzeiligen SMTP-Antworten konnte jeder
// Zielserver frei gestaltete Zeilen in Journal und Protokollseite schreiben.
// Jetzt läuft fremder Text durch sanitizeRemote: einzeilig, ohne Steuerzeichen,
// höchstens 300 Zeichen – er steht immer hinter der eigenen Kennzeichnung "queue:".
func TestFixedQueueLogInjection(t *testing.T) {
	const forged = "2026/11/25 10:00:00 web: Anmeldung ip=10.0.0.9 nutzer=verwalter@example.org"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprint(c, "220 fremd.example ESMTP\r\n")
				buf := make([]byte, 512)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
					fmt.Fprintf(c, "550-abgelehnt\r\n550 %s\r\n", forged)
				}
			}()
		}
	}()
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Smarthost = &Smarthost{Addr: l.Addr().String()}
	q, err := newQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue("a@example.org", []string{"b@fremd.example"}, []byte("From: a@example.org\r\nSubject: x\r\n\r\nhallo\r\n")); err != nil {
		t.Fatal(err)
	}
	ring := newLogRing(100)
	oldW, oldF := log.Writer(), log.Flags()
	log.SetOutput(ring)
	log.SetFlags(log.LstdFlags | log.LUTC)
	q.scan()
	log.SetOutput(oldW)
	log.SetFlags(oldF)
	lines := ring.newestFirst()
	hits := 0
	for _, ln := range lines {
		if ln == forged || strings.Contains(ln, " "+forged[:19]+" web:") && !strings.Contains(ln, "queue:") {
			t.Fatalf("gefälschte Zeile im Protokoll: %q", ln)
		}
		if !strings.Contains(ln, " queue: ") {
			t.Fatalf("Zeile stammt nicht erkennbar von der Warteschlange: %q", ln)
		}
		if strings.Contains(ln, "nutzer=verwalter@example.org") {
			hits++
			if !strings.Contains(ln, "queue: endgültig fehlgeschlagen") || !strings.Contains(ln, "550 abgelehnt "+forged) {
				t.Fatalf("Antwort des Zielservers nicht einzeilig hinter der eigenen Kennzeichnung: %q", ln)
			}
		}
	}
	if len(lines) != 1 || hits != 1 {
		t.Fatalf("erwartet genau eine Protokollzeile mit der (entschärften) Antwort, erhalten: %q", lines)
	}
}

// M5: der Filter selbst, und dass auch der in der Warteschlange gespeicherte
// Fehlertext (Anzeige auf der Seite Versand) einzeilig und begrenzt ist.
func TestFixedSanitizeRemote(t *testing.T) {
	in := "550-erste Zeile\r\n550 zweite\x00 Zeile\x1b[31m\u2028dritte\x7f"
	if got := sanitizeRemote(in); got != "550-erste Zeile  550 zweite Zeile[31m dritte" {
		t.Fatalf("sanitizeRemote: %q", got)
	}
	long := sanitizeRemote(strings.Repeat("ä", 1000))
	if n := len([]rune(long)); n != 301 || !strings.HasSuffix(long, "…") {
		t.Fatalf("Länge %d", n)
	}
	// Vorübergehender Fehler (451) mit mehrzeiligem Text: LastErr wird gespeichert.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprint(c, "220 fremd.example ESMTP\r\n")
				buf := make([]byte, 512)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
					fmt.Fprintf(c, "451-später\r\n451 %s\r\n", strings.Repeat("x", 600))
				}
			}()
		}
	}()
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Smarthost = &Smarthost{Addr: l.Addr().String()}
	q, err := newQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue("a@example.org", []string{"b@fremd.example"}, []byte("From: a@example.org\r\n\r\nhallo\r\n")); err != nil {
		t.Fatal(err)
	}
	oldW := log.Writer()
	log.SetOutput(io.Discard)
	q.scan()
	log.SetOutput(oldW)
	list := q.List()
	if len(list) != 1 || list[0].LastErr == "" {
		t.Fatalf("Warteschlange: %+v", list)
	}
	if e := list[0].LastErr; strings.ContainsAny(e, "\r\n") || len([]rune(e)) > 301 || !strings.HasPrefix(e, "451 später") {
		t.Fatalf("gespeicherter Fehlertext: %q", e)
	}
}

// --- Anmeldung ---

// BEHOBEN (N2): Für unbekannte Nutzer rechnete Authenticate zwei
// Schlüsselableitungen (hashPassword + checkPassword), für bekannte Nutzer mit
// falschem Passwort eine; die Antwortzeit verriet, ob ein Konto existiert.
// Jetzt wird in beiden Fällen genau einmal abgeleitet (unbekannt: gegen einen
// einmal erzeugten Platzhalter-Hash).
func TestFixedAuthTimingEqualWork(t *testing.T) {
	acc, err := openAccounts(filepath.Join(t.TempDir(), "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := opAddDomain(acc, "example.org"); err != nil {
		t.Fatal(err)
	}
	if err := opAddUser(acc, "anna@example.org", "", "ein-langes-passwort"); err != nil {
		t.Fatal(err)
	}
	// Der Platzhalter: einmal erzeugt, gleiche Parameter wie echte Hashes, zu keinem Passwort passend.
	d := dummyHash()
	if d != dummyHash() || !strings.HasPrefix(d, fmt.Sprintf("pbkdf2-sha256$%d$", pbkdf2Iter)) {
		t.Fatalf("Platzhalter-Hash: %q", d)
	}
	u, _ := acc.User("anna@example.org")
	if a, b := strings.Split(d, "$"), strings.Split(u.PassHash, "$"); len(a) != 4 || len(a[2]) != len(b[2]) || len(a[3]) != len(b[3]) {
		t.Fatalf("Platzhalter-Hash hat andere Längen als ein echter Hash")
	}
	for _, pw := range []string{"", "x", "ein-langes-passwort", "falsches-passwort"} {
		if acc.Authenticate("niemand@example.org", pw) || checkPassword(d, pw) {
			t.Fatalf("unbekanntes Konto mit Passwort %q angenommen", pw)
		}
	}
	best := func(user string) time.Duration {
		min := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			if acc.Authenticate(user, "falsches-passwort") {
				t.Fatal("falsches Passwort angenommen")
			}
			if d := time.Since(start); d < min {
				min = d
			}
		}
		return min
	}
	known, unknown := best("anna@example.org"), best("niemand@example.org")
	ratio := float64(unknown) / float64(known)
	t.Logf("falsches Passwort: bekanntes Konto %s, unbekanntes Konto %s (Faktor %.2f)", known, unknown, ratio)
	// Zuvor lag der Faktor bei 2 (zwei Ableitungen statt einer). Die Grenzen lassen Messrauschen zu.
	if ratio > 1.5 || ratio < 0.67 {
		t.Fatalf("Antwortzeiten unterscheiden sich um den Faktor %.2f", ratio)
	}
}

// --- Weboberfläche ---

type itWeb struct {
	t      *testing.T
	ws     *webServer
	store  *cfgStore
	acc    *Accounts
	cfg    *Config
	ring   *logRing
	admin  string // Sitzungskennungen
	user   string
	rstMu  sync.Mutex
	rstCnt int
}

const (
	itAdminPW = "verwalter-passwort-1"
	itUserPW  = "nutzer-passwort-12"
	itLAN     = "192.168.1.7:50000"
)

// newITWeb baut die Weboberfläche im Prozess auf (Listener auf einem freien
// Port von 127.0.0.1; die Tests sprechen den Handler ws.gate direkt an).
func newITWeb(t *testing.T, withUsers bool) *itWeb {
	t.Helper()
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Hostname = "mail.example.org"
	cfg.ListenAdmin = "127.0.0.1:0"
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cfg.save(); err != nil {
		t.Fatal(err)
	}
	acc, err := openAccounts(cfg.path("accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := &itWeb{t: t, acc: acc, cfg: cfg, ring: newLogRing(500)}
	if withUsers {
		for _, err := range []error{
			opAddDomain(acc, "example.org"),
			opAddUser(acc, "chef@example.org", "Chef", itAdminPW),
			opSetAdmin(acc, "chef@example.org", true),
			opAddUser(acc, "anna@example.org", "Anna", itUserPW),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	e.store = newCfgStore(cfg)
	// Port 0 gibt es nur für den Listener des Tests; der gespeicherte Stand trägt
	// einen gültigen Port, sonst lehnt validate() jedes Speichern ab.
	saved := cfg.clone()
	saved.ListenAdmin = "127.0.0.1:8443"
	if err := saved.save(); err != nil {
		t.Fatal(err)
	}
	e.store.mu.Lock()
	e.store.saved = saved
	e.store.mu.Unlock()
	cm, err := newCertManager(e.store)
	if err != nil {
		t.Fatal(err)
	}
	q, err := newQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.ws = &webServer{store: e.store, cfg: cfg, acc: acc, lim: newLimiter(), cm: cm, queue: q, ring: e.ring,
		restart: func() { e.rstMu.Lock(); e.rstCnt++; e.rstMu.Unlock() }}
	srv := startWeb(e.ws)
	t.Cleanup(func() { srv.Close() })
	if withUsers {
		e.admin, e.user = e.session("chef@example.org"), e.session("anna@example.org")
	}
	return e
}

// session legt eine Sitzung an, wie es eine erfolgreiche Anmeldung täte.
func (e *itWeb) session(user string) string {
	rec := httptest.NewRecorder()
	e.ws.newSession(rec, user)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c.Value
		}
	}
	e.t.Fatal("kein Sitzungs-Cookie")
	return ""
}

func (e *itWeb) csrf(token string) string {
	e.ws.mu.Lock()
	defer e.ws.mu.Unlock()
	if s := e.ws.sessions[token]; s != nil {
		return s.csrf
	}
	return ""
}

type itReq struct {
	method, path, sess, remote string
	form                       url.Values
	noCSRF                     bool
	header                     map[string]string
}

func (e *itWeb) do(q itReq) *httptest.ResponseRecorder {
	var body io.Reader
	if q.method == "POST" {
		f := url.Values{}
		for k, v := range q.form {
			f[k] = v
		}
		if q.sess != "" && !q.noCSRF {
			f.Set("csrf", e.csrf(q.sess))
		}
		body = strings.NewReader(f.Encode())
	}
	r := httptest.NewRequest(q.method, "https://mail.example.org:8443"+q.path, body)
	if q.method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.RemoteAddr = itLAN
	if q.remote != "" {
		r.RemoteAddr = q.remote
	}
	if q.sess != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: q.sess})
	}
	for k, v := range q.header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.ws.gate(w, r)
	return w
}

func (e *itWeb) flash(token string) (string, bool) {
	e.ws.mu.Lock()
	defer e.ws.mu.Unlock()
	if s := e.ws.sessions[token]; s != nil {
		return s.flash, s.flashErr
	}
	return "", false
}

var itRouteRx = regexp.MustCompile(`mux\.HandleFunc\("(?:(GET|POST) )?([^"]+)", ws\.(public|auth)\((?:(true|false), )?`)

// Jede Registrierung in web.go wird aus dem Quelltext gelesen und mit ihrem
// tatsächlichen Verhalten verglichen: ohne Sitzung, als Nutzer ohne
// Verwalterrolle, ohne CSRF-Token, mit fremder Herkunft, aus fremdem Netz.
func TestReviewWebRoutesEnforceWrappers(t *testing.T) {
	src, err := os.ReadFile("web.go")
	if err != nil {
		t.Skip("web.go nicht lesbar")
	}
	e := newITWeb(t, true)
	routes := itRouteRx.FindAllStringSubmatch(string(src), -1)
	// Ohne Hülle und damit ohne Anmeldung erreichbar sind nur diese Dateien. Sie enthalten
	// nichts Vertrauliches; aus fremden Netzen bleiben auch sie gesperrt.
	static := map[string]string{"/static/style.css": "text/css; charset=utf-8", "/static/icon.svg": "image/svg+xml", "/static/apple-touch-icon.png": "image/png"}
	if n := strings.Count(string(src), "mux.HandleFunc("); n != len(routes)+len(static) {
		t.Fatalf("%d Registrierungen in web.go, %d erkannt – Muster anpassen", n, len(routes)+len(static))
	}
	for path, ctype := range static {
		w := e.do(itReq{method: "GET", path: path})
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != ctype || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Body.Len() == 0 {
			t.Errorf("%s: Status %d, Typ %q", path, w.Code, w.Header().Get("Content-Type"))
		}
		if w := e.do(itReq{method: "GET", path: path, remote: "203.0.113.9:4000"}); w.Code != http.StatusForbidden {
			t.Errorf("%s aus fremdem Netz: Status %d", path, w.Code)
		}
	}
	before, _ := os.ReadFile(e.cfg.file)
	accBefore, _ := os.ReadFile(e.cfg.path("accounts.json"))
	public := map[string]bool{}
	for _, m := range routes {
		method, path, wrap, admin := m[1], strings.TrimSuffix(m[2], "{$}"), m[3], m[4] == "true"
		name := method + " " + path
		if wrap == "public" {
			public[name] = true
			continue
		}
		if path == "/logout" {
			continue // eigener Test unten; würde die Sitzung beenden
		}
		form := url.Values{"addr": {"chef@example.org"}, "domain": {"example.org"}, "confirm": {"1"}, "admin": {"1"},
			"local": {"neu"}, "password": {"ein-neues-passwort"}, "password2": {"ein-neues-passwort"}, "alias": {"x@example.org"},
			"target": {"chef@example.org"}, "id": {"0123456789abcdef01234567"}, "confirm_password": {itUserPW}, "current": {itUserPW},
			"listen_admin": {"off"}, "tls_mode": {"files"}, "confirm_lockout": {"1"}}
		query := ""
		if method == "GET" && strings.HasPrefix(path, "/users/") {
			query = "?addr=chef%40example.org"
		}
		// 1. ohne Sitzung
		w := e.do(itReq{method: method, path: path + query, form: form})
		if method == "GET" && (w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login") ||
			method == "POST" && w.Code != http.StatusForbidden {
			t.Errorf("%s ohne Sitzung: Status %d Location %q", name, w.Code, w.Header().Get("Location"))
		}
		// 2. mit Sitzung, aber aus einem nicht zugelassenen Netz
		if w := e.do(itReq{method: method, path: path + query, form: form, sess: e.admin, remote: "203.0.113.9:4000"}); w.Code != http.StatusForbidden {
			t.Errorf("%s aus fremdem Netz: Status %d", name, w.Code)
		}
		// 3. POST ohne CSRF-Token bzw. mit fremder Herkunft, als Verwalter
		if method == "POST" {
			if w := e.do(itReq{method: method, path: path, form: form, sess: e.admin, noCSRF: true}); w.Code != http.StatusForbidden {
				t.Errorf("%s ohne CSRF-Token: Status %d", name, w.Code)
			}
			for _, h := range []map[string]string{{"Origin": "https://boese.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}} {
				if w := e.do(itReq{method: method, path: path, form: form, sess: e.admin, header: h}); w.Code != http.StatusForbidden {
					t.Errorf("%s mit %v: Status %d", name, h, w.Code)
				}
			}
		}
		// 4. als Nutzer ohne Verwalterrolle: Verwalterseiten gesperrt; alles, was ein fremdes Konto betrifft, ebenfalls
		w = e.do(itReq{method: method, path: path + query, form: form, sess: e.user})
		switch {
		case admin && w.Code != http.StatusForbidden:
			t.Errorf("%s als Nutzer ohne Rolle: Status %d", name, w.Code)
		case !admin && path == "/":
			if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/users/edit?addr=anna") {
				t.Errorf("%s als Nutzer: Status %d Location %q", name, w.Code, w.Header().Get("Location"))
			}
		case !admin && w.Code != http.StatusForbidden: // Ziel ist das Konto des Verwalters
			t.Errorf("%s auf fremdes Konto als Nutzer: Status %d", name, w.Code)
		}
	}
	for _, want := range []string{"GET /setup", "POST /setup", "GET /login", "POST /login", " /"} {
		if !public[want] {
			t.Errorf("erwartete öffentliche Route %q fehlt", want)
		}
		delete(public, want)
	}
	if len(public) != 0 {
		t.Errorf("unerwartet ohne Anmeldung erreichbar: %v", public)
	}
	// Nichts davon hat etwas verändert.
	after, _ := os.ReadFile(e.cfg.file)
	accAfter, _ := os.ReadFile(e.cfg.path("accounts.json"))
	if !bytes.Equal(before, after) || !bytes.Equal(accBefore, accAfter) {
		t.Error("abgewiesene Anfragen haben Konfiguration oder Konten verändert")
	}
	e.rstMu.Lock()
	if e.rstCnt != 0 {
		t.Error("Neustart durch abgewiesene Anfrage ausgelöst")
	}
	e.rstMu.Unlock()

	// Ein Nutzer ohne Rolle darf sein eigenes Konto ändern, sich aber nicht zum Verwalter machen.
	w := e.do(itReq{method: "POST", path: "/users/save", sess: e.user,
		form: url.Values{"addr": {"anna@example.org"}, "name": {"Anna <b>B.</b>\r\nX-Evil: 1"}, "admin": {"1"}, "push_detail": {"minimal"}}})
	u, _ := e.acc.User("anna@example.org")
	if w.Code != http.StatusSeeOther || u.Admin || u.PushDetail != "minimal" || strings.ContainsAny(u.Name, "\r\n") {
		t.Errorf("eigene Einstellungen: Status %d, Konto %+v", w.Code, u)
	}
	// Abmelden beendet die Sitzung.
	if w := e.do(itReq{method: "POST", path: "/logout", sess: e.user}); w.Code != http.StatusSeeOther {
		t.Errorf("Abmelden: %d", w.Code)
	}
	if w := e.do(itReq{method: "GET", path: "/users/edit?addr=anna%40example.org", sess: e.user}); w.Header().Get("Location") != "/login" {
		t.Error("Sitzung nach dem Abmelden noch gültig")
	}
}

// Seiten des Verwalters: rendern fehlerfrei und enthalten keine Geheimnisse.
func TestReviewWebPagesHideSecrets(t *testing.T) {
	e := newITWeb(t, true)
	const inwxPW, totp, shPW, ntfyTok = "Inwx-Passwort-0815!", "JBSWY3DPEHPK3PXQ", "Smarthost-Pw-4711?", "tk_geheimestoken123"
	if err := e.store.Update(func(c *Config) error {
		c.ACME = ACMEConfig{Email: "admin@example.org", INWXUser: "kunde", INWXPassword: inwxPW, INWXTOTPSecret: totp}
		c.Smarthost = &Smarthost{Addr: "smtp.example.net:587", Username: "relay", Password: shPW}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := opSetPush(e.acc, "anna@example.org", "https://ntfy.example.org/geheimes-topic", "full", ntfyTok); err != nil {
		t.Fatal(err)
	}
	oldW, oldF := log.Writer(), log.Flags()
	log.SetOutput(io.MultiWriter(e.ring))
	defer func() { log.SetOutput(oldW); log.SetFlags(oldF) }()
	// INWX antwortet mit einem Fehlertext, der die ganze Anfrage (samt Passwort) wiederholt.
	m := newMockINWX(t)
	m.user, m.pass = "kunde", inwxPW
	m.fail["nameserver.list"] = [2]string{"2400", "Command failed"}
	m.echoBody = true
	m.fail["account.login"] = [2]string{"2200", "Authentication error"}
	origCheck, origObtain := inwxCheck, obtainCert
	defer func() { inwxCheck, obtainCert = origCheck, origObtain }()
	inwxCheck = func(ctx context.Context, p *INWXProvider) ([]string, error) {
		q := *p
		q.Endpoint = m.srv.URL + "/jsonrpc/"
		return q.Check(ctx)
	}
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		q := *o.DNS.(*INWXProvider)
		q.Endpoint = m.srv.URL + "/jsonrpc/"
		err := q.Present(ctx, "_acme-challenge.mail.example.org", "wert")
		o.Logf("Rohtext: %v pass=%s totp=%s", err, q.Password, q.TOTPSecret)
		return nil, nil, fmt.Errorf("gescheitert: %w (%s)", err, q.Password)
	}
	if w := e.do(itReq{method: "POST", path: "/tls/inwx-test", sess: e.admin}); w.Code != http.StatusSeeOther {
		t.Fatalf("inwx-test: %d", w.Code)
	}
	if msg, isErr := e.flash(e.admin); !isErr || strings.Contains(msg, inwxPW) {
		t.Errorf("Rückmeldung des INWX-Tests: %q", msg)
	}
	if w := e.do(itReq{method: "POST", path: "/tls/obtain", sess: e.admin}); w.Code != http.StatusSeeOther {
		t.Fatalf("obtain: %d", w.Code)
	}
	waitRun(t, e.ws.cm)

	adminU, _ := e.acc.User("chef@example.org")
	annaU, _ := e.acc.User("anna@example.org")
	secrets := []string{inwxPW, totp, shPW, ntfyTok, adminU.PassHash, annaU.PassHash, e.admin, "pbkdf2-sha256$", "geheimes-topic-nicht"}
	for _, p := range []string{"/", "/domains", "/users", "/aliases", "/tls", "/outbound", "/server", "/log", "/restart",
		"/users/edit?addr=anna%40example.org", "/users/edit?addr=chef%40example.org", "/users/mobileconfig?addr=anna%40example.org"} {
		w := e.do(itReq{method: "GET", path: p, sess: e.admin})
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: Status %d", p, w.Code)
			continue
		}
		body := w.Body.String()
		for _, s := range secrets {
			if strings.Contains(body, s) {
				t.Errorf("GET %s enthält das Geheimnis %q", p, s)
			}
		}
		if p != "/users/mobileconfig?addr=anna%40example.org" {
			csp := w.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'none'") || w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("GET %s: Sicherheits-Header fehlen (%q)", p, csp)
			}
		}
	}
	if w := e.do(itReq{method: "GET", path: "/tls", sess: e.admin}); !strings.Contains(w.Body.String(), "letzter Versuch fehlgeschlagen") {
		t.Error("Seite Zertifikat zeigt den Fehlschlag nicht")
	}
	for _, ln := range e.ring.newestFirst() {
		for _, s := range secrets[:4] {
			if strings.Contains(ln, s) {
				t.Errorf("Protokollzeile enthält ein Geheimnis: %q", ln)
			}
		}
	}
	// mailheim.json bleibt 0600.
	if p := itModeOf(t, e.cfg.file); p != 0o600 {
		t.Errorf("mailheim.json hat Rechte %o", p)
	}
}

// Ersteinrichtung: Code-Pflicht, einmalige Verwendung, Sperre von außen, kein Code im Protokollpuffer.
func TestReviewSetupGate(t *testing.T) {
	oldW, oldF := log.Writer(), log.Flags()
	ring := newLogRing(500)
	log.SetOutput(ring)
	defer func() { log.SetOutput(oldW); log.SetFlags(oldF) }()
	e := newITWeb(t, false)
	raw, err := os.ReadFile(e.cfg.path("setup-code"))
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSpace(string(raw))
	if len(code) != 32 || itModeOf(t, e.cfg.path("setup-code")) != 0o600 {
		t.Fatalf("Einrichtungscode %q / Rechte %o", code, itModeOf(t, e.cfg.path("setup-code")))
	}
	// Alles führt zur Einrichtung; von außen gibt es nur 403.
	for _, p := range []string{"/", "/login", "/users", "/log"} {
		if w := e.do(itReq{method: "GET", path: p}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/setup" {
			t.Errorf("GET %s ohne Verwalter: %d %q", p, w.Code, w.Header().Get("Location"))
		}
	}
	if w := e.do(itReq{method: "POST", path: "/login", form: url.Values{"user": {"x@example.org"}, "password": {"x"}}}); w.Code != http.StatusSeeOther {
		t.Errorf("POST /login ohne Verwalter: %d", w.Code)
	}
	if w := e.do(itReq{method: "GET", path: "/setup", remote: "203.0.113.9:4000"}); w.Code != http.StatusForbidden {
		t.Errorf("GET /setup aus fremdem Netz: %d", w.Code)
	}
	good := url.Values{"code": {code}, "hostname": {"mail.example.org"}, "domain": {"example.org"}, "local": {"chef"},
		"name": {"Chef"}, "password": {itAdminPW}, "password2": {itAdminPW}}
	if w := e.do(itReq{method: "POST", path: "/setup", form: good, remote: "203.0.113.9:4000"}); w.Code != http.StatusForbidden {
		t.Errorf("POST /setup aus fremdem Netz: %d", w.Code)
	}
	if w := e.do(itReq{method: "POST", path: "/setup", form: good, header: map[string]string{"Origin": "https://boese.example"}}); w.Code != http.StatusForbidden {
		t.Errorf("POST /setup mit fremder Herkunft: %d", w.Code)
	}
	bad := url.Values{}
	for k, v := range good {
		bad[k] = v
	}
	bad.Set("code", strings.Repeat("0", 32))
	w := e.do(itReq{method: "POST", path: "/setup", form: bad}) // kostet 2 s (Verzögerung je Fehlversuch)
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), code) {
		t.Errorf("falscher Code: Status %d", w.Code)
	}
	if e.ws.hasAdmin() {
		t.Fatal("Verwalter trotz abgewiesener Anfragen angelegt")
	}
	// Gleichzeitige Einrichtung mit dem richtigen Code: genau eine gewinnt.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := url.Values{}
			for k, v := range good {
				f[k] = v
			}
			f.Set("local", fmt.Sprintf("chef%d", i))
			codes[i] = e.do(itReq{method: "POST", path: "/setup", form: f}).Code
		}()
	}
	wg.Wait()
	admins := 0
	e.acc.View(func(d *accountsData) {
		for _, u := range d.Users {
			if u.Admin {
				admins++
			}
		}
	})
	if admins != 1 || !(codes[0] == http.StatusSeeOther && codes[1] == http.StatusNotFound || codes[1] == http.StatusSeeOther && codes[0] == http.StatusNotFound) {
		t.Errorf("gleichzeitige Einrichtung: %d Verwalter, Antworten %v", admins, codes)
	}
	if _, err := os.Stat(e.cfg.path("setup-code")); err == nil {
		t.Error("Datei setup-code nach der Einrichtung noch vorhanden")
	}
	if w := e.do(itReq{method: "GET", path: "/setup"}); w.Code != http.StatusNotFound {
		t.Errorf("GET /setup nach der Einrichtung: %d", w.Code)
	}
	if w := e.do(itReq{method: "POST", path: "/setup", form: good}); w.Code != http.StatusNotFound {
		t.Errorf("POST /setup mit altem Code nach der Einrichtung: %d", w.Code)
	}
	for _, ln := range ring.newestFirst() {
		if strings.Contains(ln, code) {
			t.Errorf("Einrichtungscode im Protokollpuffer: %q", ln)
		}
	}
}

// BEHOBEN (M1): Die erneute Passwortabfrage galt nur für Einstellungen und
// Neustart. Mit einer übernommenen Verwalter-Sitzung (ohne Kenntnis des
// Passworts) ließ sich ein Konto anlegen, zum Verwalter machen und mit dessen
// Passwort alles ändern – oder das Passwort eines anderen Verwalters setzen.
// Jetzt verlangen die Vergabe der Verwalterrolle, das Setzen eines fremden
// Passworts und das Entfernen eines Kontos das Passwort des handelnden
// Verwalters. Gewöhnliche Nutzer anzulegen geht weiterhin ohne.
func TestFixedReauthForRoleForeignPasswordAndDelete(t *testing.T) {
	e := newITWeb(t, true)
	const pw = "angreifer-passwort-1"
	// Ein gewöhnliches Konto anlegen: ohne Passwortabfrage (es erhält keine Rechte).
	w := e.do(itReq{method: "POST", path: "/users/add", sess: e.admin,
		form: url.Values{"local": {"hintertuer"}, "domain": {"example.org"}, "password": {pw}, "password2": {pw}, "admin": {"1"}}})
	if u, ok := e.acc.User("hintertuer@example.org"); w.Code != http.StatusSeeOther || !ok || u.Admin {
		t.Fatalf("users/add: Status %d, Konto %+v", w.Code, u)
	}
	post := func(path string, form url.Values) (string, bool) {
		t.Helper()
		if w := e.do(itReq{method: "POST", path: path, sess: e.admin, form: form}); w.Code != http.StatusSeeOther {
			t.Fatalf("%s: Status %d", path, w.Code)
		}
		return e.flash(e.admin)
	}
	isAdmin := func(addr string) bool { u, _ := e.acc.User(addr); return u.Admin }
	const wrongMsg = "Passwort zur Bestätigung ist falsch"

	// (a) Verwalterrolle vergeben: ohne bzw. mit falschem Passwort abgelehnt (je 2 s Verzögerung).
	role := url.Values{"addr": {"hintertuer@example.org"}, "name": {"Hinter Tür"}, "admin": {"1"}}
	if msg, isErr := post("/users/save", role); !isErr || !strings.Contains(msg, wrongMsg) || isAdmin("hintertuer@example.org") {
		t.Fatalf("Verwalterrolle ohne Passwort: %q", msg)
	}
	if u, _ := e.acc.User("hintertuer@example.org"); u.Name != "" {
		t.Fatal("abgelehnte Anfrage hat trotzdem den Namen geändert")
	}
	role.Set("confirm_password", pw) // das Passwort des neuen Kontos hilft nicht
	if msg, isErr := post("/users/save", role); !isErr || !strings.Contains(msg, wrongMsg) || isAdmin("hintertuer@example.org") {
		t.Fatalf("Verwalterrolle mit falschem Passwort: %q", msg)
	}
	// Damit ist der frühere Weg versperrt: das neue Konto kann sich anmelden, aber nichts verwalten.
	lw := e.do(itReq{method: "POST", path: "/login", form: url.Values{"user": {"hintertuer@example.org"}, "password": {pw}}})
	var sess string
	for _, c := range lw.Result().Cookies() {
		if c.Name == cookieName {
			sess = c.Value
		}
	}
	if sess == "" {
		t.Fatal("Anmeldung des neuen Kontos gescheitert")
	}
	if w := e.do(itReq{method: "POST", path: "/tls/save", sess: sess, form: url.Values{"tls_mode": {"acme"}, "acme_email": {"angreifer@example.net"}, "confirm_password": {pw}}}); w.Code != http.StatusForbidden || e.store.Saved().ACME.Email != "" {
		t.Fatalf("Konto ohne Rolle ändert Einstellungen: Status %d", w.Code)
	}
	if w := e.do(itReq{method: "POST", path: "/users/passwd", sess: sess, form: url.Values{"addr": {"chef@example.org"}, "password": {pw}, "password2": {pw}, "confirm_password": {pw}}}); w.Code != http.StatusForbidden || !e.acc.Authenticate("chef@example.org", itAdminPW) {
		t.Fatalf("Konto ohne Rolle setzt das Passwort des Verwalters: Status %d", w.Code)
	}
	// Einstellungen ohne Änderung der Rolle speichern: weiterhin ohne Passwort.
	if msg, isErr := post("/users/save", url.Values{"addr": {"hintertuer@example.org"}, "name": {"Neuer Name"}}); isErr {
		t.Fatalf("Name ändern ohne Rollenwechsel: %q", msg)
	}
	// Mit dem eigenen Passwort des Verwalters gelingt die Vergabe – und ebenso nur damit der Entzug.
	role.Set("confirm_password", itAdminPW)
	if msg, isErr := post("/users/save", role); isErr || !isAdmin("hintertuer@example.org") {
		t.Fatalf("Verwalterrolle mit richtigem Passwort: %q", msg)
	}
	if msg, isErr := post("/users/save", url.Values{"addr": {"hintertuer@example.org"}}); !isErr || !strings.Contains(msg, wrongMsg) || !isAdmin("hintertuer@example.org") {
		t.Fatalf("Verwalterrolle entziehen ohne Passwort: %q", msg)
	}
	if msg, isErr := post("/users/save", url.Values{"addr": {"hintertuer@example.org"}, "confirm_password": {itAdminPW}}); isErr || isAdmin("hintertuer@example.org") {
		t.Fatalf("Verwalterrolle entziehen mit Passwort: %q", msg)
	}

	// (b) Passwort eines anderen Kontos setzen
	const newPW = "ein-ganz-neues-passwort"
	pwForm := url.Values{"addr": {"anna@example.org"}, "password": {newPW}, "password2": {newPW}}
	if msg, isErr := post("/users/passwd", pwForm); !isErr || !strings.Contains(msg, wrongMsg) || !e.acc.Authenticate("anna@example.org", itUserPW) {
		t.Fatalf("fremdes Passwort ohne Bestätigung: %q", msg)
	}
	pwForm.Set("confirm_password", itAdminPW)
	if msg, isErr := post("/users/passwd", pwForm); isErr || !e.acc.Authenticate("anna@example.org", newPW) {
		t.Fatalf("fremdes Passwort mit Bestätigung: %q", msg)
	}
	if w := e.do(itReq{method: "GET", path: "/users/edit?addr=anna%40example.org", sess: e.user}); w.Header().Get("Location") != "/login" {
		t.Error("Sitzungen des Kontos nach dem Setzen des Passworts noch gültig")
	}

	// (c) Konto entfernen
	del := url.Values{"addr": {"hintertuer@example.org"}, "confirm": {"1"}}
	if msg, isErr := post("/users/del", del); !isErr || !strings.Contains(msg, wrongMsg) {
		t.Fatalf("Entfernen ohne Passwort: %q", msg)
	}
	if _, ok := e.acc.User("hintertuer@example.org"); !ok {
		t.Fatal("Konto ohne Passwortbestätigung entfernt")
	}
	del.Set("confirm_password", itAdminPW)
	if msg, isErr := post("/users/del", del); isErr {
		t.Fatalf("Entfernen mit Passwort: %q", msg)
	}
	if _, ok := e.acc.User("hintertuer@example.org"); ok {
		t.Fatal("Konto nicht entfernt")
	}

	// Die Formulare zeigen das Passwortfeld dort, wo es gebraucht wird – und nur dort.
	body := e.do(itReq{method: "GET", path: "/users/edit?addr=anna%40example.org", sess: e.admin}).Body.String()
	if n := strings.Count(body, `name="confirm_password"`); n != 3 {
		t.Errorf("Seite eines anderen Kontos: %d Passwortfelder zur Bestätigung, erwartet 3 (Rolle, Passwort, Entfernen)", n)
	}
	body = e.do(itReq{method: "GET", path: "/users/edit?addr=chef%40example.org", sess: e.admin}).Body.String()
	if strings.Contains(body, `name="confirm_password"`) || !strings.Contains(body, `name="current"`) {
		t.Error("eigene Seite: erwartet das Feld für das aktuelle Passwort und kein Bestätigungsfeld")
	}
	if body = e.do(itReq{method: "GET", path: "/users", sess: e.admin}).Body.String(); strings.Contains(body, `name="confirm_password"`) {
		t.Error("Nutzer anlegen verlangt ein Bestätigungspasswort")
	}
}

// N3 (kein Mangel im Code, SECURITY.md berichtigt): Nutzer ohne Verwalterrolle
// legen ihr Push-Ziel selbst fest (jede https-Adresse, auch im internen Netz).
// BEHOBEN (N4): /users/passwd prüfte die IP-Sperre nicht; das aktuelle Passwort
// ließ sich mit einer übernommenen Sitzung weiter raten, während Anmeldung und
// Passwortbestätigung für die Adresse längst gesperrt waren.
func TestFixedPasswdLimiterAndUserPushTarget(t *testing.T) {
	e := newITWeb(t, true)
	const target = "https://192.168.1.1:8443/apply?x=1"
	w := e.do(itReq{method: "POST", path: "/users/save", sess: e.user,
		form: url.Values{"addr": {"anna@example.org"}, "ntfy_url": {target}, "push_detail": {"minimal"}}})
	u, _ := e.acc.User("anna@example.org")
	if w.Code != http.StatusSeeOther || u.NtfyURL != target {
		t.Fatalf("Push-Ziel eines Nutzers ohne Rolle (dokumentiertes Verhalten): Status %d, gespeichert %q", w.Code, u.NtfyURL)
	}
	if validPushURL(u.NtfyURL) != nil {
		t.Fatal("pushNewMail würde das Ziel nicht ansprechen")
	}

	// Adresse sperren, wie es zehn Fehlversuche täten.
	ip, _, _ := net.SplitHostPort(itLAN)
	e.ws.lim.mu.Lock()
	for i := 0; i < limMax; i++ {
		e.ws.lim.fails[ip] = append(e.ws.lim.fails[ip], time.Now())
	}
	e.ws.lim.mu.Unlock()
	if w := e.do(itReq{method: "POST", path: "/login", form: url.Values{"user": {"anna@example.org"}, "password": {itUserPW}}}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("Ausgangslage: Anmeldung von gesperrter Adresse liefert %d", w.Code)
	}
	const newPW = "noch-ein-passwort-9"
	// Selbst mit dem RICHTIGEN aktuellen Passwort: von der gesperrten Adresse geht nichts.
	e.do(itReq{method: "POST", path: "/users/passwd", sess: e.user,
		form: url.Values{"addr": {"anna@example.org"}, "current": {itUserPW}, "password": {newPW}, "password2": {newPW}}})
	if msg, isErr := e.flash(e.user); !isErr || !strings.Contains(msg, "zu viele Fehlversuche") {
		t.Fatalf("Rückmeldung von gesperrter Adresse: %q", msg)
	}
	if e.acc.Authenticate("anna@example.org", newPW) || !e.acc.Authenticate("anna@example.org", itUserPW) {
		t.Fatal("Passwortwechsel von gesperrter Adresse wurde ausgeführt")
	}
	// Ebenso der Verwalter, der ein fremdes Passwort setzen will.
	e.do(itReq{method: "POST", path: "/users/passwd", sess: e.admin,
		form: url.Values{"addr": {"anna@example.org"}, "password": {newPW}, "password2": {newPW}, "confirm_password": {itAdminPW}}})
	if msg, isErr := e.flash(e.admin); !isErr || !strings.Contains(msg, "zu viele Fehlversuche") || e.acc.Authenticate("anna@example.org", newPW) {
		t.Fatalf("fremdes Passwort von gesperrter Adresse: %q", msg)
	}
	// Die abgewiesenen Anfragen haben das Passwort gar nicht erst geprüft: kein weiterer Fehlversuch gezählt.
	e.ws.lim.mu.Lock()
	n := len(e.ws.lim.fails[ip])
	e.ws.lim.mu.Unlock()
	if n != limMax {
		t.Errorf("%d Fehlversuche gezählt, erwartet unverändert %d", n, limMax)
	}
	// Von einer anderen, nicht gesperrten Adresse geht es.
	e.do(itReq{method: "POST", path: "/users/passwd", sess: e.user, remote: "192.168.1.8:50000",
		form: url.Values{"addr": {"anna@example.org"}, "current": {itUserPW}, "password": {newPW}, "password2": {newPW}}})
	if !e.acc.Authenticate("anna@example.org", newPW) {
		t.Fatal("Passwortwechsel von nicht gesperrter Adresse abgelehnt")
	}
}

// BEHOBEN (N10): Der Zähler für Fehlversuche führte IPv6-Adressen einzeln (ein
// Anschluss verfügt über ein ganzes /64) und räumte Einträge nur beim Zugriff
// auf dieselbe Adresse wieder ab.
func TestFixedLimiterIPv6PrefixAndSweep(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.7": "192.168.1.7", "::ffff:192.168.1.7": "192.168.1.7", "2001:db8:1:2:aaaa:bbbb:cccc:dddd": "2001:db8:1:2::/64",
		"2001:db8:1:2::1": "2001:db8:1:2::/64", "fe80::1%eth0": "fe80::/64", "::1": "::/64", "kein-ip": "kein-ip",
	} {
		if got := limKey(in); got != want {
			t.Errorf("limKey(%q) = %q, erwartet %q", in, got, want)
		}
	}
	l := newLimiter()
	add := func(ip string, n int, at time.Time) {
		l.mu.Lock()
		for i := 0; i < n; i++ {
			l.fails[limKey(ip)] = append(l.fails[limKey(ip)], at)
		}
		l.mu.Unlock()
	}
	// Zehn Fehlversuche von zehn verschiedenen Adressen desselben /64 sperren das ganze Netz.
	for i := 0; i < limMax; i++ {
		add(fmt.Sprintf("2001:db8:1:2::%x", i+1), 1, time.Now())
	}
	if !l.blocked("2001:db8:1:2:ffff::99") || l.blocked("2001:db8:1:3::1") || l.blocked("192.168.1.7") {
		t.Fatal("Sperre gilt nicht für genau das /64-Netz")
	}
	add("192.168.1.7", limMax-1, time.Now())
	add("::ffff:192.168.1.7", 1, time.Now()) // IPv4 in IPv6-Schreibweise ist dieselbe Adresse
	if !l.blocked("192.168.1.7") {
		t.Fatal("IPv4-Adresse nicht gesperrt")
	}
	// Verjährte Einträge anderer Adressen verschwinden, ohne dass je wieder nach ihnen gefragt wird.
	old := time.Now().Add(-limWindow - time.Minute)
	for i := 0; i < 500; i++ {
		add(fmt.Sprintf("10.9.%d.%d", i/250, i%250), 3, old)
	}
	l.mu.Lock()
	n := len(l.fails)
	l.swept = time.Now().Add(-2 * time.Minute) // der letzte Durchgang liegt mehr als eine Minute zurück
	l.mu.Unlock()
	if n != 502 {
		t.Fatalf("Ausgangslage: %d Einträge", n)
	}
	l.blocked("203.0.113.1") // irgendein Zugriff
	l.mu.Lock()
	n = len(l.fails)
	l.mu.Unlock()
	if n != 2 {
		t.Fatalf("nach dem Aufräumen %d Einträge, erwartet die 2 noch gültigen", n)
	}
	if !l.blocked("192.168.1.7") || !l.blocked("2001:db8:1:2::5") {
		t.Fatal("gültige Sperren wurden mit abgeräumt")
	}
}

// BEHOBEN (N7): Ein Neustart während einer laufenden Zertifikatsanforderung
// übersprang das Aufräumen der TXT-Einträge bei INWX. Jetzt lehnt die
// Oberfläche den Neustart ab, solange eine Anforderung läuft.
func TestFixedRestartRefusedWhileObtaining(t *testing.T) {
	e := newITWeb(t, true)
	if err := e.store.Update(func(c *Config) error {
		c.ACME = ACMEConfig{Email: "admin@example.org", Staging: true, INWXUser: "kunde", INWXPassword: "streng-geheim"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	orig := obtainCert
	defer func() { obtainCert = orig }()
	started, release := make(chan struct{}), make(chan struct{})
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		close(started)
		<-release
		return nil, nil, errors.New("im Test beendet")
	}
	if w := e.do(itReq{method: "POST", path: "/tls/obtain", sess: e.admin}); w.Code != http.StatusSeeOther {
		t.Fatalf("obtain: %d", w.Code)
	}
	<-started
	restarts := func() int { e.rstMu.Lock(); defer e.rstMu.Unlock(); return e.rstCnt }
	w := e.do(itReq{method: "POST", path: "/restart", sess: e.admin, form: url.Values{"confirm_password": {itAdminPW}}})
	if msg, isErr := e.flash(e.admin); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/restart" || !isErr || !strings.Contains(msg, "Zertifikatsanforderung läuft noch") {
		t.Fatalf("Neustart während der Anforderung: Status %d, Meldung %q", w.Code, msg)
	}
	if restarts() != 0 {
		t.Fatal("Neustart trotz laufender Anforderung ausgelöst")
	}
	close(release)
	waitRun(t, e.ws.cm)
	if w := e.do(itReq{method: "POST", path: "/restart", sess: e.admin, form: url.Values{"confirm_password": {itAdminPW}}}); w.Code != http.StatusOK || restarts() != 1 {
		t.Fatalf("Neustart nach Ende der Anforderung: Status %d, ausgelöst %d-mal", w.Code, restarts())
	}
}

// --- TLS-Vorgaben (SECURITY.md nennt nur eine Handprüfung mit openssl) ---

func TestReviewTLSConfigRejectsWeakParameters(t *testing.T) {
	certPEM, keyPEM, cert, _ := itSelfSigned(t, "mail.example.org")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := newTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil })
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	try := func(c *tls.Config) (tls.ConnectionState, error) {
		c.RootCAs, c.ServerName = roots, "mail.example.org"
		l, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if conn, err := l.Accept(); err == nil {
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				conn.(*tls.Conn).Handshake()
				io.Copy(io.Discard, conn)
				conn.Close()
			}
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", l.Addr().String(), c)
		var st tls.ConnectionState
		if err == nil {
			st = conn.ConnectionState()
			conn.Close()
		} else {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("Zeitüberschreitung statt Ablehnung: %v", err)
			}
		}
		<-done
		return st, err
	}
	if _, err := try(&tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil {
		t.Error("TLS 1.0/1.1 wird angenommen")
	}
	for name, suite := range map[string]uint16{
		"ChaCha20 (TLS 1.2)":   tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		"CBC-SHA (TLS 1.2)":    tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		"CBC-SHA256 (TLS 1.2)": tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
	} {
		if _, err := try(&tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}}); err == nil {
			t.Errorf("%s wird angenommen", name)
		}
	}
	if _, err := try(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		t.Error("Schlüsselaustausch über X25519 wird angenommen (nicht in den Vorgaben)")
	}
	st, err := try(&tls.Config{MaxVersion: tls.VersionTLS12})
	if err != nil || (st.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 && st.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) {
		t.Errorf("TLS 1.2: %v, Suite %s", err, tls.CipherSuiteName(st.CipherSuite))
	}
	// Die Reihenfolge in util.go (AES-256 zuerst) wirkt nicht: Go wählt nach eigener Rangfolge.
	t.Logf("TLS 1.2 ausgehandelt: %s", tls.CipherSuiteName(st.CipherSuite))
	// TLS 1.3: Go lässt die Suiten nicht einschränken; ChaCha20-Poly1305 bleibt aushandelbar.
	st, err = try(&tls.Config{MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("TLS 1.3: %v", err)
	}
	t.Logf("TLS 1.3 ausgehandelt: %s", tls.CipherSuiteName(st.CipherSuite))
}

// --- Warteschlange: Sperre zwischen Zustellung und Eingriffen aus der Oberfläche ---

func TestReviewQueueConcurrentAccess(t *testing.T) {
	// Smarthost, der jede Verbindung sofort schließt: vorübergehender Fehler, Nachricht bleibt liegen.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	oldW := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(oldW)
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Smarthost = &Smarthost{Addr: l.Addr().String()}
	q, err := newQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const n = 30
	for i := 0; i < n; i++ {
		if err := q.Enqueue("a@example.org", []string{fmt.Sprintf("b%d@fremd.example", i)}, []byte("From: a@example.org\r\n\r\nhallo\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[string]bool{}
	for _, it := range q.List() {
		ids[it.ID] = true
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); q.run(ctx) }()
	deleted := map[string]bool{}
	var dmu sync.Mutex
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := 0; round < 40; round++ {
				for _, it := range q.List() {
					switch (round + w) % 3 {
					case 0:
						q.Retry(it.ID)
					case 1:
						if w == 0 && round > 20 {
							if q.Delete(it.ID) == nil {
								dmu.Lock()
								deleted[it.ID] = true
								dmu.Unlock()
							}
						}
					}
				}
				q.Len()
				time.Sleep(time.Millisecond)
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	cancel()
	wg.Wait()
	q.waitIdle(5 * time.Second)
	// Gelöschte Nachrichten tauchen nicht wieder auf, übrige sind vollständig (json + eml).
	for _, it := range q.List() {
		if deleted[it.ID] {
			t.Errorf("gelöschte Nachricht %s ist wieder da", it.ID)
		}
		if !ids[it.ID] {
			t.Errorf("unbekannte Nachricht %s", it.ID)
		}
		if _, err := os.Stat(filepath.Join(q.dir, it.ID+".eml")); err != nil {
			t.Errorf("Nachricht %s ohne Inhalt", it.ID)
		}
	}
	if got := len(q.List()) + len(deleted); got != n {
		t.Errorf("%d Nachrichten übrig + %d gelöscht, erwartet zusammen %d", len(q.List()), len(deleted), n)
	}
	left, _ := filepath.Glob(filepath.Join(q.dir, "*.eml"))
	if len(left) != len(q.List()) {
		t.Errorf("%d eml-Dateien für %d Einträge (verwaiste Dateien)", len(left), len(q.List()))
	}
}
