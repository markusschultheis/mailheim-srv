// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPair erzeugt ein Zertifikat samt Schlüssel, wie es ObtainCertificate liefern würde.
func testPair(t *testing.T, names []string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	if crt, err := x509.ParseCertificate(der); err == nil {
		testRootsMu.Lock()
		testRootCerts = append(testRootCerts, crt)
		testRootsMu.Unlock()
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// Die Maildienste erhalten nur Zertifikate, die sich bis zu einem
// Vertrauensanker des Systems prüfen lassen (verifyMailCert). In den Tests gibt
// es keine echte Zertifizierungsstelle: useTestRoots ersetzt die Anker des
// Systems durch die Zertifikate aus testPair (sie stehen für "von Let's Encrypt
// ausgestellt") und durch die ausdrücklich genannten. Alles andere – etwa das
// selbstsignierte Zertifikat der Weboberfläche – bleibt nicht vertrauenswürdig.
var (
	testRootsMu   sync.Mutex
	testRootCerts []*x509.Certificate
)

func useTestRoots(t *testing.T, extra ...*x509.Certificate) {
	t.Helper()
	old := certRoots
	t.Cleanup(func() { certRoots = old })
	certRoots = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		testRootsMu.Lock()
		defer testRootsMu.Unlock()
		for _, c := range testRootCerts {
			pool.AddCert(c)
		}
		for _, c := range extra {
			pool.AddCert(c)
		}
		return pool, nil
	}
}

func testManager(t *testing.T) (*certManager, *cfgStore) {
	t.Helper()
	useTestRoots(t)
	dir := t.TempDir()
	cfg := newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data"))
	cfg.Hostname = "mail.example.org"
	cfg.ACME = ACMEConfig{Email: "admin@example.org", Staging: true, INWXUser: "kunde", INWXPassword: "streng-geheim", INWXTOTPSecret: "JBSWY3DPEHPK3PXP"}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := newCfgStore(cfg)
	m, err := newCertManager(store)
	if err != nil {
		t.Fatal(err)
	}
	return m, store
}

func waitRun(t *testing.T, m *certManager) certStatus {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if st := m.status(); !st.Running {
			return st
		}
	}
	t.Fatal("Anforderung endet nicht")
	return certStatus{}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestCertSelfSignedAtFirstStart(t *testing.T) {
	m, store := testManager(t)
	cfg := store.Running()
	if m.mailTLS {
		t.Fatal("ohne Zertifikat dürfen die Maildienste kein TLS erhalten")
	}
	if ci := m.active(); ci.Kind != "selfsigned" || ci.Names[0] != "mail.example.org" {
		t.Fatalf("erwartet selbstsigniert für den Hostnamen, erhalten %+v", ci)
	}
	leaf := leafOf(m.self)
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		t.Fatal("selbstsigniertes Zertifikat ist nicht ECDSA P-384")
	}
	for _, f := range []string{"selfsigned-cert.pem", "selfsigned-key.pem"} {
		if p := mode(t, cfg.path("tls", f)); p != 0o600 {
			t.Fatalf("%s hat Rechte %o", f, p)
		}
	}
	// Ein zweiter Start verwendet dasselbe Zertifikat wieder.
	m2, err := newCertManager(store)
	if err != nil || leafOf(m2.self).SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("selbstsigniertes Zertifikat wurde nicht wiederverwendet")
	}
}

func TestCertObtainStagingThenProduction(t *testing.T) {
	m, store := testManager(t)
	cfg := store.Running()
	var got ACMEOptions
	orig := obtainCert
	defer func() { obtainCert = orig }()
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		got = o
		o.Logf("Bestellung angelegt für %v", o.Domains)
		c, k := testPair(t, o.Domains, time.Now().Add(90*24*time.Hour))
		return c, k, nil
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	st := waitRun(t, m)
	if st.LastErr != "" || st.LastOK.IsZero() || !st.LastStaging || st.LastNames[0] != "mail.example.org" || st.RestartNeeded {
		t.Fatalf("Status nach Testlauf: %+v", st)
	}
	if time.Until(st.LastExpiry) < 89*24*time.Hour {
		t.Fatalf("Ablaufdatum fehlt im Status: %v", st.LastExpiry)
	}
	if got.DirectoryURL != leStaging || got.AccountKeyPath != cfg.path("tls", "acme-account-staging.pem") ||
		got.Email != "admin@example.org" || len(got.Domains) != 1 || got.Propagation == nil {
		t.Fatalf("ACME-Optionen (Testmodus) falsch: %+v", got)
	}
	p, ok := got.DNS.(*INWXProvider)
	if !ok || p.User != "kunde" || p.Password != "streng-geheim" || p.TOTPSecret != "JBSWY3DPEHPK3PXP" || p.Endpoint != inwxProduction {
		t.Fatalf("INWX-Anbieter falsch: %+v", got.DNS)
	}
	for _, f := range []string{"acme-staging-cert.pem", "acme-staging-key.pem"} {
		if p := mode(t, cfg.path("tls", f)); p != 0o600 {
			t.Fatalf("%s hat Rechte %o", f, p)
		}
	}
	if _, err := os.Stat(cfg.path("tls", "acme-cert.pem")); err == nil {
		t.Fatal("Testzertifikat darf nicht als Produktivzertifikat abgelegt werden")
	}
	if ci := m.active(); ci.Kind != "staging" {
		t.Fatalf("Weboberfläche sollte das Testzertifikat zeigen, erhalten %q", ci.Kind)
	}
	if _, err := m.mailCert(nil); err == nil {
		t.Fatal("Maildienste dürfen das Testzertifikat nicht erhalten")
	}
	if len(st.Log) < 3 || !strings.Contains(strings.Join(st.Log, "\n"), "Bestellung angelegt") {
		t.Fatalf("Protokoll des Laufs unvollständig: %q", st.Log)
	}

	// Produktiv: andere Verzeichnis-URL, eigenes Konto, eigene Dateien, Neustart-Hinweis.
	if err := store.Update(func(c *Config) error {
		c.ACME.Staging = false
		c.ACME.Names = []string{"mail.example.org", "imap.example.org"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	st = waitRun(t, m)
	if st.LastErr != "" || st.LastStaging || len(st.LastNames) != 2 || !st.RestartNeeded {
		t.Fatalf("Status nach Produktivlauf: %+v", st)
	}
	if got.DirectoryURL != leProduction || got.AccountKeyPath != cfg.path("tls", "acme-account-prod.pem") || len(got.Domains) != 2 {
		t.Fatalf("ACME-Optionen (produktiv) falsch: %+v", got)
	}
	for _, f := range []string{"acme-cert.pem", "acme-key.pem"} {
		if p := mode(t, cfg.path("tls", f)); p != 0o600 {
			t.Fatalf("%s hat Rechte %o", f, p)
		}
	}
	if ci := m.active(); ci.Kind != "acme" || len(ci.Names) != 2 {
		t.Fatalf("neues Zertifikat wird nicht ohne Neustart ausgeliefert: %+v", ci)
	}
	if mode(t, store.Saved().file) != 0o600 {
		t.Fatal("Konfigurationsdatei nicht 0600")
	}
}

func TestCertObtainFailureAndSingleRun(t *testing.T) {
	m, store := testManager(t)
	cfg := store.Running()
	orig := obtainCert
	defer func() { obtainCert = orig }()
	release := make(chan struct{})
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		<-release
		return nil, nil, errors.New("INWX: Anmeldung abgelehnt für kunde mit streng-geheim\nzweite Zeile")
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st := m.status(); !st.Running || st.Started.IsZero() {
		t.Fatalf("Lauf nicht als laufend gemeldet: %+v", st)
	}
	if err := m.Start(); err == nil {
		t.Fatal("zweiter gleichzeitiger Lauf wurde nicht abgelehnt")
	}
	close(release)
	st := waitRun(t, m)
	if st.LastErr == "" || strings.Contains(st.LastErr, "streng-geheim") || strings.Contains(st.LastErr, "\n") {
		t.Fatalf("Fehlertext fehlt oder enthält das Passwort/Zeilenumbrüche: %q", st.LastErr)
	}
	if strings.Contains(strings.Join(st.Log, "\n"), "streng-geheim") {
		t.Fatal("Passwort im Protokoll des Laufs")
	}
	if st.RestartNeeded || !st.LastOK.IsZero() {
		t.Fatalf("Fehlschlag als Erfolg gewertet: %+v", st)
	}

	// Zertifikat und Schlüssel passen nicht zusammen: nichts wird geschrieben.
	obtainCert = func(ctx context.Context, o ACMEOptions) ([]byte, []byte, error) {
		c, _ := testPair(t, o.Domains, time.Now().Add(time.Hour))
		_, k := testPair(t, o.Domains, time.Now().Add(time.Hour))
		return c, k, nil
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if st := waitRun(t, m); st.LastErr == "" {
		t.Fatal("unpassendes Schlüsselpaar wurde angenommen")
	}
	if _, err := os.Stat(cfg.path("tls", "acme-staging-cert.pem")); err == nil {
		t.Fatal("ungültiges Zertifikat wurde gespeichert")
	}

	// Ohne Zugangsdaten oder in anderer Betriebsart startet kein Lauf.
	store.Update(func(c *Config) error { c.ACME.INWXPassword = ""; return nil })
	if err := m.Start(); err == nil {
		t.Fatal("Lauf ohne INWX-Passwort gestartet")
	}
}

func TestCertRenewalDecision(t *testing.T) {
	now := time.Now()
	if needsRenewal(now.Add(31*24*time.Hour), now) {
		t.Fatal("31 Tage Restlaufzeit: keine Verlängerung erwartet")
	}
	if !needsRenewal(now.Add(29*24*time.Hour), now) || !needsRenewal(now.Add(-time.Hour), now) {
		t.Fatal("unter 30 Tagen bzw. abgelaufen: Verlängerung erwartet")
	}
	m, store := testManager(t)
	cfg := store.Running()
	if m.renewDue(now) {
		t.Fatal("ohne vorhandenes Zertifikat darf nicht automatisch angefordert werden")
	}
	write := func(days int) {
		c, k := testPair(t, []string{"mail.example.org"}, now.Add(time.Duration(days)*24*time.Hour))
		certFile, keyFile := acmeFiles(cfg, true)
		if err := writeFileAtomic(keyFile, k, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeFileAtomic(certFile, c, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(60)
	if m.renewDue(now) {
		t.Fatal("60 Tage Restlaufzeit: keine Verlängerung erwartet")
	}
	write(10)
	if !m.renewDue(now) {
		t.Fatal("10 Tage Restlaufzeit: Verlängerung erwartet")
	}
	// Der Testmodus und der Produktivbetrieb haben getrennte Dateien.
	store.Update(func(c *Config) error { c.ACME.Staging = false; return nil })
	if m.renewDue(now) {
		t.Fatal("Produktivzertifikat fehlt: keine automatische Anforderung erwartet")
	}
	store.Update(func(c *Config) error { c.ACME.Staging = true; c.TLSMode = "none"; return nil })
	if m.renewDue(now) {
		t.Fatal("andere Betriebsart: keine Verlängerung erwartet")
	}
}

func TestCertINWXCheck(t *testing.T) {
	m, _ := testManager(t)
	orig := inwxCheck
	defer func() { inwxCheck = orig }()
	inwxCheck = func(ctx context.Context, p *INWXProvider) ([]string, error) {
		if p.User != "kunde" {
			t.Errorf("falscher Nutzer %q", p.User)
		}
		return []string{"example.org"}, nil
	}
	if zones, err := m.testINWX(context.Background()); err != nil || len(zones) != 1 {
		t.Fatalf("Zonen nicht geliefert: %v %v", zones, err)
	}
	inwxCheck = func(ctx context.Context, p *INWXProvider) ([]string, error) {
		return nil, errors.New("falsches Passwort streng-geheim")
	}
	if _, err := m.testINWX(context.Background()); err == nil || strings.Contains(err.Error(), "streng-geheim") {
		t.Fatalf("Fehler fehlt oder enthält das Passwort: %v", err)
	}
}

func TestCertConfigValidate(t *testing.T) {
	dir := t.TempDir()
	base := func() *Config { return newConfig(filepath.Join(dir, "mailheim.json"), filepath.Join(dir, "data")) }
	if err := base().validate(); err != nil {
		t.Fatalf("Voreinstellung ungültig: %v", err)
	}
	bad := map[string]func(c *Config){
		"hostname":    func(c *Config) { c.Hostname = "kein fqdn" },
		"listen":      func(c *Config) { c.ListenIMAP = "993" },
		"port":        func(c *Config) { c.ListenSMTP = ":70000" },
		"größe":       func(c *Config) { c.MaxMessageMB = 500 },
		"tls":         func(c *Config) { c.OutboundTLS = "none" },
		"selektor":    func(c *Config) { c.DKIMSelector = "a.b" },
		"smarthost":   func(c *Config) { c.Smarthost = &Smarthost{Addr: "ohne-port"} },
		"cidr":        func(c *Config) { c.AdminAllow = []string{"10.0.0.0/33"} },
		"keine netze": func(c *Config) { c.AdminAllow = nil },
		"acme-name":   func(c *Config) { c.ACME.Names = []string{"bad name"} },
		"modus":       func(c *Config) { c.TLSMode = "auto" },
		"dateien":     func(c *Config) { c.TLSMode = "files"; c.TLSCert, c.TLSKey = "/nicht/da.pem", "/nicht/da.key" },
		"email":       func(c *Config) { c.ACME.Email = "nicht-gültig" },
	}
	for name, fn := range bad {
		c := base()
		fn(c)
		if err := c.validate(); err == nil {
			t.Errorf("%s: ungültige Konfiguration wurde angenommen", name)
		}
	}
	// Speichern und erneutes Laden ergibt denselben Stand; alte Dateien ohne die neuen Felder bleiben gültig.
	c := base()
	c.ACME.INWXUser, c.ACME.INWXPassword = "kunde", "pw"
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	if mode(t, c.file) != 0o600 {
		t.Fatal("Konfiguration nicht 0600")
	}
	back, err := loadConfig(c.file)
	if err != nil || !back.equal(c) {
		t.Fatalf("geladen weicht ab: %v", err)
	}
	old := filepath.Join(dir, "alt.json")
	os.WriteFile(old, []byte(`{"hostname":"mail.example.org","data_dir":"`+filepath.Join(dir, "d2")+`","listen_admin":"127.0.0.1:8443"}`), 0o600)
	oc, err := loadConfig(old)
	if err != nil || oc.validateSettings() != nil || oc.TLSMode != "acme" || len(oc.AdminAllow) != 7 || oc.ListenAdmin != "127.0.0.1:8443" {
		t.Fatalf("alte Konfiguration: %+v %v", oc, err)
	}
}
