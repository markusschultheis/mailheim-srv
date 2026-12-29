// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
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
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Zertifikatsverwaltung: wählt das Zertifikat passend zur Betriebsart, erzeugt
// bei Bedarf ein selbstsigniertes (nur für die Weboberfläche) und holt bzw.
// verlängert Zertifikate von Let's Encrypt – mit Prüfung über Port 443 (alpn.go)
// oder über einen DNS-Eintrag bei INWX.

const (
	renewBefore   = 30 * 24 * time.Hour // verlängern, sobald weniger als 30 Tage bleiben
	renewInterval = 12 * time.Hour      // zweimal täglich nachsehen
	obtainTimeout = 30 * time.Minute
	certLogLines  = 50
	maxCertFile   = 1 << 20 // Zertifikats- und Schlüsseldateien werden höchstens bis 1 MiB gelesen
)

// certRoots liefert die Vertrauensanker, gegen die Zertifikate für die
// Maildienste geprüft werden: die des Betriebssystems. Variable, damit Tests
// eine eigene Zertifizierungsstelle einsetzen können.
var certRoots = x509.SystemCertPool

// propagationExtraWait: so lange wird noch gewartet, wenn sich die
// DNS-Verteilung von hier aus nicht bestätigen ließ (Variable für Tests).
var propagationExtraWait = 30 * time.Second

// readSmallFile liest eine Datei nur, wenn sie eine gewöhnliche Datei von
// höchstens 1 MiB ist. Pipes, Gerätedateien und Verzeichnisse werden gar nicht
// erst zum Lesen geöffnet (O_NONBLOCK: auch das Öffnen einer Pipe hängt nicht).
func readSmallFile(path string) ([]byte, error) {
	check := func(st os.FileInfo) error {
		switch {
		case !st.Mode().IsRegular():
			return fmt.Errorf("%s ist keine gewöhnliche Datei", path)
		case st.Size() > maxCertFile:
			return fmt.Errorf("%s ist größer als 1 MiB", path)
		}
		return nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if err := check(st); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err = f.Stat(); err != nil { // dieselbe Prüfung an der geöffneten Datei: kein Austausch dazwischen
		return nil, err
	}
	if err := check(st); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCertFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxCertFile {
		return nil, fmt.Errorf("%s ist größer als 1 MiB", path)
	}
	return b, nil
}

// loadKeyPair lädt Zertifikat und Schlüssel aus zwei PEM-Dateien.
func loadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := readSmallFile(certFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := readSmallFile(keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// verifyMailCert prüft, ob Mailprogramme dem Zertifikat vertrauen würden: Kette
// bis zu einem Vertrauensanker des Systems (die weiteren Zertifikate der Datei
// dienen als Zwischenzertifikate), gültig für hostname und zum Zeitpunkt now.
// Der Fehler nennt den Grund auf Deutsch.
func verifyMailCert(pair *tls.Certificate, hostname string, now time.Time) error {
	leaf := leafOf(pair)
	if leaf == nil {
		return errors.New("das Zertifikat ist nicht lesbar")
	}
	roots, err := certRoots()
	if err != nil || roots == nil {
		return fmt.Errorf("die Vertrauensanker des Systems lassen sich nicht laden (%v)", err)
	}
	inter := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: hostname, CurrentTime: now})
	if err == nil {
		return nil
	}
	const day = "02.01.2006"
	var inv x509.CertificateInvalidError
	var host x509.HostnameError
	var unk x509.UnknownAuthorityError
	switch {
	case errors.As(err, &inv) && inv.Reason == x509.Expired && inv.Cert != nil && now.Before(inv.Cert.NotBefore):
		return fmt.Errorf("das Zertifikat ist noch nicht gültig (erst ab %s)", inv.Cert.NotBefore.UTC().Format(day))
	case errors.As(err, &inv) && inv.Reason == x509.Expired && inv.Cert != nil:
		return fmt.Errorf("das Zertifikat ist abgelaufen (gültig bis %s)", inv.Cert.NotAfter.UTC().Format(day))
	case errors.As(err, &host):
		return fmt.Errorf("das Zertifikat gilt nicht für den Hostnamen %s (Namen im Zertifikat: %s)", hostname, strings.Join(certNames(leaf), ", "))
	case errors.As(err, &unk):
		return errors.New("das Zertifikat ist nicht vertrauenswürdig: es stammt nicht von einer Zertifizierungsstelle, der dieses System vertraut (selbstsigniert, Testzertifikat oder unvollständige Kette)")
	}
	return fmt.Errorf("das Zertifikat besteht die Prüfung nicht (%v)", err)
}

// obtainCert und inwxCheck sind Variablen, damit Tests sie ersetzen können.
var (
	obtainCert = ObtainCertificate
	inwxCheck  = func(ctx context.Context, p *INWXProvider) ([]string, error) { return p.Check(ctx) }
)

type certStatus struct {
	Running       bool
	Started       time.Time
	LastOK        time.Time // Zeitpunkt der letzten erfolgreichen Ausstellung in diesem Lauf des Servers
	LastNames     []string
	LastExpiry    time.Time
	LastStaging   bool
	LastErr       string
	LastErrAt     time.Time
	Log           []string
	RestartNeeded bool // ein vertrauenswürdiges Zertifikat liegt vor, die Maildienste laufen aber noch nicht
}

// certInfo beschreibt das Zertifikat, das die Weboberfläche gerade ausliefert.
type certInfo struct {
	Kind     string // files | acme | staging | selfsigned
	Names    []string
	NotAfter time.Time
	Days     int
}

type certManager struct {
	store   *cfgStore
	dir     string
	primary *certLoader // Zertifikat der laufenden Betriebsart; nil bei "none"
	staging *certLoader // Testzertifikat von Let's Encrypt (nur Weboberfläche)
	self    *tls.Certificate
	mailTLS bool     // beim Start lag ein vertrauenswürdiges Zertifikat vor
	mailWhy string   // Grund, warum ein vorhandenes Zertifikat nicht für die Maildienste taugt (leer = keiner)
	alpn    alpnHook // beantwortet Prüfungen über eigene TLS-Dienste auf Port 443
	mu      sync.Mutex
	st      certStatus
}

func acmeFiles(cfg *Config, staging bool) (cert, key string) {
	if staging {
		return cfg.path("tls", "acme-staging-cert.pem"), cfg.path("tls", "acme-staging-key.pem")
	}
	return cfg.path("tls", "acme-cert.pem"), cfg.path("tls", "acme-key.pem")
}

func newCertManager(store *cfgStore) (*certManager, error) {
	cfg := store.Running()
	m := &certManager{store: store, dir: cfg.path("tls")}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return nil, err
	}
	// Die Maildienste erhalten nur ein Zertifikat, dem Mailprogramme vertrauen
	// (siehe verifyMailCert). Allein im Testbetrieb (allow_insecure_auth) entfällt
	// die Prüfung.
	verify := func(c *tls.Certificate) error { return verifyMailCert(c, cfg.Hostname, time.Now()) }
	if cfg.AllowInsecureAuth {
		verify = nil
	}
	switch cfg.TLSMode {
	case "files":
		m.primary = &certLoader{certFile: cfg.TLSCert, keyFile: cfg.TLSKey, verify: verify}
	case "acme":
		c, k := acmeFiles(cfg, false)
		m.primary = &certLoader{certFile: c, keyFile: k, verify: verify}
	}
	sc, sk := acmeFiles(cfg, true)
	m.staging = &certLoader{certFile: sc, keyFile: sk}
	if m.primary != nil {
		_, err := m.primary.get(nil)
		_, statErr := os.Stat(m.primary.certFile)
		switch {
		case err == nil:
			m.mailTLS = true
		case cfg.TLSMode == "files":
			m.mailWhy = "Die eigenen Zertifikatsdateien werden nicht verwendet: " + sanitizeLog(err.Error())
		case statErr == nil: // Let's Encrypt: Zertifikat vorhanden, aber unbrauchbar (abgelaufen, Schlüssel passt nicht …)
			m.mailWhy = "Das vorhandene Zertifikat von Let's Encrypt wird nicht verwendet: " + sanitizeLog(err.Error())
		}
		if m.mailWhy != "" {
			log.Printf("tls: kein vertrauenswürdiges Zertifikat. %s", m.mailWhy)
		}
	}
	if !m.mailTLS {
		var err error
		if m.self, err = ensureSelfSigned(m.dir, cfg.Hostname); err != nil {
			return nil, fmt.Errorf("selbstsigniertes Zertifikat: %w", err)
		}
	}
	return m, nil
}

// mailCert liefert das Zertifikat für die Maildienste: ausschließlich das der
// laufenden Betriebsart, nie ein selbstsigniertes oder ein Testzertifikat.
func (m *certManager) mailCert(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m.primary == nil {
		return nil, errors.New("kein Zertifikat vorhanden")
	}
	c, err := m.primary.get(h)
	if err != nil {
		return nil, err
	}
	// Läuft das Zertifikat im Betrieb ab, wird es nicht stillschweigend weiter ausgeliefert.
	if leaf := leafOf(c); leaf != nil && time.Now().After(leaf.NotAfter) && !m.store.Running().AllowInsecureAuth {
		return nil, errors.New("das Zertifikat ist abgelaufen")
	}
	return c, nil
}

func (m *certManager) pick() (*tls.Certificate, string) {
	if m.primary != nil {
		if c, err := m.primary.get(nil); err == nil {
			if m.store.Running().TLSMode == "files" {
				return c, "files"
			}
			return c, "acme"
		}
	}
	if c, err := m.staging.get(nil); err == nil && m.store.Running().TLSMode == "acme" {
		return c, "staging"
	}
	return m.self, "selfsigned"
}

// webCert liefert das Zertifikat für die Weboberfläche.
func (m *certManager) webCert(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c, _ := m.pick()
	if c == nil {
		return nil, errors.New("kein Zertifikat vorhanden")
	}
	return c, nil
}

func leafOf(c *tls.Certificate) *x509.Certificate {
	if c == nil || len(c.Certificate) == 0 {
		return nil
	}
	if c.Leaf != nil {
		return c.Leaf
	}
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	return leaf
}

func certNames(leaf *x509.Certificate) []string {
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

func (m *certManager) active() certInfo {
	c, kind := m.pick()
	ci := certInfo{Kind: kind}
	if leaf := leafOf(c); leaf != nil {
		ci.Names, ci.NotAfter = certNames(leaf), leaf.NotAfter
		ci.Days = int(time.Until(leaf.NotAfter).Hours() / 24)
	}
	return ci
}

func (m *certManager) status() certStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.st
	st.Log = slices.Clone(m.st.Log)
	st.LastNames = slices.Clone(m.st.LastNames)
	return st
}

// scrub entfernt Zugangsdaten aus Texten, die angezeigt oder protokolliert werden.
func scrub(s string, cfg *Config) string {
	for _, secret := range []string{cfg.ACME.INWXPassword, cfg.ACME.INWXTOTPSecret} {
		if len(secret) >= 4 {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	return s
}

func (m *certManager) logf(cfg *Config, format string, a ...any) {
	line := scrub(strings.TrimSpace(sanitizeLog(fmt.Sprintf(format, a...))), cfg)
	log.Printf("acme: %s", line)
	m.mu.Lock()
	m.st.Log = append(m.st.Log, time.Now().UTC().Format("15:04:05")+" "+line)
	if n := len(m.st.Log) - certLogLines; n > 0 {
		m.st.Log = slices.Clone(m.st.Log[n:])
	}
	m.mu.Unlock()
}

// sanitizeLog hält Protokollzeilen einzeilig und begrenzt ihre Länge.
func sanitizeLog(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 1000 {
		s = s[:1000] + "…"
	}
	return s
}

func provider(cfg *Config) *INWXProvider {
	// sh wird sofort angelegt: so gilt closeProvider auch für Kopien des Providers.
	return &INWXProvider{User: cfg.ACME.INWXUser, Password: cfg.ACME.INWXPassword,
		TOTPSecret: cfg.ACME.INWXTOTPSecret, Endpoint: inwxProduction, sh: &inwxShared{}}
}

// acmeCreds prüft, ob die Zugangsdaten für eine Ausstellung vorliegen.
func acmeCreds(cfg *Config) error {
	switch {
	case cfg.ACME.Email == "":
		return errors.New("die E-Mail-Adresse für Let's Encrypt fehlt")
	case cfg.ACME.alpn():
		return nil // braucht keine Zugangsdaten
	case cfg.ACME.INWXUser == "" || cfg.ACME.INWXPassword == "":
		return errors.New("die INWX-Zugangsdaten fehlen")
	}
	return nil
}

// acmeReady prüft, ob alle Angaben für eine Ausstellung vorliegen.
func acmeReady(cfg *Config) error {
	if cfg.TLSMode != "acme" {
		return errors.New("als Betriebsart ist nicht Let's Encrypt gewählt")
	}
	return acmeCreds(cfg)
}

// Start stößt eine Ausstellung im Hintergrund an (Knopf in der Oberfläche):
// Testmodus oder Produktiv, wie gespeichert. Es läuft immer nur eine.
func (m *certManager) Start() error {
	cfg := m.store.Saved()
	if err := acmeReady(cfg); err != nil {
		return err
	}
	return m.begin(cfg, cfg.ACME.Staging)
}

func (m *certManager) begin(cfg *Config, staging bool) error {
	m.mu.Lock()
	if m.st.Running {
		m.mu.Unlock()
		return errors.New("es läuft bereits eine Anforderung")
	}
	m.st.Running, m.st.Started, m.st.Log = true, time.Now(), nil
	m.mu.Unlock()
	go m.run(cfg, staging)
	return nil
}

func (m *certManager) run(cfg *Config, staging bool) {
	ctx, cancel := context.WithTimeout(context.Background(), obtainTimeout)
	defer cancel()
	leaf, err := m.obtain(ctx, cfg, staging)
	if err != nil {
		m.logf(cfg, "fehlgeschlagen: %v", err)
	}
	m.mu.Lock()
	m.st.Running = false
	if err != nil {
		m.st.LastErr, m.st.LastErrAt = scrub(sanitizeLog(err.Error()), cfg), time.Now()
	} else {
		m.st.LastErr, m.st.LastErrAt = "", time.Time{}
		m.st.LastOK, m.st.LastNames, m.st.LastExpiry, m.st.LastStaging = time.Now(), certNames(leaf), leaf.NotAfter, staging
		if !staging && !m.mailTLS {
			m.st.RestartNeeded = true
		}
	}
	m.mu.Unlock()
}

// closeProvider meldet die INWX-Sitzung eines Laufs ab – mit eigener, kurzer
// Frist, damit das auch nach abgelaufenem oder abgebrochenem ctx geschieht.
func closeProvider(p *INWXProvider) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = p.Close(ctx)
}

// propagation wartet nach dem Setzen eines TXT-Eintrags, bis er im DNS sichtbar ist.
func (m *certManager) propagation(cfg *Config) func(ctx context.Context, fqdn, value string) error {
	// Lässt sich die Verteilung im DNS von hier aus nicht bestätigen (Nameserver
	// nicht erreichbar, DNS im lokalen Netz umgeleitet), scheitert der Lauf nicht
	// daran: die Zertifizierungsstelle prüft selbst und entscheidet.
	unconfirmed := false
	return func(ctx context.Context, fqdn, value string) error {
		if unconfirmed {
			return ctx.Err() // schon gewartet; alle Einträge wurden vor dem ersten Warten gesetzt
		}
		err := waitForTXT(ctx, fqdn, value)
		if err == nil || ctx.Err() != nil {
			return err
		}
		unconfirmed = true
		m.logf(cfg, "WARNUNG: DNS-Verteilung konnte nicht bestätigt werden (%v) – fahre fort, die Zertifizierungsstelle prüft selbst; warte zuvor noch %s",
			err, propagationExtraWait)
		return acmeSleep(ctx, propagationExtraWait)
	}
}

func (m *certManager) obtain(ctx context.Context, cfg *Config, staging bool) (*x509.Certificate, error) {
	env, dir := "prod", leProduction
	if staging {
		env, dir = "staging", leStaging
	}
	names := cfg.acmeNames()
	m.logf(cfg, "fordere Zertifikat an für %s (%s)", strings.Join(names, ", "), env)
	logf := func(format string, a ...any) { m.logf(cfg, format, a...) }
	o := ACMEOptions{
		DirectoryURL:   dir,
		Email:          cfg.ACME.Email,
		Domains:        names,
		AccountKeyPath: cfg.path("tls", "acme-account-"+env+".pem"),
		Logf:           logf,
	}
	if cfg.ACME.alpn() {
		o.TLSALPN = newALPNServer(cfg.ACME.listenAddr(), &m.alpn, logf)
		defer o.TLSALPN.Close()
	} else {
		p := provider(cfg)
		defer closeProvider(p) // eine Anmeldung bei INWX für den ganzen Lauf; hier endet sie auf jedem Weg
		o.DNS, o.Propagation = p, m.propagation(cfg)
	}
	certPEM, keyPEM, err := obtainCert(ctx, o)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("erhaltenes Zertifikat passt nicht zum Schlüssel: %v", err)
	}
	leaf := leafOf(&pair)
	if leaf == nil || time.Now().After(leaf.NotAfter) {
		return nil, errors.New("erhaltenes Zertifikat ist nicht gültig")
	}
	certFile, keyFile := acmeFiles(cfg, staging)
	// Erst der Schlüssel, dann das Zertifikat: der Lader reagiert auf die Zertifikatsdatei.
	// Endet der Prozess zwischen beiden Schritten, passen die Dateien nicht zusammen;
	// ein solches Paar wird nie ausgeliefert und gilt als "Verlängerung fällig" (renewTarget).
	if err := writeFileAtomic(keyFile, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certFile, certPEM, 0o600); err != nil {
		return nil, err
	}
	if m.primary != nil {
		m.primary.invalidate()
	}
	m.staging.invalidate()
	m.logf(cfg, "Zertifikat gespeichert, gültig bis %s", leaf.NotAfter.UTC().Format("02.01.2006"))
	return leaf, nil
}

// needsRenewal entscheidet, ob ein Zertifikat mit diesem Ablaufdatum zu verlängern ist.
func needsRenewal(notAfter, now time.Time) bool { return now.After(notAfter.Add(-renewBefore)) }

// pairDue beurteilt ein Zertifikat von Let's Encrypt auf der Platte:
// exists = es gibt eines (oder Reste davon), due = es muss neu ausgestellt werden.
// Ein Paar, das sich nicht laden lässt oder dessen Schlüssel nicht passt (Abbruch
// zwischen dem Schreiben von Schlüssel und Zertifikat), gilt als fällig.
func pairDue(certFile, keyFile string, now time.Time) (exists, due bool) {
	_, errC := os.Stat(certFile)
	_, errK := os.Stat(keyFile)
	if errC != nil && errK != nil {
		return false, false
	}
	pair, err := loadKeyPair(certFile, keyFile)
	if err != nil {
		return true, true
	}
	leaf := leafOf(&pair)
	return true, leaf == nil || needsRenewal(leaf.NotAfter, now)
}

// renewTarget entscheidet, ob automatisch verlängert wird, und in welcher
// Umgebung. Maßgeblich ist das Zertifikat, das tatsächlich in Gebrauch ist: gibt
// es ein Produktivzertifikat, zählt allein dieses – auch wenn in den
// Einstellungen der Testmodus angekreuzt ist oder eine andere Betriebsart
// gespeichert, aber noch nicht neu gestartet wurde. Nur ohne Produktivzertifikat
// und mit gespeichertem Testmodus wird das Testzertifikat verlängert.
func (m *certManager) renewTarget(now time.Time) (due, staging bool) {
	cfg := m.store.Saved()
	if acmeCreds(cfg) != nil {
		return false, false
	}
	inUse := m.store.Running().TLSMode == "acme"
	if !inUse && cfg.TLSMode != "acme" {
		return false, false
	}
	c, k := acmeFiles(cfg, false)
	if exists, due := pairDue(c, k, now); exists {
		return due, false
	}
	if cfg.TLSMode != "acme" || !cfg.ACME.Staging {
		return false, false // die erste Ausstellung stößt der Verwalter selbst an
	}
	c, k = acmeFiles(cfg, true)
	_, due = pairDue(c, k, now)
	return due, true
}

// renewDue meldet, ob ein Zertifikat vorliegt, das verlängert werden muss.
func (m *certManager) renewDue(now time.Time) bool {
	due, _ := m.renewTarget(now)
	return due
}

// renew stößt die fällige Verlängerung an (mit den gespeicherten Zugangsdaten).
func (m *certManager) renew(now time.Time) (started bool, err error) {
	due, staging := m.renewTarget(now)
	if !due {
		return false, nil
	}
	return true, m.begin(m.store.Saved(), staging)
}

// renewLoop sieht zweimal täglich nach, ob das Zertifikat verlängert werden muss.
func (m *certManager) renewLoop(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if started, err := m.renew(time.Now()); err != nil {
			log.Printf("acme: Verlängerung nicht gestartet: %v", err)
		} else if started {
			log.Print("acme: Zertifikat läuft in weniger als 30 Tagen ab oder ist unbrauchbar, fordere ein neues an")
		}
		t.Reset(renewInterval)
	}
}

// testINWX meldet sich mit den gespeicherten Zugangsdaten bei INWX an und liefert die Zonen des Kontos.
func (m *certManager) testINWX(ctx context.Context) ([]string, error) {
	cfg := m.store.Saved()
	if cfg.ACME.INWXUser == "" || cfg.ACME.INWXPassword == "" {
		return nil, errors.New("die INWX-Zugangsdaten fehlen (erst speichern, dann testen)")
	}
	p := provider(cfg)
	defer closeProvider(p)
	zones, err := inwxCheck(ctx, p)
	if err != nil {
		return nil, errors.New(scrub(sanitizeLog(err.Error()), cfg))
	}
	return zones, nil
}

// ensureSelfSigned lädt das selbstsignierte Zertifikat oder erzeugt ein neues
// (ECDSA P-384), wenn es fehlt, abläuft oder nicht zum Hostnamen passt.
func ensureSelfSigned(dir, hostname string) (*tls.Certificate, error) {
	certFile, keyFile := dir+"/selfsigned-cert.pem", dir+"/selfsigned-key.pem"
	if pair, err := loadKeyPair(certFile, keyFile); err == nil {
		if leaf := leafOf(&pair); leaf != nil && time.Until(leaf.NotAfter) > 24*time.Hour && slices.Contains(leaf.DNSNames, hostname) {
			return &pair, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname, Organization: []string{"mailheim (selbstsigniert)"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{hostname},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if hostname != "localhost" {
		tpl.DNSNames = append(tpl.DNSNames, "localhost")
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && len(tpl.IPAddresses) < 20 {
				tpl.IPAddresses = append(tpl.IPAddresses, n.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyFile, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(certFile, certPEM, 0o600); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	log.Printf("tls: selbstsigniertes Zertifikat für %s erzeugt (nur für die Weboberfläche)", hostname)
	return &pair, nil
}
