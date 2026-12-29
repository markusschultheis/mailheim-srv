// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Smarthost struct {
	Addr     string `json:"addr"` // host:port, Port 465 = implizites TLS, sonst STARTTLS
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// Prüfverfahren, mit denen Let's Encrypt die Namen im Zertifikat prüft.
const (
	challengeALPN = "tls-alpn-01" // eigener kleiner Server auf Port 443, nur während der Prüfung
	challengeDNS  = "dns-01"      // TXT-Eintrag über das Konto beim Registrar INWX
)

// ACMEConfig beschreibt den Bezug eines Zertifikats von Let's Encrypt.
type ACMEConfig struct {
	Challenge      string   `json:"challenge,omitempty"` // tls-alpn-01 | dns-01; leer = dns-01 (Dateien älterer Fassungen)
	Listen         string   `json:"listen,omitempty"`    // Lauschadresse des Prüfservers bei tls-alpn-01; leer = ":443"
	Email          string   `json:"email,omitempty"`
	Staging        bool     `json:"staging,omitempty"` // Testmodus: Zertifikate der Staging-Umgebung, nicht vertrauenswürdig
	Names          []string `json:"names,omitempty"`   // leer = nur der Hostname
	INWXUser       string   `json:"inwx_user,omitempty"`
	INWXPassword   string   `json:"inwx_password,omitempty"`
	INWXTOTPSecret string   `json:"inwx_totp_secret,omitempty"`
}

type Config struct {
	Hostname          string     `json:"hostname"` // FQDN des Servers, z. B. mail.example.org
	DataDir           string     `json:"data_dir"`
	TLSMode           string     `json:"tls_mode"` // files | acme | none
	TLSCert           string     `json:"tls_cert"`
	TLSKey            string     `json:"tls_key"`
	ACME              ACMEConfig `json:"acme"`
	ListenSMTP        string     `json:"listen_smtp"`       // Empfang von anderen Servern (MX)
	ListenSubmission  string     `json:"listen_submission"` // Versand durch Clients, STARTTLS
	ListenSMTPS       string     `json:"listen_smtps"`      // Versand durch Clients, implizites TLS
	ListenIMAP        string     `json:"listen_imap"`       // STARTTLS
	ListenIMAPS       string     `json:"listen_imaps"`      // implizites TLS
	ListenAdmin       string     `json:"listen_admin"`      // Weboberfläche (HTTPS); "off" schaltet sie ab
	AdminAllow        []string   `json:"admin_allow"`       // Netze (CIDR), aus denen die Weboberfläche erreichbar ist
	MaxMessageMB      int        `json:"max_message_mb"`
	Smarthost         *Smarthost `json:"smarthost,omitempty"`
	DKIMSelector      string     `json:"dkim_selector"`
	OutboundTLS       string     `json:"outbound_tls"` // opportunistic | require (Direktversand an fremde MX)
	Spam              SpamConfig `json:"spam"`
	AllowInsecureAuth bool       `json:"allow_insecure_auth,omitempty"` // nur für lokale Tests

	file string // Pfad der Konfigurationsdatei (wird nicht gespeichert)
}

// defaultAdminAllow: nur der Server selbst und private Netze (RFC 1918,
// IPv6 ULA und link-local) erreichen die Weboberfläche.
func defaultAdminAllow() []string {
	return []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}
}

// defaultConfig ist die Grundlage beim Laden: Felder, die in einer bestehenden
// Datei fehlen, behalten die bisherigen Voreinstellungen.
func defaultConfig() *Config {
	return &Config{
		Hostname: "mail.example.org", DataDir: "./data",
		ListenSMTP: ":25", ListenSubmission: ":587", ListenSMTPS: ":465",
		ListenIMAP: ":143", ListenIMAPS: ":993", ListenAdmin: "127.0.0.1:8443",
		MaxMessageMB: 35, DKIMSelector: "mail", OutboundTLS: "opportunistic",
		Spam: defaultSpam(),
	}
}

// newConfig liefert die Voreinstellungen für eine neu angelegte Konfiguration:
// Weboberfläche im lokalen Netz erreichbar (durch admin_allow begrenzt),
// Zertifikat über Let's Encrypt mit Prüfung über Port 443.
func newConfig(file, dataDir string) *Config {
	c := defaultConfig()
	c.ListenAdmin = ":8443"
	c.TLSMode = "acme"
	c.ACME.Challenge = challengeALPN
	c.AdminAllow = defaultAdminAllow()
	c.DataDir = dataDir
	c.file = file
	return c
}

func loadConfig(path string) (*Config, error) {
	cfg := defaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.file = path
	cfg.Hostname = strings.ToLower(strings.TrimSpace(cfg.Hostname))
	if cfg.MaxMessageMB <= 0 {
		cfg.MaxMessageMB = 35
	}
	if cfg.DKIMSelector == "" {
		cfg.DKIMSelector = "mail"
	}
	if cfg.OutboundTLS == "" {
		cfg.OutboundTLS = "opportunistic"
	}
	if cfg.Hostname == "" {
		return nil, fmt.Errorf("%s: hostname fehlt", path)
	}
	if cfg.TLSMode == "" {
		switch {
		case cfg.TLSCert != "":
			cfg.TLSMode = "files"
		case cfg.AllowInsecureAuth:
			cfg.TLSMode = "none"
		default:
			cfg.TLSMode = "acme"
		}
	}
	if len(cfg.AdminAllow) == 0 {
		cfg.AdminAllow = defaultAdminAllow()
	}
	if cfg.Smarthost != nil && cfg.Smarthost.Addr == "" {
		cfg.Smarthost = nil
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) maxBytes() int64         { return int64(c.MaxMessageMB) << 20 }
func (c *Config) path(p ...string) string { return filepath.Join(append([]string{c.DataDir}, p...)...) }
func off(addr string) bool                { return addr == "" || addr == "off" }

func jsonIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }

// acmeNames liefert die Namen, für die das Zertifikat ausgestellt wird.
func (c *Config) acmeNames() []string {
	if len(c.ACME.Names) > 0 {
		return c.ACME.Names
	}
	return []string{c.Hostname}
}

// alpn meldet, ob über Port 443 geprüft wird. Konfigurationen, die das Verfahren
// nicht nennen, stammen aus Fassungen, die nur INWX kannten, und bleiben dabei.
func (a *ACMEConfig) alpn() bool { return a.Challenge == challengeALPN }

// listenAddr liefert die Lauschadresse des Prüfservers.
func (a *ACMEConfig) listenAddr() string { return cmpOr(a.Listen, alpnDefaultListen) }

// clone liefert eine unabhängige Kopie. Die laufende Konfiguration wird nie
// verändert; Änderungen entstehen immer an einer Kopie.
func (c *Config) clone() *Config {
	n := *c
	n.ACME.Names = append([]string(nil), c.ACME.Names...)
	n.AdminAllow = append([]string(nil), c.AdminAllow...)
	n.Spam = c.Spam.clone()
	if c.Smarthost != nil {
		sh := *c.Smarthost
		n.Smarthost = &sh
	}
	return &n
}

func (c *Config) equal(o *Config) bool {
	a, _ := json.Marshal(c)
	b, _ := json.Marshal(o)
	return bytes.Equal(a, b)
}

var (
	labelRx = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	emailRx = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

func validHostname(h string) bool {
	return len(h) <= 253 && (h == "localhost" || domainRx.MatchString(h))
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

// checkListen prüft eine Lauschadresse: "off", ":port" oder "ip:port".
func checkListen(name, addr string) error {
	if off(addr) {
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !validPort(port) {
		return fmt.Errorf("%s: %q ist keine gültige Adresse (erwartet :Port, IP:Port oder off; Port 1–65535)", name, addr)
	}
	if host != "" && host != "localhost" {
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("%s: %q ist keine IP-Adresse", name, host)
		}
	}
	return nil
}

// listenKey zerlegt eine (bereits geprüfte) Lauschadresse in Adresse und Port.
// wild: 2 = alle Adressen (":port", "[::]:port"), 1 = alle IPv4-Adressen ("0.0.0.0:port").
func listenKey(addr string) (ip netip.Addr, port string, wild int, ok bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ip, "", 0, false
	}
	if host == "" {
		return ip, port, 2, true
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if ip, err = netip.ParseAddr(host); err != nil {
		return ip, "", 0, false
	}
	ip = ip.Unmap().WithZone("")
	switch {
	case ip.IsUnspecified() && ip.Is6():
		wild = 2
	case ip.IsUnspecified():
		wild = 1
	}
	return ip, port, wild, true
}

// listenConflict meldet, ob zwei Lauschadressen denselben Port auf derselben
// Adresse belegen würden. ":25" kollidiert mit jeder Adresse auf Port 25,
// "0.0.0.0:25" mit jeder IPv4-Adresse.
func listenConflict(a, b string) bool {
	if off(a) || off(b) {
		return false
	}
	ipA, portA, wildA, okA := listenKey(a)
	ipB, portB, wildB, okB := listenKey(b)
	if !okA || !okB || portA != portB {
		return false
	}
	switch {
	case wildA == 2 || wildB == 2:
		return true
	case wildA == 1:
		return ipB.Is4()
	case wildB == 1:
		return ipA.Is4()
	}
	return ipA == ipB
}

// listenAddrs liefert die Lauschadressen aller Dienste mit ihren Bezeichnungen.
func (c *Config) listenAddrs() [][2]string {
	return [][2]string{{"SMTP (listen_smtp)", c.ListenSMTP}, {"Submission (listen_submission)", c.ListenSubmission},
		{"SMTPS (listen_smtps)", c.ListenSMTPS}, {"IMAP (listen_imap)", c.ListenIMAP}, {"IMAPS (listen_imaps)", c.ListenIMAPS},
		{"Weboberfläche (listen_admin)", c.ListenAdmin}}
}

// privateNets: Netze, aus denen die Weboberfläche ohne ausdrückliche
// Bestätigung erreichbar sein darf (der Server selbst, private Netze nach
// RFC 1918, CGNAT, Link-Local, IPv6 ULA).
var privateNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// publicAllow liefert die Einträge von admin_allow, die nicht vollständig in
// einem privaten Netz liegen – etwa 0.0.0.0/0, ::/0 oder eine öffentliche Adresse.
func publicAllow(list []string) []string {
	nets, err := parseAllow(list)
	if err != nil {
		return nil // meldet die Prüfung der Konfiguration
	}
	var out []string
	for i, p := range nets {
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 { // ::ffff:a.b.c.d/n wie das IPv4-Netz behandeln
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		inside := false
		for _, priv := range privateNets {
			if priv.Bits() <= p.Bits() && priv.Contains(p.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, list[i])
		}
	}
	return out
}

func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// parseAllow wandelt die Liste erlaubter Netze um; einzelne Adressen sind ebenfalls zulässig.
func parseAllow(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("admin_allow: %q ist kein gültiges Netz (z. B. 192.168.1.0/24)", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func allowed(nets []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, p := range nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// validateSettings prüft alle Einstellungen außer den Zertifikatsdateien.
func (c *Config) validateSettings() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !validHostname(c.Hostname) {
		bad("Hostname %q ist kein vollständiger Domänenname (z. B. mail.example.org, Kleinbuchstaben)", c.Hostname)
	}
	if strings.TrimSpace(c.DataDir) == "" {
		bad("data_dir fehlt")
	}
	errs = append(errs, c.Spam.validate()...)
	ls := c.listenAddrs()
	for i, l := range ls {
		if err := checkListen(l[0], l[1]); err != nil {
			errs = append(errs, err)
			continue
		}
		// Zwei Dienste auf derselben Adresse: einer von beiden könnte nach dem Neustart nicht starten.
		for _, o := range ls[:i] {
			if checkListen(o[0], o[1]) == nil && listenConflict(o[1], l[1]) {
				bad("%s und %s würden dieselbe Adresse belegen (%s und %s); jeder Dienst braucht einen eigenen Port", o[0], l[0], o[1], l[1])
			}
		}
	}
	if c.MaxMessageMB < 1 || c.MaxMessageMB > 200 {
		bad("Maximale Nachrichtengröße muss zwischen 1 und 200 MB liegen")
	}
	if c.OutboundTLS != "opportunistic" && c.OutboundTLS != "require" {
		bad("outbound_tls muss opportunistic oder require sein")
	}
	if !labelRx.MatchString(c.DKIMSelector) {
		bad("DKIM-Selektor %q ist kein gültiger DNS-Name (Kleinbuchstaben, Ziffern, Bindestrich; höchstens 63 Zeichen)", c.DKIMSelector)
	}
	if sh := c.Smarthost; sh != nil {
		host, port, err := net.SplitHostPort(sh.Addr)
		_, ipErr := netip.ParseAddr(host)
		if err != nil || !validPort(port) || (!validHostname(host) && ipErr != nil) {
			bad("Smarthost %q: erwartet wird Servername:Port, z. B. smtp.anbieter.example:587", sh.Addr)
		}
		if hasCtl(sh.Username) || hasCtl(sh.Password) || len(sh.Username) > 256 || len(sh.Password) > 256 {
			bad("Smarthost: Nutzername oder Passwort ungültig")
		}
		if sh.Password != "" && sh.Username == "" {
			bad("Smarthost: zum Passwort fehlt der Nutzername")
		}
	}
	if len(c.AdminAllow) == 0 {
		bad("admin_allow: mindestens ein Netz angeben")
	} else if len(c.AdminAllow) > 64 {
		bad("admin_allow: höchstens 64 Netze")
	} else if _, err := parseAllow(c.AdminAllow); err != nil {
		errs = append(errs, err)
	}
	switch c.TLSMode {
	case "files", "acme", "none":
	default:
		bad("tls_mode muss files, acme oder none sein")
	}
	a := c.ACME
	if a.Email != "" && (!emailRx.MatchString(a.Email) || len(a.Email) > 254) {
		bad("Let's Encrypt: %q ist keine gültige E-Mail-Adresse", a.Email)
	}
	if len(a.Names) > 20 {
		bad("Let's Encrypt: höchstens 20 Namen")
	}
	for _, n := range a.Names {
		if base := strings.TrimPrefix(n, "*."); !domainRx.MatchString(base) || len(n) > 253 {
			bad("Let's Encrypt: %q ist kein gültiger DNS-Name", n)
		}
	}
	switch a.Challenge {
	case "", challengeDNS:
	case challengeALPN:
		for _, n := range a.Names {
			if strings.HasPrefix(n, "*.") {
				bad("Let's Encrypt: %q – Namen mit Platzhalter gibt es nur mit der Prüfung über DNS (INWX), nicht über Port 443", n)
			}
		}
	default:
		bad("acme.challenge muss tls-alpn-01 oder dns-01 sein")
	}
	if a.Listen == "off" {
		bad("Let's Encrypt: die Adresse des Prüfservers lässt sich nicht abschalten")
	} else if err := checkListen("Prüfserver für Let's Encrypt", a.Listen); err != nil {
		errs = append(errs, err)
	} else if c.TLSMode == "acme" && a.alpn() {
		// Die Weboberfläche darf auf derselben Adresse liegen, sie beantwortet die Prüfung dann mit.
		for _, l := range ls {
			if checkListen(l[0], l[1]) != nil || !listenConflict(l[1], a.listenAddr()) {
				continue
			}
			if l[1] != c.ListenAdmin {
				bad("%s und der Prüfserver für Let's Encrypt würden dieselbe Adresse belegen (%s und %s)", l[0], l[1], a.listenAddr())
			} else if loopbackAddr(l[1]) && !loopbackAddr(a.listenAddr()) {
				bad("Die Weboberfläche belegt %s, ist dort aber nur von diesem Rechner aus erreichbar; Let's Encrypt kann sie nicht prüfen. Für die Weboberfläche einen anderen Port wählen, z. B. 127.0.0.1:8443", l[1])
			}
		}
	}
	for _, s := range []string{a.INWXUser, a.INWXPassword, a.INWXTOTPSecret} {
		if hasCtl(s) || len(s) > 256 {
			bad("INWX: Zugangsdaten enthalten ungültige Zeichen oder sind zu lang")
			break
		}
	}
	if (a.INWXPassword != "" || a.INWXTOTPSecret != "") && a.INWXUser == "" {
		bad("INWX: zum Passwort fehlt der Nutzername")
	}
	return errors.Join(errs...)
}

// validate prüft die gesamte Konfiguration. Die Weboberfläche speichert nur,
// was diese Prüfung besteht.
func (c *Config) validate() error {
	if err := c.validateSettings(); err != nil {
		return err
	}
	if c.TLSMode == "files" {
		if c.TLSCert == "" || c.TLSKey == "" {
			return errors.New("Zertifikat: für eigene Zertifikatsdateien müssen beide Pfade angegeben sein")
		}
		if hasCtl(c.TLSCert) || hasCtl(c.TLSKey) {
			return errors.New("Zertifikat: Pfad enthält ungültige Zeichen")
		}
		// Nur gewöhnliche Dateien bis 1 MiB werden gelesen (keine Pipes oder Gerätedateien).
		pair, err := loadKeyPair(c.TLSCert, c.TLSKey)
		if err != nil {
			return fmt.Errorf("Zertifikat: die Dateien lassen sich nicht als Zertifikat mit passendem Schlüssel laden (%v)", err)
		}
		// Die Maildienste starten nur mit einem Zertifikat, dem Mailprogramme
		// vertrauen. Ein anderes wird gar nicht erst gespeichert (Ausnahme: Testbetrieb).
		if !c.AllowInsecureAuth {
			if err := verifyMailCert(&pair, c.Hostname, time.Now()); err != nil {
				return fmt.Errorf("Zertifikat: %v. Für die Maildienste sind nur Zertifikate einer anerkannten Zertifizierungsstelle zulässig, die auf %s ausgestellt und gültig sind", err, c.Hostname)
			}
		}
	}
	return nil
}

// save schreibt die Konfiguration atomar mit Rechten 0600.
func (c *Config) save() error {
	if c.file == "" {
		return errors.New("Pfad der Konfigurationsdatei unbekannt")
	}
	b, err := jsonIndent(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(c.file, append(b, '\n'), 0o600)
}

// cfgStore hält die laufende Konfiguration (unveränderlich bis zum Neustart)
// und den zuletzt gespeicherten Stand. Beide Zeiger verweisen auf Werte, die
// nach dem Ablegen nie mehr verändert werden; damit ist der Zugriff aus
// mehreren Goroutinen ohne weitere Sperren sicher.
type cfgStore struct {
	running *Config
	mu      sync.Mutex
	saved   *Config
}

func newCfgStore(cfg *Config) *cfgStore { return &cfgStore{running: cfg, saved: cfg} }

func (s *cfgStore) Running() *Config { return s.running }

func (s *cfgStore) Saved() *Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saved
}

// Pending meldet, ob gespeicherte Änderungen noch auf einen Neustart warten.
func (s *cfgStore) Pending() bool { return !s.Saved().equal(s.running) }

// Update wendet fn auf eine Kopie des gespeicherten Stands an, prüft das
// Ergebnis vollständig und schreibt es erst dann auf die Platte. Die Prüfung
// (sie liest gegebenenfalls Zertifikatsdateien) läuft ohne die Sperre, damit
// eine langsame Datei nie Saved() und damit die ganze Oberfläche aufhält. Hat
// sich der Stand währenddessen geändert, wird auf dem neuen Stand wiederholt;
// fn kann deshalb mehrmals aufgerufen werden.
func (s *cfgStore) Update(fn func(c *Config) error) error {
	for attempt := 0; attempt < 5; attempt++ {
		base := s.Saved()
		n := base.clone()
		if err := fn(n); err != nil {
			return err
		}
		// Die Zertifikatsdateien werden geprüft, wenn sich etwas ändert, wovon ihre
		// Gültigkeit abhängt. Sonst könnte ein inzwischen abgelaufenes Zertifikat
		// jedes Speichern anderer Einstellungen verhindern (den Start ohne
		// vertrauenswürdiges Zertifikat behandelt newCertManager).
		check := n.validate
		if n.TLSMode == base.TLSMode && n.TLSCert == base.TLSCert && n.TLSKey == base.TLSKey &&
			n.Hostname == base.Hostname && n.AllowInsecureAuth == base.AllowInsecureAuth {
			check = n.validateSettings
		}
		if err := check(); err != nil {
			return err
		}
		s.mu.Lock()
		if s.saved != base {
			s.mu.Unlock()
			continue
		}
		if err := n.save(); err != nil {
			s.mu.Unlock()
			return fmt.Errorf("Konfiguration konnte nicht gespeichert werden: %v", err)
		}
		s.saved = n
		s.mu.Unlock()
		return nil
	}
	return errors.New("Konfiguration wurde gleichzeitig von anderer Stelle geändert – bitte erneut speichern")
}
