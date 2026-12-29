// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Seiten der Weboberfläche für Betrieb und Einstellungen: Übersicht,
// Zertifikat, Versand, Server, Protokoll, Neustart und Ersteinrichtung.

// --- Übersicht ---

type listenerState struct {
	Name, Addr, State string
	Up                bool
}

type todoItem struct{ Text, Link, LinkText string }

type certView struct {
	certInfo
	Label   string
	Trusted bool
	Problem string // warum ein vorhandenes Zertifikat nicht für die Maildienste verwendet wird
}

type overviewData struct {
	Hostname  string
	Started   time.Time
	Listeners []listenerState
	Cert      certView
	Queue     int
	Domains   int
	Users     int
	Aliases   int
	Todo      []todoItem
	Locked    []lockInfo
}

func (ws *webServer) certView() certView {
	ci := ws.cm.active()
	v := certView{certInfo: ci}
	if !ws.cm.mailTLS {
		v.Problem = ws.cm.mailWhy
	}
	switch ci.Kind {
	case "files":
		v.Label, v.Trusted = "eigene Zertifikatsdateien", true
	case "acme":
		v.Label, v.Trusted = "Let's Encrypt", true
	case "staging":
		v.Label = "Let's Encrypt, Testmodus (nicht vertrauenswürdig)"
	default:
		v.Label = "selbstsigniert (nur für diese Weboberfläche)"
	}
	return v
}

func (ws *webServer) overview(c *webCtx) {
	if !c.me.Admin {
		http.Redirect(c.w, c.r, userURL(c.me.Address), http.StatusSeeOther)
		return
	}
	saved := ws.store.Saved()
	d := overviewData{Hostname: saved.Hostname, Started: ws.started, Listeners: ws.listeners,
		Cert: ws.certView(), Queue: ws.queue.Len(), Locked: ws.lim.locked()}
	var noDKIM []string
	ws.acc.View(func(a *accountsData) {
		d.Domains, d.Users, d.Aliases = len(a.Domains), len(a.Users), len(a.Aliases)
		for _, dom := range a.Domains {
			if _, err := os.Stat(dkimKeyPath(saved, dom)); err != nil {
				noDKIM = append(noDKIM, dom)
			}
		}
	})
	todo := func(text, link, linkText string) { d.Todo = append(d.Todo, todoItem{text, link, linkText}) }
	if ws.store.Pending() || ws.cm.status().RestartNeeded {
		todo("Gespeicherte Änderungen werden erst nach einem Neustart wirksam.", "/restart", "Neustart")
	}
	if saved.Hostname == "mail.example.org" {
		todo("Der Hostname ist noch die Voreinstellung mail.example.org.", "/server", "Server")
	}
	switch {
	case !d.Cert.Trusted && ws.cfg.AllowInsecureAuth:
		todo("Kein vertrauenswürdiges Zertifikat: die Maildienste laufen im Testbetrieb ohne TLS.", "/tls", "Zertifikat")
	case d.Cert.Problem != "":
		todo(d.Cert.Problem+". Die Maildienste (SMTP, IMAP) bleiben aus, bis ein vertrauenswürdiges Zertifikat vorliegt; diese Oberfläche nutzt solange ein anderes.", "/tls", "Zertifikat")
	case d.Cert.Kind == "staging":
		todo("Es liegt nur ein Testzertifikat von Let's Encrypt vor. Mailprogramme vertrauen ihm nicht, deshalb bleiben die Maildienste (SMTP, IMAP) aus. Testmodus abschalten und das Zertifikat erneut anfordern.", "/tls", "Zertifikat")
	case !d.Cert.Trusted:
		todo("Es gibt noch kein vertrauenswürdiges Zertifikat. Die Maildienste (SMTP, IMAP) bleiben aus, bis eines eingerichtet ist; diese Oberfläche nutzt solange ein selbstsigniertes.", "/tls", "Zertifikat")
	case d.Cert.Days < 15:
		todo(fmt.Sprintf("Das Zertifikat läuft in %d Tagen ab.", d.Cert.Days), "/tls", "Zertifikat")
	}
	for _, l := range d.Listeners {
		if strings.HasPrefix(l.State, "Fehler") {
			todo("Der Dienst "+l.Name+" konnte nicht starten ("+l.State+").", "/server", "Server")
		}
	}
	if d.Domains == 0 {
		todo("Es ist noch keine Maildomäne angelegt.", "/domains", "Domänen")
	} else if d.Users == 0 {
		todo("Es ist noch kein Nutzer angelegt.", "/users", "Nutzer")
	}
	if len(noDKIM) > 0 {
		todo("Kein DKIM-Schlüssel für: "+strings.Join(noDKIM, ", ")+". Ohne DKIM landen ausgehende Mails eher im Spam.", "/domains", "Domänen")
	}
	if saved.Smarthost == nil {
		todo("Kein Smarthost eingetragen: Mails gehen direkt an die Zielserver. Von Privatanschlüssen ist das meist gesperrt oder wird abgelehnt.", "/outbound", "Versand")
	}
	if ws.cfg.AllowInsecureAuth {
		todo("allow_insecure_auth ist aktiv: Passwörter können unverschlüsselt übertragen werden. Nur für lokale Tests; in mailheim.json entfernen.", "", "")
	}
	c.page("overview", "overview", "Übersicht", d)
}

// --- Zertifikat ---

type tlsData struct {
	Mode       string
	Email      string
	Names      string
	Staging    bool
	ALPN       bool   // Prüfung über Port 443, sonst DNS über INWX
	Listen     string // eingetragene Adresse des Prüfservers (leer = Voreinstellung)
	ListenAddr string // wirksame Adresse des Prüfservers
	AdminOn443 bool   // die Weboberfläche liegt auf der Adresse des Prüfservers
	INWXUser   string
	HasINWXPw  bool
	HasTOTP    bool
	CertFile   string
	KeyFile    string
	Cert       certView
	MailTLS    bool
	St         certStatus
	Log        string
	RunningFor string
}

func (ws *webServer) tlsPage(c *webCtx) {
	cfg := ws.store.Saved()
	st := ws.cm.status()
	d := tlsData{Mode: cfg.TLSMode, Email: cfg.ACME.Email, Names: strings.Join(cfg.acmeNames(), "\n"),
		Staging: cfg.ACME.Staging, ALPN: cfg.ACME.alpn(), Listen: cfg.ACME.Listen, ListenAddr: cfg.ACME.listenAddr(),
		AdminOn443: cfg.ACME.alpn() && listenConflict(cfg.ListenAdmin, cfg.ACME.listenAddr()), INWXUser: cfg.ACME.INWXUser,
		HasINWXPw: cfg.ACME.INWXPassword != "", HasTOTP: cfg.ACME.INWXTOTPSecret != "", // nur ob, nie was
		CertFile: cfg.TLSCert, KeyFile: cfg.TLSKey, Cert: ws.certView(), MailTLS: ws.cm.mailTLS,
		St: st, Log: strings.Join(st.Log, "\n")}
	if st.Running {
		d.RunningFor = time.Since(st.Started).Round(time.Second).String()
	}
	c.pageRefresh("tls", "tls", "Zertifikat", d, st.Running)
}

// lines zerlegt ein mehrzeiliges Eingabefeld in einzelne Werte.
func lines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t' })
}

// secretField setzt ein nur schreibbares Feld: leer heißt behalten, der Haken löscht.
func (c *webCtx) secretField(dst *string, field, clear string) {
	if v := c.r.PostFormValue(field); v != "" {
		*dst = v
	} else if c.r.PostFormValue(clear) == "1" {
		*dst = ""
	}
}

func (ws *webServer) tlsSave(c *webCtx) {
	err := c.reauth()
	if err == nil {
		err = ws.store.Update(func(n *Config) error {
			mode := c.form("tls_mode")
			if mode != "acme" && mode != "files" && !(mode == "none" && n.TLSMode == "none") {
				return errors.New("unbekannte Betriebsart")
			}
			n.TLSMode = mode
			n.ACME.Email = c.form("acme_email")
			n.ACME.Staging = c.form("acme_staging") == "1"
			names := lines(strings.ToLower(c.form("acme_names")))
			if len(names) == 1 && names[0] == n.Hostname {
				names = nil // Voreinstellung: folgt dem Hostnamen
			}
			n.ACME.Names = names
			// Fehlen die Felder in der Anfrage, bleibt der gespeicherte Stand.
			if v := c.form("acme_challenge"); v != "" && (v != challengeDNS || n.ACME.alpn()) {
				n.ACME.Challenge = v // "dns-01" ohne vorherigen Wechsel: Dateien älterer Fassungen unverändert lassen
			}
			if _, ok := c.r.PostForm["acme_listen"]; ok {
				n.ACME.Listen = c.form("acme_listen")
			}
			n.ACME.INWXUser = c.form("inwx_user")
			c.secretField(&n.ACME.INWXPassword, "inwx_password", "inwx_password_clear")
			totp := strings.ReplaceAll(c.form("inwx_totp"), " ", "")
			if totp != "" {
				n.ACME.INWXTOTPSecret = totp
			} else if c.form("inwx_totp_clear") == "1" {
				n.ACME.INWXTOTPSecret = ""
			}
			n.TLSCert, n.TLSKey = c.form("tls_cert"), c.form("tls_key")
			return nil
		})
	}
	c.done("/tls", "Zertifikatseinstellungen gespeichert", err)
}

func (ws *webServer) tlsINWXTest(c *webCtx) {
	// 45 s: mit Zwei-Faktor-Konto muss die Anmeldung unter Umständen auf das
	// nächste 30-Sekunden-Fenster warten (jede TAN gilt nur einmal).
	ctx, cancel := context.WithTimeout(c.r.Context(), 45*time.Second)
	defer cancel()
	zones, err := ws.cm.testINWX(ctx)
	if err != nil {
		err = fmt.Errorf("INWX-Test: %v", err)
	}
	msg := "INWX-Anmeldung erfolgreich, keine Zonen im Konto gefunden"
	if len(zones) > 0 {
		if len(zones) > 30 {
			zones = append(zones[:30:30], "…")
		}
		msg = "INWX-Anmeldung erfolgreich, Zonen: " + sanitizeLog(strings.Join(zones, ", "))
	}
	c.done("/tls", msg, err)
}

func (ws *webServer) tlsObtain(c *webCtx) {
	c.done("/tls", "Zertifikat wird angefordert", ws.cm.Start())
}

// --- Versand und Warteschlange ---

type outboundData struct {
	Addr, User   string
	HasPassword  bool
	OutboundTLS  string
	DKIMSelector string
	Queue        []QueueEntry
}

func (ws *webServer) outboundPage(c *webCtx) {
	cfg := ws.store.Saved()
	d := outboundData{OutboundTLS: cfg.OutboundTLS, DKIMSelector: cfg.DKIMSelector, Queue: ws.queue.List()}
	if sh := cfg.Smarthost; sh != nil {
		d.Addr, d.User, d.HasPassword = sh.Addr, sh.Username, sh.Password != ""
	}
	c.page("outbound", "outbound", "Versand", d)
}

func (ws *webServer) outboundSave(c *webCtx) {
	err := c.reauth()
	if err == nil {
		err = ws.store.Update(func(n *Config) error {
			n.OutboundTLS = c.form("outbound_tls")
			n.DKIMSelector = strings.ToLower(c.form("dkim_selector"))
			addr := c.form("smarthost_addr")
			if addr == "" {
				n.Smarthost = nil // ohne Smarthost werden auch dessen Zugangsdaten entfernt
				return nil
			}
			if n.Smarthost == nil {
				n.Smarthost = &Smarthost{}
			}
			n.Smarthost.Addr = strings.ToLower(addr)
			n.Smarthost.Username = c.form("smarthost_user")
			c.secretField(&n.Smarthost.Password, "smarthost_password", "smarthost_password_clear")
			return nil
		})
	}
	c.done("/outbound", "Versandeinstellungen gespeichert", err)
}

// unlockIP hebt die Anmeldesperre einer Adresse auf.
func (ws *webServer) unlockIP(c *webCtx) {
	key := c.form("key")
	var err error
	if !ws.lim.unlock(key) {
		err = errString("diese Adresse ist nicht (mehr) gesperrt")
	} else {
		log.Printf("web: Anmeldesperre aufgehoben für %s durch %s", sanitizeLog(key), c.me.Address)
	}
	c.done("/", "Sperre für "+key+" aufgehoben", err)
}

func (ws *webServer) queueRetry(c *webCtx) {
	id := c.form("id")
	c.done("/outbound", "Warteschlange: neuer Zustellversuch für "+id, ws.queue.Retry(id))
}

func (ws *webServer) queueDel(c *webCtx) {
	id := c.form("id")
	c.done("/outbound", "Warteschlange: Nachricht "+id+" gelöscht", ws.queue.Delete(id))
}

// --- Spam ---

type spamPageData struct {
	S                   SpamConfig
	DNSBL, Allow, Block string
	DomainBL            string
	Relays              string
	Recent              []spamDecision
	Stats               spamStats
	Warnings            []string
	BayesSpam, BayesHam int
	BayesTokens         int
	BayesReady          bool
	BayesLast           time.Time
}

func (ws *webServer) spamPage(c *webCtx) {
	s := ws.store.Saved().Spam
	d := spamPageData{S: s, DNSBL: strings.Join(s.DNSBL, "\n"), DomainBL: strings.Join(s.DomainBL, "\n"), Allow: strings.Join(s.Allow, "\n"),
		Block: strings.Join(s.Block, "\n"), Relays: strings.Join(s.TrustedRelays, "\n")}
	if ws.spam != nil {
		d.Recent, d.Stats, d.Warnings = ws.spam.recent()
		if len(d.Recent) > 50 {
			d.Recent = d.Recent[:50]
		}
		d.BayesSpam, d.BayesHam, d.BayesTokens, d.BayesLast = ws.spam.bayes.stats()
		d.BayesReady = ws.spam.bayes.ready()
	}
	c.page("spam", "spam", "Spamschutz", d)
}

func (ws *webServer) spamSave(c *webCtx) {
	err := c.reauth()
	if err == nil {
		err = ws.store.Update(func(n *Config) error {
			junk, e1 := strconv.ParseFloat(c.form("junk_score"), 64)
			rej, e2 := strconv.ParseFloat(c.form("reject_score"), 64)
			if e1 != nil || e2 != nil {
				return errors.New("Punktschwellen müssen Zahlen sein")
			}
			lower := func(v []string) []string {
				for i := range v {
					v[i] = strings.ToLower(v[i])
				}
				return v
			}
			n.Spam = SpamConfig{Enabled: c.form("enabled") == "1", JunkScore: junk, RejectScore: rej,
				Greylist: c.form("greylist") == "1", DNSBL: lower(lines(c.form("dnsbl"))), DomainBL: lower(lines(c.form("domainbl"))),
				Allow: lower(lines(c.form("allow"))), Block: lower(lines(c.form("block"))),
				TrustedRelays: lines(c.form("trusted_relays"))}
			return errors.Join(n.Spam.validate()...)
		})
	}
	c.done("/spam", "Spameinstellungen gespeichert", err)
}

func (ws *webServer) spamTrain(c *webCtx) {
	if ws.spam == nil {
		c.done("/spam", "", errString("Spamschutz läuft nicht"))
		return
	}
	n := ws.spam.train()
	c.done("/spam", fmt.Sprintf("%d Nachrichten neu gelernt", n), nil)
}

// --- Server ---

type serverData struct {
	C        *Config
	Allow    string
	ClientIP string
	Public   []string // Einträge von admin_allow außerhalb privater Netze
}

func (ws *webServer) serverPage(c *webCtx) {
	cfg := ws.store.Saved()
	c.page("server", "server", "Server", serverData{C: publicConfig(cfg), Allow: strings.Join(cfg.AdminAllow, "\n"), ClientIP: c.ip, Public: publicAllow(cfg.AdminAllow)})
}

// publicConfig liefert eine Kopie ohne Geheimnisse für die Anzeige.
func publicConfig(cfg *Config) *Config {
	n := cfg.clone()
	n.ACME.INWXPassword, n.ACME.INWXTOTPSecret = "", ""
	if n.Smarthost != nil {
		n.Smarthost.Password = ""
	}
	return n
}

// lockout prüft, ob der Verwalter sich mit diesen Einstellungen selbst
// aussperren würde, und nennt gegebenenfalls den Grund.
func lockout(listen string, allow []string, r *http.Request) string {
	if off(listen) {
		return "die Weboberfläche würde abgeschaltet"
	}
	nets, err := parseAllow(allow)
	if err != nil {
		return "" // meldet die Prüfung der Konfiguration
	}
	if ip, err := netip.ParseAddr(webIP(r)); err != nil || !allowed(nets, ip) {
		return "Ihre Adresse " + webIP(r) + " wäre nicht mehr zugelassen"
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host == "" {
		return ""
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	want, err := netip.ParseAddr(host)
	if err != nil || want.IsUnspecified() {
		return ""
	}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(la.String()); err == nil && ap.Addr().Unmap().WithZone("") != want.Unmap() {
			return "die Oberfläche wäre unter der Adresse, über die Sie gerade verbunden sind (" + ap.Addr().Unmap().String() + "), nicht mehr erreichbar"
		}
	}
	return ""
}

// probeListen ist net.Listen mit sofortigem Schließen (Variable für Tests).
var probeListen = func(addr string) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return l.Close()
}

// unbindable prüft die Lauschadressen von n, die sich von der laufenden
// Konfiguration unterscheiden, durch probeweises Belegen. Adressen, die der
// laufende Server selbst belegt (oder die sich mit einer solchen überschneiden),
// lassen sich so nicht prüfen und werden übersprungen.
func unbindable(n, running *Config) error {
	var errs []error
next:
	for _, l := range n.listenAddrs() {
		if off(l[1]) {
			continue
		}
		for _, r := range running.listenAddrs() {
			if l[1] == r[1] || listenConflict(l[1], r[1]) {
				continue next
			}
		}
		if err := probeListen(l[1]); err != nil {
			errs = append(errs, fmt.Errorf("%s: die Adresse %s lässt sich auf diesem Rechner nicht belegen (%s) – der Dienst könnte nach dem Neustart nicht starten",
				l[0], l[1], sanitizeLog(err.Error())))
		}
	}
	return errors.Join(errs...)
}

func (ws *webServer) serverSave(c *webCtx) {
	err := c.reauth()
	if err == nil {
		listen := c.form("listen_admin")
		allow := lines(c.form("admin_allow"))
		confirmed := c.form("confirm_lockout") == "1"
		if why := lockout(listen, allow, c.r); why != "" && !confirmed {
			err = errString("nicht gespeichert, Sie würden sich aussperren: " + why + ". Wenn das beabsichtigt ist, den Haken zur Bestätigung setzen.")
		} else if pub := publicAllow(allow); len(pub) > 0 && !confirmed {
			err = errString("nicht gespeichert: " + sanitizeLog(strings.Join(pub, ", ")) + " liegt außerhalb privater Netze – die Weboberfläche wäre damit aus dem Internet erreichbar. Wenn das beabsichtigt ist, den Haken zur Bestätigung setzen.")
		} else {
			err = ws.store.Update(func(n *Config) error {
				mb, convErr := strconv.Atoi(c.form("max_message_mb"))
				if convErr != nil {
					return errors.New("Maximale Nachrichtengröße muss eine Zahl sein")
				}
				n.Hostname = strings.ToLower(c.form("hostname"))
				n.ListenSMTP, n.ListenSubmission, n.ListenSMTPS = c.form("listen_smtp"), c.form("listen_submission"), c.form("listen_smtps")
				n.ListenIMAP, n.ListenIMAPS, n.ListenAdmin = c.form("listen_imap"), c.form("listen_imaps"), listen
				n.MaxMessageMB = mb
				n.AdminAllow = allow
				// Erst die Form prüfen (klare Meldungen), dann probeweise belegen.
				if err := n.validateSettings(); err != nil {
					return err
				}
				if err := unbindable(n, ws.cfg); err != nil {
					if ws.cm.status().Running { // der Prüfserver kann die Adresse gerade selbst belegen
						return errors.New("gerade läuft eine Zertifikatsanforderung, die Adressen lassen sich nicht prüfen – danach erneut speichern")
					}
					return err
				}
				return nil
			})
		}
	}
	c.done("/server", "Servereinstellungen gespeichert", err)
}

// --- Protokoll ---

func (ws *webServer) logPage(c *webCtx) {
	c.page("log", "log", "Protokoll", strings.Join(ws.ring.newestFirst(), "\n"))
}

// --- Neustart ---

func (ws *webServer) restartPage(c *webCtx) {
	c.page("restart", "", "Neustart", ws.store.Pending() || ws.cm.status().RestartNeeded)
}

func (ws *webServer) restartDo(c *webCtx) {
	if err := c.reauth(); err != nil {
		c.done("/restart", "", err)
		return
	}
	// Während einer Zertifikatsanforderung nicht neu starten: die Prüfung bräche ab,
	// TXT-Einträge bei INWX blieben stehen, und die Zertifikatsdateien könnten halb geschrieben sein.
	if ws.cm.status().Running {
		c.done("/restart", "", errString("Zertifikatsanforderung läuft noch – bitte warten, bis sie beendet ist (Seite Zertifikat), und dann neu starten"))
		return
	}
	// Adresse, unter der die Oberfläche nach dem Neustart erreichbar ist.
	back := ""
	if listen := ws.store.Saved().ListenAdmin; !off(listen) {
		if _, port, err := net.SplitHostPort(listen); err == nil {
			host := c.r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			back = "https://" + host + ":" + port + "/login"
		}
	}
	log.Printf("web: Neustart ausgelöst ip=%s durch=%s", c.ip, c.me.Address)
	c.ws.render(c.w, http.StatusOK, "restarting", pageData{Title: "Neustart", D: back})
	ws.restart()
}

// --- Ersteinrichtung ---

// announceSetup erzeugt den einmaligen Einrichtungscode. Er steht in der
// Datei setup-code im Datenverzeichnis und wird direkt auf die
// Standardfehlerausgabe geschrieben – bewusst am Protokollpuffer vorbei, damit
// er nie auf der Protokollseite erscheint.
func (ws *webServer) announceSetup() {
	code := randHex(16)
	ws.mu.Lock()
	ws.setupCode = code
	ws.mu.Unlock()
	if err := writeFileAtomic(ws.cfg.path("setup-code"), []byte(code+"\n"), 0o600); err != nil {
		log.Printf("web: Einrichtungscode konnte nicht gespeichert werden: %v", err)
	}
	host, port, _ := net.SplitHostPort(ws.cfg.ListenAdmin)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
					host = n.IP.String()
					break
				}
			}
		}
	}
	log.Print("web: Ersteinrichtung nötig – Adresse und Code stehen in der Programmausgabe und in der Datei setup-code im Datenverzeichnis")
	fmt.Fprintf(os.Stderr, "\n==================================================================\n"+
		"  Ersteinrichtung: https://%s/setup  Code: %s\n"+
		"==================================================================\n\n", net.JoinHostPort(host, port), code)
}

type setupData struct {
	Hostname, Domain, Local, Name string
}

func (ws *webServer) setupPage(w http.ResponseWriter, r *http.Request) {
	if ws.hasAdmin() {
		ws.message(w, http.StatusNotFound, "Seite nicht gefunden")
		return
	}
	d := setupData{Hostname: ws.store.Saved().Hostname, Local: "admin"}
	if d.Hostname == "mail.example.org" {
		d.Hostname = ""
	}
	ws.render(w, http.StatusOK, "setup", pageData{Title: "Ersteinrichtung", D: d})
}

func (ws *webServer) setup(w http.ResponseWriter, r *http.Request) {
	ws.setupMu.Lock()
	defer ws.setupMu.Unlock()
	if ws.hasAdmin() {
		ws.message(w, http.StatusNotFound, "Seite nicht gefunden")
		return
	}
	ip := webIP(r)
	form := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := setupData{Hostname: strings.ToLower(form("hostname")), Domain: strings.ToLower(form("domain")),
		Local: strings.ToLower(form("local")), Name: form("name")}
	fail := func(status int, msg string) {
		ws.render(w, status, "setup", pageData{Title: "Ersteinrichtung", Flash: msg, FlashErr: true, D: d})
	}
	if ws.lim.blocked(ip) {
		fail(http.StatusTooManyRequests, "Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.")
		return
	}
	ws.mu.Lock()
	code := ws.setupCode
	ws.mu.Unlock()
	if code == "" { // der letzte Verwalter wurde im laufenden Betrieb entfernt
		ws.announceSetup()
		fail(http.StatusForbidden, "Es wurde ein neuer Einrichtungscode erzeugt (siehe Programmausgabe oder Datei setup-code).")
		return
	}
	given := strings.ToLower(form("code"))
	if len(given) > 64 || subtle.ConstantTimeCompare([]byte(given), []byte(code)) != 1 {
		log.Printf("web: Ersteinrichtung mit falschem Code abgelehnt ip=%s", ip)
		ws.lim.fail(ip)
		fail(http.StatusForbidden, "Der Einrichtungscode ist falsch.")
		return
	}
	addr := d.Local + "@" + d.Domain
	pw := r.PostFormValue("password")
	var err error
	switch {
	case !validHostname(d.Hostname) || d.Hostname == "localhost" && ws.cfg.Hostname != "localhost":
		err = errString("der Hostname muss ein vollständiger Name sein, z. B. mail.example.org")
	case !domainRx.MatchString(d.Domain):
		err = errString("ungültige Maildomäne")
	case checkAddr(addr) != nil:
		err = errString("ungültige Adresse für den Verwalter")
	case pw != r.PostFormValue("password2"):
		err = errString("die Passwörter stimmen nicht überein")
	default:
		err = validatePassword(pw)
	}
	if err == nil {
		if _, exists := ws.acc.User(addr); exists {
			err = errString("ein Nutzer mit dieser Adresse existiert bereits; ihn auf der Kommandozeile mit „mailheim user admin " + addr + " on“ zum Verwalter machen")
		}
	}
	if err == nil && d.Hostname != ws.store.Saved().Hostname {
		err = ws.store.Update(func(n *Config) error { n.Hostname = d.Hostname; return nil })
	}
	if err == nil && !ws.acc.IsLocalDomain(d.Domain) {
		err = opAddDomain(ws.acc, d.Domain)
	}
	if err == nil {
		err = opAddUser(ws.acc, addr, d.Name, pw)
	}
	if err == nil {
		err = opSetAdmin(ws.acc, addr, true)
	}
	if err != nil {
		fail(http.StatusBadRequest, "Fehler: "+err.Error())
		return
	}
	ws.mu.Lock()
	ws.setupCode = "" // der Code gilt genau einmal
	ws.mu.Unlock()
	os.Remove(ws.cfg.path("setup-code"))
	log.Printf("web: Ersteinrichtung abgeschlossen, Verwalter %s angelegt ip=%s", addr, ip)
	ws.newSession(w, addr)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
