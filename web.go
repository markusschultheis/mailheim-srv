// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"crypto/subtle"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Weboberfläche für die Verwaltung. Bewusst ohne JavaScript: jede Änderung ist
// ein normales Formular mit CSRF-Token, die Seiten kommen fertig vom Server.

const (
	sessIdle   = 30 * time.Minute
	sessMax    = 8 * time.Hour
	webMaxBody = 64 << 10
)

type webSession struct {
	user     string
	csrf     string
	flash    string
	flashErr bool
	created  time.Time
	seen     time.Time
}

type webServer struct {
	store     *cfgStore
	cfg       *Config // laufende Konfiguration (unveränderlich)
	acc       *Accounts
	lim       *limiter
	cm        *certManager
	queue     *Queue
	ring      *logRing
	listeners []listenerState
	restart   func()
	spam      *spamFilter
	allow     []netip.Prefix
	started   time.Time
	tpl       *template.Template
	mux       *http.ServeMux
	mu        sync.Mutex
	sessions  map[string]*webSession
	setupCode string     // einmaliger Code für die Ersteinrichtung, leer = keiner
	setupMu   sync.Mutex // es läuft höchstens eine Ersteinrichtung
	denyLog   time.Time
}

// handshakeFilter hält Meldungen über abgebrochene TLS-Handshakes aus dem
// Protokoll heraus (bei selbstsigniertem Zertifikat erzeugt sie jeder Browser).
type handshakeFilter struct{ w io.Writer }

func (f handshakeFilter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("TLS handshake error")) {
		return len(p), nil
	}
	return f.w.Write(p)
}

// startWeb startet die Weboberfläche. Lässt sich ihre Adresse nicht belegen,
// liefert es nil: der Server läuft dann ohne Oberfläche weiter (die Maildienste
// sollen daran nicht scheitern); ob überhaupt etwas läuft, prüft der Aufrufer.
func startWeb(ws *webServer) *http.Server {
	cfg := ws.cfg
	ws.sessions = map[string]*webSession{}
	ws.started = time.Now()
	ws.tpl = template.Must(template.New("").Parse(webTemplates))
	var err error
	if ws.allow, err = parseAllow(cfg.AdminAllow); err != nil {
		fatal("%v", err)
	}
	mux := http.NewServeMux()
	ws.mux = mux
	mux.HandleFunc("GET /static/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write([]byte(webCSS))
	})
	mux.HandleFunc("GET /static/icon.svg", staticFile("image/svg+xml", iconSVG))
	mux.HandleFunc("GET /static/apple-touch-icon.png", staticFile("image/png", iconTouch))
	mux.HandleFunc("GET /setup", ws.public(ws.setupPage))
	mux.HandleFunc("POST /setup", ws.public(ws.setup))
	mux.HandleFunc("GET /login", ws.public(ws.loginPage))
	mux.HandleFunc("POST /login", ws.public(ws.login))
	mux.HandleFunc("POST /logout", ws.auth(false, ws.logout))
	mux.HandleFunc("GET /{$}", ws.auth(false, ws.overview))
	mux.HandleFunc("GET /domains", ws.auth(true, ws.domainsPage))
	mux.HandleFunc("POST /domains/add", ws.auth(true, ws.domainAdd))
	mux.HandleFunc("POST /domains/del", ws.auth(true, ws.domainDel))
	mux.HandleFunc("POST /domains/dkim", ws.auth(true, ws.domainDKIM))
	mux.HandleFunc("GET /users", ws.auth(true, ws.usersPage))
	mux.HandleFunc("POST /users/add", ws.auth(true, ws.userAdd))
	mux.HandleFunc("POST /users/del", ws.auth(true, ws.userDel))
	mux.HandleFunc("GET /users/edit", ws.auth(false, ws.userPage))
	mux.HandleFunc("POST /users/save", ws.auth(false, ws.userSave))
	mux.HandleFunc("POST /users/passwd", ws.auth(false, ws.userPasswd))
	mux.HandleFunc("GET /users/mobileconfig", ws.auth(false, ws.userProfile))
	mux.HandleFunc("GET /aliases", ws.auth(true, ws.aliasesPage))
	mux.HandleFunc("POST /aliases/add", ws.auth(true, ws.aliasAdd))
	mux.HandleFunc("POST /aliases/del", ws.auth(true, ws.aliasDel))
	mux.HandleFunc("GET /tls", ws.auth(true, ws.tlsPage))
	mux.HandleFunc("POST /tls/save", ws.auth(true, ws.tlsSave))
	mux.HandleFunc("POST /tls/inwx-test", ws.auth(true, ws.tlsINWXTest))
	mux.HandleFunc("POST /tls/obtain", ws.auth(true, ws.tlsObtain))
	mux.HandleFunc("GET /outbound", ws.auth(true, ws.outboundPage))
	mux.HandleFunc("POST /outbound/save", ws.auth(true, ws.outboundSave))
	mux.HandleFunc("POST /queue/retry", ws.auth(true, ws.queueRetry))
	mux.HandleFunc("POST /unlock", ws.auth(true, ws.unlockIP))
	mux.HandleFunc("POST /queue/del", ws.auth(true, ws.queueDel))
	mux.HandleFunc("GET /spam", ws.auth(true, ws.spamPage))
	mux.HandleFunc("POST /spam/save", ws.auth(true, ws.spamSave))
	mux.HandleFunc("POST /spam/train", ws.auth(true, ws.spamTrain))
	mux.HandleFunc("GET /server", ws.auth(true, ws.serverPage))
	mux.HandleFunc("POST /server/save", ws.auth(true, ws.serverSave))
	mux.HandleFunc("GET /log", ws.auth(true, ws.logPage))
	mux.HandleFunc("GET /restart", ws.auth(true, ws.restartPage))
	mux.HandleFunc("POST /restart", ws.auth(true, ws.restartDo))
	mux.HandleFunc("/", ws.public(func(w http.ResponseWriter, r *http.Request) {
		ws.message(w, http.StatusNotFound, "Seite nicht gefunden")
	}))

	l, err := net.Listen("tcp", cfg.ListenAdmin)
	if err != nil {
		log.Printf("FEHLER: die Weboberfläche kann nicht auf %s lauschen: %v", cfg.ListenAdmin, sanitizeLog(err.Error()))
		log.Printf("FEHLER: der Server läuft OHNE Weboberfläche weiter. Abhilfe: listen_admin in %s berichtigen (oder den Port freigeben) und den Dienst neu starten.", cfg.file)
		return nil
	}
	// Die Weboberfläche läuft immer über TLS – notfalls mit selbstsigniertem Zertifikat.
	srv := &http.Server{Handler: http.HandlerFunc(ws.gate), TLSConfig: ws.cm.alpn.wrap(newTLSConfig(ws.cm.webCert)), MaxHeaderBytes: 32 << 10,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(handshakeFilter{log.Writer()}, "", log.LstdFlags|log.LUTC)}
	ws.cm.alpn.attach(cfg.ListenAdmin)
	log.Printf("weboberfläche lauscht auf https://%s", cfg.ListenAdmin)
	if !ws.hasAdmin() {
		ws.announceSetup()
	} else {
		os.Remove(cfg.path("setup-code"))
	}
	go func() {
		err := srv.ServeTLS(l, "", "")
		log.Printf("weboberfläche beendet: %v", err)
	}()
	go func() {
		for range time.Tick(time.Minute) {
			ws.mu.Lock()
			for k, s := range ws.sessions {
				if time.Since(s.seen) > sessIdle || time.Since(s.created) > sessMax {
					delete(ws.sessions, k)
				}
			}
			ws.mu.Unlock()
		}
	}()
	return srv
}

const deniedPage = `<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Zugriff verweigert</title></head>
<body><h1>403 – Zugriff verweigert</h1><p>Die Verwaltung ist aus diesem Netz nicht erreichbar.</p></body></html>`

// gate steht vor jeder anderen Verarbeitung: Anfragen von Adressen außerhalb
// von admin_allow werden abgewiesen (maßgeblich ist die Adresse der
// TCP-Verbindung, nicht ein Header wie X-Forwarded-For), und solange kein
// Verwalter existiert, führt jeder Aufruf zur Ersteinrichtung.
func (ws *webServer) gate(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(webIP(r))
	if err != nil || !allowed(ws.allow, ip) {
		ws.mu.Lock()
		logIt := time.Since(ws.denyLog) > 10*time.Second // begrenzt, damit Fremde das Protokoll nicht fluten
		if logIt {
			ws.denyLog = time.Now()
		}
		ws.mu.Unlock()
		if logIt {
			log.Printf("web: Zugriff aus nicht zugelassenem Netz abgewiesen ip=%s", webIP(r))
		}
		ws.headers(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, deniedPage)
		return
	}
	if r.URL.Path != "/setup" && !strings.HasPrefix(r.URL.Path, "/static/") && !ws.hasAdmin() {
		ws.headers(w)
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	ws.mux.ServeHTTP(w, r)
}

// staticFile liefert eine ins Programm eingebettete Datei. Die eigene CSP verhindert, dass
// ein direkt aufgerufenes SVG etwas nachladen oder ausführen könnte.
func staticFile(ctype string, data []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", ctype)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "max-age=86400")
		w.Write(data)
	}
}

func (ws *webServer) hasAdmin() bool {
	found := false
	ws.acc.View(func(d *accountsData) {
		for _, u := range d.Users {
			if u.Admin {
				found = true
				return
			}
		}
	})
	return found
}

// Präfix __Host- erzwingt Secure, Path=/ und bindet das Cookie an genau diesen Host.
const cookieName = "__Host-mailheim"

func (ws *webServer) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (ws *webServer) headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// same-origin: nach außen wird kein Referrer gesendet; für eigene Formulare
	// nennt der Browser weiterhin die Herkunft (bei no-referrer wäre sie "null").
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("Strict-Transport-Security", "max-age=31536000")
}

// sameOrigin lehnt Formulare ab, die von einer fremden Seite abgeschickt wurden.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return true // ältere Clients senden nichts; das CSRF-Token schützt weiterhin
	}
	u, err := url.Parse(src)
	return err == nil && u.Host == r.Host
}

func webIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (ws *webServer) public(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws.headers(w)
		r.Body = http.MaxBytesReader(w, r.Body, webMaxBody)
		if r.Method == http.MethodPost && !sameOrigin(r) {
			ws.message(w, http.StatusForbidden, "Anfrage abgelehnt")
			return
		}
		h(w, r)
	}
}

type webCtx struct {
	w     http.ResponseWriter
	r     *http.Request
	s     *webSession
	me    User
	ip    string
	ws    *webServer
	token string
}

func (ws *webServer) session(r *http.Request) (*webSession, string) {
	c, err := r.Cookie(cookieName)
	if err != nil || len(c.Value) != 64 {
		return nil, ""
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	s := ws.sessions[c.Value]
	if s == nil {
		return nil, ""
	}
	if time.Since(s.seen) > sessIdle || time.Since(s.created) > sessMax {
		delete(ws.sessions, c.Value)
		return nil, ""
	}
	s.seen = time.Now()
	return s, c.Value
}

// auth verlangt eine gültige Sitzung, bei POST zusätzlich das CSRF-Token,
// und für Verwaltungsfunktionen die Verwalter-Rolle (bei jeder Anfrage neu geprüft).
func (ws *webServer) auth(admin bool, h func(*webCtx)) http.HandlerFunc {
	return ws.public(func(w http.ResponseWriter, r *http.Request) {
		s, token := ws.session(r)
		var me User
		ok := false
		if s != nil {
			me, ok = ws.acc.User(s.user)
		}
		if !ok {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				ws.message(w, http.StatusForbidden, "Nicht angemeldet")
			}
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.csrf)) != 1 {
				log.Printf("web: CSRF-Prüfung fehlgeschlagen ip=%s nutzer=%s pfad=%s", webIP(r), me.Address, r.URL.Path)
				ws.message(w, http.StatusForbidden, "Anfrage abgelehnt (Sitzung abgelaufen? Seite neu laden)")
				return
			}
		}
		if admin && !me.Admin {
			log.Printf("web: Zugriff verweigert ip=%s nutzer=%s pfad=%s", webIP(r), me.Address, r.URL.Path)
			ws.message(w, http.StatusForbidden, "Dafür fehlt die Berechtigung")
			return
		}
		h(&webCtx{w: w, r: r, s: s, me: me, ip: webIP(r), ws: ws, token: token})
	})
}

type pageData struct {
	Title    string
	Me       *User
	CSRF     string
	Flash    string
	FlashErr bool
	Nav      string // aktiver Menüpunkt
	Pending  bool   // gespeicherte Änderungen warten auf einen Neustart
	Refresh  bool   // Seite lädt sich alle 5 Sekunden neu (ohne JavaScript)
	D        any
}

func (ws *webServer) render(w http.ResponseWriter, status int, name string, pd pageData) {
	var buf bytes.Buffer
	if err := ws.tpl.ExecuteTemplate(&buf, name, pd); err != nil {
		log.Printf("web: Vorlage %s: %v", name, err)
		http.Error(w, "Interner Fehler", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (ws *webServer) message(w http.ResponseWriter, status int, msg string) {
	ws.headers(w)
	ws.render(w, status, "message", pageData{Title: msg})
}

func (c *webCtx) page(name, nav, title string, d any) {
	c.pageRefresh(name, nav, title, d, false)
}

func (c *webCtx) pageRefresh(name, nav, title string, d any, refresh bool) {
	pending := c.me.Admin && (c.ws.store.Pending() || c.ws.cm.status().RestartNeeded)
	c.ws.mu.Lock()
	pd := pageData{Title: title, Me: &c.me, CSRF: c.s.csrf, Flash: c.s.flash, FlashErr: c.s.flashErr,
		Nav: nav, Pending: pending, Refresh: refresh, D: d}
	c.s.flash, c.s.flashErr = "", false
	c.ws.mu.Unlock()
	c.ws.render(c.w, http.StatusOK, name, pd)
}

// reauth verlangt für folgenreiche Änderungen erneut das Passwort des Verwalters.
func (c *webCtx) reauth() error {
	// Wie bei der Anmeldung nacheinander prüfen: sonst ließen sich mit einer übernommenen
	// Sitzung viele Passwörter gleichzeitig raten, bevor die Sperre greift.
	release := c.ws.lim.slot(c.ip)
	defer release()
	return c.reauthLocked()
}

// reauthLocked prüft das Bestätigungspasswort; der Aufrufer hält den Platz der Adresse.
func (c *webCtx) reauthLocked() error {
	if c.ws.lim.blocked(c.ip) {
		return errString("zu viele Fehlversuche, bitte in einigen Minuten erneut versuchen")
	}
	pw := c.r.PostFormValue("confirm_password")
	if len(pw) > maxPasswordLen || !c.ws.acc.Authenticate(c.me.Address, pw) {
		log.Printf("web: Passwortbestätigung fehlgeschlagen ip=%s nutzer=%s pfad=%s", c.ip, c.me.Address, c.r.URL.Path)
		c.ws.lim.fail(c.ip)
		return errString("Ihr Passwort zur Bestätigung ist falsch – nichts wurde geändert")
	}
	return nil
}

// done protokolliert die Aktion, merkt die Rückmeldung für die nächste Seite und leitet weiter.
func (c *webCtx) done(to, action string, err error) {
	c.ws.mu.Lock()
	if err != nil {
		c.s.flash, c.s.flashErr = "Fehler: "+err.Error(), true
	} else {
		c.s.flash, c.s.flashErr = action, false
	}
	c.ws.mu.Unlock()
	if err == nil {
		log.Printf("web: %s ip=%s durch=%s", sanitizeRemote(action), c.ip, c.me.Address)
	}
	http.Redirect(c.w, c.r, to, http.StatusSeeOther)
}

func (c *webCtx) form(key string) string { return strings.TrimSpace(c.r.PostFormValue(key)) }

func userURL(addr string) string { return "/users/edit?addr=" + url.QueryEscape(addr) }

// --- Anmeldung ---

func (ws *webServer) loginPage(w http.ResponseWriter, r *http.Request) {
	if s, _ := ws.session(r); s != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	ws.render(w, http.StatusOK, "login", pageData{Title: "Anmelden"})
}

func (ws *webServer) login(w http.ResponseWriter, r *http.Request) {
	ip := webIP(r)
	release := ws.lim.slot(ip)
	defer release()
	if ws.lim.blocked(ip) {
		ws.render(w, http.StatusTooManyRequests, "login", pageData{Title: "Anmelden",
			Flash: "Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.", FlashErr: true})
		return
	}
	user, pw := normAddr(r.PostFormValue("user")), r.PostFormValue("password")
	_, known := ws.acc.User(user)
	if known && ws.lim.accountBlocked(user, ip) {
		log.Printf("web: Anmeldung für %s von ip=%s abgewiesen (Konto für fremde Adressen gesperrt)", user, ip)
		time.Sleep(limPause)
		ws.render(w, http.StatusUnauthorized, "login", pageData{Title: "Anmelden",
			Flash: "Adresse oder Passwort ist falsch.", FlashErr: true})
		return
	}
	if len(user) > 254 || len(pw) > maxPasswordLen || !ws.acc.Authenticate(user, pw) {
		log.Printf("web: Anmeldung fehlgeschlagen ip=%s nutzer=%s", ip, ws.acc.logName(user))
		accUser := ""
		if known {
			accUser = user
		}
		ws.lim.failLogin(ip, accUser, ws.acc.logName(user))
		ws.render(w, http.StatusUnauthorized, "login", pageData{Title: "Anmelden",
			Flash: "Adresse oder Passwort ist falsch.", FlashErr: true})
		return
	}
	ws.lim.okAs(ip, user)
	ws.newSession(w, user)
	log.Printf("web: Anmeldung ip=%s nutzer=%s", ip, user)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// newSession legt eine Sitzung mit neuer Kennung an (bei jeder Anmeldung eine neue).
func (ws *webServer) newSession(w http.ResponseWriter, user string) {
	token := randHex(32)
	ws.mu.Lock()
	ws.sessions[token] = &webSession{user: user, csrf: randHex(32), created: time.Now(), seen: time.Now()}
	ws.mu.Unlock()
	ws.setCookie(w, token, 0)
}

func (ws *webServer) logout(c *webCtx) {
	ws.mu.Lock()
	delete(ws.sessions, c.token)
	ws.mu.Unlock()
	ws.setCookie(c.w, "", -1)
	http.Redirect(c.w, c.r, "/login", http.StatusSeeOther)
}

// dropSessions beendet alle Sitzungen eines Nutzers außer der angegebenen.
func (ws *webServer) dropSessions(user, except string) {
	ws.mu.Lock()
	for k, s := range ws.sessions {
		if s.user == user && k != except {
			delete(ws.sessions, k)
		}
	}
	ws.mu.Unlock()
}

// --- Nutzer, Aliase, Domänen ---

type dnsRecord struct{ Type, Name, Value string }
type listDomain struct {
	Name    string
	HasDKIM bool
	DNS     []dnsRecord
}
type listAlias struct {
	Alias   string
	Targets string
}
type listData struct {
	Domains  []listDomain
	Users    []User
	Aliases  []listAlias
	Hostname string
}

// lists sammelt Domänen, Nutzer und Aliase für die Verwaltungsseiten.
func (ws *webServer) lists() listData {
	cfg := ws.store.Saved()
	d := listData{Hostname: cfg.Hostname}
	ws.acc.View(func(a *accountsData) {
		for _, dom := range a.Domains {
			d.Domains = append(d.Domains, listDomain{Name: dom})
		}
		for _, u := range a.Users {
			cp := *u
			cp.PassHash, cp.NtfyToken = "", ""
			d.Users = append(d.Users, cp)
		}
		for al, t := range a.Aliases {
			d.Aliases = append(d.Aliases, listAlias{al, strings.Join(t, ", ")})
		}
	})
	sort.Slice(d.Users, func(i, j int) bool { return d.Users[i].Address < d.Users[j].Address })
	sort.Slice(d.Aliases, func(i, j int) bool { return d.Aliases[i].Alias < d.Aliases[j].Alias })
	return d
}

func (ws *webServer) usersPage(c *webCtx)   { c.page("users", "users", "Nutzer", ws.lists()) }
func (ws *webServer) aliasesPage(c *webCtx) { c.page("aliases", "aliases", "Aliase", ws.lists()) }

// domainsPage zeigt je Domäne die DNS-Einträge, die beim DNS-Anbieter anzulegen sind.
func (ws *webServer) domainsPage(c *webCtx) {
	cfg := ws.store.Saved()
	d := ws.lists()
	for i := range d.Domains {
		dom := &d.Domains[i]
		dom.DNS = []dnsRecord{
			{"MX", dom.Name, "10 " + cfg.Hostname + "."},
			{"TXT", dom.Name, "v=spf1 mx -all"},
		}
		if rec := dkimRecord(cfg, dom.Name); rec != "" {
			dom.HasDKIM = true
			if _, val, ok := strings.Cut(rec, " IN TXT "); ok {
				dom.DNS = append(dom.DNS, dnsRecord{"TXT", cfg.DKIMSelector + "._domainkey." + dom.Name, strings.Trim(val, `"`)})
			}
		}
		dom.DNS = append(dom.DNS, dnsRecord{"TXT", "_dmarc." + dom.Name, "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + dom.Name})
	}
	c.page("domains", "domains", "Domänen", d)
}

func (ws *webServer) domainAdd(c *webCtx) {
	dom := strings.ToLower(c.form("domain"))
	c.done("/domains", "Domäne "+dom+" angelegt", opAddDomain(ws.acc, dom))
}

func (ws *webServer) domainDel(c *webCtx) {
	dom := strings.ToLower(c.form("domain"))
	c.done("/domains", "Domäne "+dom+" entfernt", opDelDomain(ws.acc, dom))
}

func (ws *webServer) domainDKIM(c *webCtx) {
	dom := strings.ToLower(c.form("domain"))
	var err error
	if !ws.acc.IsLocalDomain(dom) {
		err = errString("Domäne existiert nicht")
	} else {
		_, err = dkimSetup(ws.store.Saved(), dom)
	}
	c.done("/domains", "DKIM-Schlüssel für "+dom+" erzeugt", err)
}

type errString string

func (e errString) Error() string { return string(e) }

func (ws *webServer) userAdd(c *webCtx) {
	addr := normAddr(c.form("local") + "@" + c.form("domain"))
	pw := c.r.PostFormValue("password")
	var err error
	if pw != c.r.PostFormValue("password2") {
		err = errString("die Passwörter stimmen nicht überein")
	} else {
		err = opAddUser(ws.acc, addr, c.form("name"), pw)
	}
	to := "/users"
	if err == nil {
		to = userURL(addr)
	}
	c.done(to, "Nutzer "+addr+" angelegt", err)
}

func (ws *webServer) userDel(c *webCtx) {
	addr := normAddr(c.form("addr"))
	var err error
	switch {
	case addr == c.me.Address:
		err = errString("das eigene Konto kann hier nicht gelöscht werden")
	case c.form("confirm") != "1":
		err = errString("Löschen wurde nicht bestätigt")
	default:
		// Ein Konto zu entfernen verlangt erneut das Passwort des Verwalters.
		if err = c.reauth(); err != nil {
			break
		}
		if err = opDelUser(ws.acc, addr); err == nil {
			ws.dropSessions(addr, "")
		}
	}
	to := "/users"
	if err != nil {
		to = userURL(addr)
	}
	c.done(to, "Nutzer "+addr+" entfernt", err)
}

// target liefert den Nutzer, den die Anfrage betrifft: Verwalter dürfen jeden
// bearbeiten, alle anderen ausschließlich sich selbst.
func (c *webCtx) target(addr string) (User, bool) {
	addr = normAddr(addr)
	if addr != c.me.Address && !c.me.Admin {
		log.Printf("web: Zugriff verweigert ip=%s nutzer=%s ziel=%s", c.ip, c.me.Address, c.ws.acc.logName(addr))
		c.ws.message(c.w, http.StatusForbidden, "Dafür fehlt die Berechtigung")
		return User{}, false
	}
	u, ok := c.ws.acc.User(addr)
	if !ok {
		c.ws.message(c.w, http.StatusNotFound, "Nutzer nicht gefunden")
	}
	return u, ok
}

type userData struct {
	U        User
	Self     bool
	HasToken bool
	Hostname string
}

func (ws *webServer) userPage(c *webCtx) {
	u, ok := c.target(c.r.URL.Query().Get("addr"))
	if !ok {
		return
	}
	d := userData{U: u, Self: u.Address == c.me.Address, HasToken: u.NtfyToken != "", Hostname: ws.store.Saved().Hostname}
	d.U.PassHash, d.U.NtfyToken = "", "" // Geheimnisse gelangen nie in die Seite
	if d.U.PushDetail == "" {
		d.U.PushDetail = "full"
	}
	c.page("user", "users", u.Address, d)
}

func (ws *webServer) userSave(c *webCtx) {
	u, ok := c.target(c.form("addr"))
	if !ok {
		return
	}
	// Die Verwalterrolle eines anderen Kontos zu vergeben oder zu entziehen verlangt
	// erneut das Passwort des Verwalters – sonst ließe sich mit einer übernommenen
	// Sitzung ein zweiter Verwalter mit eigenem Passwort schaffen. Geprüft wird,
	// bevor irgendetwas gespeichert wird.
	setAdmin := c.me.Admin && u.Address != c.me.Address
	wantAdmin := c.form("admin") == "1"
	if setAdmin && wantAdmin != u.Admin {
		if err := c.reauth(); err != nil {
			c.done(userURL(u.Address), "", err)
			return
		}
	}
	token := c.form("ntfy_token")
	if token == "" && c.form("ntfy_url") == u.NtfyURL {
		token = u.NtfyToken // leeres Feld bei unveränderter URL heißt: Token behalten
	}
	err := opSetPush(ws.acc, u.Address, c.form("ntfy_url"), c.form("push_detail"), token)
	if err == nil {
		err = opSetName(ws.acc, u.Address, c.form("name"))
	}
	if err == nil && setAdmin && wantAdmin != u.Admin {
		err = opSetAdmin(ws.acc, u.Address, wantAdmin)
	}
	c.done(userURL(u.Address), "Einstellungen für "+u.Address+" gespeichert", err)
}

func (ws *webServer) userPasswd(c *webCtx) {
	u, ok := c.target(c.form("addr"))
	if !ok {
		return
	}
	pw := c.r.PostFormValue("password")
	self := u.Address == c.me.Address
	release := ws.lim.slot(c.ip) // Passwortprüfungen derselben Adresse nacheinander
	defer release()
	var err error
	switch {
	case ws.lim.blocked(c.ip): // wie bei Anmeldung und Passwortbestätigung: gesperrte Adressen raten nicht weiter
		err = errString("zu viele Fehlversuche, bitte in einigen Minuten erneut versuchen")
	case pw != c.r.PostFormValue("password2"):
		err = errString("die Passwörter stimmen nicht überein")
	case validatePassword(pw) != nil:
		err = validatePassword(pw)
	case self && (len(c.r.PostFormValue("current")) > maxPasswordLen || !ws.acc.Authenticate(u.Address, c.r.PostFormValue("current"))):
		log.Printf("web: Passwortwechsel mit falschem aktuellem Passwort ip=%s nutzer=%s", c.ip, c.me.Address)
		ws.lim.fail(c.ip)
		err = errString("das aktuelle Passwort ist falsch")
	case !self && c.reauthLocked() != nil:
		// Das Passwort eines anderen Kontos zu setzen verlangt das eigene Passwort des Verwalters.
		err = errString("Ihr Passwort zur Bestätigung ist falsch – nichts wurde geändert")
	default:
		if err = opSetPassword(ws.acc, u.Address, pw); err == nil {
			ws.dropSessions(u.Address, c.token)
		}
	}
	c.done(userURL(u.Address), "Passwort für "+u.Address+" geändert", err)
}

func (ws *webServer) userProfile(c *webCtx) {
	u, ok := c.target(c.r.URL.Query().Get("addr"))
	if !ok {
		return
	}
	name := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, u.Address)
	body := mobileconfig(ws.store.Saved(), u)
	c.w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	c.w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.mobileconfig"`)
	c.w.Write([]byte(body))
}

func (ws *webServer) aliasAdd(c *webCtx) {
	alias := normAddr(c.form("local") + "@" + c.form("domain"))
	c.done("/aliases", "Alias "+alias+" angelegt", opAddAlias(ws.acc, alias, c.form("target")))
}

func (ws *webServer) aliasDel(c *webCtx) {
	alias := normAddr(c.form("alias"))
	c.done("/aliases", "Alias "+alias+" entfernt", opDelAlias(ws.acc, alias))
}
