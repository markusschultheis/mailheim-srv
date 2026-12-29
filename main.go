// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// mailheim ist ein schlanker Mailserver in einer einzigen Programmdatei:
// SMTP-Empfang, Versand für angemeldete Nutzer, IMAP für Mailclients,
// Nutzer-/Domänen-/Alias-Verwaltung und Push-Benachrichtigungen über ntfy.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const usage = `mailheim – schlanker Mailserver

Aufruf: mailheim [-c <konfigurationsdatei>] <befehl>

  init                                  Konfiguration mit Voreinstellungen schreiben
  serve                                 Server starten. Beim ersten Start gibt es noch keine
                                        Konfiguration: sie wird samt Verzeichnis mit Voreinstellungen
                                        angelegt (Datenverzeichnis "data" daneben oder aus
                                        MAILHEIM_DATA_DIR). Die Einrichtung folgt im Browser:
                                        https://<server>:8443/setup

Ohne -c gilt: mailheim.json im aktuellen Verzeichnis, sonst /var/lib/mailheim/mailheim.json
(installierter Dienst), sonst wird mailheim.json im aktuellen Verzeichnis angelegt.

  domain add|del <domäne>               Maildomäne anlegen / entfernen
  domain list
  user add <adresse> [Anzeigename]      Nutzer mit Postfach anlegen (fragt das Passwort ab)
  user passwd <adresse>                 Passwort ändern
  user del <adresse>                    Nutzer entfernen (Mails bleiben auf der Platte)
  user push <adresse> <ntfy-url|off> [full|sender|minimal] [token]
  user admin <adresse> on|off           Zugang zur Weboberfläche als Verwalter
  user list
  alias add <alias> <ziel>              Weiterleitung auf ein Postfach; "@domäne" = Catch-all
  alias del <alias>
  alias list
  dkim <domäne>                         DKIM-Schlüssel erzeugen, DNS-Eintrag ausgeben
  mobileconfig <adresse>                Konfigurationsprofil für iPhone/iPad/Mac ausgeben

Alle Einstellungen lassen sich in der Weboberfläche ändern; die Befehle hier
bleiben für Skripte und als Notzugang (z. B. "user admin", "user passwd").
Das Passwort kann für Skripte über die Umgebungsvariable MAILHEIM_PASSWORD übergeben werden.
`

var (
	domainRx = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	localRx  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
)

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "Fehler: "+format+"\n", a...)
	os.Exit(1)
}

// Standardort der Konfiguration bei Installation als Dienst (siehe mailheim.service).
const serviceConfigPath = "/var/lib/mailheim/mailheim.json"

// defaultConfigPath: mailheim.json im aktuellen Verzeichnis, sonst die Konfiguration des
// installierten Dienstes, falls vorhanden; sonst wird mailheim.json hier angelegt.
func defaultConfigPath() string {
	if _, err := os.Stat("mailheim.json"); err == nil {
		return "mailheim.json"
	}
	if _, err := os.Stat(serviceConfigPath); err == nil {
		return serviceConfigPath
	}
	return "mailheim.json"
}

// createDefaultConfig legt die Konfiguration samt fehlendem Verzeichnis an (0700 / 0600).
// Das Datenverzeichnis liegt als "data" daneben, sofern MAILHEIM_DATA_DIR nichts anderes sagt.
func createDefaultConfig(path string) *Config {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fatal("Verzeichnis %s für die Konfiguration kann nicht angelegt werden: %v", dir, err)
	}
	dataDir := os.Getenv("MAILHEIM_DATA_DIR")
	if dataDir == "" {
		dataDir = filepath.Join(dir, "data")
	}
	c := newConfig(path, dataDir)
	if err := c.save(); err != nil {
		fatal("Konfiguration %s kann nicht geschrieben werden: %v", path, err)
	}
	return c
}

// checkOwner verhindert, dass root die Dateien des Dienstnutzers anlegt oder ersetzt:
// sie gehörten danach root, und der Dienst könnte sie nicht mehr lesen.
func checkOwner(cfg *Config, args []string) {
	if os.Geteuid() != 0 {
		return
	}
	for _, p := range []string{cfg.DataDir, cfg.file} {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
			name := strconv.FormatUint(uint64(sys.Uid), 10)
			if u, err := user.LookupId(name); err == nil {
				name = u.Username
			}
			fatal("%s gehört dem Nutzer %s. Bitte als dieser Nutzer ausführen, z. B.:\n  sudo -u %s %s -c %s %s",
				p, name, name, os.Args[0], cfg.file, strings.Join(args, " "))
		}
	}
}

func main() {
	args := os.Args[1:]
	cfgPath, explicit := os.Getenv("MAILHEIM_CONFIG"), false
	if cfgPath != "" {
		explicit = true
	}
	if len(args) >= 2 && args[0] == "-c" {
		cfgPath, args, explicit = args[1], args[2:], true
	}
	if !explicit {
		cfgPath = defaultConfigPath()
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Print(usage)
		return
	}
	_, statErr := os.Stat(cfgPath)
	missing := errors.Is(statErr, os.ErrNotExist)
	switch {
	case args[0] == "init":
		if !missing {
			fatal("%s existiert bereits", cfgPath)
		}
		createDefaultConfig(cfgPath)
		fmt.Println("Konfiguration geschrieben:", cfgPath)
		return
	case missing && args[0] == "serve":
		// Erster Start: Konfiguration (und ihr Verzeichnis) mit Voreinstellungen anlegen.
		// Alles Weitere geschieht im Browser unter /setup.
		createDefaultConfig(cfgPath)
		fmt.Fprintln(os.Stderr, "Erster Start: Konfiguration mit Voreinstellungen angelegt:", cfgPath)
	case missing:
		fatal("keine Konfiguration unter %s gefunden.\n"+
			"Beim ersten Mal den Server starten (mailheim serve), er legt sie an und die Einrichtung\n"+
			"folgt im Browser. Eine bestehende Konfiguration mit -c <datei> angeben.", cfgPath)
	case errors.Is(statErr, os.ErrPermission):
		fatal("kein Zugriff auf %s – der Nutzer, unter dem mailheim läuft, braucht Lese- und Schreibrechte\n"+
			"auf dieses Verzeichnis (als Dienst: Nutzer mailheim, Verzeichnis /var/lib/mailheim).", cfgPath)
	case statErr != nil:
		fatal("Konfiguration %s nicht lesbar: %v", cfgPath, statErr)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	checkOwner(cfg, args)
	acc, err := openAccounts(cfg.path("accounts.json"))
	if err != nil {
		fatal("%v", err)
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	need := func(n int) {
		if len(args) < n {
			fmt.Print(usage)
			os.Exit(2)
		}
	}
	switch args[0] {
	case "serve":
		serve(cfg, acc)
	case "domain":
		need(2)
		err = cmdDomain(acc, arg(1), strings.ToLower(arg(2)))
	case "user":
		need(2)
		err = cmdUser(acc, arg(1), normAddr(arg(2)), args[min(3, len(args)):])
	case "alias":
		need(2)
		err = cmdAlias(acc, arg(1), normAddr(arg(2)), normAddr(arg(3)))
	case "dkim":
		need(2)
		var rec string
		if !acc.IsLocalDomain(arg(1)) {
			fatal("Domäne %s ist nicht angelegt", arg(1))
		}
		if rec, err = dkimSetup(cfg, strings.ToLower(arg(1))); err == nil {
			fmt.Println("Diesen TXT-Eintrag im DNS anlegen (lange Werte teilt der DNS-Anbieter ggf. selbst auf):")
			fmt.Println(rec)
		}
	case "mobileconfig":
		need(2)
		u, ok := acc.User(arg(1))
		if !ok {
			fatal("Nutzer %s existiert nicht", arg(1))
		}
		fmt.Print(mobileconfig(cfg, u))
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fatal("%v", err)
	}
}

func cmdDomain(acc *Accounts, op, dom string) error {
	switch op {
	case "list":
		acc.View(func(d *accountsData) {
			for _, x := range d.Domains {
				fmt.Println(x)
			}
		})
		return nil
	case "add":
		return opAddDomain(acc, dom)
	case "del":
		return opDelDomain(acc, dom)
	}
	return errors.New("unbekannter Unterbefehl, erwartet: add, del, list")
}

func readPassword() (string, error) {
	if pw := os.Getenv("MAILHEIM_PASSWORD"); pw != "" {
		return pw, nil
	}
	stty := func(arg string) {
		c := exec.Command("stty", arg)
		c.Stdin = os.Stdin
		c.Run()
	}
	in := bufio.NewReader(os.Stdin)
	read := func(prompt string) string {
		fmt.Fprint(os.Stderr, prompt)
		stty("-echo")
		defer func() { stty("echo"); fmt.Fprintln(os.Stderr) }()
		line, _ := in.ReadString('\n')
		return strings.TrimRight(line, "\r\n")
	}
	pw := read("Passwort: ")
	if pw != read("Passwort wiederholen: ") {
		return "", errors.New("die Passwörter stimmen nicht überein")
	}
	return pw, nil
}

func cmdUser(acc *Accounts, op, addr string, rest []string) error {
	switch op {
	case "list":
		acc.View(func(d *accountsData) {
			var names []string
			for a := range d.Users {
				names = append(names, a)
			}
			sort.Strings(names)
			for _, a := range names {
				u, push, role := d.Users[a], "kein Push", ""
				if u.NtfyURL != "" {
					push = "Push: " + cmpOr(u.PushDetail, "full")
				}
				if u.Admin {
					role = "Verwalter"
				}
				fmt.Printf("%-40s %-25s %-15s %s\n", a, u.Name, push, role)
			}
		})
		return nil
	case "add", "passwd":
		if _, ok := acc.User(addr); ok == (op == "add") {
			if op == "add" {
				return errors.New("Nutzer existiert bereits")
			}
			return fmt.Errorf("Nutzer %q existiert nicht", addr)
		}
		pw, err := readPassword()
		if err != nil {
			return err
		}
		if op == "add" {
			return opAddUser(acc, addr, strings.Join(rest, " "), pw)
		}
		return opSetPassword(acc, addr, pw)
	case "del":
		return opDelUser(acc, addr)
	case "admin":
		if len(rest) != 1 || (rest[0] != "on" && rest[0] != "off") {
			return errors.New("erwartet: user admin <adresse> on|off")
		}
		return opSetAdmin(acc, addr, rest[0] == "on")
	case "push":
		if len(rest) == 0 {
			return errors.New("ntfy-URL oder 'off' fehlt")
		}
		rest = append(rest, "", "")
		return opSetPush(acc, addr, rest[0], rest[1], rest[2])
	}
	return errors.New("unbekannter Unterbefehl, erwartet: add, del, passwd, push, admin, list")
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func cmdAlias(acc *Accounts, op, alias, target string) error {
	switch op {
	case "list":
		acc.View(func(d *accountsData) {
			var names []string
			for a := range d.Aliases {
				names = append(names, a)
			}
			sort.Strings(names)
			for _, a := range names {
				fmt.Printf("%-40s -> %s\n", a, strings.Join(d.Aliases[a], ", "))
			}
		})
		return nil
	case "add":
		return opAddAlias(acc, alias, target)
	case "del":
		return opDelAlias(acc, alias)
	}
	return errors.New("unbekannter Unterbefehl, erwartet: add, del, list")
}

// mobileconfig erzeugt ein Apple-Konfigurationsprofil: Datei aufs iPhone
// übertragen, antippen, in den Einstellungen installieren, Passwort eingeben.
func mobileconfig(cfg *Config, u User) string {
	esc := func(s string) string {
		var b strings.Builder
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	uuid := func() string {
		h := randHex(16)
		return strings.ToUpper(h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:])
	}
	name := cmpOr(u.Name, u.Address)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key><string>com.apple.mail.managed</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadIdentifier</key><string>mailheim.mail.%[1]s</string>
			<key>PayloadUUID</key><string>%[4]s</string>
			<key>PayloadDisplayName</key><string>E-Mail %[1]s</string>
			<key>EmailAccountDescription</key><string>%[1]s</string>
			<key>EmailAccountName</key><string>%[2]s</string>
			<key>EmailAccountType</key><string>EmailTypeIMAP</string>
			<key>EmailAddress</key><string>%[1]s</string>
			<key>IncomingMailServerAuthentication</key><string>EmailAuthPassword</string>
			<key>IncomingMailServerHostName</key><string>%[3]s</string>
			<key>IncomingMailServerPortNumber</key><integer>993</integer>
			<key>IncomingMailServerUseSSL</key><true/>
			<key>IncomingMailServerUsername</key><string>%[1]s</string>
			<key>OutgoingMailServerAuthentication</key><string>EmailAuthPassword</string>
			<key>OutgoingMailServerHostName</key><string>%[3]s</string>
			<key>OutgoingMailServerPortNumber</key><integer>465</integer>
			<key>OutgoingMailServerUseSSL</key><true/>
			<key>OutgoingMailServerUsername</key><string>%[1]s</string>
			<key>OutgoingPasswordSameAsIncomingPassword</key><true/>
		</dict>
	</array>
	<key>PayloadDisplayName</key><string>E-Mail %[1]s</string>
	<key>PayloadIdentifier</key><string>mailheim.%[1]s</string>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadUUID</key><string>%[5]s</string>
	<key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`, esc(u.Address), esc(name), esc(cfg.Hostname), uuid(), uuid())
}

// --- Serverbetrieb ---

const (
	maxConns      = 500
	maxConnsPerIP = 30
)

// listen nimmt Verbindungen an und begrenzt deren Zahl insgesamt und pro IP-Adresse.
func listen(wg *sync.WaitGroup, name, addr string, tlsCfg *tls.Config, h func(net.Conn)) (net.Listener, error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		l = tls.NewListener(l, tlsCfg)
	}
	log.Printf("%s lauscht auf %s", name, addr)
	var mu sync.Mutex
	perIP := map[string]int{}
	total := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			ip := limKey(remoteIP(c)) // IPv6 je /64: ein Anschluss hat das ganze Netz
			mu.Lock()
			if total >= maxConns || perIP[ip] >= maxConnsPerIP {
				mu.Unlock()
				c.Close()
				continue
			}
			total++
			perIP[ip]++
			mu.Unlock()
			go func() {
				defer func() {
					if r := recover(); r != nil { // ein Fehler in einer Sitzung darf den Server nicht beenden
						log.Printf("%s: interner Fehler in Sitzung von %s: %s", name, ip, sanitizeRemote(fmt.Sprint(r)))
						c.Close()
					}
					mu.Lock()
					total--
					if perIP[ip]--; perIP[ip] <= 0 {
						delete(perIP, ip)
					}
					mu.Unlock()
				}()
				c.SetDeadline(time.Now().Add(time.Minute))
				h(c)
			}()
		}
	}()
	return l, nil
}

func serve(cfg *Config, acc *Accounts) {
	log.SetFlags(log.LstdFlags | log.LUTC)
	ring := newLogRing(500)
	log.SetOutput(io.MultiWriter(os.Stderr, ring))
	if err := cfg.validateSettings(); err != nil {
		fatal("Konfiguration %s ist fehlerhaft:\n%v", cfg.file, err)
	}
	store := newCfgStore(cfg)
	cm, err := newCertManager(store)
	if err != nil {
		fatal("TLS: %v", err)
	}
	// Die Maildienste erhalten nur ein vertrauenswürdiges Zertifikat. Fehlt es,
	// bleiben sie aus; allein die Weboberfläche startet (selbstsigniert), damit
	// dort ein Zertifikat eingerichtet werden kann.
	var tlsCfg *tls.Config
	if cm.mailTLS {
		tlsCfg = newTLSConfig(cm.mailCert)
	}
	mailOK := tlsCfg != nil || cfg.AllowInsecureAuth
	if !mailOK {
		log.Print("WARNUNG: kein vertrauenswürdiges TLS-Zertifikat vorhanden – die Maildienste (SMTP, IMAP) bleiben aus, nur die Weboberfläche startet.")
	}
	if cfg.AllowInsecureAuth {
		log.Print("WARNUNG: allow_insecure_auth ist aktiv – Passwörter können unverschlüsselt übertragen werden. Nur für lokale Tests!")
	}
	if os.Geteuid() == 0 {
		log.Print("WARNUNG: Server läuft als root. Empfohlen ist ein eigener Dienstnutzer (siehe mailheim.service).")
	}
	store2 := newMailStore(cfg.path("mail"))
	queue, err := newQueue(cfg)
	if err != nil {
		fatal("%v", err)
	}
	local := func(user, from string, raw []byte, junk bool) error {
		us, err := store2.User(user)
		if err != nil {
			return err
		}
		msg := append([]byte("Return-Path: <"+from+">\r\n"), raw...)
		box := us.Get("INBOX")
		if junk {
			if us.Get("Junk") == nil { // vom Nutzer gelöscht: neu anlegen
				us.Create("Junk")
			}
			if j := us.Get("Junk"); j != nil {
				box = j
			}
		}
		if _, err := box.Append(msg, nil, time.Now()); err != nil {
			return err
		}
		if u, ok := acc.User(user); ok && !junk {
			go pushNewMail(u, raw)
		}
		return nil
	}
	queue.bounce = func(to string, raw []byte) {
		for _, u := range acc.Resolve(to) {
			if err := local(u, "", raw, false); err != nil {
				log.Printf("queue: Rückläufer an %s nicht zustellbar: %v", u, err)
			}
		}
	}
	lim := newLimiter()
	spam := newSpamFilter(cfg, acc, store2, netDNS{net.DefaultResolver})
	if !cfg.Spam.Enabled {
		log.Print("Spamschutz ist abgeschaltet")
	}
	sm := &smtpServer{cfg: cfg, acc: acc, tlsCfg: tlsCfg, lim: lim, local: local, queue: queue, spam: spam}
	im := &imapServer{cfg: cfg, acc: acc, store: store2, tlsCfg: tlsCfg, lim: lim}

	var wg sync.WaitGroup
	var ls []net.Listener
	var states []listenerState
	add := func(name, label, addr string, implicit bool, h func(net.Conn)) {
		st := listenerState{Name: label, Addr: addr}
		switch {
		case off(addr):
			st.Addr, st.State = "–", "abgeschaltet"
		case !mailOK:
			st.State = "aus: kein vertrauenswürdiges Zertifikat"
		case implicit && tlsCfg == nil:
			st.State = "aus: ohne Zertifikat kein TLS"
		default:
			// Auch bei implizitem TLS nimmt der Lauscher die rohe Verbindung an; den
			// TLS-Aufbau macht der Dienst selbst, damit Fehlschläge protokolliert werden.
			if l, err := listen(&wg, name, addr, nil, h); err != nil {
				// Kein Abbruch: die Weboberfläche muss erreichbar bleiben, um die Adresse zu korrigieren.
				log.Printf("FEHLER: %s kann nicht auf %s lauschen: %v", name, addr, err)
				st.State = "Fehler: " + err.Error()
			} else {
				ls = append(ls, l)
				st.State, st.Up = "läuft", true
			}
		}
		states = append(states, st)
	}
	add("smtp", "SMTP-Empfang", cfg.ListenSMTP, false, func(c net.Conn) { sm.handle(c, false, false) })
	add("submission", "Versand (STARTTLS)", cfg.ListenSubmission, false, func(c net.Conn) { sm.handle(c, true, false) })
	add("smtps", "Versand (TLS)", cfg.ListenSMTPS, true, func(c net.Conn) { sm.handle(c, true, true) })
	add("imap", "IMAP (STARTTLS)", cfg.ListenIMAP, false, func(c net.Conn) { im.handle(c, false) })
	add("imaps", "IMAP (TLS)", cfg.ListenIMAPS, true, func(c net.Conn) { im.handle(c, true) })

	restart := make(chan struct{}, 1)
	var web *http.Server
	if !off(cfg.ListenAdmin) {
		web = startWeb(&webServer{store: store, cfg: cfg, acc: acc, lim: lim, cm: cm, queue: queue, ring: ring,
			spam: spam, listeners: states, restart: func() {
				select {
				case restart <- struct{}{}:
				default:
				}
			}})
	}

	if web == nil && len(ls) == 0 {
		// Nichts läuft: weder ein Maildienst noch die Weboberfläche. Ein Prozess, der
		// nichts anbietet, würde nur einen laufenden Dienst vortäuschen.
		fatal("kein Dienst konnte gestartet werden (Maildienste und Weboberfläche sind aus oder ihre Adressen nicht belegbar) – Konfiguration %s prüfen", cfg.file)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go queue.run(ctx)
	go spam.trainLoop(ctx)
	go cm.renewLoop(ctx)
	select {
	case <-ctx.Done():
		log.Print("beende Server")
		for _, l := range ls {
			l.Close()
		}
		wg.Wait()
	case <-restart:
		// Neustart: Dienste schließen, der Antwort an den Browser eine Sekunde
		// Zeit geben, dann das eigene Programm mit denselben Argumenten neu starten.
		log.Print("Neustart: beende Dienste und starte neu")
		for _, l := range ls {
			l.Close()
		}
		time.Sleep(time.Second)
		stop()
		if web != nil {
			web.Close()
		}
		queue.waitIdle(5 * time.Second)
		exe := selfPath()
		err := syscall.Exec(exe, os.Args, os.Environ())
		fatal("Neustart fehlgeschlagen (%s): %v", exe, err)
	}
}

// selfPath liefert den Pfad des eigenen Programms. Wurde die Datei im Betrieb
// ersetzt (Update), startet der Neustart die neue Fassung.
func selfPath() string {
	exe, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	if _, err := os.Stat(exe); err != nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
	}
	return exe
}
