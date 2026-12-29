// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type smtpServer struct {
	cfg    *Config
	acc    *Accounts
	tlsCfg *tls.Config
	lim    *limiter
	local  func(user, from string, raw []byte, junk bool) error // Zustellung in ein lokales Postfach
	queue  *Queue
	spam   *spamFilter // nil: kein Spamschutz
}

type smtpConn struct {
	srv        *smtpServer
	conn       net.Conn
	br         *bufio.Reader
	bw         *bufio.Writer
	submission bool
	secure     bool
	ip         string
	helo       string
	authUser   string
	from       string
	haveFrom   bool
	local      []string // lokale Zielpostfächer
	remote     []string // fremde Empfänger (nur nach Anmeldung)
	spam       *spamSession
	rcptAddrs  []string // Empfänger laut Umschlag (für die Spamprüfung)
	onlyCatch  bool     // alle lokalen Empfänger nur über Catch-all erreichbar
}

const pregreetWait = 3 * time.Second

// Fristen gegen Verbindungen, die nur Plätze belegen (Slowloris, „NOOP alle 4 Minuten“):
// (Variablen nur, damit Tests sie verkürzen können.)
var (
	smtpPreAuthLimit = 60 * time.Second // Submission: ab Verbindungsaufbau bis zur Anmeldung
	smtpPreMailLimit = 2 * time.Minute  // Port 25 (ohne Anmeldung): bis zum ersten MAIL FROM
	smtpSessionLimit = 30 * time.Minute // jede Sitzung insgesamt
)

const smtpMaxIdleCmds = 20 // NOOP/RSET/HELP/VRFY/EHLO ohne Fortschritt

// Gleichzeitige DATA-Übertragungen begrenzen: jede hält bis zur Größengrenze
// (max_message_mb) Arbeitsspeicher. Ohne Grenze könnten Fremde über Port 25 mit
// vielen parallelen Verbindungen den Speicher des Rechners füllen. Angemeldete Nutzer
// haben einen eigenen Vorrat, damit eigener Versand dabei nicht blockiert wird.
var (
	smtpDataMax      = 8 // ohne Anmeldung, insgesamt
	smtpDataMaxPerIP = 2 // ohne Anmeldung, je Adresse (IPv6 je /64)
	smtpDataMaxAuth  = 4 // angemeldete Nutzer, insgesamt
)

// Fristen während DATA (Variablen nur, damit Tests sie verkürzen können).
var (
	smtpDataLimit         = 10 * time.Minute // eine Übertragung insgesamt
	smtpDataIdle          = 45 * time.Second // höchstens so lange ohne neue Daten
	smtpDataMinRate int64 = 2048             // Bytes je Sekunde im Mittel, nach der ersten Frist
)

var errTooSlow = errors.New("Übertragung zu langsam")

var dataGate = struct {
	sync.Mutex
	unauth, auth int
	perIP        map[string]int
}{perIP: map[string]int{}}

// acquireData reserviert einen Platz für eine DATA-Übertragung.
func acquireData(ip string, authenticated bool) (release func(), ok bool) {
	k := limKey(ip)
	g := &dataGate
	g.Lock()
	defer g.Unlock()
	if authenticated {
		if g.auth >= smtpDataMaxAuth {
			return nil, false
		}
		g.auth++
		return func() { g.Lock(); g.auth--; g.Unlock() }, true
	}
	if g.unauth >= smtpDataMax || g.perIP[k] >= smtpDataMaxPerIP {
		return nil, false
	}
	g.unauth++
	g.perIP[k]++
	return func() {
		g.Lock()
		g.unauth--
		if g.perIP[k]--; g.perIP[k] <= 0 {
			delete(g.perIP, k)
		}
		g.Unlock()
	}, true
}

const (
	smtpTimeout  = 5 * time.Minute
	smtpMaxRcpt  = 100
	smtpMaxLine  = 4096
	smtpMaxFails = 20
)

func (srv *smtpServer) handle(conn net.Conn, submission, secure bool) {
	c := &smtpConn{srv: srv, conn: conn, submission: submission, secure: secure, ip: remoteIP(conn)}
	defer func() { c.conn.Close() }() // bei TLS mit close_notify
	if secure {
		tc, ok := tlsHandshake("smtps", conn, srv.tlsCfg, c.ip, false)
		if !ok {
			return
		}
		c.conn = tc
	}
	c.br, c.bw = bufio.NewReaderSize(c.conn, 65536), bufio.NewWriter(c.conn)
	if submission && srv.lim.blocked(c.ip) {
		c.reply(421, "Too many failed logins, try again later")
		c.bw.Flush()
		return
	}
	if !submission {
		c.spam = srv.spam.session(c.ip)
	}
	if c.spam != nil && c.spam.checkIP {
		// Frühstarter: echte Mailserver warten auf die Begrüßung, viele Spam-Programme nicht.
		c.conn.SetReadDeadline(time.Now().Add(pregreetWait))
		if _, err := c.br.Peek(1); err == nil {
			log.Printf("smtp: Frühstarter abgewiesen ip=%s", c.ip)
			srv.spam.record(spamDecision{Time: time.Now(), IP: c.ip, Action: "Frühstarter"})
			c.reply(554, "5.5.1 Protocol error: client sent data before greeting")
			c.bw.Flush()
			return
		}
		c.conn.SetReadDeadline(time.Time{})
	}
	c.reply(220, srv.cfg.Hostname+" ESMTP")
	bad, idle := 0, 0
	start := time.Now()
	sawMail := false
	for {
		if c.bw.Flush() != nil {
			return
		}
		// Frist je Befehl, aber nie über die Sitzungsgrenzen hinaus.
		limit := start.Add(smtpSessionLimit)
		switch {
		case submission && c.authUser == "":
			limit = start.Add(smtpPreAuthLimit)
		case !submission && !sawMail:
			limit = start.Add(smtpPreMailLimit)
		}
		if time.Now().After(limit) {
			c.reply(421, "4.4.2 Session time limit reached")
			c.bw.Flush()
			return
		}
		dl := time.Now().Add(smtpTimeout)
		if dl.After(limit) {
			dl = limit
		}
		conn.SetDeadline(dl)
		line, err := c.br.ReadSlice('\n')
		if err != nil {
			var ne net.Error
			switch {
			case errors.Is(err, bufio.ErrBufferFull):
				c.reply(500, "Line too long")
			case errors.As(err, &ne) && ne.Timeout():
				conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				c.reply(421, "4.4.2 "+srv.cfg.Hostname+" Timeout, closing connection")
			}
			c.bw.Flush()
			return
		}
		if len(line) > smtpMaxLine {
			c.reply(500, "Line too long")
			continue
		}
		cmdline := strings.TrimRight(string(line), "\r\n")
		verb, arg, _ := strings.Cut(cmdline, " ")
		verb = strings.ToUpper(verb)
		switch verb {
		case "NOOP", "RSET", "HELP", "VRFY", "EXPN", "EHLO", "HELO":
			if idle++; idle > smtpMaxIdleCmds {
				c.reply(421, "4.7.0 Too many commands without progress")
				c.bw.Flush()
				return
			}
		case "MAIL":
			sawMail = true
		}
		ok, quit := c.command(verb, strings.TrimSpace(arg))
		if verb == "DATA" && ok {
			idle = 0 // nur eine angenommene Nachricht gilt als Fortschritt
		}
		if quit {
			c.bw.Flush()
			return
		}
		if !ok {
			if bad++; bad > smtpMaxFails { // Schutz gegen Abtasten und Protokollmissbrauch
				c.reply(421, "Too many errors")
				c.bw.Flush()
				return
			}
		}
	}
}

func (c *smtpConn) reply(code int, lines ...string) {
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		fmt.Fprintf(c.bw, "%d%s%s\r\n", code, sep, l)
	}
}

func (c *smtpConn) reset() {
	c.from, c.haveFrom, c.local, c.remote, c.rcptAddrs, c.onlyCatch = "", false, nil, nil, nil, false
}

func (c *smtpConn) authAllowed() bool {
	return c.submission && (c.secure || c.srv.cfg.AllowInsecureAuth)
}

func (c *smtpConn) command(verb, arg string) (ok, quit bool) {
	cfg := c.srv.cfg
	switch verb {
	case "EHLO", "HELO":
		if arg == "" {
			c.reply(501, "Hostname required")
			return false, false
		}
		c.helo = arg
		c.reset()
		if verb == "HELO" {
			c.reply(250, cfg.Hostname)
			return true, false
		}
		ext := []string{cfg.Hostname, "PIPELINING", "8BITMIME", fmt.Sprintf("SIZE %d", cfg.maxBytes())}
		if !c.secure && c.srv.tlsCfg != nil {
			ext = append(ext, "STARTTLS")
		}
		if c.authAllowed() {
			ext = append(ext, "AUTH PLAIN LOGIN")
		}
		c.reply(250, ext...)
	case "STARTTLS":
		if c.secure || c.srv.tlsCfg == nil {
			c.reply(503, "STARTTLS not available")
			return false, false
		}
		c.reply(220, "Ready to start TLS")
		c.bw.Flush()
		svc := "smtp"
		if c.submission {
			svc = "submission"
		}
		tc, ok := tlsHandshake(svc, c.conn, c.srv.tlsCfg, c.ip, !c.submission)
		if !ok {
			return false, true
		}
		// Nach STARTTLS wird der gesamte Zustand verworfen (RFC 3207), inklusive
		// bereits gepufferter Klartext-Eingaben (Schutz vor Command Injection).
		c.conn, c.secure, c.helo = tc, true, ""
		c.br, c.bw = bufio.NewReaderSize(tc, 65536), bufio.NewWriter(tc)
		c.reset()
	case "AUTH":
		return c.auth(arg), false
	case "MAIL":
		return c.mail(arg), false
	case "RCPT":
		return c.rcpt(arg), false
	case "DATA":
		return c.data()
	case "RSET":
		c.reset()
		c.reply(250, "OK")
	case "NOOP":
		c.reply(250, "OK")
	case "VRFY", "EXPN": // keine Auskunft über existierende Adressen
		c.reply(252, "Cannot verify, but will accept message and attempt delivery")
	case "QUIT":
		c.reply(221, "Bye")
		return true, true
	default:
		c.reply(500, "Unknown command")
		return false, false
	}
	return true, false
}

func (c *smtpConn) readAuthLine() (string, bool) {
	c.bw.Flush()
	line, err := c.br.ReadSlice('\n')
	if err != nil {
		return "", false
	}
	s := strings.TrimRight(string(line), "\r\n")
	if s == "*" {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return string(b), err == nil
}

func (c *smtpConn) auth(arg string) bool {
	switch {
	case !c.submission:
		c.reply(503, "Authentication is not offered on this port")
		return false
	case !c.authAllowed():
		c.reply(538, "5.7.11 Encryption required for authentication")
		return false
	case c.authUser != "":
		c.reply(503, "Already authenticated")
		return false
	}
	mech, initial, hasInitial := strings.Cut(arg, " ")
	var user, pass string
	ok := true
	switch strings.ToUpper(mech) {
	case "PLAIN":
		var raw string
		if hasInitial {
			b, err := base64.StdEncoding.DecodeString(initial)
			raw, ok = string(b), err == nil
		} else {
			c.reply(334, "")
			raw, ok = c.readAuthLine()
		}
		f := strings.Split(raw, "\x00")
		if ok = ok && len(f) == 3; ok {
			user, pass = f[1], f[2]
		}
	case "LOGIN":
		if hasInitial { // manche Clients senden den Nutzernamen gleich mit
			b, err := base64.StdEncoding.DecodeString(initial)
			user, ok = string(b), err == nil
		} else {
			c.reply(334, "VXNlcm5hbWU6")
			user, ok = c.readAuthLine()
		}
		if ok {
			c.reply(334, "UGFzc3dvcmQ6")
			pass, ok = c.readAuthLine()
		}
	default:
		c.reply(504, "Unsupported authentication mechanism")
		return false
	}
	if !ok {
		c.reply(501, "Malformed authentication data")
		return false
	}
	release := c.srv.lim.slot(c.ip)
	defer release()
	_, known := c.srv.acc.User(user)
	if c.srv.lim.blocked(c.ip) || (known && c.srv.lim.accountBlocked(user, c.ip)) {
		log.Printf("smtp: Anmeldung von ip=%s abgewiesen (gesperrt) nutzer=%s", c.ip, c.srv.acc.logName(user))
		time.Sleep(limPause)
		c.reply(535, "5.7.8 Authentication failed")
		return false
	}
	if !c.srv.acc.Authenticate(user, pass) {
		log.Printf("smtp: Anmeldung fehlgeschlagen ip=%s nutzer=%s", c.ip, c.srv.acc.logName(user))
		accUser := ""
		if known {
			accUser = user
		}
		c.srv.lim.failLogin(c.ip, accUser, c.srv.acc.logName(user))
		c.reply(535, "5.7.8 Authentication failed")
		return false
	}
	c.srv.lim.okAs(c.ip, user)
	c.authUser = normAddr(user)
	log.Printf("smtp: Anmeldung ip=%s nutzer=%s", c.ip, c.authUser)
	c.reply(235, "2.7.0 Authentication successful")
	return true
}

// parsePath zerlegt "FROM:<a@b> PARAM=x" in Adresse und Parameter.
func parsePath(arg, prefix string) (addr string, params []string, ok bool) {
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", nil, false
	}
	rest := strings.TrimSpace(arg[len(prefix):])
	if strings.HasPrefix(rest, "<") {
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return "", nil, false
		}
		addr, rest = rest[1:end], rest[end+1:]
	} else {
		addr, rest, _ = strings.Cut(rest, " ")
	}
	if i := strings.LastIndexByte(addr, ':'); i >= 0 && strings.HasPrefix(addr, "@") {
		addr = addr[i+1:] // veraltete Source-Route ignorieren
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] <= 0x20 || addr[i] >= 0x7f || strings.IndexByte(`<>()[]\,;:"`, addr[i]) >= 0 {
			return "", nil, false
		}
	}
	if len(addr) > 254 {
		return "", nil, false
	}
	return addr, strings.Fields(rest), true
}

func (c *smtpConn) mail(arg string) bool {
	switch {
	case c.helo == "":
		c.reply(503, "Send EHLO first")
		return false
	case c.haveFrom:
		c.reply(503, "Sender already given")
		return false
	case c.submission && c.authUser == "":
		c.reply(530, "5.7.0 Authentication required")
		return false
	}
	addr, params, ok := parsePath(arg, "FROM:")
	if _, _, valid := splitAddr(addr); !ok || (addr != "" && !valid) {
		c.reply(501, "5.1.7 Invalid sender address")
		return false
	}
	for _, p := range params {
		if v, found := strings.CutPrefix(strings.ToUpper(p), "SIZE="); found {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > c.srv.cfg.maxBytes() {
				c.reply(552, "5.3.4 Message too large")
				return false
			}
		}
	}
	addr = normAddr(addr)
	// Ein angemeldeter Nutzer darf nur eigene Adressen als Absender verwenden.
	if c.submission && !c.srv.acc.CanSendAs(c.authUser, addr) {
		log.Printf("smtp: Absender abgelehnt nutzer=%s absender=%q", c.authUser, addr)
		c.reply(550, "5.7.1 Sender address not owned by authenticated user")
		return false
	}
	c.from, c.haveFrom = addr, true
	if !c.submission {
		c.spam.mailFrom(c.helo, addr)
	}
	c.reply(250, "2.1.0 OK")
	return true
}

func (c *smtpConn) rcpt(arg string) bool {
	if !c.haveFrom {
		c.reply(503, "Send MAIL first")
		return false
	}
	addr, _, ok := parsePath(arg, "TO:")
	_, dom, valid := splitAddr(addr)
	if !ok || !valid {
		c.reply(501, "5.1.3 Invalid recipient address")
		return false
	}
	if len(c.local)+len(c.remote) >= smtpMaxRcpt {
		c.reply(452, "4.5.3 Too many recipients")
		return false
	}
	addr = normAddr(addr)
	if c.srv.acc.IsLocalDomain(dom) {
		targets := c.srv.acc.Resolve(addr)
		if len(targets) == 0 {
			c.reply(550, "5.1.1 No such user here")
			return false
		}
		if !c.submission && c.spam.greylist(addr) {
			log.Printf("smtp: Greylisting ip=%s von=%q an=%q", c.ip, c.from, addr)
			c.srv.spam.record(spamDecision{Time: time.Now(), IP: c.ip, From: c.from, To: addr, Action: "Greylisting", Score: c.spam.score(), Reasons: c.spam.conn})
			c.reply(451, "4.7.1 Greylisted, please try again later")
			return false
		}
		catch := c.srv.acc.viaCatchAll(addr)
		if len(c.rcptAddrs) == 0 {
			c.onlyCatch = catch
		} else {
			c.onlyCatch = c.onlyCatch && catch
		}
		c.rcptAddrs = append(c.rcptAddrs, addr)
		for _, t := range targets {
			if !slices.Contains(c.local, t) {
				c.local = append(c.local, t)
			}
		}
	} else if c.submission && c.authUser != "" {
		c.remote = append(c.remote, addr)
	} else {
		log.Printf("smtp: Relay-Versuch abgelehnt ip=%s empfaenger=%q", c.ip, addr)
		c.reply(554, "5.7.1 Relay access denied")
		return false
	}
	c.reply(250, "2.1.5 OK")
	return true
}

// readData liest den Nachrichtentext bis zur Zeile "." (RFC 5321, 4.5.2).
//
// Gegen "SMTP Smuggling": Als Ende gilt ausschließlich <CR><LF>.<CR><LF> – die Zeile "."
// zählt nur, wenn die Zeile davor mit CRLF endete. Ein Punkt nach einem nackten LF
// ("\n.\r\n") oder nackten CR ("\r.\r\n") ist Nachrichtentext; was danach kommt, wird
// also nie als Befehl ausgeführt. Nackte LF und CR (RFC 5321, 2.3.8: nicht erlaubt)
// werden gemeldet, die Nachricht dann abgelehnt – so kann auch kein nachgelagerter Server
// sie anders deuten.
//
// progress (darf nil sein) wird nach jedem Stück mit der bisher gelesenen Menge aufgerufen
// und bricht mit false ab.
func readData(br *bufio.Reader, max int64, progress func(total int64) bool) (data []byte, tooBig, bareLF bool, err error) {
	var buf bytes.Buffer
	lineStart := true // Beginn einer Zeile …
	prevCRLF := true  // … deren Vorgängerzeile mit CRLF endete (oder Beginn von DATA)
	var total int64
	prevCR := false // letztes Zeichen des vorigen Stücks war CR
	for {
		chunk, rerr := br.ReadSlice('\n')
		if total += int64(len(chunk)); progress != nil && !progress(total) {
			return nil, false, false, errTooSlow
		}
		complete := rerr == nil
		if rerr != nil && !errors.Is(rerr, bufio.ErrBufferFull) {
			return nil, false, false, rerr
		}
		if lineStart && prevCRLF && complete && string(chunk) == ".\r\n" {
			return buf.Bytes(), tooBig, bareLF, nil
		}
		// nackte CR: CR, auf das kein LF folgt (auch über Stückgrenzen hinweg)
		for i, b := range chunk {
			if b != '\r' {
				continue
			}
			if i+1 < len(chunk) {
				if chunk[i+1] != '\n' {
					bareLF = true
				}
			} else if complete { // (kann nicht vorkommen: ein vollständiges Stück endet auf LF)
				bareLF = true
			}
		}
		if prevCR && len(chunk) > 0 && chunk[0] != '\n' {
			bareLF = true
		}
		var lineCRLF bool
		if complete {
			lineCRLF = bytes.HasSuffix(chunk, []byte("\r\n")) || (prevCR && len(chunk) == 1)
			if !lineCRLF {
				bareLF = true // nacktes LF
			}
		}
		body := chunk
		if lineStart && len(body) > 0 && body[0] == '.' {
			body = body[1:] // Punkt-Verdopplung rückgängig machen
		}
		if !tooBig {
			buf.Write(body)
			if int64(buf.Len()) > max {
				tooBig = true
				buf.Reset()
			}
		}
		prevCR = len(chunk) > 0 && chunk[len(chunk)-1] == '\r'
		lineStart = complete
		if complete {
			prevCRLF = lineCRLF
		}
	}
}

func (c *smtpConn) data() (ok, quit bool) {
	if len(c.local)+len(c.remote) == 0 {
		c.reply(503, "No valid recipients")
		return false, false
	}
	release, ok := acquireData(c.ip, c.authUser != "")
	if !ok {
		log.Printf("smtp: DATA abgewiesen ip=%s (zu viele gleichzeitige Übertragungen)", c.ip)
		c.reply(452, "4.3.1 Too many concurrent transfers, try again later")
		return false, false
	}
	defer release()
	c.reply(354, "End data with <CR><LF>.<CR><LF>")
	c.bw.Flush()
	// Die Plätze für DATA sind knapp. Wer nichts oder nur tröpfchenweise sendet, verliert
	// seinen; sonst könnten wenige Verbindungen den Empfang für alle anderen anhalten.
	begin := time.Now()
	end := begin.Add(smtpDataLimit)
	extend := func() {
		dl := time.Now().Add(smtpDataIdle)
		if dl.After(end) {
			dl = end
		}
		c.conn.SetDeadline(dl)
	}
	extend()
	body, tooBig, bareLF, err := readData(c.br, c.srv.cfg.maxBytes(), func(total int64) bool {
		if el := time.Since(begin); el > smtpDataIdle && total < int64(el.Seconds())*smtpDataMinRate {
			return false
		}
		extend()
		return true
	})
	if err != nil {
		log.Printf("smtp: DATA abgebrochen ip=%s nach %s: %v", c.ip, time.Since(begin).Round(time.Second), err)
		return false, true
	}
	defer c.reset()
	switch {
	case tooBig:
		c.reply(552, "5.3.4 Message too large")
		return false, false
	case bareLF:
		c.reply(550, "5.6.0 Bare CR or LF line endings are not accepted")
		return false, false
	case bytes.Count(body[:headerEnd(body)], []byte("\nReceived:")) > 50:
		c.reply(554, "5.4.6 Mail loop detected")
		return false, false
	}
	proto := "ESMTP"
	if c.secure {
		proto += "S"
	}
	client := fmt.Sprintf("%s ([%s])", c.helo, c.ip)
	if c.authUser != "" {
		proto += "A"
		client = "authenticated client" // IP-Adresse der eigenen Nutzer nicht nach außen tragen
	}
	junk := false
	var spamHdr []byte
	if !c.submission {
		body = stripSpamHeaders(body, c.srv.cfg.Hostname)
		if c.spam != nil {
			v := c.spam.evaluate(body, c.rcptAddrs, c.onlyCatch)
			hh := parseHeader(body[:headerEnd(body)])
			subj, _ := wordDecoder.DecodeHeader(hh.Get("Subject"))
			c.srv.spam.record(spamDecision{Time: time.Now(), IP: c.ip, From: c.from, To: strings.Join(c.rcptAddrs, ", "),
				Subject: truncRunes(sanitizeHeader(subj), 120), Score: v.Score, Action: v.Action, Reasons: v.Reasons})
			if v.Action == "abgelehnt" {
				log.Printf("smtp: als Spam abgelehnt ip=%s von=%q punkte=%.1f", c.ip, c.from, v.Score)
				c.reply(550, v.Message)
				return false, false
			}
			junk, spamHdr = v.Action == "Junk", v.Header
		}
	}
	id := randHex(8)
	recv := fmt.Sprintf("Received: from %s\r\n\tby %s with %s id %s;\r\n\t%s\r\n",
		sanitizeHeader(client), c.srv.cfg.Hostname, proto, id, time.Now().Format(time.RFC1123Z))
	msg := append(append([]byte(recv), spamHdr...), body...)
	for _, u := range c.local {
		if err := c.srv.local(u, c.from, msg, junk); err != nil {
			log.Printf("smtp: Zustellung an %s fehlgeschlagen: %v", u, err)
			c.reply(451, "4.3.0 Temporary local error, try again later")
			return false, false
		}
	}
	if len(c.remote) > 0 {
		if err := c.srv.queue.Enqueue(c.from, c.remote, msg); err != nil {
			log.Printf("smtp: Warteschlange: %v", err)
			c.reply(451, "4.3.0 Temporary local error, try again later")
			return false, false
		}
	}
	log.Printf("smtp: angenommen id=%s von=%q lokal=%d extern=%d bytes=%d junk=%t", id, c.from, len(c.local), len(c.remote), len(msg), junk)
	c.reply(250, "2.0.0 OK queued as "+id)
	return true, false
}

func truncRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// sanitizeHeader entfernt Steuerzeichen, damit fremde Eingaben keine Kopfzeilen einschleusen.
func sanitizeHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
