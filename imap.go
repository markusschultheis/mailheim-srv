// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type imapServer struct {
	cfg    *Config
	acc    *Accounts
	store  *MailStore
	tlsCfg *tls.Config
	lim    *limiter
}

type session struct {
	srv      *imapServer
	conn     net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	secure   bool
	ip       string
	user     string
	us       *UserStore
	mb       *Mailbox
	view     []uint32 // Sequenznummer-1 -> UID, so wie der Client sie zuletzt kennt
	readOnly bool
	lastSeq  uint64
	notify   chan struct{}
	quit     bool
}

// Vor der Anmeldung kurze Fristen (Variablen nur, damit Tests sie verkürzen können).
var (
	imapPreAuthIdle = 30 * time.Second // je Befehl
	imapPreAuthMax  = 60 * time.Second // insgesamt ab Verbindungsaufbau, durch nichts verlängerbar
)

const (
	imapIdleTimeout = 30 * time.Minute // angemeldet (RFC 9051: mindestens 30 Minuten)

	imapPreAuthLit = 4096
)

func (srv *imapServer) handle(conn net.Conn, secure bool) {
	s := &session{srv: srv, conn: conn, secure: secure, ip: remoteIP(conn), notify: make(chan struct{}, 1)}
	defer func() {
		s.unselect()
		conn.Close()
	}()
	if secure {
		tc, ok := tlsHandshake("imaps", conn, srv.tlsCfg, s.ip, false)
		if !ok {
			return
		}
		s.conn, conn = tc, tc
	}
	s.br, s.bw = bufio.NewReaderSize(conn, 65536), bufio.NewWriterSize(conn, 65536)
	if srv.lim.blocked(s.ip) {
		s.send("* BYE Too many failed logins, try again later")
		s.bw.Flush()
		return
	}
	s.send("* OK [CAPABILITY " + s.caps() + "] " + srv.cfg.Hostname + " ready")
	start := time.Now()
	for !s.quit {
		if s.bw.Flush() != nil {
			return
		}
		if s.user == "" {
			// Unangemeldete Verbindungen dürfen keine Plätze über Minuten belegen.
			if time.Since(start) > imapPreAuthMax {
				s.send("* BYE Login timeout")
				s.bw.Flush()
				return
			}
			dl := time.Now().Add(imapPreAuthIdle)
			if end := start.Add(imapPreAuthMax); dl.After(end) {
				dl = end
			}
			conn.SetDeadline(dl)
		} else {
			conn.SetDeadline(time.Now().Add(imapIdleTimeout))
		}
		line, lits, err := s.readCommand()
		if err != nil {
			var ne net.Error
			switch {
			case errors.Is(err, errTooBig):
				s.send("* BYE Command or literal too large")
			case errors.As(err, &ne) && ne.Timeout():
				// Frist abgelaufen: Verabschiedung kurz senden (eigene kurze Schreibfrist).
				conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				if s.user == "" {
					s.send("* BYE Login timeout")
				} else {
					s.send("* BYE Autologout; idle for too long")
				}
			}
			s.bw.Flush()
			return
		}
		if line == nil { // bereits beantwortet (z. B. zu großes Literal)
			continue
		}
		p := &parser{b: line, lits: lits}
		tag := p.atom()
		if tag == "" || !p.space() {
			s.send("* BAD Invalid command")
			continue
		}
		cmd := strings.ToUpper(p.atom())
		uid := false
		if cmd == "UID" && p.space() {
			cmd, uid = strings.ToUpper(p.atom()), true
		}
		p.space()
		if cmd == "STARTTLS" {
			if s.secure || srv.tlsCfg == nil {
				s.send(tag + " BAD STARTTLS not available")
				continue
			}
			s.send(tag + " OK Begin TLS negotiation now")
			s.bw.Flush()
			tc, ok := tlsHandshake("imap", conn, srv.tlsCfg, s.ip, false)
			if !ok {
				return
			}
			s.conn, conn, s.secure = tc, tc, true
			s.br, s.bw = bufio.NewReaderSize(tc, 65536), bufio.NewWriterSize(tc, 65536)
			continue
		}
		resp := s.dispatch(tag, cmd, uid, p)
		if s.mb != nil {
			// EXPUNGE-Meldungen sind während FETCH/STORE/SEARCH ohne UID nicht erlaubt (RFC 3501, 7.4.1).
			s.sync(uid || (cmd != "FETCH" && cmd != "STORE" && cmd != "SEARCH"))
		}
		s.send(tag + " " + resp)
	}
	s.bw.Flush()
}

func (s *session) send(line string) { s.bw.WriteString(line + "\r\n") }

func (s *session) caps() string {
	c := "IMAP4rev1 LITERAL+ SASL-IR IDLE NAMESPACE UIDPLUS MOVE UNSELECT CHILDREN SPECIAL-USE ID"
	if s.user != "" {
		return c
	}
	if !s.secure && s.srv.tlsCfg != nil {
		c += " STARTTLS"
	}
	if s.secure || s.srv.cfg.AllowInsecureAuth {
		return c + " AUTH=PLAIN"
	}
	return c + " LOGINDISABLED"
}

var errTooBig = errors.New("too big")

func (s *session) readLine() ([]byte, error) {
	line, err := s.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, errTooBig
	}
	if err != nil {
		return nil, err
	}
	return bytes.Clone(bytes.TrimRight(line, "\r\n")), nil
}

// readCommand liest ein vollständiges Kommando. Literale ({n} bzw. {n+}) werden
// eingelesen und in der Zeile durch einen Platzhalter \x00<index>\x00 ersetzt.
func (s *session) readCommand() ([]byte, [][]byte, error) {
	var buf []byte
	var lits [][]byte
	total := 0
	for {
		line, err := s.readLine()
		if err != nil {
			return nil, nil, err
		}
		line = bytes.ReplaceAll(line, []byte{0}, []byte("?"))
		n, plus, cut, ok := trailingLiteral(line)
		if !ok {
			return append(buf, line...), lits, nil
		}
		buf = append(buf, line[:cut]...)
		limit := s.srv.cfg.maxBytes()
		if s.user == "" {
			limit = imapPreAuthLit
		}
		total += n + len(line) // auch die Zeilen selbst zählen, sonst wären sie ohne Anmeldung unbegrenzt
		if int64(total) > limit || len(lits) >= 64 {
			if plus { // Daten folgen ohne Rückfrage: Verbindung beenden
				return nil, nil, errTooBig
			}
			tag, _, _ := bytes.Cut(buf, []byte(" "))
			s.send(string(tag) + " NO [TOOBIG] Message or literal too large")
			return nil, nil, nil
		}
		if !plus {
			s.send("+ Ready for literal data")
			if err := s.bw.Flush(); err != nil {
				return nil, nil, err
			}
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(s.br, data); err != nil {
			return nil, nil, err
		}
		buf = append(buf, fmt.Sprintf("\x00%d\x00", len(lits))...)
		lits = append(lits, data)
	}
}

func trailingLiteral(line []byte) (n int, plus bool, cut int, ok bool) {
	if len(line) < 3 || line[len(line)-1] != '}' {
		return
	}
	i := bytes.LastIndexByte(line, '{')
	if i < 0 {
		return
	}
	num := string(line[i+1 : len(line)-1])
	if strings.HasSuffix(num, "+") {
		num, plus = num[:len(num)-1], true
	}
	v, err := strconv.ParseUint(num, 10, 31)
	if err != nil {
		return 0, false, 0, false
	}
	return int(v), plus, i, true
}

// --- Parser für Kommandoargumente ---

type parser struct {
	b    []byte
	i    int
	lits [][]byte
}

func (p *parser) eof() bool { return p.i >= len(p.b) }
func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.b[p.i]
}
func (p *parser) space() bool {
	n := p.i
	for !p.eof() && p.b[p.i] == ' ' {
		p.i++
	}
	return p.i > n
}
func (p *parser) eat(c byte) bool {
	if p.peek() == c && !p.eof() {
		p.i++
		return true
	}
	return false
}
func (p *parser) atom() string {
	n := p.i
	for !p.eof() {
		if c := p.b[p.i]; c == ' ' || c == '(' || c == ')' || c == 0 || c == '"' {
			break
		}
		p.i++
	}
	return string(p.b[n:p.i])
}
func (p *parser) literal() ([]byte, bool) {
	if p.peek() != 0 || p.eof() {
		return nil, false
	}
	end := bytes.IndexByte(p.b[p.i+1:], 0)
	if end < 0 {
		return nil, false
	}
	idx, err := strconv.Atoi(string(p.b[p.i+1 : p.i+1+end]))
	if err != nil || idx >= len(p.lits) {
		return nil, false
	}
	p.i += end + 2
	return p.lits[idx], true
}
func (p *parser) astring() (string, bool) {
	if p.eof() {
		return "", false
	}
	switch p.b[p.i] {
	case 0:
		l, ok := p.literal()
		return string(l), ok
	case '"':
		var out []byte
		for p.i++; !p.eof(); p.i++ {
			c := p.b[p.i]
			if c == '\\' && p.i+1 < len(p.b) {
				p.i++
				c = p.b[p.i]
			} else if c == '"' {
				p.i++
				return string(out), true
			}
			out = append(out, c)
		}
		return "", false
	}
	a := p.atom()
	return a, a != ""
}

// flagList liest "(a b c)" oder eine nackte, durch Leerzeichen getrennte Liste.
func (p *parser) flagList() []string {
	paren := p.eat('(')
	var out []string
	for {
		p.space()
		if p.eof() || p.peek() == ')' || p.peek() == 0 || p.peek() == '"' {
			break
		}
		if a := p.atom(); a != "" {
			out = append(out, a)
		} else {
			break
		}
	}
	if paren {
		p.eat(')')
	}
	return out
}

// --- Sequenzmengen ---

type seqRange struct{ lo, hi uint32 } // 0 steht für '*'

func parseSeqSet(s string) ([]seqRange, bool) {
	num := func(x string) (uint32, bool) {
		if x == "*" {
			return 0, true
		}
		v, err := strconv.ParseUint(x, 10, 32)
		return uint32(v), err == nil && v > 0
	}
	var out []seqRange
	for _, f := range strings.Split(s, ",") {
		a, b, isRange := strings.Cut(f, ":")
		lo, ok := num(a)
		hi := lo
		if isRange && ok {
			hi, ok = num(b)
		}
		if !ok {
			return nil, false
		}
		out = append(out, seqRange{lo, hi})
	}
	return out, len(out) > 0
}

// resolve liefert die (0-basierten) Positionen in s.view, die zur Menge gehören.
func (s *session) resolve(set []seqRange, uid bool) []int {
	n := len(s.view)
	if n == 0 {
		return nil
	}
	max := uint32(n)
	if uid {
		max = s.view[n-1]
	}
	mark := make([]bool, n)
	for _, r := range set {
		lo, hi := r.lo, r.hi
		if lo == 0 {
			lo = max
		}
		if hi == 0 {
			hi = max
		}
		if lo > hi {
			lo, hi = hi, lo
		}
		if uid {
			for i := sort.Search(n, func(i int) bool { return s.view[i] >= lo }); i < n && s.view[i] <= hi; i++ {
				mark[i] = true
			}
		} else {
			for v := lo; v <= hi && v <= uint32(n); v++ {
				mark[v-1] = true
			}
		}
	}
	var out []int
	for i, m := range mark {
		if m {
			out = append(out, i)
		}
	}
	return out
}

func uidSetString(uids []uint32) string {
	var b strings.Builder
	for i := 0; i < len(uids); {
		j := i
		for j+1 < len(uids) && uids[j+1] == uids[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", uids[i])
		if j > i {
			fmt.Fprintf(&b, ":%d", uids[j])
		}
		i = j + 1
	}
	return b.String()
}

// --- Flags ---

var sysFlags = map[string]string{
	`\seen`: `\Seen`, `\answered`: `\Answered`, `\flagged`: `\Flagged`, `\deleted`: `\Deleted`, `\draft`: `\Draft`,
}

func canonFlags(in []string) []string {
	var out []string
	for _, f := range in {
		if c, ok := sysFlags[strings.ToLower(f)]; ok {
			out = append(out, c)
		} else if validKeyword(f) { // Schlüsselwörter wie $Forwarded
			out = append(out, f)
		}
	}
	return out
}

// validKeyword lässt nur Schlüsselwörter aus Atom-Zeichen zu (RFC 3501, 9: ohne
// Steuerzeichen, Leerzeichen, Nicht-ASCII und "(){%*\"\\]"). Sonst gelangten etwa nackte
// CR oder "{n}" in FETCH-Antworten an andere Clients desselben Postfachs.
func validKeyword(f string) bool {
	if f == "" || len(f) > 64 {
		return false
	}
	for i := 0; i < len(f); i++ {
		c := f[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte(`(){%*"\]`, c) >= 0 {
			return false
		}
	}
	return true
}

// --- Abgleich des Client-Bildes mit dem Postfach ---

func (s *session) sync(allowExpunge bool) {
	mb := s.mb
	mb.mu.Lock()
	defer mb.mu.Unlock()
	if allowExpunge {
		for i := len(s.view) - 1; i >= 0; i-- {
			if mb.findLocked(s.view[i]) == nil {
				s.send(fmt.Sprintf("* %d EXPUNGE", i+1))
				s.view = slices.Delete(s.view, i, i+1)
			}
		}
	}
	var last uint32
	if n := len(s.view); n > 0 {
		last = s.view[n-1]
	}
	known := len(s.view)
	for i := sort.Search(len(mb.idx.Msgs), func(i int) bool { return mb.idx.Msgs[i].UID > last }); i < len(mb.idx.Msgs); i++ {
		s.view = append(s.view, mb.idx.Msgs[i].UID)
	}
	if len(s.view) > known {
		s.send(fmt.Sprintf("* %d EXISTS", len(s.view)))
		s.send("* 0 RECENT")
	}
	if mb.seq != s.lastSeq {
		for i, uid := range s.view[:known] { // neue Nachrichten ruft der Client ohnehin selbst ab
			if m := mb.findLocked(uid); m != nil && m.mod > s.lastSeq {
				s.send(fmt.Sprintf("* %d FETCH (FLAGS (%s) UID %d)", i+1, strings.Join(m.Flags, " "), uid))
			}
		}
		s.lastSeq = mb.seq
	}
}

func (s *session) unselect() {
	if s.mb == nil {
		return
	}
	s.mb.mu.Lock()
	delete(s.mb.subs, s.notify)
	s.mb.mu.Unlock()
	s.mb, s.view = nil, nil
}

// --- Kommandos ---

func (s *session) dispatch(tag, cmd string, uid bool, p *parser) string {
	switch cmd {
	case "CAPABILITY":
		s.send("* CAPABILITY " + s.caps())
		return "OK CAPABILITY completed"
	case "NOOP":
		return "OK NOOP completed"
	case "ID":
		s.send(`* ID ("name" "mailheim")`)
		return "OK ID completed"
	case "LOGOUT":
		s.send("* BYE Logging out")
		s.quit = true
		return "OK LOGOUT completed"
	case "LOGIN", "AUTHENTICATE":
		if s.user != "" {
			return "BAD Already authenticated"
		}
		if !s.secure && !s.srv.cfg.AllowInsecureAuth {
			return "NO [PRIVACYREQUIRED] TLS is required before authentication"
		}
		var user, pass string
		if cmd == "LOGIN" {
			var ok1, ok2 bool
			user, ok1 = p.astring()
			p.space()
			pass, ok2 = p.astring()
			if !ok1 || !ok2 {
				return "BAD LOGIN expects user and password"
			}
		} else {
			if !strings.EqualFold(p.atom(), "PLAIN") {
				return "NO Unsupported authentication mechanism"
			}
			p.space()
			resp := p.atom()
			if resp == "" {
				s.send("+ ")
				s.bw.Flush()
				line, err := s.readLine()
				if err != nil {
					s.quit = true
					return "BAD Authentication aborted"
				}
				resp = string(line)
			}
			if resp == "=" {
				resp = ""
			}
			raw, err := base64.StdEncoding.DecodeString(resp)
			f := bytes.Split(raw, []byte{0})
			if err != nil || len(f) != 3 {
				return "BAD Invalid SASL PLAIN response"
			}
			user, pass = string(f[1]), string(f[2])
		}
		return s.login(user, pass)
	}
	if s.user == "" {
		return "BAD Please authenticate first"
	}
	switch cmd {
	case "NAMESPACE":
		s.send(`* NAMESPACE (("" "/")) NIL NIL`)
		return "OK NAMESPACE completed"
	case "ENABLE":
		return "OK ENABLE completed"
	case "SELECT", "EXAMINE":
		return s.cmdSelect(p, cmd == "EXAMINE")
	case "CREATE":
		name, _ := p.astring()
		if err := s.us.Create(name); err != nil {
			return "NO " + err.Error()
		}
		return "OK CREATE completed"
	case "DELETE":
		name, _ := p.astring()
		if err := s.us.Delete(name); err != nil {
			return "NO " + err.Error()
		}
		return "OK DELETE completed"
	case "RENAME":
		from, _ := p.astring()
		p.space()
		to, _ := p.astring()
		if err := s.us.Rename(from, to); err != nil {
			return "NO " + err.Error()
		}
		return "OK RENAME completed"
	case "SUBSCRIBE", "UNSUBSCRIBE": // alle Ordner gelten als abonniert
		return "OK " + cmd + " completed"
	case "LIST", "LSUB":
		return s.cmdList(p, cmd)
	case "STATUS":
		return s.cmdStatus(p)
	case "APPEND":
		return s.cmdAppend(p)
	case "IDLE":
		return s.cmdIdle()
	}
	if s.mb == nil {
		return "BAD Unknown command or no mailbox selected"
	}
	switch cmd {
	case "CHECK":
		return "OK CHECK completed"
	case "CLOSE", "UNSELECT":
		if cmd == "CLOSE" && !s.readOnly {
			s.expunge(nil)
		}
		s.unselect()
		return "OK " + cmd + " completed"
	case "EXPUNGE":
		if s.readOnly {
			return "NO Mailbox is read-only"
		}
		var only []seqRange
		if uid {
			var ok bool
			if only, ok = parseSeqSet(p.atom()); !ok {
				return "BAD Invalid UID set"
			}
		}
		if err := s.expunge(only); err != nil {
			return "NO " + err.Error()
		}
		return "OK EXPUNGE completed"
	case "FETCH":
		return s.cmdFetch(p, uid)
	case "STORE":
		return s.cmdStore(p, uid)
	case "SEARCH":
		return s.cmdSearch(p, uid)
	case "COPY", "MOVE":
		return s.cmdCopy(p, uid, cmd == "MOVE")
	}
	return "BAD Unknown command"
}

func (s *session) login(user, pass string) string {
	release := s.srv.lim.slot(s.ip)
	defer release()
	if s.srv.lim.blocked(s.ip) {
		s.quit = true
		return "NO Too many failed logins, try again later"
	}
	_, known := s.srv.acc.User(user)
	if known && s.srv.lim.accountBlocked(user, s.ip) {
		log.Printf("imap: Anmeldung für %s von ip=%s abgewiesen (Konto für fremde Adressen gesperrt)", normAddr(user), s.ip)
		time.Sleep(limPause)
		return "NO [AUTHENTICATIONFAILED] Invalid credentials"
	}
	if !s.srv.acc.Authenticate(user, pass) {
		log.Printf("imap: Anmeldung fehlgeschlagen ip=%s nutzer=%s", s.ip, s.srv.acc.logName(user))
		accUser := ""
		if known {
			accUser = user
		}
		s.srv.lim.failLogin(s.ip, accUser, s.srv.acc.logName(user))
		return "NO [AUTHENTICATIONFAILED] Invalid credentials"
	}
	s.srv.lim.okAs(s.ip, user)
	us, err := s.srv.store.User(user)
	if err != nil {
		log.Printf("imap: Postfach %s nicht lesbar: %v", normAddr(user), err)
		return "NO [UNAVAILABLE] Mailbox store unavailable"
	}
	s.user, s.us = normAddr(user), us
	log.Printf("imap: Anmeldung ip=%s nutzer=%s", s.ip, s.user)
	return "OK [CAPABILITY " + s.caps() + "] Logged in"
}

func (s *session) cmdSelect(p *parser, readOnly bool) string {
	name, _ := p.astring()
	s.unselect()
	mb := s.us.Get(name)
	if mb == nil {
		return "NO Mailbox does not exist"
	}
	mb.mu.Lock()
	flags := []string{`\Answered`, `\Flagged`, `\Deleted`, `\Seen`, `\Draft`}
	unseen := 0
	view := make([]uint32, len(mb.idx.Msgs))
	for i, m := range mb.idx.Msgs {
		view[i] = m.UID
		if unseen == 0 && !slices.Contains(m.Flags, `\Seen`) {
			unseen = i + 1
		}
		for _, f := range m.Flags {
			if !slices.Contains(flags, f) {
				flags = append(flags, f)
			}
		}
	}
	uidv, uidn, seq := mb.idx.UIDValidity, mb.idx.UIDNext, mb.seq
	mb.subs[s.notify] = struct{}{}
	mb.mu.Unlock()
	s.mb, s.view, s.readOnly, s.lastSeq = mb, view, readOnly, seq
	fl := strings.Join(flags, " ")
	s.send("* FLAGS (" + fl + ")")
	s.send(fmt.Sprintf("* %d EXISTS", len(view)))
	s.send("* 0 RECENT")
	if unseen > 0 {
		s.send(fmt.Sprintf("* OK [UNSEEN %d] First unseen message", unseen))
	}
	if readOnly {
		s.send("* OK [PERMANENTFLAGS ()] Read-only mailbox")
	} else {
		s.send("* OK [PERMANENTFLAGS (" + fl + ` \*)] Flags permitted`)
	}
	s.send(fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs valid", uidv))
	s.send(fmt.Sprintf("* OK [UIDNEXT %d] Predicted next UID", uidn))
	if readOnly {
		return "OK [READ-ONLY] EXAMINE completed"
	}
	return "OK [READ-WRITE] SELECT completed"
}

func (s *session) cmdList(p *parser, cmd string) string {
	ref, _ := p.astring()
	p.space()
	pat, ok := p.astring()
	if !ok {
		return "BAD " + cmd + " expects reference and pattern"
	}
	if pat == "" {
		s.send("* " + cmd + ` (\Noselect) "/" ""`)
		return "OK " + cmd + " completed"
	}
	var re strings.Builder
	re.WriteString("^")
	for _, c := range ref + pat {
		switch c {
		case '*':
			re.WriteString(".*")
		case '%':
			re.WriteString("[^/]*")
		default:
			re.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	re.WriteString("$")
	rx, err := regexp.Compile(re.String())
	if err != nil {
		return "BAD Invalid pattern"
	}
	for _, name := range s.us.List() {
		if !rx.MatchString(name) && !(name == "INBOX" && rx.MatchString(strings.ToLower(name))) {
			continue
		}
		attrs := `\HasNoChildren`
		if s.us.HasChildren(name) {
			attrs = `\HasChildren`
		}
		if su := specialUse[name]; su != "" {
			attrs += " " + su
		}
		s.send(fmt.Sprintf(`* %s (%s) "/" %s`, cmd, attrs, imapString(name)))
	}
	return "OK " + cmd + " completed"
}

func (s *session) cmdStatus(p *parser) string {
	name, _ := p.astring()
	p.space()
	mb := s.us.Get(name)
	if mb == nil {
		return "NO Mailbox does not exist"
	}
	mb.mu.Lock()
	unseen := 0
	for _, m := range mb.idx.Msgs {
		if !slices.Contains(m.Flags, `\Seen`) {
			unseen++
		}
	}
	vals := map[string]int{"MESSAGES": len(mb.idx.Msgs), "RECENT": 0, "UNSEEN": unseen,
		"UIDNEXT": int(mb.idx.UIDNext), "UIDVALIDITY": int(mb.idx.UIDValidity)}
	mb.mu.Unlock()
	var out []string
	for _, item := range p.flagList() {
		item = strings.ToUpper(item)
		if v, ok := vals[item]; ok {
			out = append(out, fmt.Sprintf("%s %d", item, v))
		}
	}
	s.send(fmt.Sprintf("* STATUS %s (%s)", imapString(mb.name), strings.Join(out, " ")))
	return "OK STATUS completed"
}

func (s *session) cmdAppend(p *parser) string {
	name, _ := p.astring()
	p.space()
	var flags []string
	if p.peek() == '(' {
		flags = canonFlags(p.flagList())
		p.space()
	}
	date := time.Now()
	if p.peek() == '"' {
		ds, _ := p.astring()
		if d, err := time.Parse("_2-Jan-2006 15:04:05 -0700", ds); err == nil {
			date = d
		}
		p.space()
	}
	data, ok := p.literal()
	if !ok {
		return "BAD APPEND expects a message literal"
	}
	mb := s.us.Get(name)
	if mb == nil {
		return "NO [TRYCREATE] Mailbox does not exist"
	}
	uid, err := mb.Append(data, flags, date)
	if err != nil {
		return "NO " + err.Error()
	}
	return fmt.Sprintf("OK [APPENDUID %d %d] APPEND completed", mb.idx.UIDValidity, uid)
}

func (s *session) cmdIdle() string {
	s.send("+ idling")
	if s.bw.Flush() != nil {
		s.quit = true
		return "BAD connection lost"
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.readLine() // jede Zeile (üblich: DONE) beendet IDLE
		done <- err
	}()
	for {
		select {
		case <-s.notify:
			if s.mb != nil {
				s.sync(true)
				s.bw.Flush()
			}
		case err := <-done:
			if err != nil {
				s.quit = true
			}
			return "OK IDLE terminated"
		}
	}
}

// expunge entfernt als gelöscht markierte Nachrichten, die dieser Client kennt.
func (s *session) expunge(only []seqRange) error {
	known := map[uint32]bool{}
	if only != nil {
		for _, i := range s.resolve(only, true) {
			known[s.view[i]] = true
		}
	} else {
		for _, u := range s.view {
			known[u] = true
		}
	}
	return s.mb.Remove(func(m *Msg) bool { return known[m.UID] && slices.Contains(m.Flags, `\Deleted`) })
}

func (s *session) cmdStore(p *parser, uid bool) string {
	set, ok := parseSeqSet(p.atom())
	p.space()
	item := strings.ToUpper(p.atom())
	p.space()
	flags := canonFlags(p.flagList())
	item = strings.TrimSuffix(item, ".SILENT")
	var op byte
	switch item {
	case "FLAGS":
		op = '='
	case "+FLAGS":
		op = '+'
	case "-FLAGS":
		op = '-'
	}
	if !ok || op == 0 {
		return "BAD Invalid STORE arguments"
	}
	if s.readOnly {
		return "NO Mailbox is read-only"
	}
	var uids []uint32
	for _, i := range s.resolve(set, uid) {
		uids = append(uids, s.view[i])
	}
	if err := s.mb.Store(uids, op, flags); err != nil {
		return "NO " + err.Error()
	}
	return "OK STORE completed" // die neuen Flags meldet der anschließende Abgleich
}

func (s *session) cmdCopy(p *parser, uid, move bool) string {
	set, ok := parseSeqSet(p.atom())
	p.space()
	name, ok2 := p.astring()
	if !ok || !ok2 {
		return "BAD Invalid arguments"
	}
	if move && s.readOnly {
		return "NO Mailbox is read-only"
	}
	dst := s.us.Get(name)
	if dst == nil {
		return "NO [TRYCREATE] Mailbox does not exist"
	}
	var src, dstUIDs []uint32
	for _, i := range s.resolve(set, uid) {
		u := s.view[i]
		m, ok := s.mb.Get(u)
		if !ok {
			continue
		}
		raw, err := s.mb.Read(u)
		if err != nil {
			continue
		}
		nu, err := dst.Append(raw, m.Flags, m.Date)
		if err != nil {
			return "NO " + err.Error()
		}
		src, dstUIDs = append(src, u), append(dstUIDs, nu)
	}
	code := ""
	if len(src) > 0 {
		code = fmt.Sprintf("[COPYUID %d %s %s] ", dst.idx.UIDValidity, uidSetString(src), uidSetString(dstUIDs))
	}
	if !move {
		return "OK " + code + "COPY completed"
	}
	if code != "" {
		s.send("* OK " + code + "Moved")
	}
	moved := map[uint32]bool{}
	for _, u := range src {
		moved[u] = true
	}
	if err := s.mb.Remove(func(m *Msg) bool { return moved[m.UID] }); err != nil {
		return "NO " + err.Error()
	}
	return "OK MOVE completed"
}
