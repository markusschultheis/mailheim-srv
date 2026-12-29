// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/mail"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Spamschutz für eingehende Mails (Port 25). Er arbeitet in drei Stufen:
//
//  1. Verbindung: Frühstarter (senden vor der Begrüßung) werden abgewiesen; die IP wird
//     gegen Sperrlisten (DNSBL) geprüft, dazu Reverse-DNS und HELO-Name. SPF beim MAIL FROM.
//  2. Greylisting: wer schon hier auffällt, erhält beim ersten Versuch „später erneut
//     versuchen“. Echte Mailserver tun das, Spam-Schleudern meist nicht.
//  3. Inhalt: DKIM und DMARC, Plausibilität der Kopfzeilen, der lernende Filter (Bayes)
//     und die Erlaubt-/Sperrlisten.
//
// Jede Auffälligkeit bringt Punkte. Ab junk_score landet die Mail im Ordner „Junk“, ab
// reject_score (und bei DMARC p=reject) wird sie mit einer Fehlermeldung abgelehnt – der
// Absender erfährt es also, und es entsteht kein Rückläufer-Spam.

type SpamConfig struct {
	Enabled       bool     `json:"enabled"`
	JunkScore     float64  `json:"junk_score"`
	RejectScore   float64  `json:"reject_score"` // 0 = nie ablehnen
	Greylist      bool     `json:"greylist"`
	DNSBL         []string `json:"dnsbl"`          // Zonen, optional mit Gewicht: "bl.spamcop.net=4"
	DomainBL      []string `json:"domainbl"`       // Domänen-Sperrlisten für Absender- und Linkdomänen (URIBL)
	TrustedRelays []string `json:"trusted_relays"` // Netze vorgeschalteter eigener Server: keine IP-Prüfungen
	Allow         []string `json:"allow"`          // Absender oder Domänen, die nie als Spam gelten (nur bei SPF- oder DKIM-Bestätigung)
	Block         []string `json:"block"`          // Absender, Domänen oder IP-Netze, die immer als Spam gelten
}

func defaultSpam() SpamConfig {
	return SpamConfig{Enabled: true, JunkScore: 5, RejectScore: 12, Greylist: true,
		DNSBL:    []string{"zen.spamhaus.org", "bl.spamcop.net", "psbl.surriel.com"},
		DomainBL: []string{"dbl.spamhaus.org", "multi.surbl.org", "multi.uribl.com"}}
}

func (s SpamConfig) clone() SpamConfig {
	s.DNSBL = slices.Clone(s.DNSBL)
	s.DomainBL = slices.Clone(s.DomainBL)
	s.TrustedRelays = slices.Clone(s.TrustedRelays)
	s.Allow = slices.Clone(s.Allow)
	s.Block = slices.Clone(s.Block)
	return s
}

var reZone = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (s SpamConfig) validate() []error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if s.JunkScore < 1 || s.JunkScore > 50 {
		bad("Spam: Schwelle für „Junk“ muss zwischen 1 und 50 liegen")
	}
	if s.RejectScore != 0 && (s.RejectScore <= s.JunkScore || s.RejectScore > 100) {
		bad("Spam: Schwelle für Ablehnen muss über der für „Junk“ liegen (höchstens 100) oder 0 sein")
	}
	for _, z := range append(slices.Clone(s.DNSBL), s.DomainBL...) {
		name, w, hasW := strings.Cut(z, "=")
		if !reZone.MatchString(name) {
			bad("Spam: %q ist kein gültiger DNSBL-Name", sanitizeLog(z))
		}
		if hasW {
			if v, err := strconv.ParseFloat(w, 64); err != nil || v < 0 || v > 50 {
				bad("Spam: Gewicht in %q muss zwischen 0 und 50 liegen", sanitizeLog(z))
			}
		}
	}
	for _, r := range s.TrustedRelays {
		if _, err := parseNet(r); err != nil {
			bad("Spam: %q ist keine IP-Adresse und kein Netz (CIDR)", sanitizeLog(r))
		}
	}
	for _, e := range append(slices.Clone(s.Allow), s.Block...) {
		if _, err := parseNet(e); err == nil {
			continue
		}
		if !validListEntry(e) {
			bad("Spam: %q ist weder Adresse, Domäne noch IP-Netz", sanitizeLog(e))
		}
	}
	for _, e := range s.Allow {
		if _, err := parseNet(e); err == nil {
			bad("Spam: IP-Netze gehören in „vertrauenswürdige Server“, nicht in die Erlaubt-Liste (%s)", sanitizeLog(e))
		}
	}
	if len(s.DNSBL) > 10 || len(s.DomainBL) > 10 || len(s.TrustedRelays) > 50 || len(s.Allow) > 1000 || len(s.Block) > 1000 {
		bad("Spam: zu viele Einträge in einer Liste")
	}
	return errs
}

func validListEntry(e string) bool {
	e = strings.TrimPrefix(e, "@")
	if l, d, ok := splitAddr(e); ok {
		return l != "" && reZone.MatchString(d)
	}
	return reZone.MatchString(e)
}

func parseNet(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// listMatch: Eintrag "name@dom" (genau), "@dom" oder "dom" (Domäne samt Subdomänen).
func listMatch(entry, addr string) bool {
	entry, addr = strings.ToLower(entry), normAddr(addr)
	if strings.Contains(strings.TrimPrefix(entry, "@"), "@") {
		return entry == addr
	}
	_, dom, ok := splitAddr(addr)
	if !ok {
		dom = addr
	}
	e := strings.TrimPrefix(entry, "@")
	return dom == e || strings.HasSuffix(dom, "."+e)
}

// --- Filter ------------------------------------------------------------------------------

type spamReason struct {
	Code   string  // kurz, für die Kopfzeile
	Text   string  // für die Weboberfläche
	Points float64 // Punkte (negativ = spricht gegen Spam)
}

type spamDecision struct {
	Time    time.Time
	IP      string
	From    string
	To      string
	Subject string
	Score   float64
	Action  string // angenommen, Junk, abgelehnt, Greylisting, Frühstarter
	Reasons []spamReason
}

type spamStats struct {
	Accepted, Junk, Rejected, Greylisted, Pregreet int
	Since                                          time.Time
}

type greyEntry struct {
	First  time.Time `json:"f"`
	Passed time.Time `json:"p,omitempty"`
}

type spamFilter struct {
	cfg   *Config
	acc   *Accounts
	store *MailStore
	dns   spamDNS
	bayes *bayesDB
	now   func() time.Time

	mu        sync.Mutex
	grey      map[string]greyEntry
	greyDirty bool
	greySwept time.Time
	decisions []spamDecision
	stats     spamStats
	warnings  map[string]time.Time // DNSBL-Zone -> letzter Hinweis „Abfrage verweigert“
	trainMu   sync.Mutex
	seen      map[string]bool // Mailbox+UIDVALIDITY+UID schon betrachtet (nur im Speicher)
}

const (
	greyDelay   = 5 * time.Minute
	greyWindow  = 24 * time.Hour
	greyKeep    = 36 * 24 * time.Hour
	greyMax     = 200000
	decisionMax = 200
)

func newSpamFilter(cfg *Config, acc *Accounts, store *MailStore, dns spamDNS) *spamFilter {
	os.MkdirAll(cfg.path("spam"), 0o700)
	f := &spamFilter{cfg: cfg, acc: acc, store: store, dns: dns, now: time.Now,
		bayes: openBayes(cfg.path("spam", "bayes.gob")), grey: map[string]greyEntry{},
		warnings: map[string]time.Time{}, seen: map[string]bool{}}
	f.stats.Since = time.Now()
	if b, err := os.ReadFile(cfg.path("spam", "greylist.json")); err == nil {
		json.Unmarshal(b, &f.grey)
	}
	return f
}

func (f *spamFilter) enabled() bool { return f != nil && f.cfg.Spam.Enabled }

func (f *spamFilter) record(d spamDecision) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch d.Action {
	case "angenommen":
		f.stats.Accepted++
	case "Junk":
		f.stats.Junk++
	case "abgelehnt":
		f.stats.Rejected++
	case "Greylisting":
		f.stats.Greylisted++
	case "Frühstarter":
		f.stats.Pregreet++
	}
	f.decisions = append(f.decisions, d)
	if len(f.decisions) > decisionMax {
		f.decisions = f.decisions[len(f.decisions)-decisionMax:]
	}
}

func (f *spamFilter) recent() ([]spamDecision, spamStats, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.decisions)
	slices.Reverse(out)
	var warn []string
	for z, t := range f.warnings {
		if time.Since(t) < 24*time.Hour {
			warn = append(warn, z)
		}
	}
	sort.Strings(warn)
	return out, f.stats, warn
}

// publicIP: nur für Adressen aus dem Internet sind Sperrlisten, Reverse-DNS und SPF sinnvoll.
func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// --- Sitzung -------------------------------------------------------------------------------

type spamSession struct {
	f       *spamFilter
	ip      netip.Addr
	checkIP bool // IP-Prüfungen sinnvoll (öffentlich, nicht vertrauenswürdig)
	done    bool
	helo    string
	from    string
	spf     string
	conn    []spamReason // Ergebnisse der Verbindungsprüfungen
}

func (f *spamFilter) session(ipStr string) *spamSession {
	if !f.enabled() {
		return nil
	}
	ip, _ := netip.ParseAddr(ipStr)
	ip = ip.Unmap()
	s := &spamSession{f: f, ip: ip, checkIP: publicIP(ip)}
	for _, r := range f.cfg.Spam.TrustedRelays {
		if p, err := parseNet(r); err == nil && p.Contains(ip) {
			s.checkIP = false
		}
	}
	return s
}

func (s *spamSession) score() float64 {
	var t float64
	for _, r := range s.conn {
		t += r.Points
	}
	return t
}

func (s *spamSession) add(code, text string, pts float64) {
	s.conn = append(s.conn, spamReason{code, text, pts})
}

// mailFrom läuft beim MAIL FROM: Verbindungsprüfungen (einmal je Verbindung) und SPF.
func (s *spamSession) mailFrom(helo, from string) {
	if s == nil {
		return
	}
	s.from = from
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if !s.done || helo != s.helo {
		s.helo, s.done = helo, true
		s.conn = nil
		s.connChecks(ctx)
	}
	s.spf = "none"
	if s.checkIP {
		s.spf = checkSPF(ctx, s.f.dns, s.ip, from, strings.ToLower(helo))
	}
}

var reDynamic = regexp.MustCompile(`(?i)(^|[.-])(dyn|dynamic|dsl|adsl|dial|dialup|dhcp|pool|ppp|cable|broadband|customer|client|host|ip)[0-9.-]`)

func (s *spamSession) connChecks(ctx context.Context) {
	f := s.f
	for _, e := range f.cfg.Spam.Block {
		if p, err := parseNet(e); err == nil && p.Contains(s.ip) {
			s.add("BLOCK_IP", "IP-Adresse steht auf der Sperrliste", 100)
		}
	}
	if !s.checkIP {
		return
	}
	// Sperrlisten parallel abfragen.
	ch := make(chan dnsblHit, len(f.cfg.Spam.DNSBL))
	for _, z := range f.cfg.Spam.DNSBL {
		go func(z string) { ch <- s.dnsbl(ctx, z) }(z)
	}
	for range f.cfg.Spam.DNSBL {
		h := <-ch
		if h.err {
			f.mu.Lock()
			if time.Since(f.warnings[h.zone]) > time.Hour {
				log.Printf("spam: %s verweigert die Abfrage (öffentlicher DNS-Resolver oder Abfragelimit) – Eintrag ist wirkungslos", h.zone)
			}
			f.warnings[h.zone] = time.Now()
			f.mu.Unlock()
		} else if h.pts > 0 {
			s.add("DNSBL_"+strings.ToUpper(strings.SplitN(h.zone, ".", 2)[0]), "steht auf der Sperrliste "+h.zone, h.pts)
		}
	}
	// Reverse-DNS
	names, err := f.dns.PTR(ctx, s.ip)
	switch {
	case err != nil && !dnsNotFound(err):
	case len(names) == 0:
		s.add("NO_PTR", "kein Reverse-DNS-Eintrag für die IP", 2)
	default:
		confirmed := false
		for _, n := range names[:min(len(names), 3)] {
			if ips, err := f.dns.IP(ctx, n); err == nil && slices.Contains(ips, s.ip) {
				confirmed = true
				break
			}
		}
		if !confirmed {
			s.add("PTR_MISMATCH", "Reverse-DNS "+names[0]+" zeigt nicht zurück auf die IP", 1)
		}
		if reDynamic.MatchString(names[0]) || strings.Contains(names[0], strings.ReplaceAll(s.ip.String(), ".", "-")) {
			s.add("PTR_DYNAMIC", "Reverse-DNS sieht nach Privatanschluss aus ("+names[0]+")", 1.5)
		}
	}
	// HELO
	h := strings.ToLower(strings.TrimSuffix(s.helo, "."))
	switch {
	case h == f.cfg.Hostname || f.acc.IsLocalDomain(h):
		s.add("HELO_OURS", "meldet sich mit unserem eigenen Namen", 4)
	case strings.HasPrefix(h, "["):
		if a, err := netip.ParseAddr(strings.Trim(strings.TrimPrefix(h, "[ipv6:"), "[]")); err != nil || a.Unmap() != s.ip {
			s.add("HELO_IP", "HELO mit fremder IP-Adresse", 2)
		}
	case !strings.Contains(h, "."):
		s.add("HELO_BARE", "HELO-Name ist kein vollständiger Domänenname", 2)
	}
}

type dnsblHit struct {
	zone string
	pts  float64
	err  bool // die Liste verweigert die Abfrage
}

func (s *spamSession) dnsbl(ctx context.Context, entry string) (r dnsblHit) {
	zone, w, hasW := strings.Cut(entry, "=")
	r.zone = zone
	var rev string
	a := s.ip.As16()
	if s.ip.Is4() {
		b := s.ip.As4()
		rev = fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	} else {
		var parts []string
		for i := 15; i >= 0; i-- {
			parts = append(parts, fmt.Sprintf("%x.%x", a[i]&0xf, a[i]>>4))
		}
		rev = strings.Join(parts, ".")
	}
	ips, err := s.f.dns.IP(ctx, rev+"."+zone)
	if err != nil || len(ips) == 0 {
		return
	}
	weight, _ := strconv.ParseFloat(w, 64)
	spamhaus := strings.HasSuffix(zone, "zen.spamhaus.org") || strings.HasSuffix(zone, ".zen.dq.spamhaus.net")
	for _, ip := range ips {
		if !ip.Is4() {
			continue
		}
		b := ip.As4()
		if b[0] != 127 {
			continue
		}
		if b[1] == 255 && b[2] == 255 { // 127.255.255.x: Abfrage verweigert, kein Eintrag
			r.err = true
			return
		}
		p := 4.0
		if spamhaus {
			switch {
			case b[3] == 2 || b[3] == 3 || b[3] == 9: // SBL, CSS, DROP
				p = 7
			case b[3] >= 4 && b[3] <= 7: // XBL (befallene Rechner)
				p = 7
			case b[3] == 10 || b[3] == 11: // PBL: Privatanschluss, der nicht direkt senden soll
				p = 3
			}
		}
		if hasW {
			p = weight
		}
		r.pts = max(r.pts, p)
	}
	return
}

// greylist entscheidet beim RCPT TO; true heißt: vorläufig abweisen (451).
func (s *spamSession) greylist(rcpt string) bool {
	if s == nil || !s.f.cfg.Spam.Greylist || !s.checkIP || s.score() < 2 {
		return false
	}
	f := s.f
	var pfx netip.Prefix
	if s.ip.Is4() {
		pfx, _ = s.ip.Prefix(24)
	} else {
		pfx, _ = s.ip.Prefix(64)
	}
	_, fdom, _ := splitAddr(s.from)
	key := pfx.String() + "|" + normAddr(s.from) + "|" + normAddr(rcpt)
	keyDom := pfx.String() + "|@" + fdom
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if e, ok := f.grey[keyDom]; ok && !e.Passed.IsZero() && now.Sub(e.Passed) < greyKeep {
		return false // dieser Server hat für diese Domäne schon einmal nachgeliefert
	}
	e, ok := f.grey[key]
	switch {
	case ok && !e.Passed.IsZero() && now.Sub(e.Passed) < greyKeep:
		return false
	case ok && now.Sub(e.First) >= greyDelay && now.Sub(e.First) < greyWindow:
		e.Passed = now
		f.grey[key] = e
		f.grey[keyDom] = greyEntry{First: e.First, Passed: now}
		f.greyDirty = true
		return false
	case ok && now.Sub(e.First) < greyDelay:
		return true
	}
	if len(f.grey) >= greyMax {
		if now.Sub(f.greySwept) >= time.Minute { // höchstens einmal je Minute, der Durchlauf hält die Sperre
			f.greySwept = now
			f.sweepGreyLocked(now)
		}
		if len(f.grey) >= greyMax {
			return false // Tabelle voll: nichts mehr merken, die übrigen Prüfungen gelten weiter
		}
	}
	f.grey[key] = greyEntry{First: now}
	f.greyDirty = true
	return true
}

func (f *spamFilter) sweepGreyLocked(now time.Time) {
	for k, e := range f.grey {
		if (e.Passed.IsZero() && now.Sub(e.First) > greyWindow) || (!e.Passed.IsZero() && now.Sub(e.Passed) > greyKeep) {
			delete(f.grey, k)
			f.greyDirty = true
		}
	}
}

func (f *spamFilter) saveGrey() {
	f.mu.Lock()
	f.sweepGreyLocked(f.now())
	if !f.greyDirty {
		f.mu.Unlock()
		return
	}
	b, err := json.Marshal(f.grey)
	f.greyDirty = false
	f.mu.Unlock()
	if err == nil {
		writeFileAtomic(f.cfg.path("spam", "greylist.json"), b, 0o600)
	}
}

// --- Inhalt --------------------------------------------------------------------------------

type spamVerdict struct {
	Score   float64
	Action  string // angenommen, Junk, abgelehnt
	Reasons []spamReason
	Header  []byte // vorangestellte Kopfzeilen (Authentication-Results, X-Mailheim-Spam…)
	Message string // Begründung für die SMTP-Ablehnung
}

// fromParser versteht auch Anzeigenamen in Zeichensätzen wie windows-1252.
var fromParser = mail.AddressParser{WordDecoder: wordDecoder}

// stripSpamHeaders entfernt Kopfzeilen, die nur mailheim setzen darf (sonst könnte ein
// Absender sich selbst als geprüft ausweisen).
func stripSpamHeaders(msg []byte, host string) []byte {
	he := headerEnd(msg)
	fields := headerFields(msg)
	var out bytes.Buffer
	removed := false
	for _, f := range fields {
		n := fieldName(f)
		if strings.HasPrefix(n, "x-mailheim-spam") {
			removed = true
			continue
		}
		if n == "authentication-results" {
			_, v, _ := bytes.Cut(f, []byte(":"))
			id, _, _ := strings.Cut(strings.TrimSpace(string(v)), ";")
			if strings.EqualFold(strings.TrimSpace(id), host) {
				removed = true
				continue
			}
		}
		out.Write(f)
	}
	if !removed {
		return msg
	}
	out.WriteString("\r\n")
	out.Write(msg[he:])
	return out.Bytes()
}

// evaluate bewertet eine Nachricht (nach DATA). rcpts sind die Empfängeradressen aus dem
// Umschlag, catchAll meldet, dass alle nur über eine Catch-all-Adresse zustellbar waren.
func (s *spamSession) evaluate(msg []byte, rcpts []string, catchAll bool) spamVerdict {
	f := s.f
	cfg := f.cfg.Spam
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reasons := slices.Clone(s.conn)
	add := func(code, text string, pts float64) { reasons = append(reasons, spamReason{code, text, pts}) }
	h := parseHeader(msg[:headerEnd(msg)])

	// Absender laut Kopf.
	var fromAddr, fromDom string
	froms := h.Values("From")
	switch {
	case len(froms) == 0:
		add("NO_FROM", "keine From-Kopfzeile", 3)
	case len(froms) > 1:
		add("MULTI_FROM", "mehrere From-Kopfzeilen", 3)
	}
	// Ohne genau eine lesbare Absenderadresse lässt sich DMARC nicht prüfen. Solche Mails
	// gelten nie als bestätigt und kommen höchstens in „Junk“ (siehe unten) – sonst ließe
	// sich eine DMARC-Ablehnung mit einem absichtlich kaputten From umgehen.
	fromFields := 0
	for _, fl := range headerFields(msg) {
		if fieldName(fl) == "from" {
			fromFields++
		}
	}
	badFrom := fromFields != 1 || len(froms) != 1
	if len(froms) > 0 {
		if list, err := fromParser.ParseList(froms[0]); err == nil && len(list) == 1 {
			fromAddr = normAddr(list[0].Address)
			_, fromDom, _ = splitAddr(fromAddr)
			if n := list[0].Name; strings.Contains(n, "@") {
				if _, nd, ok := splitAddr(strings.Trim(n, " <>\"'")); ok && !strings.EqualFold(nd, fromDom) {
					add("FROM_NAME_ADDR", "Anzeigename enthält eine fremde Adresse", 2)
				}
			}
		} else {
			add("FROM_INVALID", "From-Kopfzeile nicht lesbar oder mit mehreren Adressen", 2.5)
			badFrom = true
		}
	}

	// SPF (beim MAIL FROM ermittelt), DKIM, DMARC.
	_, envDom, _ := splitAddr(s.from)
	if envDom == "" {
		envDom = strings.ToLower(s.helo)
	}
	dkims := verifyDKIM(ctx, f.dns, msg, f.now())
	dkimAligned, dkimAny, dkimBad := false, false, false
	var dkimDomains []string
	for _, d := range dkims {
		switch d.Result {
		case "pass":
			dkimAny = true
			dkimDomains = append(dkimDomains, d.Domain)
		case "fail":
			dkimBad = true
		}
	}
	dm, dmErr := dmarcPolicy{}, error(nil)
	if fromDom != "" {
		dm, dmErr = lookupDMARC(ctx, f.dns, fromDom)
	}
	for _, d := range dkimDomains {
		if !badFrom && aligned(d, fromDom, dm.StrictDKIM) {
			dkimAligned = true
		}
	}
	spfAligned := !badFrom && s.spf == "pass" && aligned(envDom, fromDom, dm.StrictSPF)
	dmarc := "none"
	if dm.Found {
		dmarc = "fail"
		if spfAligned || dkimAligned {
			dmarc = "pass"
		}
	} else if dmErr != nil {
		dmarc = "temperror"
	}
	if badFrom {
		dmarc = "permerror"
	}

	switch s.spf {
	case "pass":
		add("SPF_PASS", "SPF bestätigt den Absender", -0.5)
	case "fail":
		if dkimAligned { // weitergeleitete Mail: DKIM trägt
			add("SPF_FAIL_FWD", "SPF abgelehnt, aber DKIM bestätigt (Weiterleitung)", 0)
		} else {
			add("SPF_FAIL", "SPF: der Server darf für "+envDom+" nicht senden", 4)
		}
	case "softfail":
		if !dkimAligned {
			add("SPF_SOFTFAIL", "SPF: Server für "+envDom+" nicht vorgesehen (~all)", 1.5)
		}
	case "permerror":
		add("SPF_ERROR", "fehlerhafter SPF-Eintrag", 1)
	case "none":
		if s.checkIP {
			add("SPF_NONE", "Absenderdomäne ohne SPF", 0.5)
		}
	}
	switch {
	case dkimAligned:
		add("DKIM_OK", "DKIM-Signatur der Absenderdomäne gültig", -1.5)
	case dkimBad && !dkimAny:
		add("DKIM_BAD", "DKIM-Signatur ungültig", 1)
	}
	rejectDMARC := false
	if dmarc == "fail" {
		switch dm.P {
		case "reject":
			rejectDMARC = s.checkIP
			add("DMARC_REJECT", "DMARC: "+fromDom+" verlangt Ablehnung, Absender nicht bestätigt", 6)
		case "quarantine":
			add("DMARC_QUAR", "DMARC: "+fromDom+" verlangt Quarantäne, Absender nicht bestätigt", 5)
		default:
			add("DMARC_FAIL", "DMARC: Absender nicht bestätigt", 1)
		}
	} else if dmarc == "pass" {
		add("DMARC_OK", "DMARC bestanden", -0.5)
	}
	authed := spfAligned || dkimAligned
	if fromDom != "" && f.acc.IsLocalDomain(fromDom) && s.checkIP && !authed {
		add("FAKE_LOCAL", "Absender aus unserer eigenen Domäne ohne Anmeldung (eigenes Mailprogramm auf Port 25 statt 465?)", 5)
	}

	// Kopfzeilen
	if h.Get("Date") == "" {
		add("NO_DATE", "ohne Datum", 1)
	} else if t, err := mail.ParseDate(h.Get("Date")); err == nil {
		if t.After(f.now().Add(24 * time.Hour)) {
			add("DATE_FUTURE", "Datum liegt in der Zukunft", 1.5)
		}
	}
	if id := h.Get("Message-Id"); id == "" {
		add("NO_MSGID", "ohne Message-ID", 1.5)
	} else if _, dom, ok := strings.Cut(strings.Trim(strings.TrimSpace(id), "<>"), "@"); !ok || !strings.Contains(dom, ".") {
		add("MSGID_BAD", "Message-ID ohne gültige Domäne", 1.5)
	}
	if s.checkIP && !dkimAny {
		add("NO_DKIM", "ohne gültige DKIM-Signatur", 1)
		if !dm.Found && dmErr == nil {
			add("NO_DMARC", "Absenderdomäne ohne DMARC und ohne DKIM", 0.5)
		}
	}
	if s.checkIP {
		// Absenderdomäne muss Mail empfangen können (MX oder A), sonst sind Antworten und
		// Rückläufer unmöglich (wie reject_unknown_sender_domain bei Postfix).
		for i, d := range []string{envDom, fromDom} {
			if d == "" || (i == 1 && d == envDom) {
				continue
			}
			if !domainExists(ctx, f.dns, d) {
				add("DOMAIN_UNKNOWN", "Absenderdomäne "+d+" hat weder MX- noch A-Eintrag", 2.5)
				break
			}
		}
	}
	if tld := tldOf(fromDom); spamTLD[tld] {
		add("SPAM_TLD", "Absender unter einer häufig für Spam genutzten Endung (."+tld+")", 1.5)
	}
	if h.Get("List-Id") == "" && len(rcpts) > 0 {
		vis := strings.ToLower(strings.Join(append(h.Values("To"), h.Values("Cc")...), ","))
		found := strings.Contains(vis, "undisclosed")
		for _, r := range rcpts {
			if strings.Contains(vis, normAddr(r)) {
				found = true
			}
		}
		if !found {
			pts := 1.5
			// Steht dort ausschließlich eine fremde Adresse (nicht „undisclosed“), ist das
			// typisch für Massenversand über Bcc an gekaufte Listen.
			if to := firstAddr(h.Get("To")); strings.Contains(to, "@") {
				if _, d, _ := splitAddr(normAddr(to)); !f.acc.IsLocalDomain(d) {
					pts = 2.5
				}
			}
			add("RCPT_HIDDEN", "Empfänger steht nicht in To/Cc (An: "+sanitizeLog(firstAddr(h.Get("To")))+")", pts)
		}
	}
	if catchAll {
		add("CATCHALL", "Empfängeradresse existiert nicht, nur über Catch-all zugestellt", 1.5)
	}
	m := parseMessage(msg)
	if m.htmlPart != nil {
		text := strings.TrimSpace(m.plainText())
		imgs := strings.Count(strings.ToLower(m.htmlText()), "<img")
		if imgs > 0 && len([]rune(text)) < 300 {
			add("HTML_IMAGE", "fast nur Bild, kaum Text", 1)
		}
	}

	// Domänen-Sperrlisten: Absender und Links
	if s.checkIP && len(cfg.DomainBL) > 0 {
		doms := []string{}
		addDom := func(d string) {
			d = orgDomain(d)
			if d != "" && strings.Contains(d, ".") && !slices.Contains(doms, d) && !f.acc.IsLocalDomain(d) && len(doms) < 12 {
				doms = append(doms, d)
			}
		}
		addDom(fromDom)
		addDom(envDom)
		body := m.plainText()
		if m.htmlPart != nil {
			body += " " + m.htmlText()
		}
		for _, u := range reURL.FindAllStringSubmatch(body, 300) {
			addDom(u[1])
		}
		for _, hit := range s.domainLists(ctx, doms) {
			add("URIBL_"+strings.ToUpper(strings.SplitN(hit.zone, ".", 2)[0]), hit.dom+" steht auf der Domänen-Sperrliste "+hit.zone, hit.pts)
		}
	}

	// Lernender Filter
	if p := f.bayes.classify(msg); p >= 0 {
		switch {
		case p >= 0.99:
			add("BAYES_99", fmt.Sprintf("gelernt: Spam (%.0f %%)", p*100), 5)
		case p >= 0.95:
			add("BAYES_95", fmt.Sprintf("gelernt: Spam (%.0f %%)", p*100), 3.5)
		case p >= 0.80:
			add("BAYES_80", fmt.Sprintf("gelernt: eher Spam (%.0f %%)", p*100), 1.5)
		case p <= 0.05:
			add("BAYES_00", fmt.Sprintf("gelernt: erwünscht (%.0f %%)", p*100), -3)
		case p <= 0.20:
			add("BAYES_20", fmt.Sprintf("gelernt: eher erwünscht (%.0f %%)", p*100), -1.5)
		}
	}
	if fromAddr != "" && authed && f.bayes.knownSender(fromAddr) {
		add("KNOWN", "an diesen Absender wurde schon geschrieben", -4)
	}

	// Listen
	allowed := false
	for _, e := range cfg.Allow {
		if (s.spf == "pass" && s.from != "" && listMatch(e, s.from)) || (fromAddr != "" && listMatch(e, fromAddr) && (dkimAligned || spfAligned)) {
			allowed = true
		}
	}
	for _, e := range cfg.Block {
		if _, err := parseNet(e); err == nil {
			continue
		}
		if (s.from != "" && listMatch(e, s.from)) || (fromAddr != "" && listMatch(e, fromAddr)) {
			add("BLOCK", "Absender steht auf der Sperrliste", 100)
		}
	}

	var score float64
	for _, r := range reasons {
		score += r.Points
	}
	v := spamVerdict{Score: score, Reasons: reasons, Action: "angenommen"}
	if allowed {
		v.Reasons = append(v.Reasons, spamReason{"ALLOW", "Absender steht auf der Erlaubt-Liste", 0})
	} else {
		switch {
		case rejectDMARC:
			v.Action, v.Message = "abgelehnt", "5.7.1 Rejected by DMARC policy of "+fromDom
		case cfg.RejectScore > 0 && score >= cfg.RejectScore:
			v.Action, v.Message = "abgelehnt", "5.7.1 Message rejected as spam"
			if hasReason(reasons, "FAKE_LOCAL") {
				// Häufigster Fall: ein eigenes Mailprogramm versendet über Port 25 ohne Anmeldung.
				v.Message = "5.7.1 Sender in local domain must authenticate: use port 465 (SSL/TLS) with login"
			}
		case score >= cfg.JunkScore, badFrom && s.checkIP:
			v.Action = "Junk"
		}
	}

	// Kopfzeilen für die zugestellte Nachricht.
	var hb bytes.Buffer
	dk := "none"
	switch {
	case dkimAny:
		dk = "pass header.d=" + strings.Join(dkimDomains, ",")
	case dkimBad:
		dk = "fail"
	}
	fmt.Fprintf(&hb, "Authentication-Results: %s;\r\n\tspf=%s smtp.mailfrom=%s;\r\n\tdkim=%s;\r\n\tdmarc=%s header.from=%s\r\n",
		f.cfg.Hostname, s.spf, headerSafe(envDom), headerSafe(dk), dmarc, headerSafe(fromDom))
	yes := "no"
	if v.Action == "Junk" {
		yes = "yes"
	}
	var codes []string
	for _, r := range v.Reasons {
		if r.Points != 0 || r.Code == "ALLOW" {
			codes = append(codes, fmt.Sprintf("%s=%g", r.Code, r.Points))
		}
	}
	fmt.Fprintf(&hb, "X-Mailheim-Spam: %s\r\nX-Mailheim-Spam-Score: %.1f / %.1f (%s)\r\n", yes, score, cfg.JunkScore, strings.Join(codes, " "))
	v.Header = hb.Bytes()
	return v
}

func headerSafe(s string) string {
	s = sanitizeHeader(s)
	if s == "" {
		return "-"
	}
	return strings.Map(func(r rune) rune {
		if r == ';' || r == ' ' || r > 0x7e {
			return '_'
		}
		return r
	}, s)
}

func firstAddr(s string) string {
	if l, err := mail.ParseAddressList(s); err == nil && len(l) > 0 {
		return l[0].Address
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// viaCatchAll: die Adresse gehört weder einem Nutzer noch einem Alias, nur dem Catch-all.
func (a *Accounts) viaCatchAll(addr string) bool {
	out := false
	a.View(func(x *accountsData) {
		addr = normAddr(addr)
		local, dom, ok := splitAddr(addr)
		if !ok {
			return
		}
		if i := strings.IndexByte(local, '+'); i > 0 {
			addr = local[:i] + "@" + dom
		}
		_, isAlias := x.Aliases[addr]
		out = x.Users[addr] == nil && !isAlias && len(x.Aliases["@"+dom]) > 0
	})
	return out
}

// --- Lernen -----------------------------------------------------------------------------

// trainLoop lernt alle 30 Minuten aus den Postfächern und sichert den Zustand.
func (f *spamFilter) trainLoop(ctx context.Context) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			f.saveGrey()
			f.bayes.save()
			return
		case <-t.C:
			f.train()
			f.saveGrey()
			t.Reset(30 * time.Minute)
		}
	}
}

// train sieht alle Postfächer durch. Rückgabe: Zahl der neu gelernten Nachrichten.
func (f *spamFilter) train() int {
	f.trainMu.Lock()
	defer f.trainMu.Unlock()
	var users []string
	f.acc.View(func(x *accountsData) {
		for u := range x.Users {
			users = append(users, u)
		}
	})
	sort.Strings(users)
	learned, budget := 0, 5000
	now := f.now()
	for _, u := range users {
		us, err := f.store.User(u)
		if err != nil {
			continue
		}
		for _, name := range us.List() {
			box := us.Get(name)
			if box == nil || name == "Trash" || name == "Drafts" {
				continue
			}
			uidv, msgs := box.Snapshot()
			for _, m := range msgs {
				if budget <= 0 {
					break
				}
				seenKey := fmt.Sprintf("%s/%s/%d/%d", u, name, uidv, m.UID)
				if f.seen[seenKey] {
					continue
				}
				class := int8(0)
				switch {
				case name == "Sent":
				case name == "Junk":
					class = 1
				default:
					class = -1
				}
				if class < 0 && (!hasFlag(m.Flags, `\Seen`) || now.Sub(m.Date) < 12*time.Hour) {
					// erwünscht erst, wenn gelesen und älter als zwölf Stunden
					// (aus „Junk“ Zurückgeholtes wird dann umgelernt)
					continue
				}
				raw, err := box.Read(m.UID)
				if err != nil {
					continue
				}
				budget--
				if name == "Sent" {
					hh := parseHeader(raw[:headerEnd(raw)])
					for _, k := range []string{"To", "Cc"} {
						for _, v := range hh.Values(k) {
							if l, err := mail.ParseAddressList(v); err == nil {
								for _, a := range l {
									f.bayes.addKnown(a.Address)
								}
							}
						}
					}
					f.seen[seenKey] = true
					continue
				}
				flagged := strings.EqualFold(strings.TrimSpace(parseHeader(raw[:headerEnd(raw)]).Get("X-Mailheim-Spam")), "yes")
				switch {
				case class > 0 && flagged:
					// vom Filter selbst einsortiert: nicht daraus lernen (keine Selbstverstärkung)
					f.seen[seenKey] = true
					continue
				}
				if f.bayes.learn(msgKey(u, raw), raw, class) {
					learned++
				}
				f.seen[seenKey] = true
			}
		}
	}
	f.bayes.mu.Lock()
	f.bayes.LastRun = now
	f.bayes.dirty = true
	f.bayes.mu.Unlock()
	if err := f.bayes.save(); err != nil {
		log.Printf("spam: Lerndaten nicht speicherbar: %v", err)
	}
	if learned > 0 {
		s, h, _, _ := f.bayes.stats()
		log.Printf("spam: %d Nachrichten gelernt (gesamt: %d Spam, %d erwünscht)", learned, s, h)
	}
	return learned
}

func hasReason(rs []spamReason, code string) bool {
	for _, r := range rs {
		if r.Code == code {
			return true
		}
	}
	return false
}

// Endungen, unter denen fast nur Wegwerf-Domänen für Massenversand registriert werden
// (nach den Auswertungen von Spamhaus und SURBL). Nur ein schwaches Signal.
var spamTLD = map[string]bool{
	"autos": true, "asia": true, "beauty": true, "bond": true, "boats": true, "cfd": true, "click": true,
	"cyou": true, "digital": true, "gdn": true, "hair": true, "icu": true, "lat": true, "life": true,
	"live": true, "makeup": true, "mom": true, "monster": true, "motorcycles": true, "online": true,
	"quest": true, "rest": true, "sbs": true, "shop": true, "site": true, "skin": true, "solutions": true,
	"store": true, "su": true, "top": true, "website": true, "xyz": true, "yachts": true, "zip": true,
	"buzz": true, "fun": true, "space": true, "pics": true, "lol": true,
}

func tldOf(d string) string {
	if i := strings.LastIndexByte(d, '.'); i >= 0 {
		return strings.ToLower(d[i+1:])
	}
	return ""
}

type domHit struct {
	zone, dom string
	pts       float64
}

// domainLists fragt die Domänen-Sperrlisten ab (parallel, höchstens ein Treffer je Liste).
func (s *spamSession) domainLists(ctx context.Context, doms []string) []domHit {
	f := s.f
	type job struct{ zone, dom string }
	var jobs []job
	for _, z := range f.cfg.Spam.DomainBL {
		for _, d := range doms {
			jobs = append(jobs, job{z, d})
		}
	}
	ch := make(chan *domHit, len(jobs))
	sem := make(chan struct{}, 8)
	for _, j := range jobs {
		go func(j job) {
			sem <- struct{}{}
			defer func() { <-sem }()
			zone, w, hasW := strings.Cut(j.zone, "=")
			ips, err := f.dns.IP(ctx, j.dom+"."+zone)
			if err != nil || len(ips) == 0 {
				ch <- nil
				return
			}
			pts := 0.0
			for _, ip := range ips {
				if !ip.Is4() {
					continue
				}
				b := ip.As4()
				// Antworten, die „Abfrage verweigert“ bedeuten (öffentlicher Resolver, Limit):
				// Spamhaus 127.255.255.x und 127.0.1.255, SURBL/URIBL 127.0.0.1.
				if b[0] != 127 || (b[1] == 255 && b[2] == 255) || (b[1] == 0 && b[2] == 1 && b[3] == 255) ||
					(b[1] == 0 && b[2] == 0 && b[3] == 1) {
					f.mu.Lock()
					if time.Since(f.warnings[zone]) > time.Hour {
						log.Printf("spam: %s verweigert die Abfrage (öffentlicher DNS-Resolver oder Abfragelimit) – Eintrag ist wirkungslos", zone)
					}
					f.warnings[zone] = time.Now()
					f.mu.Unlock()
					continue
				}
				pts = 4
			}
			if hasW {
				if v, err := strconv.ParseFloat(w, 64); err == nil && pts > 0 {
					pts = v
				}
			}
			if pts > 0 {
				ch <- &domHit{zone, j.dom, pts}
				return
			}
			ch <- nil
		}(j)
	}
	best := map[string]*domHit{}
	for range jobs {
		if h := <-ch; h != nil && (best[h.zone] == nil || h.pts > best[h.zone].pts) {
			best[h.zone] = h
		}
	}
	var out []domHit
	for _, h := range best {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].zone < out[j].zone })
	return out
}

// domainExists: false nur, wenn das DNS sicher keinen MX- und keinen A-/AAAA-Eintrag kennt.
func domainExists(ctx context.Context, d spamDNS, dom string) bool {
	mx, err := d.MX(ctx, dom)
	if len(mx) > 0 || (err != nil && !dnsNotFound(err)) {
		return true
	}
	ips, err := d.IP(ctx, dom)
	return len(ips) > 0 || (err != nil && !dnsNotFound(err))
}
