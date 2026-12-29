// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Absenderprüfung für eingehende Mails: SPF (RFC 7208), DKIM-Prüfung (RFC 6376, 8463)
// und DMARC (RFC 7489). Alles mit der Standardbibliothek; DNS über eine Schnittstelle,
// damit die Tests ohne Netz auskommen.

type spamDNS interface {
	TXT(ctx context.Context, name string) ([]string, error)
	IP(ctx context.Context, name string) ([]netip.Addr, error)
	MX(ctx context.Context, name string) ([]string, error)
	PTR(ctx context.Context, ip netip.Addr) ([]string, error)
}

type netDNS struct{ r *net.Resolver }

func (d netDNS) TXT(ctx context.Context, name string) ([]string, error) {
	return d.r.LookupTXT(ctx, name)
}
func (d netDNS) IP(ctx context.Context, name string) ([]netip.Addr, error) {
	ips, err := d.r.LookupNetIP(ctx, "ip", name)
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	return ips, err
}
func (d netDNS) MX(ctx context.Context, name string) ([]string, error) {
	mx, err := d.r.LookupMX(ctx, name)
	var out []string
	for _, m := range mx {
		out = append(out, strings.TrimSuffix(m.Host, "."))
	}
	return out, err
}
func (d netDNS) PTR(ctx context.Context, ip netip.Addr) ([]string, error) {
	names, err := d.r.LookupAddr(ctx, ip.String())
	for i := range names {
		names[i] = strings.ToLower(strings.TrimSuffix(names[i], "."))
	}
	return names, err
}

// dnsNotFound: der Name existiert nicht oder hat keinen solchen Eintrag (kein vorübergehender Fehler).
func dnsNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// --- SPF -------------------------------------------------------------------------------

type spfEval struct {
	ctx     context.Context
	dns     spamDNS
	ip      netip.Addr
	sender  string // local@domain
	helo    string
	lookups int
	voids   int
}

var errSPFPerm = errors.New("permerror")
var errSPFTemp = errors.New("temperror")

// checkSPF liefert pass, fail, softfail, neutral, none, temperror oder permerror.
func checkSPF(ctx context.Context, dns spamDNS, ip netip.Addr, sender, helo string) string {
	_, dom, ok := splitAddr(sender)
	if !ok { // leerer Absender (Rückläufer): HELO-Name prüfen
		dom, sender = helo, "postmaster@"+helo
	}
	if dom == "" || !strings.Contains(dom, ".") {
		return "none"
	}
	e := &spfEval{ctx: ctx, dns: dns, ip: ip.Unmap(), sender: sender, helo: helo}
	r, err := e.check(strings.ToLower(dom), 0)
	switch {
	case errors.Is(err, errSPFTemp):
		return "temperror"
	case err != nil:
		return "permerror"
	}
	return r
}

func (e *spfEval) record(dom string) (string, error) {
	txts, err := e.dns.TXT(e.ctx, dom)
	if err != nil && !dnsNotFound(err) {
		return "", errSPFTemp
	}
	var rec []string
	for _, t := range txts {
		if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			rec = append(rec, t)
		}
	}
	switch len(rec) {
	case 0:
		return "", nil
	case 1:
		return rec[0], nil
	}
	return "", errSPFPerm
}

func (e *spfEval) check(dom string, depth int) (string, error) {
	if depth > 10 {
		return "", errSPFPerm
	}
	rec, err := e.record(dom)
	if err != nil {
		return "", err
	}
	if rec == "" {
		return "none", nil
	}
	var redirect string
	for _, term := range strings.Fields(rec)[1:] {
		lt := strings.ToLower(term)
		if strings.HasPrefix(lt, "redirect=") {
			redirect = term[len("redirect="):]
			continue
		}
		if i := strings.IndexByte(lt, '='); i > 0 && !strings.ContainsAny(lt[:i], ":/") {
			continue // andere Modifikatoren (exp=…) sind für das Ergebnis ohne Belang
		}
		qual := "pass"
		switch term[0] {
		case '+':
			term = term[1:]
		case '-':
			qual, term = "fail", term[1:]
		case '~':
			qual, term = "softfail", term[1:]
		case '?':
			qual, term = "neutral", term[1:]
		}
		match, err := e.mechanism(term, dom, depth)
		if err != nil {
			return "", err
		}
		if match {
			return qual, nil
		}
	}
	if redirect != "" {
		if e.lookups++; e.lookups > 10 {
			return "", errSPFPerm
		}
		target, err := e.expand(redirect, dom)
		if err != nil {
			return "", err
		}
		r, err := e.check(target, depth+1)
		if err == nil && r == "none" {
			return "", errSPFPerm
		}
		return r, err
	}
	return "neutral", nil
}

// splitCIDR trennt "name/24//64" in Name und die beiden Präfixlängen.
func splitCIDR(s string) (string, int, int, error) {
	c4, c6 := 32, 128
	if i := strings.Index(s, "//"); i >= 0 {
		n, err := strconv.Atoi(s[i+2:])
		if err != nil || n < 0 || n > 128 {
			return "", 0, 0, errSPFPerm
		}
		c6, s = n, s[:i]
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		n, err := strconv.Atoi(s[i+1:])
		if err != nil || n < 0 || n > 32 {
			return "", 0, 0, errSPFPerm
		}
		c4, s = n, s[:i]
	}
	return s, c4, c6, nil
}

func (e *spfEval) inNet(a netip.Addr, c4, c6 int) bool {
	a = a.Unmap()
	if a.Is4() != e.ip.Is4() {
		return false
	}
	bits := c6
	if a.Is4() {
		bits = c4
	}
	p, err := a.Prefix(bits)
	return err == nil && p.Contains(e.ip)
}

func (e *spfEval) ips(name string) ([]netip.Addr, error) {
	ips, err := e.dns.IP(e.ctx, name)
	if err != nil {
		if dnsNotFound(err) {
			if e.voids++; e.voids > 2 {
				return nil, errSPFPerm
			}
			return nil, nil
		}
		return nil, errSPFTemp
	}
	return ips, nil
}

func (e *spfEval) mechanism(term, dom string, depth int) (bool, error) {
	name, arg, _ := strings.Cut(term, ":")
	name = strings.ToLower(name)
	var cidr string
	if i := strings.IndexByte(name, '/'); i >= 0 { // "a/24", "mx//64"
		name, cidr = name[:i], name[i:]
	}
	counted := func() error {
		if e.lookups++; e.lookups > 10 {
			return errSPFPerm
		}
		return nil
	}
	target := func() (string, int, int, error) {
		spec, c4, c6, err := splitCIDR(arg + cidr)
		if err != nil {
			return "", 0, 0, err
		}
		if spec == "" {
			return dom, c4, c6, nil
		}
		t, err := e.expand(spec, dom)
		return t, c4, c6, err
	}
	switch name {
	case "all":
		return true, nil
	case "ip4", "ip6":
		v := arg + cidr
		var pfx netip.Prefix
		var err error
		if strings.Contains(v, "/") {
			pfx, err = netip.ParsePrefix(v)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(v); err == nil {
				pfx = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || (name == "ip4") != pfx.Addr().Is4() || pfx.Addr().Is4In6() {
			return false, errSPFPerm
		}
		return pfx.Masked().Contains(e.ip), nil
	case "a":
		if err := counted(); err != nil {
			return false, err
		}
		t, c4, c6, err := target()
		if err != nil {
			return false, err
		}
		ips, err := e.ips(t)
		if err != nil {
			return false, err
		}
		for _, a := range ips {
			if e.inNet(a, c4, c6) {
				return true, nil
			}
		}
		return false, nil
	case "mx":
		if err := counted(); err != nil {
			return false, err
		}
		t, c4, c6, err := target()
		if err != nil {
			return false, err
		}
		hosts, err := e.dns.MX(e.ctx, t)
		if err != nil && !dnsNotFound(err) {
			return false, errSPFTemp
		}
		if len(hosts) > 10 {
			return false, errSPFPerm
		}
		for _, h := range hosts {
			ips, err := e.ips(h)
			if err != nil {
				return false, err
			}
			for _, a := range ips {
				if e.inNet(a, c4, c6) {
					return true, nil
				}
			}
		}
		return false, nil
	case "ptr":
		// veraltet (RFC 7208, 5.5); gilt hier als nicht zutreffend
		return false, counted()
	case "include":
		if err := counted(); err != nil {
			return false, err
		}
		if arg == "" {
			return false, errSPFPerm
		}
		t, err := e.expand(arg, dom)
		if err != nil {
			return false, err
		}
		r, err := e.check(t, depth+1)
		if err != nil {
			return false, err
		}
		if r == "none" {
			return false, errSPFPerm
		}
		return r == "pass", nil
	case "exists":
		if err := counted(); err != nil {
			return false, err
		}
		t, err := e.expand(arg, dom)
		if err != nil || arg == "" {
			return false, errSPFPerm
		}
		ips, err := e.ips(t)
		return len(ips) > 0, err
	}
	return false, errSPFPerm
}

// expand setzt SPF-Makros ein (RFC 7208, Abschnitt 7).
func (e *spfEval) expand(spec, dom string) (string, error) {
	if !strings.Contains(spec, "%") {
		return strings.ToLower(strings.TrimSuffix(spec, ".")), nil
	}
	local, sdom, _ := splitAddr(e.sender)
	var b strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' {
			b.WriteByte(spec[i])
			continue
		}
		if i+1 >= len(spec) {
			return "", errSPFPerm
		}
		i++
		switch spec[i] {
		case '%':
			b.WriteByte('%')
			continue
		case '_':
			b.WriteByte(' ')
			continue
		case '-':
			b.WriteString("%20")
			continue
		case '{':
		default:
			return "", errSPFPerm
		}
		end := strings.IndexByte(spec[i:], '}')
		if end < 2 {
			return "", errSPFPerm
		}
		m := spec[i+1 : i+end]
		i += end
		var val string
		switch strings.ToLower(m[:1]) {
		case "s":
			val = e.sender
		case "l":
			val = local
		case "o":
			val = sdom
		case "d":
			val = dom
		case "h":
			val = e.helo
		case "v":
			val = "ip6"
			if e.ip.Is4() {
				val = "in-addr"
			}
		case "i":
			if e.ip.Is4() {
				val = e.ip.String()
			} else {
				h := fmt.Sprintf("%x", e.ip.As16())
				val = strings.Join(strings.Split(h, ""), ".")
			}
		default:
			return "", errSPFPerm
		}
		rest := m[1:]
		n := 0
		for len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
			n = n*10 + int(rest[0]-'0')
			rest = rest[1:]
		}
		rev := false
		if len(rest) > 0 && (rest[0] == 'r' || rest[0] == 'R') {
			rev, rest = true, rest[1:]
		}
		delims := rest
		if delims == "" {
			delims = "."
		}
		if strings.Trim(delims, ".-+,/_=") != "" {
			return "", errSPFPerm
		}
		parts := strings.FieldsFunc(val, func(r rune) bool { return strings.ContainsRune(delims, r) })
		if rev {
			for a, z := 0, len(parts)-1; a < z; a, z = a+1, z-1 {
				parts[a], parts[z] = parts[z], parts[a]
			}
		}
		if n > 0 && n < len(parts) {
			parts = parts[len(parts)-n:]
		}
		b.WriteString(strings.Join(parts, "."))
	}
	out := strings.ToLower(strings.TrimSuffix(b.String(), "."))
	for len(out) > 253 { // linke Teile verwerfen (RFC 7208, 7.3)
		_, out, _ = strings.Cut(out, ".")
	}
	return out, nil
}

// --- DKIM-Prüfung --------------------------------------------------------------------------

type dkimResult struct {
	Domain string
	Result string // pass, fail, neutral, temperror, permerror
	Reason string
}

func dkimTags(v string) map[string]string {
	out := map[string]string{}
	for _, t := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		val = strings.Join(strings.Fields(val), "")
		if _, dup := out[k]; !dup {
			out[k] = val
		}
	}
	return out
}

// headerFields liefert die Kopffelder roh (mit CRLF und Fortsetzungszeilen).
func headerFields(msg []byte) [][]byte {
	he := headerEnd(msg)
	var fields [][]byte
	for _, line := range bytes.SplitAfter(msg[:he], []byte("\n")) {
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1] = append(fields[len(fields)-1], line...)
		} else {
			fields = append(fields, bytes.Clone(line))
		}
	}
	return fields
}

func simpleBody(body []byte) []byte {
	for bytes.HasSuffix(body, []byte("\r\n\r\n")) {
		body = body[:len(body)-2]
	}
	if len(body) == 0 || !bytes.HasSuffix(body, []byte("\r\n")) {
		return append(bytes.Clone(body), '\r', '\n')
	}
	return body
}

// stripB leert den Wert des Tags b= in einer DKIM-Signatur (bh= bleibt).
func stripB(field []byte) []byte {
	name, val, _ := bytes.Cut(field, []byte(":"))
	parts := bytes.Split(val, []byte(";"))
	for i, p := range parts {
		k, _, ok := bytes.Cut(p, []byte("="))
		if ok && string(bytes.TrimSpace(k)) == "b" {
			eq := bytes.IndexByte(p, '=')
			trail := p[eq+1:]
			// Nur den Wert entfernen; folgende Zeilenumbrüche nach dem letzten Tag bleiben.
			j := len(trail)
			for j > 0 && (trail[j-1] == '\r' || trail[j-1] == '\n') {
				j--
			}
			parts[i] = append(bytes.Clone(p[:eq+1]), trail[j:]...)
		}
	}
	return append(append(bytes.Clone(name), ':'), bytes.Join(parts, []byte(";"))...)
}

const dkimMaxSigs = 5

// dkimMaxNames begrenzt die Feldnamen in h=. Echte Signaturen nennen einige Dutzend; ohne
// Grenze könnte eine einzige Mail mit langer Liste die Prüfung beliebig verteuern.
const dkimMaxNames = 200

// dkimMaxRSABits: größere Schlüssel nutzt niemand, sie würden nur Rechenzeit kosten.
const dkimMaxRSABits = 8192

// verifyDKIM prüft bis zu fünf DKIM-Signaturen einer Nachricht.
func verifyDKIM(ctx context.Context, dns spamDNS, msg []byte, now time.Time) []dkimResult {
	fields := headerFields(msg)
	body := msg[headerEnd(msg):]
	var out []dkimResult
	for idx, f := range fields {
		if !strings.EqualFold(fieldName(f), "dkim-signature") {
			continue
		}
		if len(out) >= dkimMaxSigs {
			break
		}
		_, val, _ := bytes.Cut(f, []byte(":"))
		tags := dkimTags(string(val))
		r := dkimResult{Domain: strings.ToLower(tags["d"])}
		r.Result, r.Reason = dkimOne(ctx, dns, tags, f, fields, idx, body, now)
		out = append(out, r)
	}
	return out
}

func dkimOne(ctx context.Context, dns spamDNS, tags map[string]string, sigField []byte, fields [][]byte, sigIdx int, body []byte, now time.Time) (string, string) {
	if tags["v"] != "1" || tags["d"] == "" || tags["s"] == "" || tags["b"] == "" || tags["bh"] == "" || tags["h"] == "" {
		return "permerror", "Signatur unvollständig"
	}
	signedNames := strings.Split(strings.ToLower(tags["h"]), ":")
	if len(signedNames) > dkimMaxNames {
		return "permerror", "zu viele signierte Felder"
	}
	if !contains(signedNames, "from") {
		return "permerror", "From nicht signiert"
	}
	if x := tags["x"]; x != "" {
		if t, err := strconv.ParseInt(x, 10, 64); err == nil && now.Unix() > t {
			return "permerror", "Signatur abgelaufen"
		}
	}
	if i := tags["i"]; i != "" {
		_, idom, _ := splitAddr(strings.ToLower(i))
		d := strings.ToLower(tags["d"])
		if idom != d && !strings.HasSuffix(idom, "."+d) {
			return "permerror", "i= passt nicht zu d="
		}
	}
	alg := strings.ToLower(tags["a"])
	if alg != "rsa-sha256" && alg != "ed25519-sha256" {
		return "permerror", "Verfahren " + alg + " nicht zulässig"
	}
	hc, bc, _ := strings.Cut(strings.ToLower(cmpOr(tags["c"], "simple/simple")), "/")
	if bc == "" {
		bc = "simple"
	}
	if (hc != "simple" && hc != "relaxed") || (bc != "simple" && bc != "relaxed") {
		return "permerror", "unbekannte Kanonisierung"
	}
	// Textkörper
	var cb []byte
	if bc == "relaxed" {
		cb = relaxBody(body)
	} else {
		cb = simpleBody(body)
	}
	if l := tags["l"]; l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 || n > len(cb) {
			return "permerror", "l= ungültig"
		}
		cb = cb[:n]
	}
	bh := sha256.Sum256(cb)
	if base64.StdEncoding.EncodeToString(bh[:]) != tags["bh"] {
		return "fail", "Textkörper verändert"
	}
	// Kopf: je Name das jeweils unterste noch nicht verwendete Feld. Die Felder werden
	// einmal nach Namen geordnet, damit der Aufwand nur linear mit der Größe wächst.
	byName := map[string][]int{}
	for i, f := range fields {
		if i != sigIdx {
			n := fieldName(f)
			byName[n] = append(byName[n], i)
		}
	}
	var hin bytes.Buffer
	canon := func(f []byte) string {
		if hc == "relaxed" {
			return relaxHeader(f)
		}
		return strings.TrimSuffix(string(f), "\r\n")
	}
	for _, name := range signedNames {
		name = strings.TrimSpace(name)
		if l := byName[name]; len(l) > 0 {
			hin.WriteString(canon(fields[l[len(l)-1]]) + "\r\n")
			byName[name] = l[:len(l)-1]
		}
	}
	sf := stripB(sigField)
	if hc == "relaxed" {
		hin.WriteString(relaxHeader(sf))
	} else {
		hin.WriteString(strings.TrimSuffix(string(sf), "\r\n"))
	}
	sig, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil {
		return "permerror", "b= nicht lesbar"
	}
	// Schlüssel
	txts, err := dns.TXT(ctx, tags["s"]+"._domainkey."+tags["d"])
	if err != nil {
		if dnsNotFound(err) {
			return "permerror", "Schlüssel nicht im DNS"
		}
		return "temperror", "DNS"
	}
	keyTags := dkimTags(strings.Join(txts, ""))
	if len(txts) == 0 {
		return "permerror", "Schlüssel nicht im DNS"
	}
	p := keyTags["p"]
	if p == "" {
		return "permerror", "Schlüssel widerrufen"
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return "permerror", "Schlüssel nicht lesbar"
	}
	digest := sha256.Sum256(hin.Bytes())
	switch alg {
	case "rsa-sha256":
		if k := strings.ToLower(keyTags["k"]); k != "" && k != "rsa" {
			return "permerror", "Schlüsselart passt nicht"
		}
		var pub *rsa.PublicKey
		if pk, err := x509.ParsePKIXPublicKey(der); err == nil {
			pub, _ = pk.(*rsa.PublicKey)
		} else if pk, err := x509.ParsePKCS1PublicKey(der); err == nil {
			pub = pk
		}
		if pub == nil {
			return "permerror", "Schlüssel nicht lesbar"
		}
		if pub.N.BitLen() < 1024 {
			return "permerror", "Schlüssel zu kurz"
		}
		if pub.N.BitLen() > dkimMaxRSABits {
			return "permerror", "Schlüssel zu lang"
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			return "fail", "Signatur ungültig"
		}
	case "ed25519-sha256":
		if strings.ToLower(keyTags["k"]) != "ed25519" || len(der) != ed25519.PublicKeySize {
			return "permerror", "Schlüsselart passt nicht"
		}
		if !ed25519.Verify(ed25519.PublicKey(der), digest[:], sig) {
			return "fail", "Signatur ungültig"
		}
	}
	return "pass", ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.TrimSpace(x) == s {
			return true
		}
	}
	return false
}

// --- DMARC --------------------------------------------------------------------------------

// Zweistufige öffentliche Endungen, die häufig vorkommen. Ohne die vollständige
// Public Suffix List (nicht in der Standardbibliothek) ist das eine Näherung.
var twoLevelSuffix = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "me.uk": true, "ltd.uk": true, "plc.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "co.nz": true, "co.jp": true, "ne.jp": true, "or.jp": true,
	"com.br": true, "com.cn": true, "com.tr": true, "com.mx": true, "co.za": true, "co.in": true, "co.kr": true,
	"com.sg": true, "com.hk": true, "com.tw": true, "co.il": true, "com.ar": true, "gv.at": true, "co.at": true, "or.at": true,
}

func orgDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	labels := strings.Split(d, ".")
	if len(labels) <= 2 {
		return d
	}
	if twoLevelSuffix[strings.Join(labels[len(labels)-2:], ".")] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

type dmarcPolicy struct {
	Found       bool
	P           string // none, quarantine, reject
	StrictDKIM  bool
	StrictSPF   bool
	Pct         int
	OrgFallback bool
}

func lookupDMARC(ctx context.Context, dns spamDNS, dom string) (dmarcPolicy, error) {
	parse := func(name string) (dmarcPolicy, bool, error) {
		txts, err := dns.TXT(ctx, "_dmarc."+name)
		if err != nil && !dnsNotFound(err) {
			return dmarcPolicy{}, false, err
		}
		var recs []string
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
				recs = append(recs, t)
			}
		}
		if len(recs) != 1 {
			return dmarcPolicy{}, false, nil
		}
		tags := dkimTags(recs[0])
		p := dmarcPolicy{Found: true, P: strings.ToLower(tags["p"]), Pct: 100,
			StrictDKIM: strings.ToLower(tags["adkim"]) == "s", StrictSPF: strings.ToLower(tags["aspf"]) == "s"}
		if p.P != "none" && p.P != "quarantine" && p.P != "reject" {
			p.P = "none"
		}
		if v, err := strconv.Atoi(tags["pct"]); err == nil && v >= 0 && v <= 100 {
			p.Pct = v
		}
		return p, true, nil
	}
	p, ok, err := parse(dom)
	if err != nil || ok {
		return p, err
	}
	if org := orgDomain(dom); org != dom {
		p, ok, err = parse(org)
		if ok {
			p.OrgFallback = true
			// Für Subdomänen gilt sp=, sonst p=.
			txts, _ := dns.TXT(ctx, "_dmarc."+org)
			for _, t := range txts {
				if sp := strings.ToLower(dkimTags(t)["sp"]); sp == "none" || sp == "quarantine" || sp == "reject" {
					p.P = sp
				}
			}
		}
	}
	return p, err
}

func aligned(a, b string, strict bool) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if strict {
		return a == b
	}
	return a != "" && orgDomain(a) == orgDomain(b)
}
