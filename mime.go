// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
)

// part ist ein MIME-Teil mit Verweisen in die Rohdaten der Nachricht.
type part struct {
	raw, header, body []byte
	h                 textproto.MIMEHeader
	mtype, msub       string
	params            map[string]string
	kids              []*part // multipart/*
	msg               *part   // message/rfc822
}

func headerEnd(raw []byte) int {
	if bytes.HasPrefix(raw, []byte("\r\n")) {
		return 2
	}
	if bytes.HasPrefix(raw, []byte("\n")) {
		return 1
	}
	a := bytes.Index(raw, []byte("\r\n\r\n"))
	b := bytes.Index(raw, []byte("\n\n"))
	switch {
	case a >= 0 && (b < 0 || a < b):
		return a + 4
	case b >= 0:
		return b + 2
	}
	return len(raw)
}

func parseHeader(hdr []byte) textproto.MIMEHeader {
	h, _ := textproto.NewReader(bufio.NewReader(bytes.NewReader(hdr))).ReadMIMEHeader()
	if h == nil {
		h = textproto.MIMEHeader{}
	}
	return h
}

// maxParts begrenzt die Teile einer ganzen Nachricht. Eine Grenze je Ebene genügt nicht:
// verschachtelt ergäben sich sonst Millionen Teile und ein Vielfaches der Mailgröße im Speicher.
const maxParts = 1000

func parsePart(raw []byte, depth int) *part {
	left := maxParts
	return parsePartN(raw, depth, &left)
}

// parsePartN zerlegt raw; left zählt über die ganze Nachricht, wie viele Teile noch erlaubt sind.
func parsePartN(raw []byte, depth int, left *int) *part {
	*left--
	p := &part{raw: raw}
	he := headerEnd(raw)
	p.header, p.body = raw[:he], raw[he:]
	p.h = parseHeader(p.header)
	mt, params, _ := mime.ParseMediaType(p.h.Get("Content-Type"))
	t, s, ok := strings.Cut(mt, "/")
	if !ok || t == "" || s == "" {
		t, s, params = "text", "plain", map[string]string{"charset": "us-ascii"}
	}
	p.mtype, p.msub, p.params = t, s, params
	if depth >= 20 { // Schutz vor extrem tief verschachtelten Nachrichten
		return p
	}
	if t == "multipart" && params["boundary"] != "" {
		for _, k := range splitMultipart(p.body, params["boundary"], *left) {
			if *left <= 0 {
				break
			}
			p.kids = append(p.kids, parsePartN(k, depth+1, left))
		}
	} else if t == "message" && s == "rfc822" && *left > 0 {
		p.msg = parsePartN(p.body, depth+1, left)
	}
	return p
}

func splitMultipart(body []byte, boundary string, max int) [][]byte {
	delim := []byte("--" + boundary)
	var parts [][]byte
	start, pos := -1, 0
	for pos < len(body) {
		lineEnd, next := len(body), len(body)
		if i := bytes.IndexByte(body[pos:], '\n'); i >= 0 {
			lineEnd, next = pos+i, pos+i+1
		}
		line := bytes.TrimRight(body[pos:lineEnd], " \t\r")
		if bytes.HasPrefix(line, delim) {
			rest := line[len(delim):]
			if len(rest) == 0 || string(rest) == "--" {
				if start >= 0 {
					end := pos
					if end > start && body[end-1] == '\n' {
						end--
						if end > start && body[end-1] == '\r' {
							end--
						}
					}
					parts = append(parts, body[start:end])
				}
				if len(rest) == 2 {
					return parts
				}
				start = next
				if len(parts) >= max {
					return parts
				}
			}
		}
		pos = next
	}
	if start >= 0 && start <= len(body) { // fehlende Abschlussgrenze tolerieren
		parts = append(parts, body[start:])
	}
	return parts
}

// child folgt der IMAP-Teilenummerierung (RFC 3501, 6.4.5).
func (p *part) child(n int) *part {
	switch {
	case len(p.kids) > 0:
		if n >= 1 && n <= len(p.kids) {
			return p.kids[n-1]
		}
		return nil
	case p.msg != nil:
		return p.msg.child(n)
	case n == 1:
		return p
	}
	return nil
}

func countLines(b []byte) int { return bytes.Count(b, []byte("\n")) }

// decoded liefert den Inhalt eines Blatt-Teils ohne Transferkodierung.
func (p *part) decoded() []byte {
	switch strings.ToLower(strings.TrimSpace(p.h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, p.body)
		out := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		n, _ := base64.StdEncoding.Decode(out, clean)
		return out[:n]
	case "quoted-printable":
		out, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(p.body)))
		return out
	}
	return p.body
}

// textContains durchsucht die dekodierten Textteile (für IMAP SEARCH BODY/TEXT).
func (p *part) textContains(needle string) bool {
	if len(p.kids) > 0 {
		for _, k := range p.kids {
			if k.textContains(needle) {
				return true
			}
		}
		return false
	}
	if p.msg != nil {
		return containsFold(p.msg.header, needle) || p.msg.textContains(needle)
	}
	if p.mtype != "text" {
		return false
	}
	return containsFold(p.decoded(), needle)
}

func containsFold(hay []byte, needle string) bool {
	return bytes.Contains(bytes.ToLower(hay), []byte(strings.ToLower(needle)))
}

// --- Ausgabe im IMAP-Format ---

func imapString(s string) string {
	simple := len(s) < 512
	for i := 0; simple && i < len(s); i++ {
		c := s[i]
		simple = c != '\r' && c != '\n' && c != 0 && c < 0x80
	}
	if !simple {
		return fmt.Sprintf("{%d}\r\n%s", len(s), s)
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func nstring(s string) string {
	if s == "" {
		return "NIL"
	}
	return imapString(s)
}

// encWord kodiert Nicht-ASCII-Text als RFC-2047-Wort, damit er in Strukturantworten sicher ist.
func encWord(s string) string { return mime.QEncoding.Encode("utf-8", s) }

func paramList(params map[string]string) string {
	if len(params) == 0 {
		return "NIL"
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteByte('(')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(imapString(k) + " " + imapString(encWord(params[k])))
	}
	b.WriteByte(')')
	return b.String()
}

func (p *part) disposition() string {
	v := p.h.Get("Content-Disposition")
	if v == "" {
		return "NIL"
	}
	d, params, _ := mime.ParseMediaType(v)
	if d == "" {
		return "NIL"
	}
	return "(" + imapString(d) + " " + paramList(params) + ")"
}

func (p *part) structure(w *bytes.Buffer, ext bool) {
	if len(p.kids) > 0 {
		w.WriteByte('(')
		for _, k := range p.kids {
			k.structure(w, ext)
		}
		w.WriteString(" " + imapString(strings.ToUpper(p.msub)))
		if ext {
			w.WriteString(" " + paramList(p.params) + " " + p.disposition() + " NIL NIL")
		}
		w.WriteByte(')')
		return
	}
	enc := strings.TrimSpace(p.h.Get("Content-Transfer-Encoding"))
	if enc == "" {
		enc = "7BIT"
	}
	fmt.Fprintf(w, "(%s %s %s %s %s %s %d",
		imapString(strings.ToUpper(p.mtype)), imapString(strings.ToUpper(p.msub)), paramList(p.params),
		nstring(p.h.Get("Content-Id")), nstring(encWord(p.h.Get("Content-Description"))),
		imapString(strings.ToUpper(enc)), len(p.body))
	if p.mtype == "text" {
		fmt.Fprintf(w, " %d", countLines(p.body))
	} else if p.msg != nil {
		w.WriteString(" " + p.msg.envelope() + " ")
		p.msg.structure(w, ext)
		fmt.Fprintf(w, " %d", countLines(p.body))
	}
	if ext {
		w.WriteString(" NIL " + p.disposition() + " NIL NIL")
	}
	w.WriteByte(')')
}

func (p *part) addrList(key string) string {
	vals := p.h.Values(key)
	if len(vals) == 0 {
		return ""
	}
	list, err := mail.ParseAddressList(strings.Join(vals, ", "))
	if err != nil || len(list) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('(')
	for _, a := range list {
		local, host := a.Address, ""
		if i := strings.LastIndexByte(a.Address, '@'); i >= 0 {
			local, host = a.Address[:i], a.Address[i+1:]
		}
		b.WriteString("(" + nstring(encWord(a.Name)) + " NIL " + nstring(local) + " " + nstring(host) + ")")
	}
	b.WriteByte(')')
	return b.String()
}

func (p *part) envelope() string {
	or := func(a, b string) string {
		if a != "" {
			return a
		}
		if b != "" {
			return b
		}
		return "NIL"
	}
	from := p.addrList("From")
	return "(" + nstring(p.h.Get("Date")) + " " + nstring(p.h.Get("Subject")) + " " +
		or(from, "") + " " + or(p.addrList("Sender"), from) + " " + or(p.addrList("Reply-To"), from) + " " +
		or(p.addrList("To"), "") + " " + or(p.addrList("Cc"), "") + " " + or(p.addrList("Bcc"), "") + " " +
		nstring(p.h.Get("In-Reply-To")) + " " + nstring(p.h.Get("Message-Id")) + ")"
}

// filterHeader liefert nur die genannten Kopfzeilen (oder alle außer ihnen), mit Leerzeile am Ende.
func filterHeader(hdr []byte, fields []string, not bool) []byte {
	var out bytes.Buffer
	keep := false
	for len(hdr) > 0 {
		line := hdr
		if i := bytes.IndexByte(hdr, '\n'); i >= 0 {
			line, hdr = hdr[:i+1], hdr[i+1:]
		} else {
			hdr = nil
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			break
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, _, _ := bytes.Cut(line, []byte(":"))
			match := slices.ContainsFunc(fields, func(f string) bool {
				return strings.EqualFold(f, string(bytes.TrimSpace(name)))
			})
			keep = match != not
		}
		if keep {
			out.Write(line)
		}
	}
	out.WriteString("\r\n")
	return out.Bytes()
}

// decodeHeader macht RFC-2047-kodierte Kopfzeilen lesbar (für Suche und Push-Texte).
func decodeHeader(s string) string {
	if d, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
		return d
	}
	return s
}
