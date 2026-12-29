// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"html"
	"io"
	"mime"
	"regexp"
	"strings"
	"unicode/utf8"
)

// mailtext gewinnt aus einer gespeicherten Nachricht den lesbaren Inhalt, den
// der Spamschutz braucht: Betreff, Absender, Textkörper und die Typen der
// Anhänge. Eigenständige Umsetzung für spam.go und spam_bayes.go.

// --- Zeichensätze ---
// Go arbeitet nur mit UTF-8. Eingehende Mail kommt daneben oft in
// Windows-1252, ISO-8859-1 oder ISO-8859-15; decodeBytes setzt diese um.

// win1252 bildet die Bytes 0x80..0x9F von Windows-1252 auf ihre Unicode-Zeichen ab.
var win1252 = [...]rune{
	0x20ac, 0xfffd, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
	0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0xfffd, 0x017d, 0xfffd,
	0xfffd, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
	0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0xfffd, 0x017e, 0x0178,
}

// latin9Diff hält nur die acht Stellen, an denen ISO-8859-15 von ISO-8859-1 abweicht.
var latin9Diff = map[byte]rune{
	0xa4: '€', 0xa6: 'Š', 0xa8: 'š', 0xb4: 'Ž',
	0xb8: 'ž', 0xbc: 'Œ', 0xbd: 'œ', 0xbe: 'Ÿ',
}

// decodeBytes macht aus Rohbytes einen UTF-8-String gemäß dem angegebenen Zeichensatz.
func decodeBytes(raw []byte, charset string) string {
	label := strings.ToLower(strings.TrimSpace(strings.Trim(charset, `"`)))
	perByte := func(pick func(byte) rune) string {
		rs := make([]rune, len(raw))
		for i, c := range raw {
			rs[i] = pick(c)
		}
		return string(rs)
	}
	switch label {
	case "iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "l1":
		return perByte(func(c byte) rune { return rune(c) })
	case "iso-8859-15", "iso8859-15", "latin-9", "latin9":
		return perByte(func(c byte) rune {
			if r, ok := latin9Diff[c]; ok {
				return r
			}
			return rune(c)
		})
	case "cp1252", "x-cp1252", "windows-1252":
		return perByte(func(c byte) rune {
			if c >= 0x80 && c <= 0x9f {
				return win1252[c-0x80]
			}
			return rune(c)
		})
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	// Unbekannt und kein gültiges UTF-8: als Windows-1252 deuten, die häufigste Quelle.
	return decodeBytes(raw, "windows-1252")
}

// wordDecoder dekodiert RFC-2047-Kopffelder und kennt dabei die obigen Zeichensätze.
var wordDecoder = &mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
	raw, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return nil, err
	}
	return strings.NewReader(decodeBytes(raw, charset)), nil
}}

// headerValue liest ein Kopffeld, dekodiert RFC-2047 und säubert das Ergebnis.
func headerValue(h map[string][]string, key string) string {
	v := ""
	if vals := h[key]; len(vals) > 0 {
		v = vals[0]
	}
	if dec, err := wordDecoder.DecodeHeader(v); err == nil {
		v = dec
	}
	return strings.TrimSpace(sanitizeHeader(decodeBytes([]byte(v), "")))
}

// --- Nachricht ---

type message struct {
	root     *part
	plain    *part // gewählter Text/plain-Teil
	htmlPart *part // gewählter Text/html-Teil
	atts     []attachment
	subject  string
	from     string
}

type attachment struct {
	contentType string
}

// isBody sagt, ob ein Blatt als sichtbarer Textkörper zählt (und nicht als Anhang).
func isBody(p *part) bool {
	if p.mtype != "text" || (p.msub != "plain" && p.msub != "html") {
		return false
	}
	disp, dparams, _ := mime.ParseMediaType(p.h.Get("Content-Disposition"))
	if disp == "attachment" {
		return false
	}
	return dparams["filename"] == "" && p.params["name"] == ""
}

// parseMessage zerlegt die Rohnachricht in Betreff, Absender, Textteil und Anhangstypen.
func parseMessage(raw []byte) *message {
	m := &message{root: parsePart(raw, 0)}
	hdr := map[string][]string(m.root.h)
	m.subject = headerValue(hdr, "Subject")
	m.from = headerValue(hdr, "From")

	var visit func(p *part)
	visit = func(p *part) {
		if len(p.kids) > 0 {
			for _, k := range p.kids {
				visit(k)
			}
			return
		}
		if isBody(p) {
			if p.msub == "plain" && m.plain == nil {
				m.plain = p
				return
			}
			if p.msub == "html" && m.htmlPart == nil {
				m.htmlPart = p
				return
			}
		}
		m.atts = append(m.atts, attachment{contentType: p.mtype + "/" + p.msub})
	}
	visit(m.root)
	return m
}

// plainText liefert den Nachrichtentext als reinen Text (aus dem Text- oder HTML-Teil).
func (m *message) plainText() string {
	switch {
	case m.plain != nil:
		return decodeBytes(m.plain.decoded(), m.plain.params["charset"])
	case m.htmlPart != nil:
		return htmlToPlain(decodeBytes(m.htmlPart.decoded(), m.htmlPart.params["charset"]))
	default:
		return ""
	}
}

var reMetaCS = regexp.MustCompile(`(?i)(<meta[^>]*charset\s*=\s*["']?)[a-z0-9_:.-]+`)

// htmlText liefert den Nachrichtentext als HTML; aus reinem Text wird einfaches HTML erzeugt.
func (m *message) htmlText() string {
	if m.htmlPart != nil {
		utf := decodeBytes(m.htmlPart.decoded(), m.htmlPart.params["charset"])
		// Der Text ist jetzt UTF-8; eine abweichende Angabe im <meta> stimmte sonst nicht mehr.
		return reMetaCS.ReplaceAllString(utf, "${1}utf-8")
	}
	esc := html.EscapeString(m.plainText())
	return "<html><body><div style=\"white-space:pre-wrap\">" + strings.ReplaceAll(esc, "\n", "<br>\n") + "</div></body></html>"
}

// --- HTML zu Text ---

var (
	reStripScript = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	reLineBreak   = regexp.MustCompile(`(?i)<\s*(br|/p|/div|/tr|/li|/h[1-6])\s*/?>`)
	reAnyTag      = regexp.MustCompile(`<[^>]*>`)
	reExtraBlank  = regexp.MustCompile(`\n{3,}`)
)

// htmlToPlain entfernt Auszeichnung und liefert lesbaren Text mit Absätzen.
func htmlToPlain(s string) string {
	s = reStripScript.ReplaceAllString(s, "")
	s = reLineBreak.ReplaceAllString(s, "\n")
	s = reAnyTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\r", "")
	return strings.TrimSpace(reExtraBlank.ReplaceAllString(s, "\n\n"))
}

// --- kleine Helfer für den Spamschutz ---

// fieldName gibt den Namen einer Kopfzeile (vor dem Doppelpunkt) in Kleinschreibung zurück.
func fieldName(line []byte) string {
	name, _, _ := bytes.Cut(line, []byte{':'})
	return strings.ToLower(strings.TrimSpace(string(name)))
}

// hasFlag sagt, ob eine IMAP-Markierung in der Liste steht.
func hasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if f == want {
			return true
		}
	}
	return false
}
