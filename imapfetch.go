// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"fmt"
	"net/mail"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
)

type fetchItem struct {
	kind    string // FLAGS, UID, ..., oder SECTION für BODY[...]
	label   string
	path    []int
	spec    string
	fields  []string
	peek    bool
	partial bool
	off     int
	cnt     int
}

func fetchToken(p *parser) string {
	n, depth := p.i, 0
	for !p.eof() {
		c := p.b[p.i]
		if c == '[' {
			depth++
		} else if c == ']' {
			depth--
		} else if depth <= 0 && (c == ' ' || c == ')') {
			break
		}
		p.i++
	}
	return string(p.b[n:p.i])
}

func parseSection(sec string) (path []int, spec string, fields []string, ok bool) {
	rest := sec
	for {
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if j == 0 || j > 4 {
			break
		}
		n, _ := strconv.Atoi(rest[:j])
		path = append(path, n)
		rest = rest[j:]
		if !strings.HasPrefix(rest, ".") {
			break
		}
		rest = rest[1:]
	}
	up := strings.ToUpper(rest)
	for _, pre := range []string{"HEADER.FIELDS.NOT", "HEADER.FIELDS"} {
		if strings.HasPrefix(up, pre) {
			list := strings.Trim(strings.TrimSpace(rest[len(pre):]), "()")
			for _, f := range strings.Fields(list) {
				fields = append(fields, strings.Trim(f, `"`))
			}
			return path, pre, fields, true
		}
	}
	switch up {
	case "", "HEADER", "TEXT", "MIME":
		return path, up, nil, up != "MIME" || len(path) > 0
	}
	return nil, "", nil, false
}

func parseFetchItems(p *parser) ([]fetchItem, bool) {
	var items []fetchItem
	add := func(kinds ...string) {
		for _, k := range kinds {
			items = append(items, fetchItem{kind: k})
		}
	}
	one := func(t string) bool {
		up := strings.ToUpper(t)
		switch up {
		case "ALL":
			add("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE")
		case "FAST":
			add("FLAGS", "INTERNALDATE", "RFC822.SIZE")
		case "FULL":
			add("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY")
		case "FLAGS", "UID", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY", "BODYSTRUCTURE",
			"RFC822", "RFC822.HEADER", "RFC822.TEXT":
			add(up)
		default:
			peek := strings.HasPrefix(up, "BODY.PEEK[")
			if !peek && !strings.HasPrefix(up, "BODY[") {
				return false
			}
			i, j := strings.IndexByte(t, '['), strings.LastIndexByte(t, ']')
			if j < i {
				return false
			}
			it := fetchItem{kind: "SECTION", peek: peek}
			var ok bool
			if it.path, it.spec, it.fields, ok = parseSection(t[i+1 : j]); !ok {
				return false
			}
			it.label = "BODY[" + t[i+1:j] + "]"
			if rest := t[j+1:]; rest != "" {
				rest = strings.Trim(rest, "<>")
				a, b, has := strings.Cut(rest, ".")
				off, err1 := strconv.Atoi(a)
				cnt, err2 := 1<<31-1, error(nil)
				if has {
					cnt, err2 = strconv.Atoi(b)
				}
				if err1 != nil || err2 != nil || off < 0 || cnt < 0 {
					return false
				}
				it.partial, it.off, it.cnt = true, off, cnt
				it.label += fmt.Sprintf("<%d>", off)
			}
			items = append(items, it)
		}
		return true
	}
	if p.eat('(') {
		for {
			p.space()
			if p.eat(')') {
				break
			}
			if p.eof() || !one(fetchToken(p)) {
				return nil, false
			}
		}
	} else if !one(fetchToken(p)) {
		return nil, false
	}
	return items, len(items) > 0
}

func sectionData(root *part, it *fetchItem) []byte {
	p := root
	for _, n := range it.path {
		if p = p.child(n); p == nil {
			return nil
		}
	}
	target := p
	if len(it.path) > 0 {
		switch it.spec {
		case "":
			return p.body
		case "MIME":
			return p.header
		}
		if target = p.msg; target == nil {
			return nil
		}
	}
	switch it.spec {
	case "":
		return target.raw
	case "HEADER":
		return target.header
	case "TEXT":
		return target.body
	case "HEADER.FIELDS":
		return filterHeader(target.header, it.fields, false)
	case "HEADER.FIELDS.NOT":
		return filterHeader(target.header, it.fields, true)
	}
	return nil
}

func (s *session) cmdFetch(p *parser, uid bool) string {
	set, ok := parseSeqSet(p.atom())
	p.space()
	items, ok2 := parseFetchItems(p)
	if !ok || !ok2 {
		return "BAD Invalid FETCH arguments"
	}
	needBody, markSeen := false, false
	hasUID := false
	for _, it := range items {
		switch it.kind {
		case "UID":
			hasUID = true
		case "SECTION":
			needBody = true
			markSeen = markSeen || !it.peek
		case "RFC822", "RFC822.TEXT":
			needBody, markSeen = true, true
		case "ENVELOPE", "BODY", "BODYSTRUCTURE", "RFC822.HEADER":
			needBody = true
		}
	}
	if uid && !hasUID {
		items = append([]fetchItem{{kind: "UID"}}, items...)
	}
	markSeen = markSeen && !s.readOnly
	lit := func(w *bytes.Buffer, b []byte) {
		fmt.Fprintf(w, "{%d}\r\n", len(b))
		w.Write(b)
	}
	for _, i := range s.resolve(set, uid) {
		u := s.view[i]
		m, ok := s.mb.Get(u)
		if !ok {
			continue // inzwischen von einem anderen Client gelöscht
		}
		var root *part
		if needBody {
			raw, err := s.mb.Read(u)
			if err != nil {
				continue
			}
			root = parsePart(raw, 0)
		}
		flagsAdded := false
		if markSeen && !slices.Contains(m.Flags, `\Seen`) {
			s.mb.Store([]uint32{u}, '+', []string{`\Seen`})
			m, _ = s.mb.Get(u)
			flagsAdded = true
		}
		var w bytes.Buffer
		fmt.Fprintf(&w, "* %d FETCH (", i+1)
		for n, it := range items {
			if n > 0 {
				w.WriteByte(' ')
			}
			switch it.kind {
			case "FLAGS":
				w.WriteString("FLAGS (" + strings.Join(m.Flags, " ") + ")")
				flagsAdded = false
			case "UID":
				fmt.Fprintf(&w, "UID %d", u)
			case "INTERNALDATE":
				w.WriteString(`INTERNALDATE "` + m.Date.Format("02-Jan-2006 15:04:05 -0700") + `"`)
			case "RFC822.SIZE":
				fmt.Fprintf(&w, "RFC822.SIZE %d", m.Size)
			case "ENVELOPE":
				w.WriteString("ENVELOPE " + root.envelope())
			case "BODY", "BODYSTRUCTURE":
				w.WriteString(it.kind + " ")
				root.structure(&w, it.kind == "BODYSTRUCTURE")
			case "RFC822":
				w.WriteString("RFC822 ")
				lit(&w, root.raw)
			case "RFC822.HEADER":
				w.WriteString("RFC822.HEADER ")
				lit(&w, root.header)
			case "RFC822.TEXT":
				w.WriteString("RFC822.TEXT ")
				lit(&w, root.body)
			case "SECTION":
				data := sectionData(root, &it)
				if it.partial {
					off := min(it.off, len(data))
					data = data[off:min(len(data), off+min(it.cnt, len(data)))]
				}
				w.WriteString(it.label + " ")
				lit(&w, data)
			}
		}
		if flagsAdded {
			w.WriteString(" FLAGS (" + strings.Join(m.Flags, " ") + ")")
		}
		w.WriteString(")\r\n")
		if _, err := s.bw.Write(w.Bytes()); err != nil {
			s.quit = true
			return "BAD connection lost"
		}
	}
	return "OK FETCH completed"
}

// --- SEARCH ---

type sctx struct {
	s     *session
	idx   int
	m     Msg
	p     *part
	tried bool
}

func (c *sctx) part() *part {
	if !c.tried {
		c.tried = true
		if raw, err := c.s.mb.Read(c.m.UID); err == nil {
			c.p = parsePart(raw, 0)
		}
	}
	if c.p == nil {
		c.p = parsePart(nil, 0)
	}
	return c.p
}

func (c *sctx) headerHas(key, needle string) bool {
	for _, v := range c.part().h.Values(textproto.CanonicalMIMEHeaderKey(key)) {
		if needle == "" || containsFold([]byte(v), needle) || containsFold([]byte(decodeHeader(v)), needle) {
			return true
		}
	}
	return false
}

type matcher func(*sctx) bool

func day(t time.Time) string { return t.Format("20060102") }

func (s *session) parseSearchKey(p *parser, depth int) (matcher, bool) {
	if depth > 20 {
		return nil, false
	}
	p.space()
	if p.eat('(') {
		var all []matcher
		for {
			p.space()
			if p.eat(')') {
				break
			}
			m, ok := s.parseSearchKey(p, depth+1)
			if !ok {
				return nil, false
			}
			all = append(all, m)
		}
		return func(c *sctx) bool {
			for _, m := range all {
				if !m(c) {
					return false
				}
			}
			return true
		}, true
	}
	key := p.atom()
	up := strings.ToUpper(key)
	str := func() (string, bool) {
		p.space()
		return p.astring()
	}
	flag := func(f string, want bool) (matcher, bool) {
		return func(c *sctx) bool { return slices.Contains(c.m.Flags, f) == want }, true
	}
	switch up {
	case "ALL", "OLD":
		return func(*sctx) bool { return true }, true
	case "NEW", "RECENT":
		return func(*sctx) bool { return false }, true
	case "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "SEEN":
		return flag(sysFlags[`\`+strings.ToLower(up)], true)
	case "UNANSWERED", "UNDELETED", "UNDRAFT", "UNFLAGGED", "UNSEEN":
		return flag(sysFlags[`\`+strings.ToLower(up[2:])], false)
	case "KEYWORD", "UNKEYWORD":
		k, ok := str()
		if !ok {
			return nil, false
		}
		return flag(k, up == "KEYWORD")
	case "BEFORE", "ON", "SINCE", "SENTBEFORE", "SENTON", "SENTSINCE":
		ds, _ := str()
		d, err := time.Parse("2-Jan-2006", ds)
		if err != nil {
			return nil, false
		}
		sent := strings.HasPrefix(up, "SENT")
		op, want := strings.TrimPrefix(up, "SENT"), day(d)
		return func(c *sctx) bool {
			t := c.m.Date
			if sent {
				var err error
				if t, err = mail.ParseDate(c.part().h.Get("Date")); err != nil {
					return false
				}
			}
			switch got := day(t); op {
			case "BEFORE":
				return got < want
			case "ON":
				return got == want
			}
			return day(t) >= want
		}, true
	case "LARGER", "SMALLER":
		ns, _ := str()
		n, err := strconv.ParseInt(ns, 10, 64)
		if err != nil {
			return nil, false
		}
		return func(c *sctx) bool { return (c.m.Size > n) == (up == "LARGER") && c.m.Size != n }, true
	case "FROM", "TO", "CC", "BCC", "SUBJECT":
		v, ok := str()
		if !ok {
			return nil, false
		}
		return func(c *sctx) bool { return c.headerHas(up, v) }, true
	case "HEADER":
		name, ok1 := str()
		v, ok2 := str()
		if !ok1 || !ok2 {
			return nil, false
		}
		return func(c *sctx) bool { return c.headerHas(name, v) }, true
	case "BODY", "TEXT":
		v, ok := str()
		if !ok {
			return nil, false
		}
		return func(c *sctx) bool {
			pt := c.part()
			return (up == "TEXT" && containsFold(pt.header, v)) || pt.textContains(v)
		}, true
	case "UID":
		p.space()
		set, ok := parseSeqSet(p.atom())
		if !ok {
			return nil, false
		}
		in := map[int]bool{}
		for _, i := range s.resolve(set, true) {
			in[i] = true
		}
		return func(c *sctx) bool { return in[c.idx] }, true
	case "NOT":
		m, ok := s.parseSearchKey(p, depth+1)
		if !ok {
			return nil, false
		}
		return func(c *sctx) bool { return !m(c) }, true
	case "OR":
		a, ok1 := s.parseSearchKey(p, depth+1)
		if !ok1 {
			return nil, false
		}
		b, ok2 := s.parseSearchKey(p, depth+1)
		if !ok2 {
			return nil, false
		}
		return func(c *sctx) bool { return a(c) || b(c) }, true
	}
	if set, ok := parseSeqSet(key); ok {
		in := map[int]bool{}
		for _, i := range s.resolve(set, false) {
			in[i] = true
		}
		return func(c *sctx) bool { return in[c.idx] }, true
	}
	return nil, false
}

func (s *session) cmdSearch(p *parser, uid bool) string {
	var all []matcher
	for {
		p.space()
		if p.eof() {
			break
		}
		save := p.i
		if strings.EqualFold(p.atom(), "CHARSET") {
			p.space()
			if cs, _ := p.astring(); !strings.EqualFold(cs, "UTF-8") && !strings.EqualFold(cs, "US-ASCII") {
				return "NO [BADCHARSET (UTF-8)] Unsupported charset"
			}
			continue
		}
		p.i = save
		m, ok := s.parseSearchKey(p, 0)
		if !ok {
			return "BAD Invalid SEARCH arguments"
		}
		all = append(all, m)
	}
	var w strings.Builder
	w.WriteString("* SEARCH")
next:
	for i, u := range s.view {
		m, ok := s.mb.Get(u)
		if !ok {
			continue
		}
		c := &sctx{s: s, idx: i, m: m}
		for _, match := range all {
			if !match(c) {
				continue next
			}
		}
		if uid {
			fmt.Fprintf(&w, " %d", u)
		} else {
			fmt.Fprintf(&w, " %d", i+1)
		}
	}
	s.send(w.String())
	return "OK SEARCH completed"
}
