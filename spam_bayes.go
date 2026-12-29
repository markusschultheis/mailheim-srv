// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"hash/fnv"
	"math"
	"net/mail"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Lernender Filter (Bayes, Kombination nach Robinson/Fisher). Er lernt aus dem, was die
// Nutzer tun: Nachrichten, die jemand in den Ordner „Junk“ verschiebt, gelten als Spam;
// gelesene Nachrichten in den übrigen Ordnern (nicht Papierkorb, Gesendet, Entwürfe), die
// älter als zwölf Stunden sind, als erwünscht. Holt jemand eine Nachricht aus „Junk“
// zurück, wird sie umgelernt. Gespeichert werden nur Prüfsummen der Wörter, keine Texte.

type bayesCount struct{ S, H uint32 }

type bayesDB struct {
	mu      sync.Mutex
	path    string
	Tokens  map[uint64]bayesCount
	NSpam   uint32
	NHam    uint32
	Trained map[[16]byte]int8 // Nachricht -> +1 Spam, -1 erwünscht
	Known   map[uint64]bool   // Adressen, an die Nutzer geschrieben haben (Prüfsumme)
	dirty   bool
	LastRun time.Time
}

const (
	bayesMinEach   = 20 // erst ab so vielen Beispielen je Klasse wird bewertet
	bayesMaxTokens = 400000
)

func openBayes(path string) *bayesDB {
	db := &bayesDB{path: path, Tokens: map[uint64]bayesCount{}, Trained: map[[16]byte]int8{}, Known: map[uint64]bool{}}
	if f, err := os.Open(path); err == nil {
		var tmp bayesDB
		if gob.NewDecoder(f).Decode(&tmp) == nil && tmp.Tokens != nil {
			db.Tokens, db.NSpam, db.NHam, db.LastRun = tmp.Tokens, tmp.NSpam, tmp.NHam, tmp.LastRun
			if tmp.Trained != nil {
				db.Trained = tmp.Trained
			}
			if tmp.Known != nil {
				db.Known = tmp.Known
			}
		}
		f.Close()
	}
	return db
}

func (db *bayesDB) save() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if !db.dirty {
		return nil
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(db); err != nil {
		return err
	}
	db.dirty = false
	return writeFileAtomic(db.path, buf.Bytes(), 0o600)
}

func hash64(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

var (
	reWord = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}'_.-]*[\p{L}\p{N}]`)
	reURL  = regexp.MustCompile(`(?i)https?://([a-z0-9.-]+)`)
)

// tokens zerlegt eine Nachricht in Merkmale (jedes höchstens einmal).
func bayesTokens(raw []byte) []uint64 {
	m := parseMessage(raw)
	seen := map[uint64]bool{}
	var out []uint64
	add := func(t string) {
		if len(out) >= 3000 {
			return
		}
		h := hash64(t)
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	words := func(prefix, s string) {
		for _, w := range reWord.FindAllString(strings.ToLower(s), -1) {
			if n := len([]rune(w)); n >= 3 && n <= 24 {
				add(prefix + w)
			}
		}
	}
	words("s:", m.subject)
	if a, err := parseAddr(m.from); err == nil {
		_, dom, _ := splitAddr(a)
		add("f:" + strings.ToLower(dom))
		add("fa:" + strings.ToLower(a))
	}
	words("n:", fromName(m.from))
	text := m.plainText()
	if len(text) > 200000 {
		text = text[:200000]
	}
	words("", text)
	html := ""
	if m.htmlPart != nil {
		html = m.htmlText()
		if len(html) > 300000 {
			html = html[:300000]
		}
	}
	for _, u := range reURL.FindAllStringSubmatch(text+" "+html, 200) {
		add("u:" + orgDomain(u[1]))
	}
	for _, a := range m.atts {
		add("a:" + strings.ToLower(a.contentType))
	}
	if m.htmlPart != nil && m.plain == nil {
		add("x:nur-html")
	}
	if xm := m.root.h.Get("X-Mailer"); xm != "" {
		words("xm:", xm)
	}
	return out
}

func parseAddr(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil {
		return "", err
	}
	return normAddr(a.Address), nil
}

func fromName(s string) string {
	if i := strings.IndexByte(s, '<'); i > 0 {
		return strings.Trim(s[:i], ` "`)
	}
	return ""
}

func msgKey(user string, raw []byte) [16]byte {
	h := parseHeader(raw[:headerEnd(raw)])
	id := strings.TrimSpace(h.Get("Message-Id"))
	sum := sha256.New()
	sum.Write([]byte(normAddr(user) + "\x00"))
	if id != "" {
		sum.Write([]byte(id))
	} else {
		n := len(raw)
		if n > 65536 {
			n = 65536
		}
		sum.Write(raw[:n])
	}
	var k [16]byte
	copy(k[:], sum.Sum(nil))
	return k
}

// learn ordnet eine Nachricht einer Klasse zu (+1 Spam, -1 erwünscht). Eine frühere
// andere Einordnung wird zurückgenommen. Rückgabe: ob sich etwas geändert hat.
func (db *bayesDB) learn(key [16]byte, raw []byte, class int8) bool {
	db.mu.Lock()
	prev := db.Trained[key]
	db.mu.Unlock()
	if prev == class {
		return false
	}
	toks := bayesTokens(raw)
	db.mu.Lock()
	defer db.mu.Unlock()
	apply := func(cls int8, d int) {
		for _, t := range toks {
			c := db.Tokens[t]
			if cls > 0 {
				c.S = uint32(max(0, int(c.S)+d))
			} else {
				c.H = uint32(max(0, int(c.H)+d))
			}
			if c.S == 0 && c.H == 0 {
				delete(db.Tokens, t)
			} else {
				db.Tokens[t] = c
			}
		}
		if cls > 0 {
			db.NSpam = uint32(max(0, int(db.NSpam)+d))
		} else {
			db.NHam = uint32(max(0, int(db.NHam)+d))
		}
	}
	if prev != 0 {
		apply(prev, -1)
	}
	apply(class, 1)
	db.Trained[key] = class
	db.dirty = true
	if len(db.Tokens) > bayesMaxTokens {
		db.pruneLocked()
	}
	return true
}

// pruneLocked entfernt seltene Merkmale, wenn die Tabelle zu groß wird.
func (db *bayesDB) pruneLocked() {
	for t, c := range db.Tokens {
		if c.S+c.H <= 1 {
			delete(db.Tokens, t)
		}
	}
}

func (db *bayesDB) ready() bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.NSpam >= bayesMinEach && db.NHam >= bayesMinEach
}

// classify liefert die Spamwahrscheinlichkeit (0…1) oder -1, solange zu wenig gelernt ist.
func (db *bayesDB) classify(raw []byte) float64 {
	if !db.ready() {
		return -1
	}
	toks := bayesTokens(raw)
	db.mu.Lock()
	nS, nH := float64(db.NSpam), float64(db.NHam)
	type tp struct{ f, d float64 }
	var ps []tp
	for _, t := range toks {
		c, ok := db.Tokens[t]
		if !ok {
			continue
		}
		s, h := float64(c.S), float64(c.H)
		p := (s / nS) / (s/nS + h/nH)
		n := s + h
		f := (0.45 + n*p) / (1 + n) // Robinson: unsichere Merkmale zur Mitte ziehen
		ps = append(ps, tp{f, math.Abs(f - 0.5)})
	}
	db.mu.Unlock()
	sort.Slice(ps, func(i, j int) bool { return ps[i].d > ps[j].d })
	var use []float64
	for _, p := range ps {
		if p.d < 0.1 || len(use) >= 150 {
			break
		}
		use = append(use, p.f)
	}
	if len(use) == 0 {
		return 0.5
	}
	var lnS, lnH float64
	for _, f := range use {
		lnS += math.Log(1 - f)
		lnH += math.Log(f)
	}
	n := len(use)
	S := 1 - chi2Q(-2*lnS, 2*n)
	H := 1 - chi2Q(-2*lnH, 2*n)
	return (1 + S - H) / 2
}

// chi2Q: Wahrscheinlichkeit, dass eine Chi-Quadrat-verteilte Größe mit v (geraden)
// Freiheitsgraden mindestens x erreicht.
func chi2Q(x float64, v int) float64 {
	m := x / 2
	sum := math.Exp(-m)
	term := sum
	for i := 1; i < v/2; i++ {
		term *= m / float64(i)
		sum += term
	}
	return math.Min(sum, 1)
}

func (db *bayesDB) knownSender(addr string) bool {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.Known[hash64(normAddr(addr))]
}

func (db *bayesDB) addKnown(addr string) {
	h := hash64(normAddr(addr))
	db.mu.Lock()
	if !db.Known[h] && len(db.Known) < 100000 {
		db.Known[h] = true
		db.dirty = true
	}
	db.mu.Unlock()
}

func (db *bayesDB) stats() (spam, ham, tokens int, last time.Time) {
	db.mu.Lock()
	defer db.mu.Unlock()
	return int(db.NSpam), int(db.NHam), len(db.Tokens), db.LastRun
}
