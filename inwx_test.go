// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- Nachbildung der INWX-Schnittstelle ----

type mockRecord struct {
	id                  int
	domain, name, typ   string
	content             string
	ttl                 int
	createdNameAsParams string // name so, wie er in createRecord übergeben wurde
}

type mockINWX struct {
	t   *testing.T
	srv *httptest.Server

	mu         sync.Mutex
	user, pass string
	totpSecret string // leer = Konto ohne Zwei-Faktor-Anmeldung
	now        func() time.Time
	sessions   map[string]*mockSession
	usedTANs   map[string]bool
	zones      []string
	records    []mockRecord
	nextID     int
	maxPage    int                  // Obergrenze des Servers für pagelimit (0 = keine)
	fail       map[string][2]string // Methode -> {Code, Text}
	echoBody   bool                 // schlimmster Fall: Fehlertext wiederholt die Anfrage
	calls      []string
	idAsString bool
}

type mockSession struct{ unlocked, closed bool }

func newMockINWX(t *testing.T) *mockINWX {
	m := &mockINWX{t: t, user: "kunde", pass: "Geheim-Passwort-4711", now: time.Now,
		sessions: map[string]*mockSession{}, usedTANs: map[string]bool{}, nextID: 100, fail: map[string][2]string{}}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockINWX) provider() *INWXProvider {
	return &INWXProvider{User: m.user, Password: m.pass, TOTPSecret: m.totpSecret, Endpoint: m.srv.URL + "/jsonrpc/"}
}

func (m *mockINWX) methodCalls(method string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.calls {
		if c == method {
			n++
		}
	}
	return n
}

func (m *mockINWX) txt(name string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, r := range m.records {
		if r.name == name && r.typ == "TXT" {
			out = append(out, r.content)
		}
	}
	sort.Strings(out)
	return out
}

func (m *mockINWX) openSessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.sessions {
		if !s.closed {
			n++
		}
	}
	return n
}

func (m *mockINWX) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	reply := func(code int, msg string, res any) {
		out := map[string]any{"code": code, "msg": msg}
		if res != nil {
			out["resData"] = res
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	if r.Method != http.MethodPost || r.URL.Path != "/jsonrpc/" || json.Unmarshal(body, &req) != nil || req.Params == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
		return
	}
	m.calls = append(m.calls, req.Method)
	str := func(k string) string { s, _ := req.Params[k].(string); return s }
	num := func(k string) (int, bool) { f, ok := req.Params[k].(float64); return int(f), ok }
	if f, ok := m.fail[req.Method]; ok {
		var code int
		fmt.Sscan(f[0], &code)
		msg := f[1]
		if m.echoBody {
			msg += " " + string(body)
		}
		reply(code, msg, nil)
		return
	}

	if req.Method == "account.login" {
		if str("user") != m.user || str("pass") != m.pass {
			reply(2200, "Authentication error", nil)
			return
		}
		id := fmt.Sprintf("sess%d", len(m.sessions)+1)
		m.sessions[id] = &mockSession{unlocked: m.totpSecret == ""}
		http.SetCookie(w, &http.Cookie{Name: "domrobot", Value: id, Path: "/"})
		tfa := "0"
		if m.totpSecret != "" {
			tfa = "GOOGLE-AUTH"
		}
		reply(1000, "Command completed successfully", map[string]any{"customerId": 1, "accountId": 2, "tfa": tfa})
		return
	}
	var sess *mockSession
	if c, err := r.Cookie("domrobot"); err == nil {
		sess = m.sessions[c.Value]
	}
	if sess == nil || sess.closed {
		reply(2200, "Authentication error", nil)
		return
	}
	switch req.Method {
	case "account.unlock":
		tan := str("tan")
		want, _ := totpCode(m.totpSecret, m.now())
		if m.totpSecret == "" || tan != want || m.usedTANs[tan] {
			reply(2200, "Authentication error", nil)
			return
		}
		m.usedTANs[tan] = true
		sess.unlocked = true
		reply(1000, "Command completed successfully", nil)
		return
	case "account.logout":
		sess.closed = true
		reply(1500, "Command completed successfully; ending session", nil)
		return
	}
	if !sess.unlocked {
		reply(2200, "Authentication error", nil)
		return
	}
	switch req.Method {
	case "nameserver.list":
		page, _ := num("page")
		limit, _ := num("pagelimit")
		if page < 1 {
			page = 1
		}
		if limit <= 0 {
			limit = 20
		}
		if m.maxPage > 0 && limit > m.maxPage {
			limit = m.maxPage
		}
		doms := []map[string]any{}
		for i := (page - 1) * limit; i < len(m.zones) && i < page*limit; i++ {
			doms = append(doms, map[string]any{"roId": i + 1, "domain": m.zones[i], "type": "MASTER"})
		}
		reply(1000, "Command completed successfully", map[string]any{"count": len(m.zones), "domains": doms})
	case "nameserver.info":
		dom := str("domain")
		found := false
		for _, z := range m.zones {
			found = found || z == dom
		}
		if !found {
			reply(2303, "Object does not exist", nil)
			return
		}
		recs := []map[string]any{}
		for _, rec := range m.records {
			if rec.domain != dom || (str("type") != "" && rec.typ != str("type")) {
				continue
			}
			var id any = rec.id
			if m.idAsString {
				id = fmt.Sprint(rec.id)
			}
			recs = append(recs, map[string]any{"id": id, "name": rec.name, "type": rec.typ, "content": rec.content, "ttl": rec.ttl, "prio": 0})
		}
		res := map[string]any{"roId": 1, "domain": dom, "type": "MASTER", "count": len(recs)}
		if len(recs) > 0 {
			res["record"] = recs
		}
		reply(1000, "Command completed successfully", res)
	case "nameserver.createRecord":
		dom, name := str("domain"), str("name")
		ttl, _ := num("ttl")
		found := false
		for _, z := range m.zones {
			found = found || z == dom
		}
		if !found {
			reply(2303, "Object does not exist", nil)
			return
		}
		if ttl < 300 {
			reply(2005, "Parameter value syntax error", nil)
			return
		}
		full := name
		switch {
		case name == "":
			full = dom
		case name != dom && !strings.HasSuffix(name, "."+dom):
			full = name + "." + dom
		}
		for _, rec := range m.records {
			if rec.name == full && rec.typ == str("type") && rec.content == str("content") {
				reply(2302, "Object exists", nil)
				return
			}
		}
		m.nextID++
		m.records = append(m.records, mockRecord{id: m.nextID, domain: dom, name: full, typ: str("type"),
			content: str("content"), ttl: ttl, createdNameAsParams: name})
		reply(1000, "Command completed successfully", map[string]any{"id": m.nextID})
	case "nameserver.deleteRecord":
		id, ok := num("id")
		for i, rec := range m.records {
			if ok && rec.id == id {
				m.records = append(m.records[:i], m.records[i+1:]...)
				reply(1000, "Command completed successfully", nil)
				return
			}
		}
		reply(2303, "Object does not exist", nil)
	default:
		reply(2000, "Unknown command", nil)
	}
}

// fakeClock ersetzt Uhr und Warten des Providers; Warten stellt die Uhr vor.
type fakeClock struct {
	mu    sync.Mutex
	t     time.Time
	slept []time.Duration
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func useFakeClock(t *testing.T, start time.Time) *fakeClock {
	c := &fakeClock{t: start}
	oldNow, oldSleep := inwxNow, inwxSleep
	inwxNow = c.now
	inwxSleep = func(ctx context.Context, d time.Duration) error {
		c.mu.Lock()
		c.t = c.t.Add(d)
		c.slept = append(c.slept, d)
		c.mu.Unlock()
		return ctx.Err()
	}
	resetINWXTANs()
	t.Cleanup(func() { inwxNow, inwxSleep = oldNow, oldSleep; resetINWXTANs() })
	return c
}

func resetINWXTANs() {
	inwxTANMu.Lock()
	inwxTANLast = map[string]int64{}
	inwxTANMu.Unlock()
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// ---- Anmeldung ----

func TestINWXLoginSuccess(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"zeta.example", "example.org"}
	p := m.provider()
	zones, err := p.Check(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(zones, ",") != "example.org,zeta.example" {
		t.Fatalf("Zonen = %v", zones)
	}
	// Die Anmeldung bleibt für weitere Aufrufe bestehen; erst Close meldet ab.
	if m.methodCalls("account.logout") != 0 || m.openSessions() != 1 {
		t.Fatalf("Sitzung sollte bis Close offen bleiben, Aufrufe: %v", m.calls)
	}
	if _, err := p.Check(testCtx(t)); err != nil || m.methodCalls("account.login") != 1 {
		t.Fatalf("zweiter Aufruf soll die Sitzung wiederverwenden: %v, Aufrufe: %v", err, m.calls)
	}
	if err := p.Close(testCtx(t)); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.Close(testCtx(t)); err != nil { // ohne offene Sitzung geschieht nichts
		t.Fatalf("zweites Close: %v", err)
	}
	if m.methodCalls("account.login") != 1 || m.methodCalls("account.logout") != 1 || m.openSessions() != 0 {
		t.Fatalf("An- und Abmeldung erwartet, Aufrufe: %v", m.calls)
	}
	if m.methodCalls("account.unlock") != 0 {
		t.Fatal("unlock ohne Zwei-Faktor-Anmeldung aufgerufen")
	}
}

func TestINWXLoginFailure(t *testing.T) {
	m := newMockINWX(t)
	p := m.provider()
	p.Password = "falsches-Passwort-0815"
	_, err := p.Check(testCtx(t))
	if err == nil {
		t.Fatal("Fehler erwartet")
	}
	if got, want := err.Error(), "INWX: Anmeldung fehlgeschlagen (Code 2200: Authentication error)"; got != want {
		t.Fatalf("Fehler = %q, erwartet %q", got, want)
	}
	if strings.Contains(err.Error(), p.Password) {
		t.Fatal("Passwort in der Fehlermeldung")
	}
}

func TestINWXMissingCredentials(t *testing.T) {
	m := newMockINWX(t)
	p := m.provider()
	p.Password = ""
	if _, err := p.Check(testCtx(t)); err == nil || len(m.calls) != 0 {
		t.Fatalf("Fehler ohne Aufruf erwartet, err=%v calls=%v", err, m.calls)
	}
}

func TestINWXTwoFactor(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	m := newMockINWX(t)
	m.now = clock.now
	m.totpSecret = secret
	m.zones = []string{"example.org"}
	p := m.provider()
	p.TOTPSecret = "jbsw y3dp ehpk 3pxp" // Kleinschreibung und Leerzeichen
	ctx := testCtx(t)

	if _, err := p.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if m.methodCalls("account.unlock") != 1 || len(clock.slept) != 0 {
		t.Fatalf("eine Freischaltung ohne Warten erwartet (unlock=%d, Wartezeiten=%v)", m.methodCalls("account.unlock"), clock.slept)
	}
	// Weitere Aufrufe nutzen dieselbe Anmeldung: keine neue TAN, kein Warten.
	if _, err := p.Check(ctx); err != nil || m.methodCalls("account.unlock") != 1 || len(clock.slept) != 0 {
		t.Fatalf("Wiederverwendung der Sitzung: err=%v unlock=%d Wartezeiten=%v", err, m.methodCalls("account.unlock"), clock.slept)
	}
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// Zweite Anmeldung im selben Zeitfenster: INWX lehnt eine schon benutzte TAN ab,
	// der Provider muss auf das nächste Fenster warten.
	if err := p.Present(ctx, "_acme-challenge.example.org", "wert"); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if len(clock.slept) != 1 || clock.slept[0] <= 0 || clock.slept[0] > 31*time.Second {
		t.Fatalf("Wartezeiten = %v", clock.slept)
	}
	if got := m.txt("_acme-challenge.example.org"); len(got) != 1 {
		t.Fatalf("Einträge = %v", got)
	}
	if m.openSessions() != 0 {
		t.Fatal("Sitzung nicht beendet")
	}
}

func TestINWXTwoFactorWrongSecret(t *testing.T) {
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	m := newMockINWX(t)
	m.now = clock.now
	m.totpSecret = "JBSWY3DPEHPK3PXP"
	p := m.provider()
	p.TOTPSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	_, err := p.Check(testCtx(t))
	if err == nil || !strings.Contains(err.Error(), "Zwei-Faktor-Anmeldung fehlgeschlagen (Code 2200: Authentication error)") {
		t.Fatalf("err = %v", err)
	}
	tan, _ := totpCode(p.TOTPSecret, clock.now())
	for _, s := range []string{p.TOTPSecret, p.Password, tan} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("Geheimnis %q in der Fehlermeldung %q", s, err)
		}
	}
	if m.openSessions() != 0 {
		t.Fatal("Sitzung nach gescheiterter Freischaltung nicht beendet")
	}
}

func TestINWXTwoFactorSecretMissingOrInvalid(t *testing.T) {
	useFakeClock(t, time.Unix(1700000005, 0))
	m := newMockINWX(t)
	m.totpSecret = "JBSWY3DPEHPK3PXP"
	p := m.provider()
	p.TOTPSecret = ""
	if _, err := p.Check(testCtx(t)); err == nil || !strings.Contains(err.Error(), "kein TOTP-Geheimnis") {
		t.Fatalf("err = %v", err)
	}
	p.TOTPSecret = "kein!base32?1890"
	_, err := p.Check(testCtx(t))
	if err == nil || !strings.Contains(err.Error(), "Base32") || strings.Contains(err.Error(), p.TOTPSecret) {
		t.Fatalf("err = %v", err)
	}
	if m.methodCalls("account.unlock") != 0 {
		t.Fatal("unlock trotz fehlendem Geheimnis aufgerufen")
	}
}

// ---- Zonenwahl ----

func TestINWXFindZone(t *testing.T) {
	zones := []string{"example.org", "sub.example.org", "example.co.uk", "ample.org"}
	for fqdn, want := range map[string]string{
		"_acme-challenge.mail.example.co.uk":   "example.co.uk",
		"_acme-challenge.example.org":          "example.org",
		"_acme-challenge.sub.example.org":      "sub.example.org",
		"_acme-challenge.a.sub.example.org":    "sub.example.org",
		"_acme-challenge.other.example.org":    "example.org",
		"_acme-challenge.Mail.Example.ORG.":    "example.org",
		"_acme-challenge.notexample.org":       "",
		"_acme-challenge.example.com":          "",
		"_acme-challenge.xsub.example.org":     "example.org",
		"_acme-challenge.mail.example.co.uk.x": "",
	} {
		if got, _ := findZone(fqdn, zones); got != want {
			t.Errorf("findZone(%q) = %q, erwartet %q", fqdn, got, want)
		}
	}
}

func TestINWXZoneSelection(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org", "sub.example.org", "example.co.uk"}
	p := m.provider()
	ctx := testCtx(t)
	for fqdn, zone := range map[string]string{
		"_acme-challenge.mail.example.co.uk": "example.co.uk",
		"_acme-challenge.mail.example.org":   "example.org",
		"_acme-challenge.sub.example.org":    "sub.example.org",
	} {
		if err := p.Present(ctx, fqdn, "v-"+zone); err != nil {
			t.Fatalf("%s: %v", fqdn, err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.records) != 3 {
		t.Fatalf("3 Einträge erwartet: %+v", m.records)
	}
	for _, r := range m.records {
		if r.content != "v-"+r.domain {
			t.Errorf("Eintrag %s liegt in Zone %s", r.name, r.domain)
		}
	}
}

func TestINWXZonePagination(t *testing.T) {
	m := newMockINWX(t)
	m.maxPage = 2
	m.zones = []string{"a.example", "b.example", "c.example", "d.example", "example.org"}
	p := m.provider()
	zones, err := p.Check(testCtx(t))
	if err != nil || len(zones) != 5 {
		t.Fatalf("zones=%v err=%v", zones, err)
	}
	if n := m.methodCalls("nameserver.list"); n != 3 {
		t.Fatalf("3 Seiten erwartet, %d abgerufen", n)
	}
	if err := p.Present(testCtx(t), "_acme-challenge.example.org", "x"); err != nil {
		t.Fatal(err)
	}
}

func TestINWXNoMatchingZone(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org"}
	p := m.provider()
	for _, f := range []func(context.Context, string, string) error{p.Present, p.CleanUp} {
		err := f(testCtx(t), "_acme-challenge.mail.example.net", "x")
		if err == nil || !strings.Contains(err.Error(), "keine Zone") || !strings.Contains(err.Error(), "_acme-challenge.mail.example.net") {
			t.Fatalf("err = %v", err)
		}
	}
	p.Close(testCtx(t))
	if m.methodCalls("nameserver.createRecord") != 0 || m.openSessions() != 0 {
		t.Fatalf("kein Anlegen und saubere Abmeldung erwartet: %v", m.calls)
	}
}

// ---- Present / CleanUp ----

func TestINWXPresentCreatesRecord(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org"}
	if err := m.provider().Present(testCtx(t), "_acme-challenge.Mail.example.org.", "abc123"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.records) != 1 {
		t.Fatalf("Einträge: %+v", m.records)
	}
	r := m.records[0]
	// name wird als vollständiger Name übergeben (kleingeschrieben, ohne Punkt am Ende).
	if r.createdNameAsParams != "_acme-challenge.mail.example.org" || r.domain != "example.org" ||
		r.typ != "TXT" || r.content != "abc123" || r.ttl != 300 {
		t.Fatalf("Eintrag = %+v", r)
	}
}

func TestINWXPresentIdempotent(t *testing.T) {
	for _, idAsString := range []bool{false, true} {
		m := newMockINWX(t)
		m.idAsString = idAsString
		m.zones = []string{"example.org"}
		p := m.provider()
		for i := 0; i < 3; i++ {
			if err := p.Present(testCtx(t), "_acme-challenge.example.org", "gleich"); err != nil {
				t.Fatal(err)
			}
		}
		if got := m.txt("_acme-challenge.example.org"); len(got) != 1 {
			t.Fatalf("genau ein Eintrag erwartet: %v", got)
		}
		if n := m.methodCalls("nameserver.createRecord"); n != 1 {
			t.Fatalf("createRecord %d-mal aufgerufen", n)
		}
	}
}

func TestINWXPresentRecognisesRelativeAndQuotedRecords(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org"}
	// Bestand, wie ihn eine Schnittstelle mit Kurzform und Anführungszeichen liefern würde.
	m.records = []mockRecord{{id: 1, domain: "example.org", name: "_acme-challenge.mail", typ: "TXT", content: `"schon-da"`, ttl: 300}}
	if err := m.provider().Present(testCtx(t), "_acme-challenge.mail.example.org", "schon-da"); err != nil {
		t.Fatal(err)
	}
	if m.methodCalls("nameserver.createRecord") != 0 {
		t.Fatal("doppelter Eintrag angelegt")
	}
}

func TestINWXTwoValuesOnOneName(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org"}
	p := m.provider()
	ctx := testCtx(t)
	const name = "_acme-challenge.example.org"
	for _, v := range []string{"wert-basis", "wert-wildcard"} {
		if err := p.Present(ctx, name, v); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.txt(name); strings.Join(got, ",") != "wert-basis,wert-wildcard" {
		t.Fatalf("Einträge = %v", got)
	}
	if err := p.CleanUp(ctx, name, "wert-basis"); err != nil {
		t.Fatal(err)
	}
	if got := m.txt(name); strings.Join(got, ",") != "wert-wildcard" {
		t.Fatalf("Einträge nach CleanUp = %v", got)
	}
}

func TestINWXCleanUpDeletesOnlyMatching(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org", "sub.example.org"}
	m.records = []mockRecord{
		{id: 1, domain: "example.org", name: "_acme-challenge.example.org", typ: "TXT", content: "weg", ttl: 300},
		{id: 2, domain: "example.org", name: "_acme-challenge.example.org", typ: "TXT", content: "bleibt", ttl: 300},
		{id: 3, domain: "example.org", name: "example.org", typ: "TXT", content: "weg", ttl: 3600},                    // anderer Name
		{id: 4, domain: "example.org", name: "_acme-challenge.www.example.org", typ: "TXT", content: "weg", ttl: 300}, // anderer Name
		{id: 5, domain: "example.org", name: "_acme-challenge.example.org", typ: "CNAME", content: "weg", ttl: 300},   // anderer Typ
		{id: 6, domain: "example.org", name: "_acme-challenge.example.org", typ: "TXT", content: "weg", ttl: 300},     // Dublette
		{id: 7, domain: "sub.example.org", name: "_acme-challenge.sub.example.org", typ: "TXT", content: "weg", ttl: 300},
	}
	p := m.provider()
	if err := p.CleanUp(testCtx(t), "_acme-challenge.example.org", "weg"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	var ids []int
	for _, r := range m.records {
		ids = append(ids, r.id)
	}
	m.mu.Unlock()
	if fmt.Sprint(ids) != "[2 3 4 5 7]" {
		t.Fatalf("verbliebene Einträge: %v", ids)
	}
	// Nichts mehr zu löschen: trotzdem Erfolg.
	if err := p.CleanUp(testCtx(t), "_acme-challenge.example.org", "weg"); err != nil {
		t.Fatal(err)
	}
	if err := p.CleanUp(testCtx(t), "_acme-challenge.leer.example.org", "weg"); err != nil {
		t.Fatal(err)
	}
	if n := m.methodCalls("nameserver.deleteRecord"); n != 2 {
		t.Fatalf("deleteRecord %d-mal aufgerufen", n)
	}
	p.Close(testCtx(t))
	if m.methodCalls("account.login") != 1 || m.openSessions() != 0 {
		t.Fatal("offene Sitzungen")
	}
}

// ---- Fehler und Geheimnisse ----

func TestINWXAPIErrorSurfacesCodeAndMsg(t *testing.T) {
	m := newMockINWX(t)
	m.zones = []string{"example.org"}
	m.fail["nameserver.createRecord"] = [2]string{"2400", "Command failed"}
	p := m.provider()
	err := p.Present(testCtx(t), "_acme-challenge.example.org", "x")
	if err == nil || !strings.HasPrefix(err.Error(), "INWX: ") || !strings.Contains(err.Error(), "(Code 2400: Command failed)") {
		t.Fatalf("err = %v", err)
	}
	p.Close(testCtx(t))
	if m.openSessions() != 0 {
		t.Fatal("Sitzung nach Fehler nicht beendet")
	}
	delete(m.fail, "nameserver.createRecord")
	m.fail["nameserver.list"] = [2]string{"2002", "Command use error"}
	if _, err = m.provider().Check(testCtx(t)); err == nil || !strings.Contains(err.Error(), "(Code 2002: Command use error)") {
		t.Fatalf("err = %v", err)
	}
}

func TestINWXSecretsNeverInErrors(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	clock := useFakeClock(t, time.Unix(1700000005, 0))
	check := func(what string, p *INWXProvider, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: Fehler erwartet", what)
		}
		tan, _ := totpCode(secret, clock.now())
		for _, s := range []string{p.Password, secret, tan} {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("%s: Geheimnis %q in %q", what, s, err)
			}
		}
	}
	// Schlimmster Fall: der Server wiederholt die Anfrage samt Zugangsdaten im Fehlertext.
	for _, method := range []string{"account.login", "account.unlock", "nameserver.list"} {
		m := newMockINWX(t)
		m.now = clock.now
		m.totpSecret = secret
		m.echoBody = true
		m.fail[method] = [2]string{"2400", "Command failed"}
		p := m.provider()
		_, err := p.Check(testCtx(t))
		check(method, p, err)
		if !strings.Contains(err.Error(), "Code 2400") {
			t.Fatalf("%s: err = %v", method, err)
		}
		clock.mu.Lock()
		clock.t = clock.t.Add(time.Minute)
		clock.mu.Unlock()
	}
	// Server nicht erreichbar.
	m := newMockINWX(t)
	p := m.provider()
	p.TOTPSecret = secret
	m.srv.Close()
	_, err := p.Check(testCtx(t))
	check("Verbindung", p, err)
	// Kein JSON, falscher Status.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusInternalServerError)
		w.Write(b)
	}))
	defer bad.Close()
	p = &INWXProvider{User: "kunde", Password: "Geheim-Passwort-4711", Endpoint: bad.URL}
	_, err = p.Check(testCtx(t))
	check("Status 500", p, err)
	if !strings.Contains(err.Error(), "Status 500") {
		t.Fatalf("err = %v", err)
	}
}

func TestINWXOversizedAndGarbageResponse(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"code":1000,"msg":"` + strings.Repeat("x", 2<<20) + `"}`))
	}))
	defer big.Close()
	p := &INWXProvider{User: "u", Password: "p-geheim-123", Endpoint: big.URL}
	if _, err := p.Check(testCtx(t)); err == nil || !strings.Contains(err.Error(), "zu groß") {
		t.Fatalf("err = %v", err)
	}
	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }))
	defer junk.Close()
	p.Endpoint = junk.URL
	if _, err := p.Check(testCtx(t)); err == nil || !strings.Contains(err.Error(), "unverständliche Antwort") {
		t.Fatalf("err = %v", err)
	}
}

func TestINWXNoRedirectFollowed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	// Auch ein übergebener Client darf Weiterleitungen nicht folgen.
	for _, hc := range []*http.Client{nil, {}} {
		p := &INWXProvider{User: "u", Password: "p-geheim-123", Endpoint: redir.URL, HTTPClient: hc}
		if _, err := p.Check(testCtx(t)); err == nil || !strings.Contains(err.Error(), "Status 307") {
			t.Fatalf("err = %v", err)
		}
	}
	if hits != 0 {
		t.Fatal("Weiterleitung wurde verfolgt")
	}
}

func TestINWXEndpointValidation(t *testing.T) {
	good := map[string]string{
		"":                              inwxProduction,
		inwxProduction:                  inwxProduction,
		inwxOTE:                         inwxOTE,
		"http://127.0.0.1:8080/jsonrpc": "http://127.0.0.1:8080/jsonrpc",
		"https://localhost/x":           "https://localhost/x",
		"http://[::1]:9000/":            "http://[::1]:9000/",
	}
	for in, want := range good {
		if got, err := validINWXEndpoint(in); err != nil || got != want {
			t.Errorf("validINWXEndpoint(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"https://api.domrobot.com.evil.example/jsonrpc/",
		"http://api.domrobot.com/jsonrpc/",
		"https://api.domrobot.com/xmlrpc/",
		"https://example.org/jsonrpc/",
		"https://user:pw@127.0.0.1/",
		"https://127.0.0.1.evil.example/",
		"http://localhost.evil.example/",
		"ftp://127.0.0.1/",
		"file:///etc/passwd",
		"http://10.0.0.1/",
		"127.0.0.1:80",
		"://",
	} {
		if _, err := validINWXEndpoint(in); err == nil {
			t.Errorf("validINWXEndpoint(%q) hätte ablehnen müssen", in)
		}
	}
	// Abgelehnter Endpunkt: es darf keine Anfrage hinausgehen.
	p := &INWXProvider{User: "u", Password: "p-geheim-123", Endpoint: "https://example.org/jsonrpc/"}
	if err := p.Present(testCtx(t), "_acme-challenge.example.org", "x"); err == nil || !strings.Contains(err.Error(), "Endpunkt") {
		t.Fatalf("err = %v", err)
	}
}

// ---- TOTP ----

func TestTOTPVectors(t *testing.T) {
	// RFC 6238, Anhang B (SHA-1, Geheimnis "12345678901234567890"), auf 6 Stellen gekürzt.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for unix, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		got, err := totpCode(secret, time.Unix(unix, 0))
		if err != nil || got != want {
			t.Errorf("totpCode(%d) = %q, %v; erwartet %q", unix, got, err, want)
		}
	}
	for _, variant := range []string{
		"gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
		"GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
		" gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq\n",
	} {
		if got, err := totpCode(variant, time.Unix(59, 0)); err != nil || got != "287082" {
			t.Errorf("Schreibweise %q: %q, %v", variant, got, err)
		}
	}
	// Mit und ohne Füllzeichen.
	a, err1 := totpCode("JBSWY3DPEHPK3PXPJA======", time.Unix(59, 0))
	b, err2 := totpCode("jbswy3dpehpk3pxpja", time.Unix(59, 0))
	if err1 != nil || err2 != nil || a != b || len(a) != 6 {
		t.Errorf("Füllzeichen: %q/%v, %q/%v", a, err1, b, err2)
	}
	for _, bad := range []string{"", "   ", "abc1", "!!!!"} {
		if _, err := totpCode(bad, time.Unix(59, 0)); err == nil {
			t.Errorf("totpCode(%q) hätte scheitern müssen", bad)
		}
	}
}

// ---- waitForTXT ----

type waitFakeDNS struct {
	mu      sync.Mutex
	ns      map[string][]string            // Zone -> Nameserver
	ips     map[string][]string            // Nameserver -> Adressen
	txt     map[string]map[string][]string // Adresse -> Name -> Werte
	down    map[string]bool                // Adresse nicht erreichbar
	nsAsked []string
	queries int
	onQuery func(n int)
}

func useFakeDNS(t *testing.T, f *waitFakeDNS) {
	oldNS, oldHost, oldTXT, oldInt, oldMax := dnsLookupNS, dnsLookupHost, dnsLookupTXTAt, waitTXTInterval, waitTXTMax
	t.Cleanup(func() {
		dnsLookupNS, dnsLookupHost, dnsLookupTXTAt, waitTXTInterval, waitTXTMax = oldNS, oldHost, oldTXT, oldInt, oldMax
	})
	waitTXTInterval = 5 * time.Millisecond
	dnsLookupNS = func(ctx context.Context, zone string) ([]string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.nsAsked = append(f.nsAsked, zone)
		if n := f.ns[zone]; len(n) > 0 {
			return append([]string(nil), n...), nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: zone, IsNotFound: true}
	}
	dnsLookupHost = func(ctx context.Context, host string) ([]string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if a := f.ips[host]; len(a) > 0 {
			return a, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	dnsLookupTXTAt = func(ctx context.Context, ip, fqdn string) ([]string, error) {
		f.mu.Lock()
		f.queries++
		n, cb := f.queries, f.onQuery
		f.mu.Unlock()
		if cb != nil {
			cb(n)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down[ip] {
			return nil, errors.New("i/o timeout")
		}
		if v := f.txt[ip][fqdn]; len(v) > 0 {
			return append([]string(nil), v...), nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
	}
}

func newWaitFakeDNS() *waitFakeDNS {
	return &waitFakeDNS{
		ns:  map[string][]string{"example.co.uk": {"ns2.inwx.example", "ns1.inwx.example"}, "co.uk": {"ns.nic.example"}},
		ips: map[string][]string{"ns1.inwx.example": {"192.0.2.1"}, "ns2.inwx.example": {"2001:db8::2", "192.0.2.2"}, "ns.nic.example": {"192.0.2.99"}},
		txt: map[string]map[string][]string{"192.0.2.1": {}, "192.0.2.2": {}, "2001:db8::2": {}},
		down: map[string]bool{
			"2001:db8::2": true, // IPv6 lokal nicht erreichbar: die nächste Adresse zählt
		},
	}
}

func TestWaitForTXTSucceedsOnlyWhenAllNameserversAgree(t *testing.T) {
	const name, value = "_acme-challenge.mail.example.co.uk", "richtig"
	f := newWaitFakeDNS()
	f.txt["192.0.2.1"][name] = []string{"alt", value}
	// ns2 liefert den Wert erst ab der vierten Abfragerunde.
	f.onQuery = func(n int) {
		if n >= 8 {
			f.mu.Lock()
			f.txt["192.0.2.2"][name] = []string{value}
			f.mu.Unlock()
		}
	}
	useFakeDNS(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := waitForTXT(ctx, name+".", value); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queries < 8 {
		t.Fatalf("zu früh Erfolg gemeldet (nach %d Abfragen)", f.queries)
	}
	// Von unten nach oben gesucht und bei der Zone angehalten (nicht bei co.uk).
	if got := strings.Join(f.nsAsked, " "); got != "_acme-challenge.mail.example.co.uk mail.example.co.uk example.co.uk" {
		t.Fatalf("NS-Abfragen: %s", got)
	}
}

func TestWaitForTXTTimeoutNamesWhatWasSeen(t *testing.T) {
	const name, value = "_acme-challenge.mail.example.co.uk", "richtig"
	f := newWaitFakeDNS()
	f.txt["192.0.2.1"][name] = []string{value}
	f.txt["192.0.2.2"][name] = []string{"falsch"}
	useFakeDNS(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := waitForTXT(ctx, name, value)
	if err == nil {
		t.Fatal("Fehler erwartet")
	}
	for _, want := range []string{name, "ns1.inwx.example: sichtbar", "ns2.inwx.example: anderer Wert"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Fehler %q enthält %q nicht", err, want)
		}
	}
	// Eintrag fehlt ganz bzw. Nameserver nicht erreichbar.
	delete(f.txt["192.0.2.2"], name)
	f.mu.Lock()
	f.down["192.0.2.1"] = true
	f.mu.Unlock()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	err = waitForTXT(ctx2, name, value)
	if err == nil || !strings.Contains(err.Error(), "ns1.inwx.example: nicht erreichbar") || !strings.Contains(err.Error(), "ns2.inwx.example: kein TXT-Eintrag") {
		t.Fatalf("err = %v", err)
	}
}

func TestWaitForTXTUpperBoundWithoutDeadline(t *testing.T) {
	f := newWaitFakeDNS()
	useFakeDNS(t, f)
	waitTXTMax = 80 * time.Millisecond
	start := time.Now()
	err := waitForTXT(context.Background(), "_acme-challenge.example.co.uk", "x")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("Obergrenze greift nicht: err=%v nach %s", err, time.Since(start))
	}
	// Keine Nameserver auffindbar.
	err = waitForTXT(context.Background(), "_acme-challenge.unbekannt.example", "x")
	if err == nil || !strings.Contains(err.Error(), "Nameserver der Zone ließen sich nicht ermitteln") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.nsAsked {
		if z == "example" || z == "uk" {
			t.Fatalf("oberste Ebene %q befragt", z)
		}
	}
}
