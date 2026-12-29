// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- falscher DNS-Anbieter

type fakeDNS struct {
	mu        sync.Mutex
	recs      map[string]map[string]bool // fqdn -> Werte
	presented []string                   // "fqdn=wert"
	cleaned   []string
	cleanCtx  []error // ctx.Err() zum Zeitpunkt von CleanUp
	drop      bool    // Present meldet Erfolg, veröffentlicht aber nichts
}

func newFakeDNS() *fakeDNS { return &fakeDNS{recs: map[string]map[string]bool{}} }

func (d *fakeDNS) Present(_ context.Context, fqdn, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.presented = append(d.presented, fqdn+"="+value)
	if d.drop {
		return nil
	}
	if d.recs[fqdn] == nil {
		d.recs[fqdn] = map[string]bool{}
	}
	d.recs[fqdn][value] = true
	return nil
}

func (d *fakeDNS) CleanUp(ctx context.Context, fqdn, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cleaned = append(d.cleaned, fqdn+"="+value)
	d.cleanCtx = append(d.cleanCtx, ctx.Err())
	delete(d.recs[fqdn], value)
	if len(d.recs[fqdn]) == 0 {
		delete(d.recs, fqdn)
	}
	return nil
}

func (d *fakeDNS) lookup(fqdn string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var v []string
	for s := range d.recs[fqdn] {
		v = append(v, s)
	}
	return v
}

func (d *fakeDNS) snapshot() (presented, cleaned []string, remaining int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := append([]string(nil), d.presented...)
	c := append([]string(nil), d.cleaned...)
	sort.Strings(p)
	sort.Strings(c)
	return p, c, len(d.recs)
}

// ---------------------------------------------------------------- nachgebaute ACME-CA

type mockAccount struct {
	kid     string
	pub     *ecdsa.PublicKey
	thumb   string
	contact []string
}

type mockAuthz struct {
	id, domain string
	wildcard   bool
	status     string // pending | valid | invalid
	token      string
	chalStatus string
	result     string // nach dem Anstoßen feststehendes Ergebnis
	pollsLeft  int
	acct       *mockAccount
	via        string         // Verfahren, mit dem geprüft wurde
	problem    map[string]any // Fehler der Prüfung
}

type mockOrder struct {
	id         string
	names      []string
	authzs     []*mockAuthz
	status     string
	pollsLeft  int
	certPEM    []byte
	acct       *mockAccount
	finalizeOK bool
}

type mockCA struct {
	mu     sync.Mutex
	srv    *httptest.Server
	dns    *fakeDNS
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	nonces   map[string]bool
	accounts map[string]*mockAccount // kid -> Konto
	authzs   map[string]*mockAuthz
	orders   map[string]*mockOrder
	seq      int

	violations []string // Protokollverstöße des Clients (müssen leer bleiben)

	// Stellschrauben
	badNonceAt     map[int]bool // n-ter POST wird mit badNonce abgelehnt
	badNonceAlways bool
	authzPolls     int    // so viele Abfragen bleibt eine Autorisierung nach dem Anstoßen offen
	orderPolls     int    // so viele Abfragen bleibt die Bestellung "processing"
	retryAfter     string // Retry-After-Header an "processing"-Antworten
	wrongKey       bool   // Zertifikat für fremden Schlüssel ausstellen
	dropSAN        bool   // einen Namen im Zertifikat weglassen
	alpnAddr       string // hierhin zeigt "Port 443 der Domäne"; leer = Prüfung nicht angeboten
	authzValid     bool   // Autorisierungen sind schon gültig (Wiederverwendung)

	// Zähler
	posts, badNonceSent, acctCreated, acctExisting int
	nonceRequests                                  int
	triggerCounts                                  []int // Anzahl TXT-Werte am Namen beim Anstoßen
}

func newMockCA(t *testing.T, dns *fakeDNS) *mockCA {
	t.Helper()
	fastACME(t)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test-CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	ca := &mockCA{dns: dns, caKey: key, caCert: crt, nonces: map[string]bool{},
		accounts: map[string]*mockAccount{}, authzs: map[string]*mockAuthz{}, orders: map[string]*mockOrder{},
		badNonceAt: map[int]bool{}}
	mux := http.NewServeMux()
	lock := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ca.mu.Lock()
			defer ca.mu.Unlock()
			if r.Header.Get("User-Agent") != "mailheim-acme/1" {
				ca.violate("User-Agent fehlt/falsch: %q", r.Header.Get("User-Agent"))
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /dir", lock(ca.hDir))
	mux.HandleFunc("/new-nonce", lock(ca.hNonce))
	mux.HandleFunc("POST /new-acct", lock(ca.hNewAcct))
	mux.HandleFunc("POST /new-order", lock(ca.hNewOrder))
	mux.HandleFunc("POST /authz/{id}", lock(ca.hAuthz))
	mux.HandleFunc("POST /chal/{id}", lock(ca.hChal))
	mux.HandleFunc("POST /order/{id}", lock(ca.hOrder))
	mux.HandleFunc("POST /finalize/{id}", lock(ca.hFinalize))
	mux.HandleFunc("POST /cert/{id}", lock(ca.hCert))
	mux.HandleFunc("/", lock(func(w http.ResponseWriter, r *http.Request) {
		ca.violate("unerwartete Anfrage %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}))
	ca.srv = httptest.NewServer(mux)
	t.Cleanup(ca.srv.Close)
	return ca
}

func (ca *mockCA) url(p string) string { return ca.srv.URL + p }

func (ca *mockCA) violate(format string, a ...any) {
	ca.violations = append(ca.violations, fmt.Sprintf(format, a...))
}

func (ca *mockCA) newID() string { ca.seq++; return fmt.Sprintf("%d", ca.seq) }

func (ca *mockCA) newNonce(w http.ResponseWriter) {
	n := randHex(12)
	ca.nonces[n] = true
	w.Header().Set("Replay-Nonce", n)
}

func (ca *mockCA) reply(w http.ResponseWriter, status int, v any) {
	ca.newNonce(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (ca *mockCA) problem(w http.ResponseWriter, status int, typ, detail string) {
	ca.newNonce(w)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail, "status": status})
}

// reject: der Client hat etwas falsch gemacht – vermerken und ablehnen.
func (ca *mockCA) reject(w http.ResponseWriter, typ, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	ca.violate("%s", msg)
	ca.problem(w, http.StatusBadRequest, typ, msg)
}

func (ca *mockCA) hDir(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"newNonce": ca.url("/new-nonce"), "newAccount": ca.url("/new-acct"), "newOrder": ca.url("/new-order"),
	})
}

func (ca *mockCA) hNonce(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodHead && r.Method != http.MethodGet {
		ca.violate("newNonce mit Methode %s", r.Method)
	}
	ca.nonceRequests++
	ca.newNonce(w)
	w.Header().Set("Cache-Control", "no-store")
}

func b64dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// jws prüft die Anfrage so, wie es eine echte CA täte, und liefert Nutzlast und Konto.
func (ca *mockCA) jws(w http.ResponseWriter, r *http.Request, newAccount bool) (payload []byte, acct *mockAccount, pub *ecdsa.PublicKey, ok bool) {
	ca.posts++
	if ct := r.Header.Get("Content-Type"); ct != "application/jose+json" {
		ca.reject(w, "malformed", "Content-Type %q statt application/jose+json", ct)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var env struct{ Protected, Payload, Signature string }
	if err := json.Unmarshal(raw, &env); err != nil || env.Protected == "" || env.Signature == "" {
		ca.reject(w, "malformed", "keine Flattened-JWS: %v", err)
		return
	}
	hb, err := b64dec(env.Protected)
	if err != nil {
		ca.reject(w, "malformed", "protected nicht base64url ohne Padding: %v", err)
		return
	}
	var hdr struct {
		Alg, Nonce, URL, Kid string
		JWK                  *struct{ Kty, Crv, X, Y string }
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		ca.reject(w, "malformed", "protected kein JSON: %v", err)
		return
	}
	// Nonce: nur einmal verwendbar
	if !ca.nonces[hdr.Nonce] {
		ca.violate("unbekannter oder wiederverwendeter Nonce %q", hdr.Nonce)
		ca.problem(w, http.StatusBadRequest, "badNonce", "Nonce unbekannt")
		return
	}
	delete(ca.nonces, hdr.Nonce)
	if ca.badNonceAlways || ca.badNonceAt[ca.posts] {
		ca.badNonceSent++
		ca.problem(w, http.StatusBadRequest, "badNonce", "JWS has an invalid anti-replay nonce")
		return
	}
	if want := ca.url(r.URL.Path); hdr.URL != want {
		ca.reject(w, "unauthorized", "url-Header %q passt nicht zur Anfrage %q", hdr.URL, want)
		return
	}
	if hdr.Alg != "ES384" {
		ca.reject(w, "badSignatureAlgorithm", "alg %q statt ES384", hdr.Alg)
		return
	}
	if (hdr.JWK != nil) == (hdr.Kid != "") {
		ca.reject(w, "malformed", "genau eines von jwk und kid erwartet")
		return
	}
	if newAccount {
		if hdr.JWK == nil {
			ca.reject(w, "malformed", "newAccount braucht jwk")
			return
		}
		x, errX := b64dec(hdr.JWK.X)
		y, errY := b64dec(hdr.JWK.Y)
		if hdr.JWK.Kty != "EC" || hdr.JWK.Crv != "P-384" || errX != nil || errY != nil || len(x) != 48 || len(y) != 48 {
			ca.reject(w, "badPublicKey", "JWK ungültig: %+v", *hdr.JWK)
			return
		}
		pub = &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			ca.reject(w, "badPublicKey", "Punkt nicht auf der Kurve")
			return
		}
	} else {
		if hdr.Kid == "" {
			ca.reject(w, "malformed", "nach der Kontoerstellung ist kid Pflicht (jwk gesendet)")
			return
		}
		if acct = ca.accounts[hdr.Kid]; acct == nil {
			ca.reject(w, "accountDoesNotExist", "unbekanntes kid %q", hdr.Kid)
			return
		}
		pub = acct.pub
	}
	// Signatur: r||s mit je 48 Byte über SHA-384(protected "." payload)
	sig, err := b64dec(env.Signature)
	if err != nil || len(sig) != 96 {
		ca.reject(w, "malformed", "Signatur hat %d Byte statt 96 (r||s, nicht DER): %v", len(sig), err)
		return
	}
	sum := sha512.Sum384([]byte(env.Protected + "." + env.Payload))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
		ca.reject(w, "malformed", "JWS-Signatur ungültig")
		return
	}
	if payload, err = b64dec(env.Payload); err != nil {
		ca.reject(w, "malformed", "payload nicht base64url: %v", err)
		return
	}
	return payload, acct, pub, true
}

// postAsGet verlangt eine leere Nutzlast.
func (ca *mockCA) postAsGet(w http.ResponseWriter, r *http.Request) (*mockAccount, bool) {
	payload, acct, _, ok := ca.jws(w, r, false)
	if !ok {
		return nil, false
	}
	if len(payload) != 0 {
		ca.reject(w, "malformed", "POST-as-GET mit Nutzlast %q", payload)
		return nil, false
	}
	return acct, true
}

// testThumbprint rechnet RFC 7638 unabhängig vom Produktivcode nach.
func testThumbprint(pub *ecdsa.PublicKey) string {
	x, y := make([]byte, 48), make([]byte, 48)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	enc := base64.RawURLEncoding.EncodeToString
	sum := sha256.Sum256([]byte(`{"crv":"P-384","kty":"EC","x":"` + enc(x) + `","y":"` + enc(y) + `"}`))
	return enc(sum[:])
}

func (ca *mockCA) hNewAcct(w http.ResponseWriter, r *http.Request) {
	payload, _, pub, ok := ca.jws(w, r, true)
	if !ok {
		return
	}
	var req struct {
		TermsOfServiceAgreed bool
		Contact              []string
	}
	if err := json.Unmarshal(payload, &req); err != nil || !req.TermsOfServiceAgreed {
		ca.reject(w, "malformed", "termsOfServiceAgreed fehlt (%s)", payload)
		return
	}
	for _, c := range req.Contact {
		if !strings.HasPrefix(c, "mailto:") || !strings.Contains(c, "@") {
			ca.reject(w, "invalidContact", "Kontakt %q", c)
			return
		}
	}
	thumb := testThumbprint(pub)
	status := http.StatusCreated
	var acct *mockAccount
	for _, a := range ca.accounts {
		if a.thumb == thumb {
			acct, status = a, http.StatusOK
		}
	}
	if acct == nil {
		acct = &mockAccount{kid: ca.url("/acct/" + ca.newID()), pub: pub, thumb: thumb, contact: req.Contact}
		ca.accounts[acct.kid] = acct
		ca.acctCreated++
	} else {
		ca.acctExisting++
	}
	w.Header().Set("Location", acct.kid)
	ca.reply(w, status, map[string]any{"status": "valid", "contact": acct.contact})
}

func (ca *mockCA) hNewOrder(w http.ResponseWriter, r *http.Request) {
	payload, acct, _, ok := ca.jws(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Identifiers []struct{ Type, Value string }
	}
	if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) == 0 {
		ca.reject(w, "malformed", "newOrder ohne identifiers (%s)", payload)
		return
	}
	o := &mockOrder{id: ca.newID(), status: "pending", acct: acct}
	for _, id := range req.Identifiers {
		if id.Type != "dns" || id.Value == "" {
			ca.reject(w, "unsupportedIdentifier", "Identifier %+v", id)
			return
		}
		o.names = append(o.names, id.Value)
		az := &mockAuthz{id: ca.newID(), domain: strings.TrimPrefix(id.Value, "*."),
			wildcard: strings.HasPrefix(id.Value, "*."), status: "pending", chalStatus: "pending",
			token: base64.RawURLEncoding.EncodeToString([]byte(randHex(16))), acct: acct}
		if ca.authzValid {
			az.status, az.chalStatus = "valid", "valid"
		}
		ca.authzs[az.id] = az
		o.authzs = append(o.authzs, az)
	}
	ca.orders[o.id] = o
	w.Header().Set("Location", ca.url("/order/"+o.id))
	ca.reply(w, http.StatusCreated, ca.orderJSON(o))
}

func (ca *mockCA) orderJSON(o *mockOrder) map[string]any {
	// Status aus den Autorisierungen ableiten
	if o.status == "pending" {
		all := true
		for _, az := range o.authzs {
			if az.status == "invalid" {
				o.status = "invalid"
			}
			all = all && az.status == "valid"
		}
		if all && o.status == "pending" {
			o.status = "ready"
		}
	}
	m := map[string]any{"status": o.status, "finalize": ca.url("/finalize/" + o.id)}
	var ids []map[string]string
	for _, n := range o.names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	m["identifiers"] = ids
	var azs []string
	for _, az := range o.authzs {
		azs = append(azs, ca.url("/authz/"+az.id))
	}
	m["authorizations"] = azs
	if o.status == "valid" {
		m["certificate"] = ca.url("/cert/" + o.id)
	}
	return m
}

func (ca *mockCA) hAuthz(w http.ResponseWriter, r *http.Request) {
	acct, ok := ca.postAsGet(w, r)
	if !ok {
		return
	}
	az := ca.authzs[r.PathValue("id")]
	if az == nil || az.acct != acct {
		ca.reject(w, "unauthorized", "fremde/unbekannte Autorisierung")
		return
	}
	if az.result != "" && az.status == "pending" {
		if az.pollsLeft > 0 {
			az.pollsLeft--
			if ca.retryAfter != "" {
				w.Header().Set("Retry-After", ca.retryAfter)
			}
		} else {
			az.status, az.chalStatus = az.result, az.result
		}
	}
	dns := map[string]any{"type": "dns-01", "url": ca.url("/chal/" + az.id), "token": az.token, "status": az.chalStatus}
	if az.chalStatus == "invalid" && az.via != "alpn" {
		dns["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized",
			"detail": "No TXT record found at _acme-challenge." + az.domain, "status": 403}
	}
	chals := []map[string]any{dns}
	if !az.wildcard { // http-01 zuerst, damit der Client wirklich nach dem Typ auswählt
		chals = []map[string]any{{"type": "http-01", "url": ca.url("/chal/http-" + az.id), "token": az.token, "status": "pending"}, dns}
	}
	if ca.alpnAddr != "" && !az.wildcard {
		alpn := map[string]any{"type": "tls-alpn-01", "url": ca.url("/chal/alpn-" + az.id), "token": az.token, "status": az.chalStatus}
		if az.chalStatus == "invalid" && az.via == "alpn" {
			alpn["error"] = az.problem
		}
		chals = append(chals, alpn)
	}
	ca.reply(w, http.StatusOK, map[string]any{"status": az.status, "wildcard": az.wildcard,
		"identifier": map[string]string{"type": "dns", "value": az.domain}, "challenges": chals})
}

func (ca *mockCA) hChal(w http.ResponseWriter, r *http.Request) {
	payload, acct, _, ok := ca.jws(w, r, false)
	if !ok {
		return
	}
	if string(bytes.TrimSpace(payload)) != "{}" {
		ca.reject(w, "malformed", "Challenge-Antwort muss {} sein, war %q", payload)
		return
	}
	id, alpn := strings.CutPrefix(r.PathValue("id"), "alpn-")
	az := ca.authzs[id]
	if az == nil || az.acct != acct {
		ca.reject(w, "unauthorized", "fremde/unbekannte Challenge %q", r.PathValue("id"))
		return
	}
	if az.result == "" && alpn {
		az.via, az.result = "alpn", "valid"
		if az.problem = ca.validateALPN(az.domain, sha256.Sum256([]byte(az.token+"."+acct.thumb))); az.problem != nil {
			az.result = "invalid"
		}
		az.pollsLeft, az.chalStatus = ca.authzPolls, "processing"
	}
	if az.result == "" {
		// Die "CA" schaut jetzt im DNS nach, genau wie Let's Encrypt.
		sum := sha256.Sum256([]byte(az.token + "." + acct.thumb))
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		vals := ca.dns.lookup("_acme-challenge." + az.domain)
		ca.triggerCounts = append(ca.triggerCounts, len(vals))
		az.result = "invalid"
		for _, v := range vals {
			if v == want {
				az.result = "valid"
			}
		}
		az.pollsLeft, az.chalStatus = ca.authzPolls, "processing"
	}
	ca.reply(w, http.StatusOK, map[string]any{"type": "dns-01", "url": ca.url("/chal/" + az.id), "token": az.token, "status": az.chalStatus})
}

func (ca *mockCA) hOrder(w http.ResponseWriter, r *http.Request) {
	acct, ok := ca.postAsGet(w, r)
	if !ok {
		return
	}
	o := ca.orders[r.PathValue("id")]
	if o == nil || o.acct != acct {
		ca.reject(w, "unauthorized", "fremde/unbekannte Bestellung")
		return
	}
	if o.status == "processing" {
		if o.pollsLeft > 0 {
			o.pollsLeft--
			if ca.retryAfter != "" {
				w.Header().Set("Retry-After", ca.retryAfter)
			}
		} else {
			o.status = "valid"
		}
	}
	ca.reply(w, http.StatusOK, ca.orderJSON(o))
}

func (ca *mockCA) hFinalize(w http.ResponseWriter, r *http.Request) {
	payload, acct, _, ok := ca.jws(w, r, false)
	if !ok {
		return
	}
	o := ca.orders[r.PathValue("id")]
	if o == nil || o.acct != acct {
		ca.reject(w, "unauthorized", "fremde/unbekannte Bestellung")
		return
	}
	ca.orderJSON(o) // Status aktualisieren
	if o.status != "ready" {
		ca.reject(w, "orderNotReady", "Bestellung ist %s, nicht ready", o.status)
		return
	}
	var req struct{ CSR string }
	json.Unmarshal(payload, &req)
	der, err := b64dec(req.CSR)
	if err != nil || len(der) == 0 {
		ca.reject(w, "badCSR", "csr nicht base64url-DER: %v", err)
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		ca.reject(w, "badCSR", "CSR nicht lesbar: %v", err)
		return
	}
	if err := csr.CheckSignature(); err != nil {
		ca.reject(w, "badCSR", "CSR-Signatur ungültig: %v", err)
		return
	}
	if csr.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		ca.reject(w, "badCSR", "CSR-Signaturalgorithmus %v statt ECDSA-SHA384", csr.SignatureAlgorithm)
		return
	}
	pub, isEC := csr.PublicKey.(*ecdsa.PublicKey)
	if !isEC || pub.Curve != elliptic.P384() {
		ca.reject(w, "badCSR", "CSR-Schlüssel ist nicht ECDSA P-384")
		return
	}
	if pub.Equal(acct.pub) {
		ca.reject(w, "badCSR", "CSR verwendet den Kontoschlüssel")
		return
	}
	got, want := append([]string(nil), csr.DNSNames...), append([]string(nil), o.names...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		ca.reject(w, "badCSR", "SANs %v passen nicht zur Bestellung %v", got, want)
		return
	}
	if csr.Subject.CommonName != o.names[0] {
		ca.reject(w, "badCSR", "CN %q statt %q", csr.Subject.CommonName, o.names[0])
		return
	}
	var certPub any = pub
	if ca.wrongKey {
		other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		certPub = &other.PublicKey
	}
	names := csr.DNSNames
	if ca.dropSAN {
		names = names[:len(names)-1]
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(1000 + ca.seq)), Subject: pkix.Name{CommonName: o.names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, ca.caCert, certPub, ca.caKey)
	if err != nil {
		ca.reject(w, "serverInternal", "Ausstellung: %v", err)
		return
	}
	o.certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.caCert.Raw})...)
	o.status, o.pollsLeft, o.finalizeOK = "processing", ca.orderPolls, true
	if ca.retryAfter != "" {
		w.Header().Set("Retry-After", ca.retryAfter)
	}
	ca.reply(w, http.StatusOK, ca.orderJSON(o))
}

func (ca *mockCA) hCert(w http.ResponseWriter, r *http.Request) {
	acct, ok := ca.postAsGet(w, r)
	if !ok {
		return
	}
	o := ca.orders[r.PathValue("id")]
	if o == nil || o.acct != acct || o.status != "valid" {
		ca.reject(w, "unauthorized", "Zertifikat nicht abrufbar")
		return
	}
	if a := r.Header.Get("Accept"); !strings.Contains(a, "application/pem-certificate-chain") {
		ca.violate("Accept %q beim Zertifikatsabruf", a)
	}
	ca.newNonce(w)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Write(o.certPEM)
}

// ---------------------------------------------------------------- Hilfen

// fastACME verkürzt alle Wartezeiten für die Tests.
func fastACME(t *testing.T) {
	t.Helper()
	a, b, c, d := acmePollInterval, acmePollLimit, acmeDefaultPropagation, acmeMaxRetryAfter
	acmePollInterval, acmePollLimit, acmeDefaultPropagation = 5*time.Millisecond, 10*time.Second, 10*time.Millisecond
	t.Cleanup(func() { acmePollInterval, acmePollLimit, acmeDefaultPropagation, acmeMaxRetryAfter = a, b, c, d })
}

type propLog struct {
	mu    sync.Mutex
	calls []string
}

func (p *propLog) fn(_ context.Context, fqdn, value string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, fqdn+"="+value)
	return nil
}

func testOpts(t *testing.T, ca *mockCA, prop *propLog, domains ...string) ACMEOptions {
	t.Helper()
	o := ACMEOptions{
		DirectoryURL: ca.url("/dir"), Email: "admin@example.org", Domains: domains,
		AccountKeyPath: filepath.Join(t.TempDir(), "acme", "account.pem"), DNS: ca.dns,
		Logf: func(format string, a ...any) {
			msg := fmt.Sprintf(format, a...)
			if strings.Contains(msg, "PRIVATE KEY") {
				t.Errorf("privater Schlüssel im Protokoll: %s", msg)
			}
			t.Log(msg)
		},
	}
	if prop != nil {
		o.Propagation = prop.fn
	}
	return o
}

func (ca *mockCA) assertClean(t *testing.T) {
	t.Helper()
	ca.mu.Lock()
	defer ca.mu.Unlock()
	for _, v := range ca.violations {
		t.Errorf("Protokollverstoß: %s", v)
	}
}

// checkIssued prüft Kette und Schlüssel so, wie der Mailserver sie später lädt.
func checkIssued(t *testing.T, ca *mockCA, certPEM, keyPEM []byte, domains ...string) *x509.Certificate {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("Zertifikat und Schlüssel passen nicht zusammen: %v", err)
	}
	if len(pair.Certificate) != 2 {
		t.Fatalf("Kette hat %d Zertifikate, erwartet 2 (Blatt + CA)", len(pair.Certificate))
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA {
		t.Fatal("erstes Zertifikat der Kette ist nicht das Blatt")
	}
	got := append([]string(nil), leaf.DNSNames...)
	want := append([]string(nil), domains...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("SANs %v, erwartet %v", got, want)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("Blatt nicht von der Test-CA signiert: %v", err)
	}
	blk, rest := pem.Decode(keyPEM)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("keyPEM ist kein einzelner PKCS#8-Block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatalf("keyPEM kein PKCS#8: %v", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P384() {
		t.Fatalf("Zertifikatsschlüssel ist nicht ECDSA P-384")
	}
	return leaf
}

// ---------------------------------------------------------------- Tests

func TestACMEHappyPathSingleDomain(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	ca.authzPolls, ca.orderPolls = 2, 2
	prop := &propLog{}
	o := testOpts(t, ca, prop, "mail.example.org")
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), o)
	if err != nil {
		t.Fatalf("ObtainCertificate: %v", err)
	}
	ca.assertClean(t)
	checkIssued(t, ca, certPEM, keyPEM, "mail.example.org")

	presented, cleaned, remaining := dns.snapshot()
	if len(presented) != 1 || !strings.HasPrefix(presented[0], "_acme-challenge.mail.example.org=") {
		t.Fatalf("Present-Aufrufe: %v", presented)
	}
	if strings.Join(presented, "|") != strings.Join(cleaned, "|") || remaining != 0 {
		t.Fatalf("CleanUp unvollständig: gesetzt %v, entfernt %v, übrig %d", presented, cleaned, remaining)
	}
	if len(prop.calls) != 1 || prop.calls[0] != presented[0] {
		t.Fatalf("Propagation-Aufrufe %v, erwartet %v", prop.calls, presented)
	}
	if ca.acctCreated != 1 || len(ca.accounts) != 1 {
		t.Fatalf("Konten angelegt: %d", ca.acctCreated)
	}
	for _, a := range ca.accounts {
		if len(a.contact) != 1 || a.contact[0] != "mailto:admin@example.org" {
			t.Fatalf("Kontakt %v", a.contact)
		}
	}
	// Nonces aus den Antworten werden weiterverwendet: newNonce nur ein einziges Mal.
	if ca.nonceRequests != 1 {
		t.Fatalf("newNonce %d-mal abgerufen, erwartet 1 (Replay-Nonce wiederverwenden)", ca.nonceRequests)
	}
	if len(ca.triggerCounts) != 1 || ca.triggerCounts[0] != 1 {
		t.Fatalf("TXT-Werte beim Anstoßen: %v", ca.triggerCounts)
	}

	// Jede Ausstellung bekommt einen neuen Zertifikatsschlüssel.
	_, keyPEM2, err := ObtainCertificate(context.Background(), o)
	if err != nil {
		t.Fatalf("zweite Ausstellung: %v", err)
	}
	if bytes.Equal(keyPEM, keyPEM2) {
		t.Fatal("Zertifikatsschlüssel wurde wiederverwendet")
	}
	ca.assertClean(t)
}

func TestACMEWildcardAndBaseDomain(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	ca.orderPolls, ca.retryAfter = 1, "1" // Retry-After wird beachtet
	prop := &propLog{}
	start := time.Now()
	certPEM, keyPEM, err := ObtainCertificate(context.Background(),
		testOpts(t, ca, prop, "example.org", "*.example.org"))
	if err != nil {
		t.Fatalf("ObtainCertificate: %v", err)
	}
	ca.assertClean(t)
	leaf := checkIssued(t, ca, certPEM, keyPEM, "example.org", "*.example.org")
	if leaf.Subject.CommonName != "example.org" {
		t.Fatalf("CN %q", leaf.Subject.CommonName)
	}
	if d := time.Since(start); d < time.Second {
		t.Fatalf("Retry-After: 1 nicht beachtet (Dauer %s)", d)
	}
	presented, cleaned, remaining := dns.snapshot()
	if len(presented) != 2 {
		t.Fatalf("Present-Aufrufe: %v", presented)
	}
	for _, p := range presented {
		if !strings.HasPrefix(p, "_acme-challenge.example.org=") {
			t.Fatalf("falscher Name: %s", p)
		}
	}
	if presented[0] == presented[1] {
		t.Fatal("beide TXT-Werte sind gleich")
	}
	// Beide Werte müssen gesetzt sein, bevor die erste Prüfung angestoßen wird.
	if len(ca.triggerCounts) != 2 || ca.triggerCounts[0] != 2 || ca.triggerCounts[1] != 2 {
		t.Fatalf("TXT-Werte beim Anstoßen: %v, erwartet [2 2]", ca.triggerCounts)
	}
	if len(prop.calls) != 2 {
		t.Fatalf("Propagation-Aufrufe: %v", prop.calls)
	}
	if strings.Join(presented, "|") != strings.Join(cleaned, "|") || remaining != 0 {
		t.Fatalf("CleanUp unvollständig: gesetzt %v, entfernt %v", presented, cleaned)
	}
}

func TestACMEBadNonceRetry(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	// newAccount, newOrder und eine spätere Anfrage werden je einmal abgelehnt.
	ca.badNonceAt = map[int]bool{1: true, 3: true, 7: true}
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), testOpts(t, ca, &propLog{}, "mail.example.org"))
	if err != nil {
		t.Fatalf("ObtainCertificate: %v", err)
	}
	ca.assertClean(t)
	checkIssued(t, ca, certPEM, keyPEM, "mail.example.org")
	if ca.badNonceSent != 3 {
		t.Fatalf("badNonce %d-mal gesendet, erwartet 3", ca.badNonceSent)
	}
	// Der Nonce aus der Fehlerantwort wird verwendet, kein zusätzlicher Abruf.
	if ca.nonceRequests != 1 {
		t.Fatalf("newNonce %d-mal abgerufen, erwartet 1", ca.nonceRequests)
	}
}

func TestACMEBadNonceGivesUp(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	ca.badNonceAlways = true
	_, _, err := ObtainCertificate(context.Background(), testOpts(t, ca, &propLog{}, "mail.example.org"))
	if err == nil || !strings.Contains(err.Error(), "urn:ietf:params:acme:error:badNonce") ||
		!strings.Contains(err.Error(), "anti-replay") {
		t.Fatalf("Fehler mit type und detail erwartet, war: %v", err)
	}
	if ca.badNonceSent != 2 {
		t.Fatalf("%d Versuche, erwartet genau 2 (eine Wiederholung)", ca.badNonceSent)
	}
}

func TestACMEChallengeInvalidCleansUp(t *testing.T) {
	dns := newFakeDNS()
	dns.drop = true // der Eintrag wird nie sichtbar -> die CA findet ihn nicht
	ca := newMockCA(t, dns)
	ca.authzPolls = 1
	certPEM, keyPEM, err := ObtainCertificate(context.Background(), testOpts(t, ca, &propLog{}, "mail.example.org"))
	if err == nil {
		t.Fatal("Fehler erwartet")
	}
	if certPEM != nil || keyPEM != nil {
		t.Fatal("bei Fehler dürfen keine Daten zurückkommen")
	}
	for _, want := range []string{"urn:ietf:params:acme:error:unauthorized", "No TXT record found", "mail.example.org"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Fehlermeldung %q enthält %q nicht", err, want)
		}
	}
	ca.assertClean(t)
	presented, cleaned, _ := dns.snapshot()
	if len(presented) != 1 || strings.Join(presented, "|") != strings.Join(cleaned, "|") {
		t.Fatalf("CleanUp nicht aufgerufen: gesetzt %v, entfernt %v", presented, cleaned)
	}
	for _, o := range ca.orders {
		if o.finalizeOK {
			t.Fatal("finalize trotz fehlgeschlagener Prüfung")
		}
	}
}

func TestACMECancelledContextStillCleansUp(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := testOpts(t, ca, nil, "mail.example.org")
	o.Propagation = func(ctx context.Context, _, _ string) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	_, _, err := ObtainCertificate(ctx, o)
	if err == nil {
		t.Fatal("Fehler erwartet")
	}
	presented, cleaned, remaining := dns.snapshot()
	if len(presented) != 1 || len(cleaned) != 1 || remaining != 0 {
		t.Fatalf("gesetzt %v, entfernt %v, übrig %d", presented, cleaned, remaining)
	}
	if dns.cleanCtx[0] != nil {
		t.Fatalf("CleanUp bekam einen bereits abgebrochenen Kontext: %v", dns.cleanCtx[0])
	}
	if len(ca.triggerCounts) != 0 {
		t.Fatal("Prüfung wurde trotz Abbruch angestoßen")
	}
}

func TestACMEAccountKeyCreatedAndReused(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	o := testOpts(t, ca, nil, "mail.example.org") // Propagation nil -> Standardwartezeit (im Test verkürzt)
	if _, err := os.Stat(o.AccountKeyPath); !os.IsNotExist(err) {
		t.Fatalf("Schlüsseldatei existiert schon: %v", err)
	}
	if _, _, err := ObtainCertificate(context.Background(), o); err != nil {
		t.Fatalf("erster Lauf: %v", err)
	}
	st, err := os.Stat(o.AccountKeyPath)
	if err != nil {
		t.Fatalf("Schlüsseldatei fehlt: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("Rechte %o, erwartet 600", st.Mode().Perm())
	}
	first, _ := os.ReadFile(o.AccountKeyPath)
	blk, _ := pem.Decode(first)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		t.Fatal("Kontoschlüssel ist kein PKCS#8-PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if ek, ok := k.(*ecdsa.PrivateKey); !ok || ek.Curve != elliptic.P384() {
		t.Fatal("Kontoschlüssel ist nicht ECDSA P-384")
	}

	if _, _, err := ObtainCertificate(context.Background(), o); err != nil {
		t.Fatalf("zweiter Lauf: %v", err)
	}
	second, _ := os.ReadFile(o.AccountKeyPath)
	if !bytes.Equal(first, second) {
		t.Fatal("Kontoschlüssel wurde beim zweiten Lauf überschrieben")
	}
	ca.assertClean(t)
	if ca.acctCreated != 1 || ca.acctExisting != 1 || len(ca.accounts) != 1 {
		t.Fatalf("Konten: neu %d, vorhanden %d – erwartet 1/1", ca.acctCreated, ca.acctExisting)
	}

	// Eine kaputte Schlüsseldatei wird nicht stillschweigend ersetzt.
	if err := os.WriteFile(o.AccountKeyPath, []byte("kaputt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ObtainCertificate(context.Background(), o); err == nil {
		t.Fatal("Fehler bei unlesbarem Kontoschlüssel erwartet")
	}
	if b, _ := os.ReadFile(o.AccountKeyPath); string(b) != "kaputt" {
		t.Fatal("unlesbare Schlüsseldatei wurde überschrieben")
	}
}

func TestACMERejectsInvalidInput(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	base := func() ACMEOptions { return testOpts(t, ca, &propLog{}, "mail.example.org") }
	cases := []struct {
		name string
		mod  func(o *ACMEOptions)
	}{
		{"keine Domains", func(o *ACMEOptions) { o.Domains = nil }},
		{"leerer Name", func(o *ACMEOptions) { o.Domains = []string{""} }},
		{"Großbuchstaben", func(o *ACMEOptions) { o.Domains = []string{"Mail.example.org"} }},
		{"Unterstrich", func(o *ACMEOptions) { o.Domains = []string{"ma_il.example.org"} }},
		{"Leerzeichen", func(o *ACMEOptions) { o.Domains = []string{"mail example.org"} }},
		{"Punkt am Ende", func(o *ACMEOptions) { o.Domains = []string{"mail.example.org."} }},
		{"leeres Label", func(o *ACMEOptions) { o.Domains = []string{"mail..example.org"} }},
		{"Bindestrich am Anfang", func(o *ACMEOptions) { o.Domains = []string{"-mail.example.org"} }},
		{"Wildcard in der Mitte", func(o *ACMEOptions) { o.Domains = []string{"mail.*.example.org"} }},
		{"doppelte Wildcard", func(o *ACMEOptions) { o.Domains = []string{"*.*.example.org"} }},
		{"nur Wildcard", func(o *ACMEOptions) { o.Domains = []string{"*."} }},
		{"IP-Adresse", func(o *ACMEOptions) { o.Domains = []string{"192.0.2.1"} }},
		{"einzelnes Label", func(o *ACMEOptions) { o.Domains = []string{"localhost"} }},
		{"Schrägstrich", func(o *ACMEOptions) { o.Domains = []string{"example.org/x"} }},
		{"Umlaut", func(o *ACMEOptions) { o.Domains = []string{"müller.example.org"} }},
		{"zweite Domain ungültig", func(o *ACMEOptions) { o.Domains = []string{"mail.example.org", "bad domain"} }},
		{"Label zu lang", func(o *ACMEOptions) { o.Domains = []string{strings.Repeat("a", 64) + ".example.org"} }},
		{"http-Verzeichnis", func(o *ACMEOptions) { o.DirectoryURL = "http://acme.example.org/directory" }},
		{"http mit Loopback-Trick", func(o *ACMEOptions) { o.DirectoryURL = "http://127.0.0.1.example.org/directory" }},
		{"http mit Benutzerteil", func(o *ACMEOptions) { o.DirectoryURL = "http://localhost@example.org/directory" }},
		{"leeres Verzeichnis", func(o *ACMEOptions) { o.DirectoryURL = "" }},
		{"ftp-Verzeichnis", func(o *ACMEOptions) { o.DirectoryURL = "ftp://127.0.0.1/directory" }},
		{"kein DNS-Anbieter", func(o *ACMEOptions) { o.DNS = nil }},
		{"kein Schlüsselpfad", func(o *ACMEOptions) { o.AccountKeyPath = "" }},
		{"kaputte E-Mail", func(o *ACMEOptions) { o.Email = "admin@example.org\r\nX: y" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := base()
			tc.mod(&o)
			if _, _, err := ObtainCertificate(context.Background(), o); err == nil {
				t.Fatal("Fehler erwartet")
			}
			if _, err := os.Stat(o.AccountKeyPath); o.AccountKeyPath != "" && err == nil {
				t.Fatal("Kontoschlüssel trotz ungültiger Eingabe angelegt")
			}
		})
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.posts != 0 || len(dns.presented) != 0 {
		t.Fatalf("ungültige Eingaben haben Anfragen ausgelöst (%d POSTs)", ca.posts)
	}
	for _, good := range []string{"example.org", "*.example.org", "a-b.c1.example.org", "xn--mller-kva.example.org"} {
		if err := acmeValidDomain(good); err != nil {
			t.Errorf("%q fälschlich abgelehnt: %v", good, err)
		}
	}
	for _, u := range []string{leProduction, leStaging, "http://localhost:14000/dir", "http://[::1]:14000/dir"} {
		if err := acmeCheckURL(u); err != nil {
			t.Errorf("%q fälschlich abgelehnt: %v", u, err)
		}
	}
}

func TestACMERejectsWrongCertificate(t *testing.T) {
	for _, mode := range []string{"fremder Schlüssel", "fehlender Name"} {
		t.Run(mode, func(t *testing.T) {
			dns := newFakeDNS()
			ca := newMockCA(t, dns)
			ca.wrongKey, ca.dropSAN = mode == "fremder Schlüssel", mode == "fehlender Name"
			certPEM, _, err := ObtainCertificate(context.Background(),
				testOpts(t, ca, &propLog{}, "example.org", "www.example.org"))
			if err == nil || certPEM != nil {
				t.Fatalf("Fehler erwartet, war %v", err)
			}
			ca.assertClean(t)
			if _, cleaned, remaining := dns.snapshot(); len(cleaned) != 2 || remaining != 0 {
				t.Fatalf("CleanUp unvollständig: %v", cleaned)
			}
		})
	}
}

// Die klassische Falle: ES384 verlangt r||s (2×48 Byte), nicht ASN.1/DER.
func TestACMEJWSSignatureIsRawRS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ { // mehrfach, damit auch kurze r/s (führende Nullen) vorkommen können
		kid := ""
		if i%2 == 1 {
			kid = "https://ca.example/acct/1"
		}
		raw, err := acmeSignJWS(key, kid, "nonce-1", "https://ca.example/new-order", []byte(`{"a":1}`))
		if err != nil {
			t.Fatal(err)
		}
		var env map[string]string
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		if len(env) != 3 {
			t.Fatalf("Flattened-JWS hat Felder %v", env)
		}
		sig, err := base64.RawURLEncoding.DecodeString(env["signature"])
		if err != nil {
			t.Fatalf("Signatur nicht base64url ohne Padding: %v", err)
		}
		if len(sig) != 96 {
			t.Fatalf("Signatur hat %d Byte, erwartet 96", len(sig))
		}
		var der struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(sig, &der); err == nil && len(rest) == 0 {
			t.Fatal("Signatur ist ASN.1/DER statt r||s")
		}
		sum := sha512.Sum384([]byte(env["protected"] + "." + env["payload"]))
		if !ecdsa.Verify(&key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Fatal("Signatur lässt sich nicht prüfen")
		}
		hb, _ := base64.RawURLEncoding.DecodeString(env["protected"])
		var hdr map[string]any
		json.Unmarshal(hb, &hdr)
		if hdr["alg"] != "ES384" || hdr["nonce"] != "nonce-1" || hdr["url"] != "https://ca.example/new-order" {
			t.Fatalf("protected-Header %s", hb)
		}
		_, hasJWK := hdr["jwk"]
		_, hasKid := hdr["kid"]
		if hasJWK == hasKid || hasKid != (kid != "") {
			t.Fatalf("jwk/kid falsch gesetzt: %s", hb)
		}
		if pl, _ := base64.RawURLEncoding.DecodeString(env["payload"]); string(pl) != `{"a":1}` {
			t.Fatalf("payload %q", pl)
		}
	}
	// POST-as-GET: leere Nutzlast
	raw, _ := acmeSignJWS(key, "kid", "n", "https://ca.example/x", nil)
	var env map[string]string
	json.Unmarshal(raw, &env)
	if p, ok := env["payload"]; !ok || p != "" {
		t.Fatalf("POST-as-GET braucht payload \"\", war %q (vorhanden: %v)", p, ok)
	}
}

func TestACMEThumbprintAndKeyAuthorization(t *testing.T) {
	// Fester Schlüssel mit führenden Nullbytes in den Koordinaten wäre ideal; hier
	// wird gegen eine unabhängige Rechnung nach RFC 7638 verglichen.
	for i := 0; i < 20; i++ {
		key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if got, want := acmeThumbprint(&key.PublicKey), testThumbprint(&key.PublicKey); got != want {
			t.Fatalf("Fingerabdruck %s, erwartet %s", got, want)
		}
		sum := sha256.Sum256([]byte("tok-en_1." + testThumbprint(&key.PublicKey)))
		if got, want := acmeDNS01Value("tok-en_1", &key.PublicKey), base64.RawURLEncoding.EncodeToString(sum[:]); got != want {
			t.Fatalf("TXT-Wert %s, erwartet %s", got, want)
		}
	}
	// Kleine Koordinate: x muss trotzdem auf 48 Byte aufgefüllt werden.
	j := acmeMakeJWK(&ecdsa.PublicKey{Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(2)})
	if x, _ := base64.RawURLEncoding.DecodeString(j.X); len(x) != 48 {
		t.Fatalf("x hat %d Byte, erwartet 48", len(x))
	}
	if j.Crv != "P-384" || j.Kty != "EC" {
		t.Fatalf("JWK %+v", j)
	}
}

func TestACMERetryAfter(t *testing.T) {
	fastACME(t)
	acmePollInterval, acmeMaxRetryAfter = 3*time.Second, 60*time.Second
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		hdr  string
		want time.Duration
	}{
		{"", 3 * time.Second},
		{"7", 7 * time.Second},
		{"0", 3 * time.Second},
		{"-5", 3 * time.Second},
		{"quatsch", 3 * time.Second},
		{"86400", 60 * time.Second}, // gedeckelt
		{now.Add(10 * time.Second).Format(http.TimeFormat), 10 * time.Second},
		{now.Add(-10 * time.Second).Format(http.TimeFormat), 3 * time.Second},
	}
	for _, tc := range cases {
		h := http.Header{}
		if tc.hdr != "" {
			h.Set("Retry-After", tc.hdr)
		}
		if got := acmeRetryAfter(h, now); got != tc.want {
			t.Errorf("Retry-After %q: %s, erwartet %s", tc.hdr, got, tc.want)
		}
	}
}

// Ein Server, der nie fertig wird, darf den Ablauf nicht endlos aufhalten.
func TestACMEPollingIsBounded(t *testing.T) {
	dns := newFakeDNS()
	ca := newMockCA(t, dns)
	ca.authzPolls = 1 << 30
	acmePollLimit = 150 * time.Millisecond
	start := time.Now()
	_, _, err := ObtainCertificate(context.Background(), testOpts(t, ca, &propLog{}, "mail.example.org"))
	if err == nil || !strings.Contains(err.Error(), "Zeitlimit") {
		t.Fatalf("Zeitlimit-Fehler erwartet, war %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("Abbruch dauerte zu lange")
	}
	if _, cleaned, remaining := dns.snapshot(); len(cleaned) != 1 || remaining != 0 {
		t.Fatalf("CleanUp nach Zeitlimit fehlt: %v", cleaned)
	}
}

// Übergroße Antworten werden abgewiesen statt vollständig eingelesen.
func TestACMEResponseSizeLimit(t *testing.T) {
	fastACME(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte(" "), acmeMaxBody+10))
	}))
	defer srv.Close()
	o := ACMEOptions{DirectoryURL: srv.URL, Domains: []string{"mail.example.org"},
		AccountKeyPath: filepath.Join(t.TempDir(), "k.pem"), DNS: newFakeDNS()}
	_, _, err := ObtainCertificate(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "zu groß") {
		t.Fatalf("Größenfehler erwartet, war %v", err)
	}
}
