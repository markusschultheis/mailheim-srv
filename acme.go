// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DNSProvider setzt und entfernt TXT-Einträge für die DNS-01-Prüfung.
type DNSProvider interface {
	Present(ctx context.Context, fqdn, value string) error // fqdn ohne Punkt am Ende, z. B. "_acme-challenge.mail.example.org"
	CleanUp(ctx context.Context, fqdn, value string) error
}

const (
	leProduction = "https://acme-v02.api.letsencrypt.org/directory"
	leStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

type ACMEOptions struct {
	DirectoryURL   string      // leProduction oder leStaging
	Email          string      // Kontakt für das ACME-Konto (darf leer sein)
	Domains        []string    // DNS-Namen für das Zertifikat; "*.example.org" ist erlaubt
	AccountKeyPath string      // PEM-Datei des Kontoschlüssels; wird erzeugt, falls sie fehlt (Rechte 0600)
	DNS            DNSProvider // Prüfung über DNS-01; genau eines von DNS und TLSALPN angeben
	TLSALPN        *alpnServer // Prüfung über TLS-ALPN-01 (Port 443); keine Platzhalternamen
	// Propagation wird nach Present und vor der Meldung an den ACME-Server aufgerufen
	// und soll warten, bis der TXT-Eintrag öffentlich sichtbar ist. nil = 30 s warten.
	Propagation func(ctx context.Context, fqdn, value string) error
	HTTPClient  *http.Client                  // nil = eigener Client mit Zeitlimits
	Logf        func(format string, a ...any) // nil = kein Protokoll
}

// Zeitverhalten; als Variablen, damit die Tests sie verkürzen können.
var (
	acmePollInterval       = 3 * time.Second  // Abstand zwischen Statusabfragen ohne Retry-After
	acmeMaxRetryAfter      = 60 * time.Second // Obergrenze für ein vom Server genanntes Retry-After
	acmePollLimit          = 5 * time.Minute  // Höchstdauer einer einzelnen Warteschleife
	acmeOverallLimit       = 30 * time.Minute // Höchstdauer des gesamten Ablaufs
	acmeDefaultPropagation = 30 * time.Second // Wartezeit, wenn Propagation nil ist
	acmeCleanupTimeout     = 60 * time.Second // Frist für das Aufräumen der TXT-Einträge
)

const (
	acmeUserAgent   = "mailheim-acme/1"
	acmeMaxBody     = 1 << 20 // 1 MiB je Antwort
	acmeErrBadNonce = "urn:ietf:params:acme:error:badNonce"
)

var (
	acmeLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	acmeNonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	acmeDigits  = regexp.MustCompile(`^[0-9]+$`)
)

func acmeB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// acmeProblem ist ein Fehlerdokument nach RFC 7807, wie es ACME-Server liefern.
type acmeProblem struct {
	Type        string        `json:"type"`
	Detail      string        `json:"detail"`
	Status      int           `json:"status"`
	Subproblems []acmeProblem `json:"subproblems,omitempty"`
}

func (p *acmeProblem) Error() string {
	s := fmt.Sprintf("ACME-Server meldet Fehler (HTTP %d, %s): %s", p.Status, acmeClean(p.Type), acmeClean(p.Detail))
	for i, sp := range p.Subproblems {
		if i == 5 {
			break
		}
		s += fmt.Sprintf("; %s: %s", acmeClean(sp.Type), acmeClean(sp.Detail))
	}
	return s
}

// acmeClean entschärft Text vom Server für Fehlermeldungen und Protokoll
// (keine Steuerzeichen, begrenzte Länge).
func acmeClean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 500 {
		s = strings.ToValidUTF8(s[:500], "") + "…"
	}
	if s == "" {
		return "(leer)"
	}
	return s
}

// acmeValidDomain prüft einen DNS-Namen (Kleinbuchstaben, Ziffern, Bindestrich,
// Punkte, optional führendes "*.").
func acmeValidDomain(d string) error {
	name := strings.TrimPrefix(d, "*.")
	if name == "" || len(name) > 253 {
		return fmt.Errorf("ungültiger DNS-Name %q", d)
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return fmt.Errorf("ungültiger DNS-Name %q: kein vollständiger Domainname", d)
	}
	for _, l := range labels {
		if !acmeLabelRe.MatchString(l) {
			return fmt.Errorf("ungültiger DNS-Name %q", d)
		}
	}
	if acmeDigits.MatchString(labels[len(labels)-1]) {
		return fmt.Errorf("ungültiger DNS-Name %q: IP-Adressen sind nicht erlaubt", d)
	}
	return nil
}

// acmeCheckURL lässt nur https zu; http ausschließlich für Loopback-Adressen (Tests).
func acmeCheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("ungültige ACME-URL %q", acmeClean(raw))
	}
	if u.User != nil {
		return fmt.Errorf("ACME-URL %q darf keine Zugangsdaten enthalten", u.Redacted())
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("ACME-URL %q muss https verwenden", acmeClean(raw))
}

// acmeCheckOptions prüft die Eingaben und liefert die Domainliste ohne Dubletten.
func acmeCheckOptions(o *ACMEOptions) ([]string, error) {
	if err := acmeCheckURL(o.DirectoryURL); err != nil {
		return nil, err
	}
	if len(o.Domains) == 0 {
		return nil, errors.New("keine Domains angegeben")
	}
	if len(o.Domains) > 100 {
		return nil, errors.New("zu viele Domains (höchstens 100 je Zertifikat)")
	}
	seen := map[string]bool{}
	var domains []string
	for _, d := range o.Domains {
		if err := acmeValidDomain(d); err != nil {
			return nil, err
		}
		if !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	if o.Email != "" {
		a, err := mail.ParseAddress(o.Email)
		if err != nil || a.Address != o.Email || strings.ContainsAny(o.Email, " \t\r\n,") {
			return nil, fmt.Errorf("ungültige Kontaktadresse %q", acmeClean(o.Email))
		}
	}
	if o.AccountKeyPath == "" {
		return nil, errors.New("Pfad des ACME-Kontoschlüssels fehlt")
	}
	switch {
	case o.DNS != nil && o.TLSALPN != nil:
		return nil, errors.New("nur ein Prüfverfahren angeben (DNS-01 oder TLS-ALPN-01)")
	case o.TLSALPN != nil:
		for _, d := range domains {
			if strings.HasPrefix(d, "*.") {
				return nil, fmt.Errorf("%s: Platzhalternamen sind über Port 443 (TLS-ALPN-01) nicht möglich, nur über DNS-01", d)
			}
		}
	case o.DNS == nil:
		return nil, errors.New("kein DNS-Anbieter für die DNS-01-Prüfung angegeben")
	}
	return domains, nil
}

// acmeLoadOrCreateKey lädt den Kontoschlüssel oder erzeugt einen neuen
// (ECDSA P-384, BSI TR-02102-1) und legt ihn als PKCS#8-PEM mit Rechten 0600 ab.
func acmeLoadOrCreateKey(path string) (*ecdsa.PrivateKey, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, false, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, false, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, false, err
		}
		if err := writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, false, fmt.Errorf("ACME-Kontoschlüssel speichern: %w", err)
		}
		return key, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("ACME-Kontoschlüssel lesen: %w", err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, false, fmt.Errorf("ACME-Kontoschlüssel %s: kein PEM-Block", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		// Der Fehlertext der Bibliothek enthält kein Schlüsselmaterial.
		return nil, false, fmt.Errorf("ACME-Kontoschlüssel %s: %w", path, err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, false, fmt.Errorf("ACME-Kontoschlüssel %s: kein ECDSA-Schlüssel", path)
	}
	if _, _, err := acmeAlg(&key.PublicKey); err != nil {
		return nil, false, fmt.Errorf("ACME-Kontoschlüssel %s: %w", path, err)
	}
	return key, false, nil
}

// acmeAlg liefert den JWS-Algorithmus und die Hashfunktion zur Kurve.
func acmeAlg(pub *ecdsa.PublicKey) (string, crypto.Hash, error) {
	switch pub.Curve {
	case elliptic.P384():
		return "ES384", crypto.SHA384, nil
	case elliptic.P256():
		return "ES256", crypto.SHA256, nil
	}
	return "", 0, errors.New("nicht unterstützte Kurve (erlaubt: P-384, P-256)")
}

// acmeJWK ist der öffentliche Schlüssel als JWK. Die Feldreihenfolge
// (crv, kty, x, y) ist zugleich die kanonische Form für den Fingerabdruck nach RFC 7638.
type acmeJWK struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func acmeMakeJWK(pub *ecdsa.PublicKey) acmeJWK {
	p := pub.Curve.Params()
	n := (p.BitSize + 7) / 8
	return acmeJWK{
		Crv: p.Name, Kty: "EC",
		X: acmeB64(pub.X.FillBytes(make([]byte, n))),
		Y: acmeB64(pub.Y.FillBytes(make([]byte, n))),
	}
}

// acmeThumbprint berechnet base64url(SHA-256(kanonisches JWK)) nach RFC 7638.
func acmeThumbprint(pub *ecdsa.PublicKey) string {
	b, _ := json.Marshal(acmeMakeJWK(pub))
	sum := sha256.Sum256(b)
	return acmeB64(sum[:])
}

// acmeKeyAuthDigest liefert SHA-256 über die Schlüsselautorisierung zu einem
// Challenge-Token (RFC 8555, 8.1). DNS-01 und TLS-ALPN-01 weisen diesen Wert vor.
func acmeKeyAuthDigest(token string, pub *ecdsa.PublicKey) [32]byte {
	return sha256.Sum256([]byte(token + "." + acmeThumbprint(pub)))
}

// acmeDNS01Value liefert den TXT-Wert zu einem Challenge-Token (RFC 8555, 8.4).
func acmeDNS01Value(token string, pub *ecdsa.PublicKey) string {
	sum := acmeKeyAuthDigest(token, pub)
	return acmeB64(sum[:])
}

// acmeSignJWS erzeugt eine JWS in der "Flattened JSON Serialization".
// kid == "" bettet den öffentlichen Schlüssel (jwk) ein, sonst wird kid verwendet.
// Die Signatur ist r||s in fester Länge (RFC 7518, 3.4), nicht ASN.1/DER.
func acmeSignJWS(key *ecdsa.PrivateKey, kid, nonce, reqURL string, payload []byte) ([]byte, error) {
	alg, hash, err := acmeAlg(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	hdr := struct {
		Alg   string   `json:"alg"`
		JWK   *acmeJWK `json:"jwk,omitempty"`
		Kid   string   `json:"kid,omitempty"`
		Nonce string   `json:"nonce"`
		URL   string   `json:"url"`
	}{Alg: alg, Kid: kid, Nonce: nonce, URL: reqURL}
	if kid == "" {
		j := acmeMakeJWK(&key.PublicKey)
		hdr.JWK = &j
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		return nil, err
	}
	prot, pl := acmeB64(hb), acmeB64(payload) // leere Nutzlast = POST-as-GET
	h := hash.New()
	h.Write([]byte(prot + "." + pl))
	r, s, err := ecdsa.Sign(rand.Reader, key, h.Sum(nil))
	if err != nil {
		return nil, err
	}
	n := (key.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*n)
	r.FillBytes(sig[:n])
	s.FillBytes(sig[n:])
	return json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{prot, pl, acmeB64(sig)})
}

type acmeClient struct {
	hc    *http.Client
	key   *ecdsa.PrivateKey
	kid   string // Konto-URL, leer bis newAccount
	nonce string
	logf  func(format string, a ...any)
	dir   struct {
		NewNonce   string `json:"newNonce"`
		NewAccount string `json:"newAccount"`
		NewOrder   string `json:"newOrder"`
	}
}

type acmeResponse struct {
	status int
	header http.Header
	body   []byte
}

func acmeHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// BSI TR-02102-2: mindestens TLS 1.2, Kurven P-384/P-256.
	tr.TLSClientConfig = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP384, tls.CurveP256},
	}
	tr.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
		// ACME braucht keine Weiterleitungen; ein signierter POST darf nicht umgelenkt werden.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("Weiterleitung vom ACME-Server abgelehnt")
		},
	}
}

func (c *acmeClient) log(format string, a ...any) {
	if c.logf != nil {
		c.logf("acme: "+format, a...)
	}
}

// do sendet eine Anfrage, liest die Antwort begrenzt ein und merkt sich den Replay-Nonce.
func (c *acmeClient) do(ctx context.Context, method, reqURL string, body []byte, accept string) (*acmeResponse, error) {
	if err := acmeCheckURL(reqURL); err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", acmeUserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/jose+json")
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ACME-Anfrage %s %s: %w", method, reqURL, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, acmeMaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("ACME-Antwort von %s lesen: %w", reqURL, err)
	}
	if len(b) > acmeMaxBody {
		return nil, fmt.Errorf("ACME-Antwort von %s ist zu groß", reqURL)
	}
	if n := resp.Header.Get("Replay-Nonce"); n != "" && len(n) <= 1024 && acmeNonceRe.MatchString(n) {
		c.nonce = n
	}
	return &acmeResponse{resp.StatusCode, resp.Header, b}, nil
}

func acmeProblemFrom(res *acmeResponse) *acmeProblem {
	p := &acmeProblem{}
	if json.Unmarshal(res.body, p) != nil || (p.Type == "" && p.Detail == "") {
		p = &acmeProblem{Type: "unbekannt", Detail: string(res.body[:min(len(res.body), 300)])}
	}
	p.Status = res.status
	return p
}

func (c *acmeClient) takeNonce(ctx context.Context) (string, error) {
	if n := c.nonce; n != "" {
		c.nonce = ""
		return n, nil
	}
	res, err := c.do(ctx, http.MethodHead, c.dir.NewNonce, nil, "")
	if err != nil {
		return "", err
	}
	if res.status >= 400 {
		return "", fmt.Errorf("Nonce abrufen: HTTP %d", res.status)
	}
	if c.nonce == "" {
		return "", errors.New("ACME-Server lieferte keinen gültigen Replay-Nonce")
	}
	n := c.nonce
	c.nonce = ""
	return n, nil
}

// post sendet eine signierte Anfrage. payload == nil bedeutet POST-as-GET.
// Bei badNonce wird genau einmal mit frischem Nonce wiederholt.
func (c *acmeClient) post(ctx context.Context, reqURL string, payload any, accept string) (*acmeResponse, error) {
	var pl []byte
	if payload != nil {
		var err error
		if pl, err = json.Marshal(payload); err != nil {
			return nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		nonce, err := c.takeNonce(ctx)
		if err != nil {
			return nil, err
		}
		body, err := acmeSignJWS(c.key, c.kid, nonce, reqURL, pl)
		if err != nil {
			return nil, err
		}
		res, err := c.do(ctx, http.MethodPost, reqURL, body, accept)
		if err != nil {
			return nil, err
		}
		if res.status >= 400 {
			p := acmeProblemFrom(res)
			if p.Type == acmeErrBadNonce && attempt == 0 {
				c.log("Nonce abgelehnt, wiederhole mit neuem Nonce")
				continue
			}
			return nil, p
		}
		if res.status >= 300 {
			return nil, fmt.Errorf("unerwartete ACME-Antwort von %s: HTTP %d", reqURL, res.status)
		}
		return res, nil
	}
}

func acmeSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// acmeRetryAfter wertet den Header Retry-After aus (Sekunden oder HTTP-Datum).
func acmeRetryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return acmePollInterval
	}
	var d time.Duration
	if secs, err := strconv.ParseInt(v, 10, 32); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d <= 0 {
		return acmePollInterval
	}
	return min(d, acmeMaxRetryAfter)
}

// poll fragt reqURL per POST-as-GET ab, bis done true oder einen Fehler liefert.
func (c *acmeClient) poll(ctx context.Context, reqURL, what string, done func(body []byte) (bool, error)) error {
	deadline := time.Now().Add(acmePollLimit)
	for {
		res, err := c.post(ctx, reqURL, nil, "")
		if err != nil {
			return err
		}
		if ok, err := done(res.body); err != nil || ok {
			return err
		}
		wait := acmeRetryAfter(res.header, time.Now())
		if time.Now().Add(wait).After(deadline) {
			return fmt.Errorf("Zeitlimit überschritten beim Warten auf %s", what)
		}
		if err := acmeSleep(ctx, wait); err != nil {
			return fmt.Errorf("Warten auf %s abgebrochen: %w", what, err)
		}
	}
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeOrder struct {
	Status         string       `json:"status"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate"`
	Error          *acmeProblem `json:"error"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Token  string       `json:"token"`
	Status string       `json:"status"`
	Error  *acmeProblem `json:"error"`
}

type acmeAuthz struct {
	Identifier acmeIdentifier  `json:"identifier"`
	Status     string          `json:"status"`
	Wildcard   bool            `json:"wildcard"`
	Challenges []acmeChallenge `json:"challenges"`
}

// failure beschreibt, warum eine Autorisierung nicht gültig wurde.
func (a *acmeAuthz) failure() error {
	name := acmeClean(a.Identifier.Value)
	for _, ch := range a.Challenges {
		if ch.Error != nil {
			return fmt.Errorf("Domainprüfung für %s fehlgeschlagen (%s, Status %s): %s: %s",
				name, acmeClean(ch.Type), acmeClean(a.Status), acmeClean(ch.Error.Type), acmeClean(ch.Error.Detail))
		}
	}
	return fmt.Errorf("Domainprüfung für %s fehlgeschlagen: Status %s", name, acmeClean(a.Status))
}

// problem liefert Fehlertyp und Erklärung, die die Zertifizierungsstelle zur Prüfung nennt.
func (a *acmeAuthz) problem() (typ, detail string) {
	for _, ch := range a.Challenges {
		if ch.Error != nil {
			return ch.Error.Type, ch.Error.Detail
		}
	}
	return "", ""
}

type acmeRecord struct{ fqdn, value string }

type acmePending struct {
	authzURL, chalURL string
	rec               acmeRecord
}

// ObtainCertificate holt ein Zertifikat. certPEM enthält die vollständige Kette
// (Blatt zuerst), keyPEM den neu erzeugten privaten Schlüssel (PKCS#8).
func ObtainCertificate(ctx context.Context, o ACMEOptions) (certPEM, keyPEM []byte, err error) {
	domains, err := acmeCheckOptions(&o)
	if err != nil {
		return nil, nil, fmt.Errorf("acme: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, acmeOverallLimit)
	defer cancel()

	c := &acmeClient{hc: o.HTTPClient, logf: o.Logf}
	if c.hc == nil {
		c.hc = acmeHTTPClient()
	}
	certPEM, keyPEM, err = c.obtain(ctx, &o, domains)
	if err != nil {
		return nil, nil, fmt.Errorf("acme: %w", err)
	}
	return certPEM, keyPEM, nil
}

func (c *acmeClient) obtain(ctx context.Context, o *ACMEOptions, domains []string) (certPEM, keyPEM []byte, err error) {
	key, created, err := acmeLoadOrCreateKey(o.AccountKeyPath)
	if err != nil {
		return nil, nil, err
	}
	c.key = key
	if created {
		c.log("neuer Kontoschlüssel (ECDSA P-384) in %s abgelegt", o.AccountKeyPath)
	}

	// Verzeichnis
	res, err := c.do(ctx, http.MethodGet, o.DirectoryURL, nil, "application/json")
	if err != nil {
		return nil, nil, err
	}
	if res.status != http.StatusOK {
		return nil, nil, fmt.Errorf("ACME-Verzeichnis abrufen: %w", acmeProblemFrom(res))
	}
	if err := json.Unmarshal(res.body, &c.dir); err != nil {
		return nil, nil, fmt.Errorf("ACME-Verzeichnis ist kein gültiges JSON: %w", err)
	}
	for _, u := range []string{c.dir.NewNonce, c.dir.NewAccount, c.dir.NewOrder} {
		if err := acmeCheckURL(u); err != nil {
			return nil, nil, fmt.Errorf("ACME-Verzeichnis unvollständig oder ungültig: %w", err)
		}
	}

	// Konto anlegen bzw. vorhandenes Konto zum Schlüssel ermitteln
	acct := struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact,omitempty"`
	}{TermsOfServiceAgreed: true}
	if o.Email != "" {
		acct.Contact = []string{"mailto:" + o.Email}
	}
	if res, err = c.post(ctx, c.dir.NewAccount, acct, ""); err != nil {
		return nil, nil, fmt.Errorf("Konto anlegen: %w", err)
	}
	kid := res.header.Get("Location")
	if err := acmeCheckURL(kid); err != nil {
		return nil, nil, fmt.Errorf("Konto anlegen: keine gültige Konto-URL erhalten: %w", err)
	}
	c.kid = kid
	c.log("Konto %s (HTTP %d)", acmeClean(kid), res.status)

	// Bestellung
	ids := make([]acmeIdentifier, len(domains))
	want := map[string]bool{} // erlaubte Namen in den Autorisierungen
	for i, d := range domains {
		ids[i] = acmeIdentifier{"dns", d}
		want[strings.TrimPrefix(d, "*.")] = true
	}
	if res, err = c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids}, ""); err != nil {
		return nil, nil, fmt.Errorf("Bestellung anlegen: %w", err)
	}
	orderURL := res.header.Get("Location")
	if err := acmeCheckURL(orderURL); err != nil {
		return nil, nil, fmt.Errorf("Bestellung anlegen: keine gültige Bestell-URL erhalten: %w", err)
	}
	var order acmeOrder
	if err := json.Unmarshal(res.body, &order); err != nil {
		return nil, nil, fmt.Errorf("Bestellung: ungültige Antwort: %w", err)
	}
	if order.Status == "invalid" {
		return nil, nil, acmeOrderFailure(&order)
	}
	if len(order.Authorizations) == 0 || len(order.Authorizations) > 2*len(domains) {
		return nil, nil, fmt.Errorf("Bestellung: unerwartete Anzahl Autorisierungen (%d)", len(order.Authorizations))
	}
	c.log("Bestellung %s für %s", acmeClean(orderURL), strings.Join(domains, ", "))

	// Hält der DNS-Anbieter über mehrere Aufrufe eine Anmeldung offen (INWX), wird
	// sie am Ende des Laufs beendet – nach dem Aufräumen, auf jedem Weg.
	if cl, ok := o.DNS.(interface{ Close(context.Context) error }); ok {
		defer func() {
			cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer ccancel()
			_ = cl.Close(cctx)
		}()
	}

	// Der Prüfserver für TLS-ALPN-01 wird auf jedem Weg wieder geschlossen.
	chalType := "dns-01"
	if o.TLSALPN != nil {
		chalType = "tls-alpn-01"
		defer o.TLSALPN.Close()
	}

	// TXT-Einträge werden in jedem Fall wieder entfernt – auch bei Fehlern und
	// bei bereits abgelaufenem ctx (dann mit eigener, kurzer Frist).
	var presented []acmeRecord
	defer func() {
		if len(presented) == 0 {
			return
		}
		for _, r := range presented { // je Eintrag eine eigene Frist
			cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), acmeCleanupTimeout)
			if cerr := o.DNS.CleanUp(cctx, r.fqdn, r.value); cerr != nil {
				c.log("TXT-Eintrag %s konnte nicht entfernt werden: %v", r.fqdn, cerr)
			}
			ccancel()
		}
	}()

	// Autorisierungen holen und alle Antworten hinterlegen, bevor geprüft wird
	// (Wildcard und Basisdomain teilen sich denselben Namen mit zwei Werten).
	var pending []acmePending
	for _, au := range order.Authorizations {
		if res, err = c.post(ctx, au, nil, ""); err != nil {
			return nil, nil, fmt.Errorf("Autorisierung abrufen: %w", err)
		}
		var az acmeAuthz
		if err := json.Unmarshal(res.body, &az); err != nil {
			return nil, nil, fmt.Errorf("Autorisierung: ungültige Antwort: %w", err)
		}
		if az.Identifier.Type != "dns" || !want[az.Identifier.Value] {
			return nil, nil, fmt.Errorf("Autorisierung für nicht bestellten Namen %q erhalten", acmeClean(az.Identifier.Value))
		}
		switch az.Status {
		case "valid":
			// Die Zertifizierungsstelle merkt sich eine bestandene Prüfung eine Zeit lang.
			c.log("%s ist bereits autorisiert, es findet keine neue Prüfung statt", az.Identifier.Value)
			continue
		case "pending":
		default:
			return nil, nil, az.failure()
		}
		var ch *acmeChallenge
		for i := range az.Challenges {
			if az.Challenges[i].Type == chalType {
				ch = &az.Challenges[i]
				break
			}
		}
		if ch == nil {
			return nil, nil, fmt.Errorf("ACME-Server bietet für %s keine %s-Prüfung an", az.Identifier.Value, strings.ToUpper(chalType))
		}
		if ch.Token == "" || !acmeNonceRe.MatchString(ch.Token) {
			return nil, nil, fmt.Errorf("ungültiges Challenge-Token für %s", az.Identifier.Value)
		}
		if err := acmeCheckURL(ch.URL); err != nil {
			return nil, nil, err
		}
		if o.TLSALPN != nil {
			if err := o.TLSALPN.Present(az.Identifier.Value, acmeKeyAuthDigest(ch.Token, &c.key.PublicKey)); err != nil {
				return nil, nil, fmt.Errorf("Prüfzertifikat für %s: %w", az.Identifier.Value, err)
			}
			pending = append(pending, acmePending{au, ch.URL, acmeRecord{fqdn: az.Identifier.Value}})
			continue
		}
		rec := acmeRecord{"_acme-challenge." + az.Identifier.Value, acmeDNS01Value(ch.Token, &c.key.PublicKey)}
		c.log("setze TXT-Eintrag %s", rec.fqdn)
		// Schon vor dem Aufruf vormerken: ein fehlgeschlagenes Present kann den
		// Eintrag trotzdem (teilweise) angelegt haben.
		presented = append(presented, rec)
		if err := o.DNS.Present(ctx, rec.fqdn, rec.value); err != nil {
			return nil, nil, fmt.Errorf("TXT-Eintrag %s setzen: %w", rec.fqdn, err)
		}
		pending = append(pending, acmePending{au, ch.URL, rec})
	}

	// Prüfserver öffnen bzw. auf Sichtbarkeit im DNS warten
	if o.TLSALPN != nil && len(pending) > 0 {
		if err := o.TLSALPN.Open(ctx); err != nil {
			return nil, nil, err
		}
	}
	for i, p := range pending {
		if o.TLSALPN != nil {
			break
		}
		if o.Propagation != nil {
			err = o.Propagation(ctx, p.rec.fqdn, p.rec.value)
		} else if i == 0 {
			c.log("warte %s auf die DNS-Verteilung", acmeDefaultPropagation)
			err = acmeSleep(ctx, acmeDefaultPropagation)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("Warten auf DNS-Verteilung von %s: %w", p.rec.fqdn, err)
		}
	}

	// Prüfung anstoßen und abwarten
	for _, p := range pending {
		if _, err = c.post(ctx, p.chalURL, struct{}{}, ""); err != nil {
			return nil, nil, fmt.Errorf("Prüfung für %s anstoßen: %w", p.rec.fqdn, err)
		}
	}
	// Alle Namen bis zum Ergebnis abwarten, auch wenn einer scheitert: sonst schlösse der
	// Prüfserver, während die übrigen noch geprüft werden, und auch sie schlügen fehl.
	var failed []string
	var firstErr error
	for _, p := range pending {
		ok := false
		err = c.poll(ctx, p.authzURL, "die Domainprüfung "+p.rec.fqdn, func(body []byte) (bool, error) {
			var az acmeAuthz
			if err := json.Unmarshal(body, &az); err != nil {
				return false, fmt.Errorf("Autorisierung: ungültige Antwort: %w", err)
			}
			switch az.Status {
			case "valid":
				ok = true
				return true, nil
			case "pending", "processing":
				return false, nil
			}
			err := az.failure()
			if o.TLSALPN != nil {
				typ, detail := az.problem()
				if hint := alpnHint(typ, detail, p.rec.fqdn, o.TLSALPN.addr, o.TLSALPN.Seen(p.rec.fqdn)); hint != "" {
					err = fmt.Errorf("%s. (%w)", hint, err)
				}
			}
			failed = append(failed, err.Error())
			firstErr = cmp.Or(firstErr, err)
			return true, nil
		})
		if err != nil {
			return nil, nil, err
		}
		if ok {
			c.log("Domainprüfung %s bestanden", p.rec.fqdn)
		}
	}
	switch len(failed) {
	case 0:
	case 1:
		return nil, nil, firstErr
	default:
		return nil, nil, fmt.Errorf("%d von %d Namen nicht bestanden: %s", len(failed), len(pending), strings.Join(failed, "; "))
	}
	if o.TLSALPN != nil {
		o.TLSALPN.Close() // wird ab hier nicht mehr gebraucht
	}

	// Bestellung muss "ready" sein, dann CSR einreichen
	pollOrder := func(what string, okStates ...string) error {
		return c.poll(ctx, orderURL, what, func(body []byte) (bool, error) {
			order = acmeOrder{}
			if err := json.Unmarshal(body, &order); err != nil {
				return false, fmt.Errorf("Bestellung: ungültige Antwort: %w", err)
			}
			for _, s := range okStates {
				if order.Status == s {
					return true, nil
				}
			}
			switch order.Status {
			case "pending", "ready", "processing":
				return false, nil
			}
			return false, acmeOrderFailure(&order)
		})
	}
	if err := pollOrder("die Freigabe der Bestellung", "ready", "valid"); err != nil {
		return nil, nil, err
	}

	// Für jede Ausstellung ein neuer Zertifikatsschlüssel (ECDSA P-384).
	certKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.CertificateRequest{DNSNames: domains, SignatureAlgorithm: x509.ECDSAWithSHA384}
	if len(domains[0]) <= 64 { // Obergrenze für den CN nach X.509
		tmpl.Subject = pkix.Name{CommonName: domains[0]}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, certKey)
	if err != nil {
		return nil, nil, fmt.Errorf("CSR erzeugen: %w", err)
	}
	if order.Status != "valid" {
		if err := acmeCheckURL(order.Finalize); err != nil {
			return nil, nil, fmt.Errorf("Bestellung ohne gültige Finalize-URL: %w", err)
		}
		if _, err = c.post(ctx, order.Finalize, map[string]string{"csr": acmeB64(csr)}, ""); err != nil {
			return nil, nil, fmt.Errorf("Bestellung abschließen: %w", err)
		}
		if err := pollOrder("die Ausstellung des Zertifikats", "valid"); err != nil {
			return nil, nil, err
		}
	}
	if err := acmeCheckURL(order.Certificate); err != nil {
		return nil, nil, fmt.Errorf("Bestellung ohne gültige Zertifikats-URL: %w", err)
	}

	// Kette laden und prüfen
	if res, err = c.post(ctx, order.Certificate, nil, "application/pem-certificate-chain"); err != nil {
		return nil, nil, fmt.Errorf("Zertifikat herunterladen: %w", err)
	}
	if certPEM, err = acmeCheckChain(res.body, &certKey.PublicKey, domains, time.Now(), c.log); err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return nil, nil, err
	}
	c.log("Zertifikat für %s erhalten", strings.Join(domains, ", "))
	return certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func acmeOrderFailure(o *acmeOrder) error {
	if o.Error != nil {
		return fmt.Errorf("Bestellung fehlgeschlagen (Status %s): %s: %s",
			acmeClean(o.Status), acmeClean(o.Error.Type), acmeClean(o.Error.Detail))
	}
	return fmt.Errorf("Bestellung fehlgeschlagen: Status %s", acmeClean(o.Status))
}

// acmeCheckChain prüft die gelieferte Kette: lesbar, Blatt passt zum erzeugten
// Schlüssel, deckt alle Namen ab und ist zeitlich gültig – das sind harte Fehler.
// Ob jedes Zertifikat vom nachfolgenden signiert ist, wird nur als Warnung über
// warnf gemeldet (nil = keine Meldung): diese Prüfung hat keinen Vertrauensanker,
// sagt also nichts über die Vertrauenswürdigkeit, und würde Ketten ablehnen, die
// Mailprogramme annehmen (zusätzliches oder umsortiertes Zertifikat). Ob dem
// Zertifikat vertraut wird, entscheidet beim Start verifyMailCert.
// Liefert die Kette als bereinigtes PEM.
func acmeCheckChain(data []byte, pub *ecdsa.PublicKey, domains []string, now time.Time, warnf func(format string, a ...any)) ([]byte, error) {
	var certs []*x509.Certificate
	var out bytes.Buffer
	rest := data
	for {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("Zertifikatskette enthält unerwarteten PEM-Block %q", acmeClean(blk.Type))
		}
		crt, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("Zertifikatskette nicht lesbar: %w", err)
		}
		if len(certs) == 16 {
			return nil, errors.New("Zertifikatskette ist zu lang")
		}
		certs = append(certs, crt)
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})
	}
	if len(certs) == 0 {
		return nil, errors.New("ACME-Server lieferte kein Zertifikat")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("Zertifikatskette enthält unlesbare Daten")
	}
	leaf := certs[0]
	lp, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !lp.Equal(pub) {
		return nil, errors.New("Zertifikat passt nicht zum erzeugten Schlüssel")
	}
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			found := false
			for _, n := range leaf.DNSNames {
				found = found || strings.EqualFold(n, d)
			}
			if !found {
				return nil, fmt.Errorf("Zertifikat deckt %s nicht ab", d)
			}
		} else if err := leaf.VerifyHostname(d); err != nil {
			return nil, fmt.Errorf("Zertifikat deckt %s nicht ab", d)
		}
	}
	if now.After(leaf.NotAfter) || now.Add(5*time.Minute).Before(leaf.NotBefore) {
		return nil, errors.New("Zertifikat ist zeitlich nicht gültig")
	}
	for i := 0; i+1 < len(certs); i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			if warnf != nil {
				warnf("WARNUNG: Zertifikatskette ist nicht streng geordnet (Position %d: %v) – das Zertifikat wird trotzdem übernommen", i, err)
			}
			break
		}
	}
	return out.Bytes(), nil
}
