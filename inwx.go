// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// INWXProvider legt TXT-Einträge für die DNS-01-Prüfung von Let's Encrypt über die
// DomRobot-JSON-RPC-Schnittstelle des Registrars INWX an und entfernt sie wieder.
type INWXProvider struct {
	User       string
	Password   string
	TOTPSecret string       // optional: Base32-Geheimnis für die Zwei-Faktor-Anmeldung ("Mobile TAN")
	Endpoint   string       // leer = Produktivsystem; inwxOTE für die Testumgebung
	HTTPClient *http.Client // nil = eigener Client mit Zeitlimits

	// sh hält die eine Anmeldung, die Present, CleanUp und Check gemeinsam
	// nutzen (wird bei Bedarf angelegt). Eine Kopie des Providers teilt sie.
	sh *inwxShared
}

// inwxShared ist die wiederverwendete Sitzung eines Providers. Mit
// Zwei-Faktor-Konto kostet jede Anmeldung ein eigenes 30-Sekunden-Fenster;
// deshalb meldet sich ein Lauf nur einmal an und erst mit Close wieder ab.
type inwxShared struct {
	mu   sync.Mutex // gilt für die ganze Dauer eines Aufrufs: ein Aufruf nach dem anderen
	sess *inwxSession
	key  string // Endpunkt und Zugangsdaten, für die sess angemeldet wurde
}

var inwxSharedMu sync.Mutex // schützt nur das Anlegen von INWXProvider.sh

func (p *INWXProvider) shared() *inwxShared {
	inwxSharedMu.Lock()
	defer inwxSharedMu.Unlock()
	if p.sh == nil {
		p.sh = &inwxShared{}
	}
	return p.sh
}

// withSession führt fn mit der gemeinsamen Sitzung aus und meldet sich dafür
// bei Bedarf an. Meldet INWX mitten im Lauf, die Sitzung sei nicht (mehr)
// angemeldet, wird sie verworfen, genau einmal neu angemeldet und fn wiederholt.
func (p *INWXProvider) withSession(ctx context.Context, fn func(s *inwxSession) error) error {
	sh := p.shared()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	key := p.Endpoint + "\x00" + p.User + "\x00" + p.Password + "\x00" + p.TOTPSecret
	for attempt := 0; ; attempt++ {
		if sh.sess != nil && sh.key != key { // andere Zugangsdaten: alte Sitzung nicht weiterverwenden
			sh.sess.logout(ctx)
			sh.sess = nil
		}
		if sh.sess == nil {
			s, err := p.login(ctx)
			if err != nil {
				return err
			}
			sh.sess, sh.key = s, key
		}
		err := fn(sh.sess)
		if err == nil || attempt > 0 || !inwxSessionExpired(err) || ctx.Err() != nil {
			return err
		}
		sh.sess.client.CloseIdleConnections()
		sh.sess = nil
	}
}

// inwxSessionExpired erkennt die Ablehnung "nicht angemeldet" (Code 2200), mit
// der INWX Aufrufe nach Ablauf der Sitzung beantwortet.
func inwxSessionExpired(err error) bool {
	var ie *inwxError
	return errors.As(err, &ie) && ie.Code == inwxCodeAuth
}

// Close meldet die gemeinsame Sitzung ab und verwirft sie. Ein späterer Aufruf
// von Present, CleanUp oder Check meldet sich neu an. Ohne offene Sitzung
// geschieht nichts.
func (p *INWXProvider) Close(ctx context.Context) error {
	sh := p.shared()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.sess == nil {
		return nil
	}
	s := sh.sess
	sh.sess = nil
	return s.logout(ctx)
}

const (
	inwxProduction = "https://api.domrobot.com/jsonrpc/"
	inwxOTE        = "https://api.ote.domrobot.com/jsonrpc/"

	inwxTTL          = 300     // kürzeste Lebensdauer, die INWX für Einträge annimmt
	inwxMaxBody      = 1 << 20 // Antworten werden höchstens bis 1 MiB gelesen
	inwxCallTimeout  = 30 * time.Second
	inwxPageLimit    = 500
	inwxMaxPages     = 200
	inwxCodeOK       = 1000
	inwxCodePending  = 1001
	inwxCodeEnding   = 1500 // "ending session": die Antwort auf account.logout
	inwxCodeAuth     = 2200 // "Authentication error": falsche Zugangsdaten oder Sitzung abgelaufen
	inwxTOTPStep     = 30
	inwxMaxMsgLength = 200
)

// Ersetzbar für Tests (Uhr und Warten auf das nächste TOTP-Zeitfenster).
var (
	inwxNow   = time.Now
	inwxSleep = func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
)

// INWX nimmt jede TAN nur einmal an. Folgen zwei Anmeldungen innerhalb desselben
// 30-Sekunden-Fensters aufeinander (Present und kurz darauf CleanUp), muss die
// zweite auf das nächste Fenster warten. Gemerkt wird je Endpunkt und Benutzer
// das zuletzt vergebene Zeitfenster.
var (
	inwxTANMu   sync.Mutex
	inwxTANLast = map[string]int64{}
)

// inwxError ist eine von der Schnittstelle gemeldete Ablehnung (Code außerhalb 1000/1001).
type inwxError struct {
	Code int
	Msg  string
}

func (e *inwxError) Error() string { return fmt.Sprintf("Code %d: %s", e.Code, e.Msg) }

// inwxFail baut die deutsche Fehlermeldung; Code und Text von INWX stehen in Klammern.
func inwxFail(what string, err error) error {
	var ie *inwxError
	if errors.As(err, &ie) {
		return &inwxFailure{msg: fmt.Sprintf("INWX: %s (%s)", what, ie.Error()), cause: ie}
	}
	return fmt.Errorf("INWX: %s: %w", what, err)
}

// inwxFailure trägt die fertige Meldung und lässt den Code von INWX über
// errors.As erreichbar (für die Erkennung einer abgelaufenen Sitzung).
type inwxFailure struct {
	msg   string
	cause *inwxError
}

func (e *inwxFailure) Error() string { return e.msg }
func (e *inwxFailure) Unwrap() error { return e.cause }

// inwxFlex liest Zahlen, die INWX je nach Feld als Zahl oder als Zeichenkette liefert.
type inwxFlex string

func (f *inwxFlex) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" {
		*f = ""
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*f = inwxFlex(v)
		return nil
	}
	*f = inwxFlex(s)
	return nil
}

type inwxRecord struct {
	ID      inwxFlex `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Content string   `json:"content"`
}

// inwxSession ist eine einzelne Anmeldung mit eigenem Cookie-Speicher.
type inwxSession struct {
	endpoint string
	client   *http.Client
	secrets  []string // dürfen in keiner Fehlermeldung auftauchen
}

// validINWXEndpoint lässt nur die beiden INWX-Adressen zu, damit Zugangsdaten nie an
// fremde Rechner gehen. Ausnahme für Tests: http(s) auf dem eigenen Rechner (Loopback).
func validINWXEndpoint(raw string) (string, error) {
	switch raw {
	case "":
		return inwxProduction, nil
	case inwxProduction, inwxOTE:
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err == nil && u.User == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return raw, nil
		}
	}
	return "", errors.New("INWX: unzulässiger Endpunkt (erlaubt sind nur das Produktivsystem und die Testumgebung OTE von INWX)")
}

func (p *INWXProvider) httpClient() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	var c http.Client
	if p.HTTPClient != nil {
		c = *p.HTTPClient // Kopie: der übergebene Client bleibt unverändert
	} else {
		c.Transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12}, // Zertifikatsprüfung bleibt eingeschaltet
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			IdleConnTimeout:       30 * time.Second,
			MaxIdleConns:          2,
			ForceAttemptHTTP2:     true,
		}
	}
	if c.Timeout <= 0 || c.Timeout > inwxCallTimeout {
		c.Timeout = inwxCallTimeout
	}
	c.Jar = jar // Sitzungs-Cookie "domrobot" gilt nur für diese eine Anmeldung
	// Weiterleitungen werden nicht verfolgt: Zugangsdaten gehen allein an den geprüften Endpunkt.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c, nil
}

// scrub entfernt Geheimnisse und Steuerzeichen aus Texten, die der Server geliefert hat.
func (s *inwxSession) scrub(msg string) string {
	for _, sec := range s.secrets {
		if sec != "" {
			msg = strings.ReplaceAll(msg, sec, "***")
		}
	}
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	msg = strings.TrimSpace(msg)
	if r := []rune(msg); len(r) > inwxMaxMsgLength {
		msg = string(r[:inwxMaxMsgLength]) + "…"
	}
	return msg
}

// call führt einen JSON-RPC-Aufruf aus und legt resData in out ab (out darf nil sein).
func (s *inwxSession) call(ctx context.Context, method string, params map[string]any, out any) error {
	if params == nil {
		params = map[string]any{}
	}
	body, err := json.Marshal(map[string]any{"method": method, "params": params})
	if err != nil {
		return errors.New("Anfrage lässt sich nicht kodieren")
	}
	ctx, cancel := context.WithTimeout(ctx, inwxCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("Anfrage lässt sich nicht aufbauen")
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mailheim")
	resp, err := s.client.Do(req)
	if err != nil {
		// Die Meldung des Transports enthält nur Methode, Adresse und Ursache, nie den Anfrageinhalt.
		return fmt.Errorf("%s: Verbindung fehlgeschlagen: %s", method, s.scrub(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, inwxMaxBody+1))
	if err != nil {
		return fmt.Errorf("%s: Antwort nicht lesbar", method)
	}
	if len(raw) > inwxMaxBody {
		return fmt.Errorf("%s: Antwort zu groß", method)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: Server antwortet mit Status %d", method, resp.StatusCode)
	}
	var r struct {
		Code    *int            `json:"code"`
		Msg     string          `json:"msg"`
		ResData json.RawMessage `json:"resData"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.Code == nil {
		return fmt.Errorf("%s: unverständliche Antwort", method)
	}
	if *r.Code != inwxCodeOK && *r.Code != inwxCodePending {
		return &inwxError{Code: *r.Code, Msg: s.scrub(r.Msg)}
	}
	if out != nil && len(r.ResData) > 0 && string(r.ResData) != "null" {
		if err := json.Unmarshal(r.ResData, out); err != nil {
			return fmt.Errorf("%s: unverständliche Antwort", method)
		}
	}
	return nil
}

// login meldet sich an und erledigt bei Bedarf die Zwei-Faktor-Freischaltung.
func (p *INWXProvider) login(ctx context.Context) (*inwxSession, error) {
	endpoint, err := validINWXEndpoint(p.Endpoint)
	if err != nil {
		return nil, err
	}
	if p.User == "" || p.Password == "" {
		return nil, errors.New("INWX: Benutzername und Passwort fehlen")
	}
	client, err := p.httpClient()
	if err != nil {
		return nil, errors.New("INWX: HTTP-Client lässt sich nicht anlegen")
	}
	s := &inwxSession{endpoint: endpoint, client: client, secrets: []string{p.Password, p.TOTPSecret}}
	var res struct {
		TFA inwxFlex `json:"tfa"`
	}
	if err := s.call(ctx, "account.login", map[string]any{"user": p.User, "pass": p.Password, "lang": "en"}, &res); err != nil {
		return nil, inwxFail("Anmeldung fehlgeschlagen", err)
	}
	if tfa := string(res.TFA); tfa != "" && tfa != "0" {
		if err := p.unlock(ctx, s); err != nil {
			s.logout(ctx)
			return nil, err
		}
	}
	return s, nil
}

func (p *INWXProvider) unlock(ctx context.Context, s *inwxSession) error {
	if strings.TrimSpace(p.TOTPSecret) == "" {
		return errors.New("INWX: das Konto verlangt die Zwei-Faktor-Anmeldung, es ist aber kein TOTP-Geheimnis hinterlegt")
	}
	key, err := totpKey(p.TOTPSecret)
	if err != nil {
		return err
	}
	// Zeitfenster reservieren; ist das aktuelle schon verbraucht, das nächste nehmen und darauf warten.
	id := s.endpoint + "\x00" + p.User
	inwxTANMu.Lock()
	step := inwxNow().Unix() / inwxTOTPStep
	prev, hadPrev := inwxTANLast[id]
	if hadPrev && prev >= step {
		step = prev + 1
	}
	inwxTANLast[id] = step
	inwxTANMu.Unlock()
	if wait := time.Unix(step*inwxTOTPStep, 0).Sub(inwxNow()); wait > 0 {
		if err := inwxSleep(ctx, wait+time.Second); err != nil {
			// Das Fenster wurde nie benutzt: Reservierung zurücknehmen, sonst schiebt
			// jeder abgebrochene Versuch den nächsten 30 s weiter in die Zukunft.
			inwxTANMu.Lock()
			if inwxTANLast[id] == step { // nur, wenn inzwischen niemand ein späteres Fenster belegt hat
				if hadPrev {
					inwxTANLast[id] = prev
				} else {
					delete(inwxTANLast, id)
				}
			}
			inwxTANMu.Unlock()
			return errors.New("INWX: Zwei-Faktor-Anmeldung abgebrochen (Warten auf die nächste TAN)")
		}
	}
	tan := hotp(key, uint64(step))
	s.secrets = append(s.secrets, tan)
	if err := s.call(ctx, "account.unlock", map[string]any{"tan": tan}, nil); err != nil {
		return inwxFail("Zwei-Faktor-Anmeldung fehlgeschlagen", err)
	}
	return nil
}

// logout beendet die Sitzung nach bestem Bemühen, auch wenn ctx schon abgelaufen ist.
func (s *inwxSession) logout(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := s.call(ctx, "account.logout", nil, nil)
	s.client.CloseIdleConnections()
	var ie *inwxError
	if errors.As(err, &ie) && ie.Code == inwxCodeEnding {
		return nil
	}
	if err != nil {
		return inwxFail("Abmeldung fehlgeschlagen", err)
	}
	return nil
}

// zones listet alle Zonen des Kontos (seitenweise).
func (s *inwxSession) zones(ctx context.Context) ([]string, error) {
	var zones []string
	for page := 1; page <= inwxMaxPages; page++ {
		var res struct {
			Count   inwxFlex `json:"count"`
			Domains []struct {
				Domain string `json:"domain"`
			} `json:"domains"`
		}
		if err := s.call(ctx, "nameserver.list", map[string]any{"page": page, "pagelimit": inwxPageLimit}, &res); err != nil {
			return nil, inwxFail("Zonen lassen sich nicht abrufen", err)
		}
		for _, d := range res.Domains {
			if z := normFQDN(d.Domain); z != "" {
				zones = append(zones, z)
			}
		}
		total, _ := strconv.Atoi(string(res.Count))
		if len(res.Domains) == 0 || len(zones) >= total {
			break
		}
	}
	sort.Strings(zones)
	return zones, nil
}

func normFQDN(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// findZone wählt unter den Zonen des Kontos die längste, die fqdn als Endung enthält.
// So wird "sub.example.org" vor "example.org" gewählt und "example.co.uk" ohne
// Kenntnis der öffentlichen Endungen gefunden.
func findZone(fqdn string, zones []string) (string, bool) {
	fqdn = normFQDN(fqdn)
	best := ""
	for _, z := range zones {
		z = normFQDN(z)
		if z != "" && (fqdn == z || strings.HasSuffix(fqdn, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	return best, best != ""
}

// txtRecords liefert die TXT-Einträge der Zone, die genau auf fqdn liegen.
func (s *inwxSession) txtRecords(ctx context.Context, zone, fqdn string) ([]inwxRecord, error) {
	var res struct {
		Record []inwxRecord `json:"record"`
	}
	if err := s.call(ctx, "nameserver.info", map[string]any{"domain": zone, "type": "TXT"}, &res); err != nil {
		return nil, inwxFail("Einträge der Zone "+zone+" lassen sich nicht abrufen", err)
	}
	var out []inwxRecord
	for _, r := range res.Record {
		// INWX liefert den vollständigen Namen; die Kurzform (Teil links der Zone) wird ebenfalls erkannt.
		n := normFQDN(r.Name)
		if n != fqdn && !(n != "" && n+"."+zone == fqdn) && !(n == "" && zone == fqdn) {
			continue
		}
		if !strings.EqualFold(r.Type, "TXT") {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// txtEqual vergleicht den Inhalt eines TXT-Eintrags; umschließende Anführungszeichen zählen nicht.
func txtEqual(content, value string) bool {
	if len(content) >= 2 && strings.HasPrefix(content, `"`) && strings.HasSuffix(content, `"`) {
		content = content[1 : len(content)-1]
	}
	return content == value
}

// locate bestimmt in der Sitzung s die Zone zu name.
func (s *inwxSession) locate(ctx context.Context, name string) (string, error) {
	zones, err := s.zones(ctx)
	if err != nil {
		return "", err
	}
	zone, ok := findZone(name, zones)
	if !ok {
		return "", fmt.Errorf("INWX: im Konto gibt es keine Zone, zu der %s gehört", name)
	}
	return zone, nil
}

func inwxCheckRecord(fqdn, value string) (string, error) {
	name := normFQDN(fqdn)
	if name == "" || value == "" {
		return "", errors.New("INWX: Name und Wert des TXT-Eintrags dürfen nicht leer sein")
	}
	return name, nil
}

// Present legt den TXT-Eintrag fqdn mit dem Inhalt value an. Besteht ein gleicher
// Eintrag bereits, geschieht nichts; andere Werte auf demselben Namen bleiben erhalten.
// Die Anmeldung bleibt für weitere Aufrufe bestehen, bis Close sie beendet.
func (p *INWXProvider) Present(ctx context.Context, fqdn, value string) error {
	name, err := inwxCheckRecord(fqdn, value)
	if err != nil {
		return err
	}
	return p.withSession(ctx, func(s *inwxSession) error {
		zone, err := s.locate(ctx, name)
		if err != nil {
			return err
		}
		recs, err := s.txtRecords(ctx, zone, name)
		if err != nil {
			return err
		}
		for _, r := range recs {
			if txtEqual(r.Content, value) {
				return nil
			}
		}
		// name ist der vollständige Name einschließlich Zone.
		err = s.call(ctx, "nameserver.createRecord", map[string]any{
			"domain": zone, "type": "TXT", "name": name, "content": value, "ttl": inwxTTL,
		}, nil)
		if err != nil {
			return inwxFail("TXT-Eintrag "+name+" lässt sich nicht anlegen", err)
		}
		return nil
	})
}

// CleanUp löscht die TXT-Einträge auf fqdn, deren Inhalt value ist, und nur diese.
func (p *INWXProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	name, err := inwxCheckRecord(fqdn, value)
	if err != nil {
		return err
	}
	return p.withSession(ctx, func(s *inwxSession) error {
		zone, err := s.locate(ctx, name)
		if err != nil {
			return err
		}
		recs, err := s.txtRecords(ctx, zone, name)
		if err != nil {
			return err
		}
		for _, r := range recs {
			if !txtEqual(r.Content, value) {
				continue
			}
			id, err := strconv.ParseInt(string(r.ID), 10, 64)
			if err != nil {
				return errors.New("INWX: unverständliche Antwort (Kennung eines Eintrags fehlt)")
			}
			if err := s.call(ctx, "nameserver.deleteRecord", map[string]any{"id": id}, nil); err != nil {
				return inwxFail("TXT-Eintrag "+name+" lässt sich nicht löschen", err)
			}
		}
		return nil
	})
}

// Check meldet sich an (oder nutzt die bestehende Anmeldung) und liefert die Liste der
// Zonen (Domänen) des Kontos; für den Knopf "Verbindung testen". Abgemeldet wird mit Close.
func (p *INWXProvider) Check(ctx context.Context) (zones []string, err error) {
	err = p.withSession(ctx, func(s *inwxSession) error {
		var err error
		zones, err = s.zones(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return zones, nil
}

// ---- TOTP (RFC 6238 mit HMAC-SHA1, 6 Stellen, 30 Sekunden) ----

// totpKey dekodiert das Base32-Geheimnis; Leerzeichen, Bindestriche, Kleinbuchstaben
// und fehlende oder vorhandene Füllzeichen werden hingenommen.
func totpKey(secret string) ([]byte, error) {
	s := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', '-', '=':
			return -1
		}
		return r
	}, strings.ToUpper(secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(key) == 0 {
		return nil, errors.New("INWX: das TOTP-Geheimnis ist kein gültiges Base32")
	}
	return key, nil
}

func hotp(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1000000)
}

// totpCode liefert die sechsstellige TAN für den Zeitpunkt t.
func totpCode(secret string, t time.Time) (string, error) {
	key, err := totpKey(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(t.Unix()/inwxTOTPStep)), nil
}

// ---- Warten auf die Sichtbarkeit im DNS ----

// Ersetzbar für Tests, damit sie ohne Netz laufen.
var (
	dnsLookupNS = func(ctx context.Context, zone string) ([]string, error) {
		nss, err := net.DefaultResolver.LookupNS(ctx, zone+".")
		if err != nil {
			return nil, err
		}
		var out []string
		for _, ns := range nss {
			if h := normFQDN(ns.Host); h != "" {
				out = append(out, h)
			}
		}
		return out, nil
	}
	dnsLookupHost = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, host+".")
	}
	// dnsLookupTXTAt fragt den Nameserver mit der Adresse ip unmittelbar (Port 53).
	dnsLookupTXTAt = func(ctx context.Context, ip, fqdn string) ([]string, error) {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort(ip, "53"))
			},
		}
		return r.LookupTXT(ctx, fqdn+".")
	}
	waitTXTInterval = 5 * time.Second
	waitTXTMax      = 3 * time.Minute // Obergrenze; danach entscheidet der Aufrufer (certmgr fährt mit Warnung fort)
	waitTXTQuery    = 10 * time.Second
	// waitTXTGrace: so viele Durchläufe in Folge darf ein Teil der Nameserver
	// unerreichbar sein, bevor die Bestätigung der übrigen genügt.
	waitTXTGrace = 3
)

// authoritativeNS sucht die Nameserver der Zone, indem es von fqdn aus Label für
// Label nach oben geht, bis eine NS-Abfrage Antworten liefert.
func authoritativeNS(ctx context.Context, fqdn string) ([]string, error) {
	labels := strings.Split(fqdn, ".")
	for i := 0; i < len(labels)-1; i++ { // die oberste Ebene (TLD) wird nicht befragt
		qctx, cancel := context.WithTimeout(ctx, waitTXTQuery)
		nss, err := dnsLookupNS(qctx, strings.Join(labels[i:], "."))
		cancel()
		if err == nil && len(nss) > 0 {
			sort.Strings(nss)
			return nss, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.New("keine Nameserver gefunden")
}

// Ergebnis der Abfrage eines Nameservers.
const (
	txtSeen        = iota // liefert den Wert aus
	txtMissing            // hat geantwortet, aber ohne den Wert
	txtUnreachable        // keine Antwort (Netzfehler, Zeitüberschreitung, Adresse nicht auflösbar)
)

// txtSeenAt fragt den Nameserver host nach dem Wert; state beschreibt das Gesehene.
func txtSeenAt(ctx context.Context, host, fqdn, value string) (res int, state string) {
	qctx, cancel := context.WithTimeout(ctx, waitTXTQuery)
	defer cancel()
	ips, err := dnsLookupHost(qctx, host)
	if err != nil || len(ips) == 0 {
		return txtUnreachable, "Adresse nicht auflösbar"
	}
	for _, ip := range ips { // die erste erreichbare Adresse entscheidet (IPv6 kann lokal fehlen)
		txts, err := dnsLookupTXTAt(qctx, ip, fqdn)
		if err != nil {
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				return txtMissing, "kein TXT-Eintrag"
			}
			continue
		}
		for _, t := range txts {
			if t == value {
				return txtSeen, "sichtbar"
			}
		}
		if len(txts) == 0 {
			return txtMissing, "kein TXT-Eintrag"
		}
		return txtMissing, "anderer Wert"
	}
	return txtUnreachable, "nicht erreichbar"
}

// waitForTXT wartet, bis der TXT-Eintrag fqdn mit dem Wert value bei den autoritativen
// Nameservern der Zone sichtbar ist (oder ctx bzw. waitTXTMax abläuft). Jeder Nameserver,
// der antwortet, muss den Wert liefern. Ein Nameserver, der von hier aus gar nicht
// erreichbar ist (Ausfall, gesperrter Port 53, nur IPv6), hält den Erfolg nicht auf:
// bestätigt mindestens ein anderer den Wert und antwortet keiner ohne ihn, gilt der
// Eintrag nach waitTXTGrace solchen Durchläufen in Folge als sichtbar.
// Unabhängig von INWX nutzbar.
func waitForTXT(ctx context.Context, fqdn, value string) error {
	fqdn = normFQDN(fqdn)
	if fqdn == "" || value == "" {
		return errors.New("DNS: Name und Wert des TXT-Eintrags dürfen nicht leer sein")
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, waitTXTMax) // Obergrenze, auch wenn ctx keine Frist hat
	defer cancel()
	var nss []string
	asked := false
	partial := 0 // Durchläufe in Folge: teils bestätigt, Rest unerreichbar, keiner widerspricht
	seen := "die Nameserver der Zone ließen sich nicht ermitteln"
	for {
		if len(nss) == 0 {
			nss, _ = authoritativeNS(ctx, fqdn)
		}
		if len(nss) > 0 {
			if !asked {
				asked, seen = true, "noch keine Antwort von "+strings.Join(nss, ", ")
			}
			type result struct {
				res   int
				state string
			}
			res := make([]result, len(nss))
			var wg sync.WaitGroup
			for i, ns := range nss {
				wg.Add(1)
				go func() {
					defer wg.Done()
					res[i].res, res[i].state = txtSeenAt(ctx, ns, fqdn, value)
				}()
			}
			wg.Wait()
			if ctx.Err() == nil { // ein abgebrochener Durchlauf sagt nichts über den Stand aus
				ok, missing := 0, 0
				parts := make([]string, len(nss))
				for i, ns := range nss {
					switch res[i].res {
					case txtSeen:
						ok++
					case txtMissing:
						missing++
					}
					parts[i] = ns + ": " + res[i].state
				}
				seen = strings.Join(parts, "; ")
				switch {
				case ok == len(nss):
					return nil
				case ok > 0 && missing == 0:
					if partial++; partial >= waitTXTGrace {
						return nil
					}
				default:
					partial = 0
				}
			}
		}
		t := time.NewTimer(waitTXTInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("DNS: TXT-Eintrag %s war nach %s nicht bei allen Nameservern sichtbar (%s)",
				fqdn, time.Since(start).Round(time.Second), seen)
		case <-t.C:
		}
	}
}
