// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type User struct {
	Address    string `json:"address"`
	Name       string `json:"name,omitempty"`
	PassHash   string `json:"pass_hash"`
	NtfyURL    string `json:"ntfy_url,omitempty"`    // vollständige Topic-URL, z. B. https://ntfy.example.org/geheimes-topic
	NtfyToken  string `json:"ntfy_token,omitempty"`  // optionales Access-Token
	PushDetail string `json:"push_detail,omitempty"` // full | sender | minimal
	Admin      bool   `json:"admin,omitempty"`       // darf die Weboberfläche als Verwalter nutzen
}

type accountsData struct {
	Domains []string            `json:"domains"`
	Users   map[string]*User    `json:"users"`
	Aliases map[string][]string `json:"aliases"` // "alias@dom" oder "@dom" (Catch-all) -> Ziele
}

// Accounts hält Domänen, Nutzer und Aliase in einer JSON-Datei. Der laufende
// Server liest die Datei neu, sobald die Verwaltungsbefehle sie geändert haben.
type Accounts struct {
	path     string
	mu       sync.Mutex
	data     accountsData
	mtime    time.Time
	size     int64
	hmacKey  []byte
	verified map[string][]byte // Adresse -> HMAC des zuletzt erfolgreich geprüften Passworts
}

func openAccounts(path string) (*Accounts, error) {
	a := &Accounts{path: path, hmacKey: make([]byte, 32), verified: map[string][]byte{}}
	rand.Read(a.hmacKey)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a, a.refresh()
}

func (a *Accounts) refresh() error {
	st, err := os.Stat(a.path)
	if errors.Is(err, os.ErrNotExist) {
		a.data = accountsData{Users: map[string]*User{}, Aliases: map[string][]string{}}
		return nil
	}
	if err != nil {
		return err
	}
	if st.ModTime().Equal(a.mtime) && st.Size() == a.size && a.data.Users != nil {
		return nil
	}
	b, err := os.ReadFile(a.path)
	if err != nil {
		return err
	}
	var d accountsData
	if err := json.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("%s: %w", a.path, err)
	}
	if d.Users == nil {
		d.Users = map[string]*User{}
	}
	if d.Aliases == nil {
		d.Aliases = map[string][]string{}
	}
	a.data, a.mtime, a.size = d, st.ModTime(), st.Size()
	a.verified = map[string][]byte{}
	return nil
}

// Update lädt den aktuellen Stand, wendet fn an und speichert atomar.
func (a *Accounts) Update(fn func(d *accountsData) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refresh(); err != nil {
		return err
	}
	if err := fn(&a.data); err != nil {
		a.mtime = time.Time{} // verworfene Änderungen beim nächsten Zugriff neu laden
		return err
	}
	slices.Sort(a.data.Domains)
	b, _ := json.MarshalIndent(&a.data, "", "  ")
	if err := writeFileAtomic(a.path, b, 0o600); err != nil {
		return err
	}
	a.mtime = time.Time{}
	return nil
}

func (a *Accounts) View(fn func(d *accountsData)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.refresh()
	fn(&a.data)
}

func (a *Accounts) IsLocalDomain(d string) bool {
	ok := false
	a.View(func(x *accountsData) { ok = slices.Contains(x.Domains, strings.ToLower(d)) })
	return ok
}

func (a *Accounts) User(addr string) (User, bool) {
	var u User
	ok := false
	a.View(func(x *accountsData) {
		if p := x.Users[normAddr(addr)]; p != nil {
			u, ok = *p, true
		}
	})
	return u, ok
}

// Resolve liefert die lokalen Postfächer, in die eine Empfängeradresse
// zugestellt wird (Aliase, Catch-all und "name+tag@" werden aufgelöst).
func (a *Accounts) Resolve(addr string) []string {
	var out []string
	a.View(func(x *accountsData) {
		seen := map[string]bool{}
		var walk func(addr string, depth int)
		walk = func(addr string, depth int) {
			addr = normAddr(addr)
			local, dom, ok := splitAddr(addr)
			if !ok || depth > 5 || !slices.Contains(x.Domains, dom) {
				return
			}
			if i := strings.IndexByte(local, '+'); i > 0 {
				addr = local[:i] + "@" + dom
			}
			if x.Users[addr] != nil {
				if !seen[addr] {
					seen[addr] = true
					out = append(out, addr)
				}
				return
			}
			targets, ok := x.Aliases[addr]
			if !ok && depth == 0 {
				targets = x.Aliases["@"+dom]
			}
			for _, t := range targets {
				walk(t, depth+1)
			}
		}
		walk(addr, 0)
	})
	return out
}

// CanSendAs prüft, ob ein angemeldeter Nutzer eine Absenderadresse verwenden darf:
// die eigene oder einen Alias, der (auch) auf ihn zeigt.
func (a *Accounts) CanSendAs(user, from string) bool {
	return slices.Contains(a.Resolve(from), normAddr(user))
}

const pbkdf2Iter = 600_000

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	dk, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iter,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(dk))
}

func checkPassword(hash, pw string) bool {
	f := strings.Split(hash, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(f[2])
	want, err3 := base64.RawStdEncoding.DecodeString(f[3])
	if err != nil || err2 != nil || err3 != nil || iter < 1 {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(dk, want) == 1
}

// dummyHash liefert einen Hash, zu dem niemand das Passwort kennt; er wird
// einmal je Programmlauf erzeugt.
var dummyHash = sync.OnceValue(func() string { return hashPassword(randHex(16)) })

// Authenticate prüft Adresse und Passwort. Mailclients melden sich sehr oft an,
// deshalb wird ein erfolgreich geprüftes Passwort als HMAC im Speicher gemerkt,
// damit nicht jede Anmeldung die teure Schlüsselableitung durchläuft.
func (a *Accounts) Authenticate(addr, pw string) bool {
	addr = normAddr(addr)
	u, ok := a.User(addr)
	if !ok || pw == "" {
		// Gleicher Aufwand wie bei einem bekannten Konto mit falschem Passwort: genau
		// eine Schlüsselableitung, gegen einen einmal erzeugten Platzhalter-Hash.
		checkPassword(dummyHash(), pw)
		return false
	}
	mac := hmac.New(sha256.New, a.hmacKey)
	mac.Write([]byte(u.PassHash + "\x00" + pw))
	sum := mac.Sum(nil)
	a.mu.Lock()
	cached := a.verified[addr]
	a.mu.Unlock()
	if cached != nil && hmac.Equal(cached, sum) {
		return true
	}
	if !checkPassword(u.PassHash, pw) {
		return false
	}
	a.mu.Lock()
	a.verified[addr] = sum
	a.mu.Unlock()
	return true
}

// logName liefert den Nutzernamen für Protokollzeilen. Unbekannte Namen werden
// nicht ausgeschrieben: dort landet durch Tippfehler gelegentlich ein Passwort.
func (a *Accounts) logName(user string) string {
	if u, ok := a.User(user); ok {
		return u.Address
	}
	return "(unbekannt)"
}
