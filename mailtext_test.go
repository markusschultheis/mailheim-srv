// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"path/filepath"
	"testing"
	"time"
)

// testEnv ist ein Server mit zwei Konten in einem eigenen Verzeichnis.
type testEnv struct {
	cfg   *Config
	acc   *Accounts
	store *MailStore
	local func(user, from string, raw []byte, viaCatchAll bool) error
	user  string
	pw    string
}

func newTestEnv(t testing.TB) *testEnv {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.DataDir, cfg.Hostname = dir, "mail.example.org"
	acc, err := openAccounts(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := opAddDomain(acc, "example.org"); err != nil {
		t.Fatal(err)
	}
	pw := "sehr-geheimes-passwort"
	for _, u := range []string{"anna@example.org", "ben@example.org"} {
		if err := opAddUser(acc, u, "Anna", pw); err != nil {
			t.Fatal(err)
		}
	}
	store := newMailStore(cfg.path("mail"))
	local := func(user, from string, raw []byte, _ bool) error {
		us, err := store.User(user)
		if err != nil {
			return err
		}
		_, err = us.Get("INBOX").Append(raw, nil, time.Now())
		return err
	}
	return &testEnv{cfg: cfg, acc: acc, store: store, local: local, user: "anna@example.org", pw: pw}
}

func TestCharsets(t *testing.T) {
	cases := []struct {
		raw     []byte
		charset string
		want    string
	}{
		{[]byte{0x80, 0xe4}, "windows-1252", "€ä"},
		{[]byte{0xa4}, "iso-8859-15", "€"},
		{[]byte{0xfc}, "unbekannt", "ü"}, // Rückfall auf Windows-1252
	}
	for _, c := range cases {
		if got := decodeBytes(c.raw, c.charset); got != c.want {
			t.Errorf("decodeBytes(%v, %q) = %q, erwartet %q", c.raw, c.charset, got, c.want)
		}
	}
	if got := htmlToPlain("<p>Hallo&nbsp;<b>Welt</b></p><script>x()</script><br>Zeile"); got != "Hallo\u00a0Welt\n\nZeile" {
		t.Fatalf("htmlToPlain: %q", got)
	}
}
