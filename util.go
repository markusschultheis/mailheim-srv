// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// writeFileAtomic schreibt erst in eine temporäre Datei und benennt dann um,
// damit ein Absturz nie eine halb geschriebene Datei hinterlässt.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, perm)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func normAddr(a string) string { return strings.ToLower(strings.TrimSpace(a)) }

func splitAddr(a string) (local, domain string, ok bool) {
	i := strings.LastIndexByte(a, '@')
	if i <= 0 || i == len(a)-1 {
		return "", "", false
	}
	return a[:i], a[i+1:], true
}

func remoteIP(c net.Conn) string {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

// limKey liefert den Schlüssel, unter dem Fehlversuche einer Adresse gezählt werden.
func limKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// certLoader lädt das Zertifikat neu, sobald sich die Datei ändert
// (z. B. nach einer Let's-Encrypt-Verlängerung), ohne Neustart.
type certLoader struct {
	certFile, keyFile string
	verify            func(*tls.Certificate) error // optional: nur Zertifikate, die diese Prüfung bestehen
	mu                sync.Mutex
	cert              *tls.Certificate
	mtime             time.Time
	checked           time.Time
}

func (c *certLoader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.checked) < time.Minute {
		return c.cert, nil
	}
	c.checked = time.Now()
	st, err := os.Stat(c.certFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	if c.cert != nil && st.ModTime().Equal(c.mtime) {
		return c.cert, nil
	}
	cert, err := loadKeyPair(c.certFile, c.keyFile)
	if err == nil && c.verify != nil {
		err = c.verify(&cert)
	}
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	c.cert, c.mtime = &cert, st.ModTime()
	return c.cert, nil
}

// invalidate erzwingt, dass beim nächsten Verbindungsaufbau neu nachgesehen wird.
func (c *certLoader) invalidate() {
	c.mu.Lock()
	c.checked = time.Time{}
	c.mu.Unlock()
}

// newTLSConfig liefert die TLS-Einstellungen für alle Dienste; das Zertifikat
// kommt bei jedem Verbindungsaufbau aus getCert.
func newTLSConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		GetCertificate: getCert,
		// Orientiert an BSI TR-02102-2: mindestens TLS 1.2, unter TLS 1.2 nur
		// Suiten mit Forward Secrecy (ECDHE) und AES-GCM, NIST-Kurven P-256/P-384;
		// unter TLS 1.3 bevorzugt hybride Post-Quanten-Verfahren (siehe unten).
		// (Die TLS-1.3-Suiten legt Go selbst fest; sie sind nicht einstellbar.)
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		// Unter TLS 1.3 zuerst hybride Verfahren mit ML-KEM (Schutz gegen späteres
		// Entschlüsseln mitgeschnittener Verbindungen durch Quantenrechner; RFC 10024).
		// SecP384r1MLKEM1024 und SecP256r1MLKEM768 sieht das BSI für die nächste Fassung
		// von TR-02102-2 vor, X25519MLKEM768 lässt es zusätzlich zu (das bieten heutige
		// Browser und Apple-Geräte an). TLS 1.2 kennt keine hybriden Verfahren und bleibt
		// bei P-384/P-256; X25519 allein ist weiterhin nicht zugelassen.
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768, tls.CurveP384, tls.CurveP256},
	}
}

// logRing hält die letzten Protokollzeilen im Arbeitsspeicher, damit die
// Weboberfläche sie anzeigen kann.
type logRing struct {
	mu    sync.Mutex
	lines []string
	max   int
	part  []byte
}

func newLogRing(max int) *logRing { return &logRing{max: max} }

func (r *logRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.part = append(r.part, p...)
	for {
		i := bytes.IndexByte(r.part, '\n')
		if i < 0 {
			break
		}
		line := string(r.part[:i])
		r.part = r.part[i+1:]
		if len(line) > 2000 {
			line = line[:2000] + "…"
		}
		r.lines = append(r.lines, line)
	}
	if n := len(r.lines) - r.max; n > 0 {
		r.lines = append([]string(nil), r.lines[n:]...)
	}
	if len(r.part) > 8000 {
		r.part = r.part[:0]
	}
	return len(p), nil
}

// newestFirst liefert die Zeilen, die jüngste zuerst.
func (r *logRing) newestFirst() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	for i, l := range r.lines {
		out[len(r.lines)-1-i] = l
	}
	return out
}
