// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	wspRun     = regexp.MustCompile(`[ \t]+`)
	dkimFields = []string{"from", "to", "cc", "subject", "date", "message-id", "reply-to",
		"in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding"}
)

func dkimKeyPath(cfg *Config, domain string) string { return cfg.path("dkim", domain+".pem") }

func loadDKIMKey(path string) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("kein PEM-Block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("kein RSA-Schlüssel")
	}
	return rk, nil
}

// dkimSetup erzeugt einen RSA-3072-Schlüssel (Schlüssellänge nach BSI TR-02102-1)
// und liefert den DNS-TXT-Eintrag dazu.
func dkimSetup(cfg *Config, domain string) (string, error) {
	path := dkimKeyPath(cfg, domain)
	key, err := loadDKIMKey(path)
	if errors.Is(err, os.ErrNotExist) {
		if key, err = rsa.GenerateKey(rand.Reader, 3072); err != nil {
			return "", err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		if err := os.MkdirAll(cfg.path("dkim"), 0o700); err != nil {
			return "", err
		}
		err = writeFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	}
	if err != nil {
		return "", err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return fmt.Sprintf("%s._domainkey.%s. IN TXT \"v=DKIM1; k=rsa; p=%s\"",
		cfg.DKIMSelector, domain, base64.StdEncoding.EncodeToString(pub)), nil
}

func relaxHeader(field []byte) string {
	name, val, _ := bytes.Cut(field, []byte(":"))
	v := strings.NewReplacer("\r", "", "\n", "").Replace(string(val))
	v = strings.TrimSpace(wspRun.ReplaceAllString(v, " "))
	return strings.ToLower(strings.TrimSpace(string(name))) + ":" + v
}

func relaxBody(body []byte) []byte {
	lines := strings.Split(string(body), "\r\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(wspRun.ReplaceAllString(l, " "), " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

// dkimSign stellt der Nachricht eine DKIM-Signatur voran (RFC 6376, rsa-sha256, relaxed/relaxed).
func dkimSign(msg []byte, domain, selector string, key *rsa.PrivateKey) ([]byte, error) {
	he := headerEnd(msg)
	var fields [][]byte
	for _, line := range bytes.SplitAfter(msg[:he], []byte("\n")) {
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1] = append(fields[len(fields)-1], line...)
		} else {
			fields = append(fields, bytes.Clone(line))
		}
	}
	var signed []string
	var hashIn strings.Builder
	for _, want := range dkimFields {
		for i := len(fields) - 1; i >= 0; i-- {
			if c := relaxHeader(fields[i]); strings.HasPrefix(c, want+":") {
				signed = append(signed, want)
				hashIn.WriteString(c + "\r\n")
				break
			}
		}
	}
	if len(signed) == 0 || signed[0] != "from" {
		return nil, errors.New("Nachricht ohne From-Kopfzeile")
	}
	bh := sha256.Sum256(relaxBody(msg[he:]))
	sig := fmt.Sprintf("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; t=%d;\r\n\th=%s;\r\n\tbh=%s;\r\n\tb=",
		domain, selector, time.Now().Unix(), strings.Join(signed, ":"), base64.StdEncoding.EncodeToString(bh[:]))
	hashIn.WriteString(relaxHeader([]byte(sig)))
	digest := sha256.Sum256([]byte(hashIn.String()))
	raw, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	b := base64.StdEncoding.EncodeToString(raw)
	var out bytes.Buffer
	out.WriteString(sig)
	for len(b) > 64 {
		out.WriteString(b[:64] + "\r\n\t")
		b = b[64:]
	}
	out.WriteString(b + "\r\n")
	out.Write(msg)
	return out.Bytes(), nil
}

// dkimRecord liefert den DNS-Eintrag zu einem vorhandenen Schlüssel, sonst "".
func dkimRecord(cfg *Config, domain string) string {
	if _, err := os.Stat(dkimKeyPath(cfg, domain)); err != nil {
		return ""
	}
	rec, _ := dkimSetup(cfg, domain)
	return rec
}
