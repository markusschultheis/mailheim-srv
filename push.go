// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"fmt"
	"log"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"
)

var pushClient = &http.Client{
	Timeout: 15 * time.Second,
	// Weiterleitungen werden nicht verfolgt: Ziel ist allein die beim Konto hinterlegte URL.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// validPushURL lässt nur https zu (http ausschließlich für localhost, z. B. ein ntfy auf demselben Rechner).
func validPushURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("ungültige URL")
	}
	h := u.Hostname()
	if u.Scheme == "https" || (u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")) {
		return nil
	}
	return fmt.Errorf("nur https ist erlaubt")
}

// pushNewMail benachrichtigt einen Nutzer über sein ntfy-Topic. Wie viel vom
// Inhalt die Benachrichtigung verrät, steuert push_detail:
// full = Absender und Betreff, sender = nur Absender, minimal = nur "Neue E-Mail".
func pushNewMail(u User, raw []byte) {
	if u.NtfyURL == "" || validPushURL(u.NtfyURL) != nil {
		return
	}
	h := parseHeader(raw[:headerEnd(raw)])
	from := decodeHeader(h.Get("From"))
	if a, err := mail.ParseAddress(h.Get("From")); err == nil {
		if from = a.Name; from == "" {
			from = a.Address
		}
	}
	subject := decodeHeader(h.Get("Subject"))
	if subject == "" {
		subject = "(kein Betreff)"
	}
	title, body := "Neue E-Mail", "Neue Nachricht für "+u.Address
	switch u.PushDetail {
	case "", "full":
		title, body = from, subject
	case "sender":
		body = "Von " + from
	}
	clip := func(s string, n int) string {
		s = strings.TrimSpace(sanitizeHeader(s))
		if r := []rune(s); len(r) > n {
			s = string(r[:n]) + "…"
		}
		return s
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", u.NtfyURL, strings.NewReader(clip(body, 300)))
	if err != nil {
		return
	}
	req.Header.Set("Title", mime.QEncoding.Encode("utf-8", clip(title, 100)))
	req.Header.Set("Tags", "envelope")
	if u.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+u.NtfyToken)
	}
	resp, err := pushClient.Do(req)
	if err != nil {
		log.Printf("push: %s: Zustellung fehlgeschlagen", u.Address) // URL enthält das geheime Topic, nicht protokollieren
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Printf("push: %s: Server antwortet mit Status %d", u.Address, resp.StatusCode)
	}
}
