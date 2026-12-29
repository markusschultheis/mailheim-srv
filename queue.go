// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type qItem struct {
	ID       string    `json:"id"`
	From     string    `json:"from"`
	Rcpts    []string  `json:"rcpts"`
	Created  time.Time `json:"created"`
	Next     time.Time `json:"next"`
	Attempts int       `json:"attempts"`
	LastErr  string    `json:"last_err,omitempty"`
}

// Queue ist die Warteschlange für ausgehende Nachrichten an fremde Server.
type Queue struct {
	cfg    *Config
	dir    string
	wake   chan struct{}
	mu     sync.Mutex
	busy   string                      // ID der Nachricht, die gerade zugestellt wird
	bounce func(to string, raw []byte) // Rückläufer an den lokalen Absender
}

const (
	queueMaxAge = 3 * 24 * time.Hour
	dialTimeout = 30 * time.Second
	sendTimeout = 10 * time.Minute
)

func newQueue(cfg *Config) (*Queue, error) {
	q := &Queue{cfg: cfg, dir: cfg.path("queue"), wake: make(chan struct{}, 1)}
	return q, os.MkdirAll(q.dir, 0o700)
}

func (q *Queue) Enqueue(from string, rcpts []string, msg []byte) error {
	if _, dom, ok := splitAddr(from); ok {
		if key, err := loadDKIMKey(dkimKeyPath(q.cfg, dom)); err == nil {
			if signed, err := dkimSign(msg, dom, q.cfg.DKIMSelector, key); err == nil {
				msg = signed
			} else {
				log.Printf("queue: DKIM-Signatur für %s nicht möglich: %v", sanitizeRemote(dom), err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			log.Printf("queue: DKIM-Schlüssel für %s nicht lesbar: %v", sanitizeRemote(dom), err)
		}
	}
	it := qItem{ID: randHex(12), From: from, Rcpts: rcpts, Created: time.Now(), Next: time.Now()}
	if err := writeFileAtomic(filepath.Join(q.dir, it.ID+".eml"), msg, 0o600); err != nil {
		return err
	}
	if err := q.save(&it); err != nil {
		return err
	}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return nil
}

func (q *Queue) save(it *qItem) error {
	b, _ := json.Marshal(it)
	return writeFileAtomic(filepath.Join(q.dir, it.ID+".json"), b, 0o600)
}

func (q *Queue) run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		q.scan()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-q.wake:
		}
	}
}

func (q *Queue) scan() {
	q.mu.Lock()
	names, _ := filepath.Glob(filepath.Join(q.dir, "*.json"))
	q.mu.Unlock()
	for _, n := range names {
		// Die Sperre gilt nur für das Lesen und Vormerken, nicht für die
		// (langsame) Zustellung; die vorgemerkte Nachricht ist solange für
		// Eingriffe aus der Weboberfläche gesperrt.
		q.mu.Lock()
		it, ok := q.read(n)
		if !ok || time.Now().Before(it.Next) {
			q.mu.Unlock()
			continue
		}
		q.busy = it.ID
		q.mu.Unlock()
		q.process(&it)
		q.mu.Lock()
		q.busy = ""
		q.mu.Unlock()
	}
}

func (q *Queue) read(name string) (qItem, bool) {
	var it qItem
	b, err := os.ReadFile(name)
	if err != nil || json.Unmarshal(b, &it) != nil || it.ID+".json" != filepath.Base(name) {
		return it, false
	}
	return it, true
}

// QueueEntry ist eine wartende Nachricht für die Anzeige.
type QueueEntry struct {
	qItem
	Busy bool
}

// List liefert die wartenden Nachrichten, die älteste zuerst.
func (q *Queue) List() []QueueEntry {
	q.mu.Lock()
	defer q.mu.Unlock()
	names, _ := filepath.Glob(filepath.Join(q.dir, "*.json"))
	var out []QueueEntry
	for _, n := range names {
		if it, ok := q.read(n); ok {
			out = append(out, QueueEntry{it, it.ID == q.busy})
		}
	}
	slices.SortFunc(out, func(a, b QueueEntry) int { return a.Created.Compare(b.Created) })
	return out
}

func (q *Queue) Len() int {
	names, _ := filepath.Glob(filepath.Join(q.dir, "*.json"))
	return len(names)
}

var queueIDRx = regexp.MustCompile(`^[0-9a-f]{24}$`)

// locked führt fn für eine wartende Nachricht aus, die gerade nicht zugestellt wird.
func (q *Queue) locked(id string, fn func(it *qItem) error) error {
	if !queueIDRx.MatchString(id) {
		return errors.New("ungültige Kennung")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.busy == id {
		return errors.New("die Nachricht wird gerade zugestellt")
	}
	it, ok := q.read(filepath.Join(q.dir, id+".json"))
	if !ok {
		return errors.New("Nachricht nicht (mehr) in der Warteschlange")
	}
	return fn(&it)
}

// Retry setzt den nächsten Zustellversuch auf sofort.
func (q *Queue) Retry(id string) error {
	err := q.locked(id, func(it *qItem) error {
		it.Next = time.Now()
		return q.save(it)
	})
	if err == nil {
		select {
		case q.wake <- struct{}{}:
		default:
		}
	}
	return err
}

// Delete entfernt eine Nachricht ohne Rückläufer aus der Warteschlange.
func (q *Queue) Delete(id string) error {
	return q.locked(id, func(it *qItem) error {
		os.Remove(filepath.Join(q.dir, it.ID+".eml"))
		return os.Remove(filepath.Join(q.dir, it.ID+".json"))
	})
}

// waitIdle wartet höchstens d darauf, dass keine Zustellung mehr läuft.
func (q *Queue) waitIdle(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		q.mu.Lock()
		idle := q.busy == ""
		q.mu.Unlock()
		if idle {
			return
		}
	}
}

// sanitizeRemote entschärft Text, den eine Gegenstelle bestimmt (SMTP-Antworten,
// Fehlertexte, Adressen), bevor er ins Protokoll oder in die Warteschlange
// gelangt: einzeilig, ohne Steuerzeichen, höchstens 300 Zeichen. Mehrzeilige
// Antworten fremder Server könnten sonst frei gestaltete Protokollzeilen erzeugen.
func sanitizeRemote(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029' || r == '\u0085':
			return ' '
		case r < 0x20 || r == 0x7f || r == utf8.RuneError:
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

type permError struct{ error }

func isPermanent(err error) bool {
	var pe permError
	var te *textproto.Error
	return errors.As(err, &pe) || (errors.As(err, &te) && te.Code >= 500 && te.Code < 600)
}

func (q *Queue) process(it *qItem) {
	emlPath := filepath.Join(q.dir, it.ID+".eml")
	msg, err := os.ReadFile(emlPath)
	if err != nil {
		os.Remove(filepath.Join(q.dir, it.ID+".json"))
		return
	}
	byDomain := map[string][]string{}
	for _, r := range it.Rcpts {
		_, dom, _ := splitAddr(r)
		byDomain[dom] = append(byDomain[dom], r)
	}
	expired := time.Since(it.Created) > queueMaxAge
	failed := map[string]error{}
	var retry []string
	for dom, rcpts := range byDomain {
		for r, err := range q.deliver(dom, it.From, rcpts, msg) {
			switch {
			case err == nil:
				log.Printf("queue: zugestellt id=%s an=%s", it.ID, sanitizeRemote(r))
			case isPermanent(err) || expired:
				failed[r] = err
				log.Printf("queue: endgültig fehlgeschlagen id=%s an=%s: %s", it.ID, sanitizeRemote(r), sanitizeRemote(remoteErrText(err)))
			default:
				retry = append(retry, r)
				it.LastErr = sanitizeRemote(remoteErrText(err))
				log.Printf("queue: vorübergehend fehlgeschlagen id=%s an=%s: %s", it.ID, sanitizeRemote(r), it.LastErr)
			}
		}
	}
	if len(failed) > 0 && it.From != "" && q.bounce != nil {
		q.bounce(it.From, q.bounceMessage(it, failed, msg))
	}
	if len(retry) == 0 {
		os.Remove(emlPath)
		os.Remove(filepath.Join(q.dir, it.ID+".json"))
		return
	}
	slices.Sort(retry)
	it.Rcpts = retry
	it.Attempts++
	backoff := time.Duration(5<<min(it.Attempts, 6)) * time.Minute // 10 min ... 5 h
	it.Next = time.Now().Add(backoff)
	q.save(it)
}

func (q *Queue) bounceMessage(it *qItem, failed map[string]error, orig []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: Mail Delivery System <mailer-daemon@%s>\r\n", q.cfg.Hostname)
	fmt.Fprintf(&b, "To: <%s>\r\nSubject: Unzustellbar: Nachricht konnte nicht zugestellt werden\r\n", it.From)
	fmt.Fprintf(&b, "Date: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-replied\r\n", time.Now().Format(time.RFC1123Z), randHex(12), q.cfg.Hostname)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString("Die folgende Nachricht konnte nicht an alle Empfänger zugestellt werden:\r\n\r\n")
	for r, err := range failed {
		fmt.Fprintf(&b, "  %s\r\n    %s\r\n", r, sanitizeHeader(err.Error()))
	}
	b.WriteString("\r\n--- Kopfzeilen der ursprünglichen Nachricht ---\r\n")
	b.Write(orig[:headerEnd(orig)])
	return b.Bytes()
}

// deliver stellt an alle Empfänger einer Domäne zu und liefert je Empfänger das Ergebnis.
func (q *Queue) deliver(domain, from string, rcpts []string, msg []byte) map[string]error {
	all := func(err error) map[string]error {
		res := map[string]error{}
		for _, r := range rcpts {
			res[r] = err
		}
		return res
	}
	if sh := q.cfg.Smarthost; sh != nil && sh.Addr != "" {
		res, err := q.send(sh.Addr, from, rcpts, msg, sh, true)
		if err != nil {
			return all(err)
		}
		return res
	}
	mxs, err := net.LookupMX(domain)
	var dnsErr *net.DNSError
	switch {
	case err == nil && len(mxs) == 1 && mxs[0].Host == ".":
		return all(permError{errors.New("Domäne nimmt keine E-Mail an (Null-MX)")})
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		mxs = []*net.MX{{Host: domain}} // RFC 5321: ohne MX gilt der A/AAAA-Eintrag
	case err != nil:
		return all(err)
	}
	var last error = errors.New("kein Mailserver erreichbar")
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		res, err := q.send(net.JoinHostPort(host, "25"), from, rcpts, msg, nil, q.cfg.OutboundTLS == "require")
		if err == nil {
			return res
		}
		if last = err; isPermanent(err) {
			break
		}
	}
	return all(last)
}

// send überträgt die Nachricht an einen Server. verify erzwingt TLS mit
// Zertifikatsprüfung; ohne verify wird TLS genutzt, wenn der Server es anbietet
// (opportunistisch, wie zwischen Mailservern ohne DANE/MTA-STS üblich).
func (q *Queue) send(addr, from string, rcpts []string, msg []byte, sh *Smarthost, verify bool) (map[string]error, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, permError{err}
	}
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: !verify}
	conn, err := (&net.Dialer{Timeout: dialTimeout}).Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(sendTimeout))
	if port == "465" {
		tc := tls.Client(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return nil, err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := c.Hello(q.cfg.Hostname); err != nil {
		return nil, err
	}
	if _, isTLS := c.TLSConnectionState(); !isTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return nil, err
			}
		} else if verify {
			return nil, errors.New("Gegenstelle bietet kein TLS an, Versand ohne Verschlüsselung ist nicht erlaubt")
		}
	}
	if sh != nil && sh.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", sh.Username, sh.Password, host)); err != nil {
			return nil, err
		}
	}
	if err := c.Mail(from); err != nil {
		return nil, err
	}
	res := map[string]error{}
	accepted := 0
	for _, r := range rcpts {
		if res[r] = c.Rcpt(r); res[r] == nil {
			accepted++
		}
	}
	if accepted == 0 {
		return res, nil
	}
	w, err := c.Data()
	if err == nil {
		if _, err = w.Write(msg); err == nil {
			err = w.Close()
		}
	}
	if err != nil {
		for r, e := range res {
			if e == nil {
				res[r] = err
			}
		}
	}
	c.Quit()
	return res, nil
}

// remoteErrText liefert die Antwort eines fremden Servers als Text „Code Meldung“.
// Neuere Go-Versionen setzen die Meldung von textproto.Error in Anführungszeichen und
// maskieren Zeilenumbrüche; hier wird sie immer gleich dargestellt und anschließend von
// sanitizeRemote einzeilig gemacht.
func remoteErrText(err error) string {
	var te *textproto.Error
	if errors.As(err, &te) {
		return fmt.Sprintf("%03d %s", te.Code, te.Msg)
	}
	return err.Error()
}
