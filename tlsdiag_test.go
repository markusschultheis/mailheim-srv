// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"crypto/tls"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Gescheiterte TLS-Aufbauten werden mit Byte-Zählern und passender Deutung protokolliert.
func TestTLSHandshakeDiagnosis(t *testing.T) {
	cert, err := ensureSelfSigned(t.TempDir(), "mail.example.org")
	if err != nil {
		t.Fatal(err)
	}
	cfg := newTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
	old := tlsHandshakeTimeout
	tlsHandshakeTimeout = 700 * time.Millisecond
	defer func() { tlsHandshakeTimeout = old }()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	run := func(ip string, client func(net.Conn)) string {
		t.Helper()
		buf.Reset()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			tlsHandshake("smtp", c, cfg, ip, true)
		}()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		client(c)
		<-done
		c.Close()
		return buf.String()
	}

	// 1. Gegenstelle schickt nach STARTTLS nichts.
	out := run("192.0.2.1", func(net.Conn) {})
	if !strings.Contains(out, "empfangen 0 Byte") || !strings.Contains(out, "nichts mehr geschickt") {
		t.Errorf("Fall 1: %s", out)
	}
	// 2. ClientHello kommt an, danach keine Antwort mehr (wie bei verlorenen großen Paketen).
	out = run("192.0.2.2", func(c net.Conn) {
		hello := &captureConn{}
		tls.Client(hello, &tls.Config{ServerName: "mail.example.org", InsecureSkipVerify: true}).Handshake()
		c.Write(hello.Bytes())
		time.Sleep(900 * time.Millisecond)
	})
	if !strings.Contains(out, "MTU") || strings.Contains(out, "gesendet 0 Byte") {
		t.Errorf("Fall 2: %s", out)
	}
	// 3. Keine gemeinsamen Verfahren (nur TLS 1.2 mit CBC).
	out = run("192.0.2.3", func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}})
		tc.Handshake()
	})
	if !strings.Contains(out, "TLS-Aufbau gescheitert") || strings.Contains(out, "MTU") {
		t.Errorf("Fall 3: %s", out)
	}
	// 4. Erfolg wird protokolliert, gleiche Adresse danach gedrosselt.
	out = run("192.0.2.4", func(c net.Conn) {
		tls.Client(c, &tls.Config{InsecureSkipVerify: true}).Handshake()
	})
	if !strings.Contains(out, "TLS aufgebaut ip=192.0.2.4 TLS 1.3") {
		t.Errorf("Fall 4: %s", out)
	}
	out = run("192.0.2.1", func(net.Conn) {})
	if strings.Contains(out, "gescheitert") {
		t.Errorf("Drosselung greift nicht: %s", out)
	}
}

// captureConn nimmt das erste geschriebene Paket (ClientHello) auf und bricht dann ab.
type captureConn struct {
	net.Conn
	bytes.Buffer
}

func (c *captureConn) Write(b []byte) (int, error)      { return c.Buffer.Write(b) }
func (c *captureConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
