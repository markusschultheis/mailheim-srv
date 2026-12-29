// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"time"
)

// Post-Quanten-Schlüsselaustausch (hybrid mit ML-KEM) unter TLS 1.3.
func TestTLSHybridPQCKeyExchange(t *testing.T) {
	certPEM, keyPEM, cert, _ := itSelfSigned(t, "mail.example.org")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := newTLSConfig(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil })
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	dial := func(c *tls.Config) (tls.ConnectionState, error) {
		c.RootCAs, c.ServerName = roots, "mail.example.org"
		l, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			if conn, err := l.Accept(); err == nil {
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				conn.(*tls.Conn).Handshake()
				io.Copy(io.Discard, conn)
				conn.Close()
			}
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", l.Addr().String(), c)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}
	// Jedes der drei Hybridverfahren wird ausgehandelt, wenn der Client nur dieses anbietet.
	for _, id := range []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768} {
		st, err := dial(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{id}})
		if err != nil || st.CurveID != id {
			t.Errorf("%v: Fehler %v, ausgehandelt %v", id, err, st.CurveID)
		}
	}
	// Ein heutiger Client mit Voreinstellungen (wie Browser: X25519MLKEM768 zuerst) erhält ein Hybridverfahren.
	st, err := dial(&tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	switch st.CurveID {
	case tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768:
		t.Logf("Voreinstellung des Clients: %v", st.CurveID)
	default:
		t.Errorf("Client mit Voreinstellungen bekommt kein Hybridverfahren, sondern %v", st.CurveID)
	}
	// Ältere Clients ohne ML-KEM: weiter P-384/P-256, unter TLS 1.2 wie bisher.
	for _, c := range []*tls.Config{
		{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP256}},
		{MaxVersion: tls.VersionTLS12},
	} {
		st, err := dial(c)
		if err != nil || (st.CurveID != tls.CurveP384 && st.CurveID != tls.CurveP256) {
			t.Errorf("klassischer Client: Fehler %v, ausgehandelt %v", err, st.CurveID)
		}
	}
	// X25519 allein bleibt abgelehnt (nicht in TR-02102-2).
	if _, err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		t.Error("X25519 allein wird angenommen")
	}
}
