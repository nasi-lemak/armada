package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The server's certificate runs out. The agent keeps trying and keeps its
// readings, never accepts the expired one, comes back by itself when it is
// renewed, and tells why it was away.
func TestServerCertificateExpires(t *testing.T) {
	h := newHarness(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-90 * 24 * time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leaf := func(until time.Time) *tls.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "armada"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
			NotBefore: time.Now().Add(-60 * 24 * time.Hour), NotAfter: until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	var cert atomic.Pointer[tls.Certificate]
	cert.Store(leaf(time.Now().Add(time.Hour)))
	var reached atomic.Int64
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		h.srv.Handler().ServeHTTP(w, r)
	}))
	front.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*cert.Load()}}, nil
	}}
	front.Config.ErrorLog = log.New(io.Discard, "", 0)
	front.StartTLS()
	defer front.Close()

	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), CACert: "test",
		caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})})
	a.client.base = front.URL
	if err := a.Enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)

	cert.Store(leaf(time.Now().Add(-time.Hour)))
	front.CloseClientConnections()
	a.client.tr.CloseIdleConnections()
	n := reached.Load()
	for range 3 {
		if err := a.CheckIn(t.Context()); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("checking in over an expired certificate: %v", err)
		}
	}
	if reached.Load() != n {
		t.Error("the agent sent something over an expired certificate")
	}
	if a.backlog.pending() != 1 {
		t.Errorf("%d readings kept", a.backlog.pending())
	}
	if _, detail, fix := explainConnError(a.CheckIn(t.Context()), a.cfg); !strings.Contains(detail, "expired") || !strings.Contains(fix, "clock") {
		t.Errorf("doctor: %s / %s", detail, fix)
	}

	if c := a.conn.report(); c == nil || !strings.Contains(c.LastError, "expired") {
		t.Errorf("the server won't learn the reason: %+v", c)
	}

	cert.Store(leaf(time.Now().Add(90 * 24 * time.Hour)))
	checkIn(t, a)
	if a.backlog.pending() != 0 {
		t.Error("the readings weren't sent")
	}
}
