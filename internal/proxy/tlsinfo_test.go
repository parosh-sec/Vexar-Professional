package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testLeafCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "example.com", Organization: []string{"Test"}},
		DNSNames:     []string{"example.com", "*.test.example"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestTLSInfoFromState(t *testing.T) {
	leaf := testLeafCert(t)
	st := tls.ConnectionState{
		Version:            tls.VersionTLS12,
		NegotiatedProtocol: "http/1.1",
		ServerName:         "example.com",
		PeerCertificates:   []*x509.Certificate{leaf},
	}
	info := tlsInfoFromState(st)
	if info.Version != "TLS 1.2" || info.Protocol != "http/1.1" || info.ServerName != "example.com" {
		t.Errorf("unexpected info: %+v", info)
	}
	if !strings.Contains(info.Subject, "example.com") || info.Subject != info.Issuer {
		t.Errorf("subject/issuer wrong for self-signed: %q / %q", info.Subject, info.Issuer)
	}
	if len(info.DNSNames) != 2 || len(info.IPAddresses) != 1 || info.IPAddresses[0] != "127.0.0.1" {
		t.Errorf("SANs wrong: %+v", info)
	}
	if info.NotAfter.IsZero() {
		t.Error("NotAfter not populated")
	}
	// Recorder round-trip incl. port stripping.
	rec := newTLSRecorder()
	rec.record("example.com:443", st)
	if got := rec.snapshot("example.com"); got == nil || got.Serial != "42" {
		t.Errorf("snapshot by bare host failed: %+v", got)
	}
	if got := rec.snapshot("other.example"); got != nil {
		t.Errorf("unknown host must snapshot nil, got %+v", got)
	}
}

func TestSenderCapturesTLSInfo(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "secure hello")
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	s := NewSender(SenderConfig{InsecureUpstream: true, Timeout: 10 * time.Second})
	raw := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
	f := s.Send(context.Background(), raw, "https", host)
	if f.Error != "" {
		t.Fatalf("send error: %s", f.Error)
	}
	if f.TLS == nil {
		t.Fatal("flow TLS info not captured")
	}
	if f.TLS.Version != "TLS 1.2" && f.TLS.Version != "TLS 1.3" {
		t.Errorf("unexpected TLS version %q", f.TLS.Version)
	}
	if len(f.TLS.IPAddresses) == 0 && len(f.TLS.DNSNames) == 0 {
		t.Errorf("expected SANs from httptest cert, got %+v", f.TLS)
	}
}
