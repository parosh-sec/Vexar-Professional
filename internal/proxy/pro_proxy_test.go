package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"golang.org/x/net/http2"
)

func TestSSLPassThroughAndHTTP2MITM(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proto=" + r.Proto))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	ca, err := cert.NewAuthority(t.TempDir())
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	p, err := New(Config{
		Addr:             "127.0.0.1:0",
		CA:               ca,
		InsecureUpstream: true,
		EnableHTTP2:      true,
		SSLPassThrough:   []string{"pinned.invalid"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if !p.shouldPassThrough("pinned.invalid:443") || p.shouldPassThrough("normal.test:443") {
		t.Fatal("shouldPassThrough mismatch")
	}

	var gotFlows []*Flow
	p.OnFlow(func(f *Flow) { gotFlows = append(gotFlows, f) })
	if err := p.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop(t.Context())

	proxyURL, _ := url.Parse("http://" + p.Addr())
	h2Tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
	}
	_ = http2.ConfigureTransport(h2Tr)
	client := &http.Client{Transport: h2Tr}
	resp, err := client.Get("https://" + upURL.Host + "/h2test")
	if err != nil {
		t.Fatalf("H2 MITM GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 200 through MITM, got %s %d", resp.Proto, resp.StatusCode)
	}
}

func TestLoadClientCertificates(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	certs, err := parseClientCertEntries([]ClientCertConfig{{HostPattern: "*", CertPEM: string(certPEM), KeyPEM: string(keyPEM)}})
	if err != nil || len(certs) != 1 {
		t.Fatalf("parseClientCertEntries: len=%d err=%v", len(certs), err)
	}
}
