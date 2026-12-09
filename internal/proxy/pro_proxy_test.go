package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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

	var mu sync.Mutex
	var gotFlows []*Flow
	p.OnFlow(func(f *Flow) {
		mu.Lock()
		gotFlows = append(gotFlows, f)
		mu.Unlock()
	})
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
	mu.Lock()
	if len(gotFlows) == 0 || gotFlows[0].Proto != "HTTP/2.0" {
		t.Fatalf("expected emitted flow Proto=HTTP/2.0, got %+v", gotFlows)
	}
	mu.Unlock()

	// HTTP/2 requests to https://vexar/status must serve the JSON builtin endpoint, not a stub.
	statusResp, err := client.Get("https://vexar/status")
	if err != nil {
		t.Fatalf("H2 builtin /status GET: %v", err)
	}
	statusBody, _ := io.ReadAll(statusResp.Body)
	_ = statusResp.Body.Close()
	if statusResp.StatusCode != 200 || !strings.Contains(string(statusBody), `"vexar":true`) {
		t.Fatalf("expected real JSON /status over H2, got %d %q", statusResp.StatusCode, statusBody)
	}
}

func TestInvisibleProxyPlainHTTP(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("invisible-ok:" + r.URL.Path))
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")

	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{
		Addr:           "127.0.0.1:0",
		CA:             ca,
		InvisibleProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop(t.Context())

	req, _ := http.NewRequest(http.MethodGet, "http://"+p.Addr()+"/hello", nil)
	req.Host = upAddr
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("invisible plain HTTP request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "invisible-ok:/hello" {
		t.Fatalf("expected 200 invisible-ok:/hello, got %d %q", resp.StatusCode, body)
	}
}

func TestProxyTamperInspectsDecodedGzipAndAppliesStatusHeaderBody(t *testing.T) {
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(`{"secret":"alpha"}`))
	_ = gz.Close()
	gzPayload := gzBuf.Bytes()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drop" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("should-drop"))
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzPayload)
	}))
	defer upstream.Close()

	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatalf("NewEphemeralAuthority: %v", err)
	}
	p, err := New(Config{Addr: "127.0.0.1:0", CA: ca})
	if err != nil {
		t.Fatalf("proxy New: %v", err)
	}
	defer p.Stop(t.Context())

	var seenBody, seenRaw string
	p.SetTamperHooks(nil, func(raw []byte, status int, headers http.Header, body []byte) ([]byte, int, http.Header, []byte, bool, error) {
		if string(body) == "should-drop" {
			return raw, status, headers, body, true, nil
		}
		seenBody = string(body)
		seenRaw = string(raw)
		outHdr := headers.Clone()
		outHdr.Set("X-Tampered", "yes")
		return nil, http.StatusAccepted, outHdr, []byte(strings.ReplaceAll(seenBody, "alpha", "beta")), false, nil
	})

	if err := p.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	proxyURL, err := url.Parse("http://" + p.Addr())
	if err != nil {
		t.Fatalf("parse proxy addr: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(proxyURL),
			DisableCompression: true,
		},
		Timeout: 5 * time.Second,
	}

	resp, err := client.Get(upstream.URL + "/data")
	if err != nil {
		t.Fatalf("GET /data via proxy: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if seenBody != `{"secret":"alpha"}` {
		t.Fatalf("expected tamper hook to receive decompressed gzip body, got %q", seenBody)
	}
	if !strings.Contains(seenRaw, `"secret":"alpha"`) {
		t.Fatalf("expected raw tamper input to contain decoded body, got %q", seenRaw)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected tampered status 202, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Tampered") != "yes" {
		t.Fatalf("expected X-Tampered header, got %v", resp.Header)
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("expected Content-Encoding stripped after modifying decompressed body, got %q", resp.Header.Get("Content-Encoding"))
	}
	if string(gotBody) != `{"secret":"beta"}` {
		t.Fatalf("expected tampered body, got %q", gotBody)
	}

	dropResp, err := client.Get(upstream.URL + "/drop")
	if err != nil {
		t.Fatalf("GET /drop via proxy: %v", err)
	}
	_ = dropResp.Body.Close()
	if dropResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when response dropped by tamper rule, got %d", dropResp.StatusCode)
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
