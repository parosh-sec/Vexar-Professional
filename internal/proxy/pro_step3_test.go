package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/cert"
)

func TestEnsureHostPortIPv6(t *testing.T) {
	if got := ensureHostPort("::1", "https"); got != "[::1]:443" {
		t.Fatalf("got %q, want [::1]:443", got)
	}
	if got := ensureHostPort("[::1]:8443", "https"); got != "[::1]:8443" {
		t.Fatalf("got %q, want [::1]:8443", got)
	}
	if got := ensureHostPort("example.com", "http"); got != "example.com:80" {
		t.Fatalf("got %q, want example.com:80", got)
	}
}

func TestPerHostMTLSSelection(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kder, _ := x509.MarshalECPrivateKey(k)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))

	entries, err := parseClientCertEntries([]ClientCertConfig{
		{HostPattern: "*.mtls.test", CertPEM: certPEM, KeyPEM: keyPEM},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := certificatesForHost(entries, "api.mtls.test:443"); len(got) != 1 {
		t.Fatalf("expected 1 mTLS cert for api.mtls.test, got %d", len(got))
	}
	if got := certificatesForHost(entries, "other.test:443"); len(got) != 0 {
		t.Fatalf("expected 0 mTLS certs for other.test, got %d", len(got))
	}
}

func TestInvisibleProxyDirectTLSAndPlainHTTP(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "inv:"+r.Method+":"+r.URL.Path)
	}))
	defer up.Close()
	upAddr := strings.TrimPrefix(up.URL, "https://")

	ca, err := cert.NewAuthority(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true, InvisibleProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.Stop(ctx)
	}()

	var flows []*Flow
	var mu sync.Mutex
	p.OnFlow(func(f *Flow) {
		mu.Lock()
		flows = append(flows, f)
		mu.Unlock()
	})

	// Direct TLS without CONNECT -> InvisibleProxy must peek 0x16 and terminate TLS!
	c, err := tls.Dial("tcp", p.Addr(), &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"}) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "GET /secret HTTP/1.1\r\nHost: "+upAddr+"\r\nConnection: close\r\n\r\n")
	respBytes, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.Contains(string(respBytes), "inv:GET:/secret") {
		t.Fatalf("direct TLS via InvisibleProxy failed: %q", string(respBytes))
	}
	mu.Lock()
	nFlows := len(flows)
	mu.Unlock()
	if nFlows == 0 {
		t.Fatal("expected flow recorded via InvisibleProxy")
	}
}

func TestWSFragmentationAssemblyAndEditedFlag(t *testing.T) {
	var in bytes.Buffer
	// Fragment 1: Text FIN=0 ("hel")
	in.Write([]byte{0x01, 0x83, 0x00, 0x00, 0x00, 0x00})
	in.WriteString("hel")
	// Fragment 2: Continuation FIN=1 ("lo")
	in.Write([]byte{0x80, 0x82, 0x00, 0x00, 0x00, 0x00})
	in.WriteString("lo")

	var dst bytes.Buffer
	var captured []WSFrame
	pipeAndCaptureIntercept("client->server", &in, &dst, nil, func(f WSFrame) {
		captured = append(captured, f)
	})
	if len(captured) != 1 || string(captured[0].Payload) != "hello" || captured[0].Opcode != WSOpText {
		t.Fatalf("unexpected assembled frames: %+v", captured)
	}

	wsi := newWSInterceptor()
	wsi.SetEnabled(true)
	wsi.SetOnHold(func(h *HeldWSFrame) {
		if h.SessionID == 1 {
			wsi.Resolve(h.ID, true, 0, append([]byte(nil), h.Payload...))
		} else {
			wsi.Resolve(h.ID, true, 0, []byte("edited"))
		}
	})
	fwd, mod, _, _ := wsi.Hold(1, "h", "ws://h/", WSFrame{Opcode: WSOpText, Payload: []byte("same")})
	if !fwd || mod {
		t.Fatalf("unmodified forward reported mod=%v", mod)
	}
	fwd2, mod2, _, pl2 := wsi.Hold(2, "h", "ws://h/", WSFrame{Opcode: WSOpText, Payload: []byte("orig")})
	if !fwd2 || !mod2 || string(pl2) != "edited" {
		t.Fatalf("modified forward mismatch: fwd=%v mod=%v payload=%q", fwd2, mod2, pl2)
	}
}

func TestSSEStreamingDoesNotStall(t *testing.T) {
	evReady := make(chan struct{})
	closeUp := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: live-event\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-closeUp:
		case <-time.After(3 * time.Second):
		}
	}))
	defer up.Close()
	defer close(closeUp)

	ca, err := cert.NewAuthority(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.Stop(ctx)
	}()

	conn, err := net.DialTimeout("tcp", p.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET "+up.URL+"/events HTTP/1.1\r\nHost: "+strings.TrimPrefix(up.URL, "http://")+"\r\n\r\n")

	go func() {
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, "data: live-event") {
				close(evReady)
				return
			}
		}
	}()

	select {
	case <-evReady:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("SSE stream stalled behind capture buffer")
	}
}
