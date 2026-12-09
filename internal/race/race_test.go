package race

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestDetectHTTP3(t *testing.T) {
	h := make(http.Header)
	h.Set("Alt-Svc", `h3=":443"; ma=2592000, h3-29=":443"; ma=2592000`)
	supported, val := DetectHTTP3(h)
	if !supported {
		t.Fatal("expected Alt-Svc to indicate HTTP/3 support")
	}
	if !strings.HasPrefix(val, "h3=") {
		t.Fatalf("unexpected HTTP/3 alt value: %q", val)
	}

	h2 := make(http.Header)
	h2.Set("Alt-Svc", `clear`)
	supp, _ := DetectHTTP3(h2)
	if supp {
		t.Fatal("expected no HTTP/3 support")
	}
}

func TestRaceBarrierParallel(t *testing.T) {
	var concurrentMax atomic.Int32
	var current atomic.Int32

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := current.Add(1)
		for {
			old := concurrentMax.Load()
			if cur <= old || concurrentMax.CompareAndSwap(old, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		current.Add(-1)
		fmt.Fprintf(w, "handled-%s", r.URL.Query().Get("id"))
	}))
	defer backend.Close()

	u, _ := url.Parse(backend.URL)
	engine := NewEngine(true)

	targets := make([]Target, 5)
	for i := range 5 {
		raw := fmt.Sprintf("GET /?id=%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, u.Host)
		targets[i] = Target{
			ID:     int64(i + 1),
			Scheme: "http",
			Host:   u.Host,
			Raw:    []byte(raw),
		}
	}

	flows, err := engine.SendRace(context.Background(), targets, "parallel")
	if err != nil {
		t.Fatalf("SendRace failed: %v", err)
	}
	if len(flows) != 5 {
		t.Fatalf("expected 5 flows, got %d", len(flows))
	}
	for i, f := range flows {
		if f.Error != "" {
			t.Errorf("flow %d error: %v", i, f.Error)
		}
		if f.StatusCode != 200 {
			t.Errorf("flow %d status = %d, want 200", i, f.StatusCode)
		}
	}
	if concurrentMax.Load() < 2 {
		t.Errorf("expected parallel execution (concurrent >= 2), got %d", concurrentMax.Load())
	}
}

func TestRaceSinglePacketH2(t *testing.T) {
	var count atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "stream-response-%s", r.URL.Query().Get("token"))
	})

	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	u, _ := url.Parse(server.URL)
	engine := NewEngine(true)

	targets := make([]Target, 4)
	for i := range 4 {
		raw := fmt.Sprintf("GET /?token=tok%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, u.Host)
		targets[i] = Target{
			ID:     int64(i + 1),
			Scheme: "https",
			Host:   u.Host,
			Raw:    []byte(raw),
		}
	}

	flows, err := engine.SendRace(context.Background(), targets, "single_packet")
	if err != nil {
		t.Fatalf("SendRace single_packet failed: %v", err)
	}
	if len(flows) != 4 {
		t.Fatalf("expected 4 flows, got %d", len(flows))
	}
	for i, f := range flows {
		if f.Error != "" {
			t.Errorf("flow %d error: %v", i, f.Error)
		}
		if f.StatusCode != 200 {
			t.Errorf("flow %d status = %d, want 200", i, f.StatusCode)
		}
		if f.Proto != "HTTP/2.0" {
			t.Errorf("flow %d proto = %q, want HTTP/2.0", i, f.Proto)
		}
		if !strings.Contains(string(f.Response.Body), fmt.Sprintf("stream-response-tok%d", i)) {
			t.Errorf("flow %d unexpected body: %q", i, string(f.Response.Body))
		}
	}
	if count.Load() != 4 {
		t.Errorf("server received %d requests, want 4", count.Load())
	}
}

func TestRaceSinglePacketH2WithBody(t *testing.T) {
	var count atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "received-body:%s", string(b))
	})

	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	u, _ := url.Parse(server.URL)
	engine := NewEngine(true)

	targets := make([]Target, 3)
	for i := range 3 {
		payload := fmt.Sprintf(`{"coupon": "FREEBIE%d"}`, i)
		raw := fmt.Sprintf("POST /redeem HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", u.Host, len(payload), payload)
		targets[i] = Target{
			ID:     int64(i + 1),
			Scheme: "https",
			Host:   u.Host,
			Raw:    []byte(raw),
		}
	}

	flows, err := engine.SendRace(context.Background(), targets, "single_packet")
	if err != nil {
		t.Fatalf("SendRace single_packet failed: %v", err)
	}
	if len(flows) != 3 {
		t.Fatalf("expected 3 flows, got %d", len(flows))
	}
	for i, f := range flows {
		if f.Error != "" {
			t.Errorf("flow %d error: %v", i, f.Error)
		}
		if f.StatusCode != 200 {
			t.Errorf("flow %d status = %d, want 200", i, f.StatusCode)
		}
		expectedBody := fmt.Sprintf("received-body:{\"coupon\": \"FREEBIE%d\"}", i)
		if !strings.Contains(string(f.Response.Body), expectedBody) {
			t.Errorf("flow %d unexpected body: %q, want %q", i, string(f.Response.Body), expectedBody)
		}
	}
	if count.Load() != 3 {
		t.Errorf("server received %d requests, want 3", count.Load())
	}
}

func TestRaceSinglePacketH2LargeBodyWindowUpdate(t *testing.T) {
	largeBody := strings.Repeat("VEXAR-H2-WIN-", 10000) // ~130 KiB > 64 KiB initial window
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, largeBody)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	u, _ := url.Parse(server.URL)
	engine := NewEngine(true)
	targets := make([]Target, 2)
	for i := range 2 {
		targets[i] = Target{
			ID:     int64(i + 1),
			Scheme: "https",
			Host:   u.Host,
			Raw:    fmt.Appendf(nil, "GET /large?i=%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, u.Host),
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	flows, err := engine.SendRace(ctx, targets, "single_packet")
	if err != nil {
		t.Fatalf("SendRace large body failed: %v", err)
	}
	for i, f := range flows {
		if f.Error != "" || len(f.Response.Body) != len(largeBody) {
			t.Fatalf("flow %d err=%q len=%d want=%d", i, f.Error, len(f.Response.Body), len(largeBody))
		}
	}
}

func TestRaceSinglePacketH2ChunkedHeadersAndLargeRequestBody(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "hdr=%d;body=%d", len(r.Header.Get("X-Big")), len(b))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	u, _ := url.Parse(server.URL)
	engine := NewEngine(true)

	bigHeader := strings.Repeat("H", 24000) // > 16384 triggers CONTINUATION frames
	bigBody := strings.Repeat("B", 24000)   // > 16384 triggers chunked DATA frames
	raw := fmt.Sprintf("POST /chunked HTTP/1.1\r\nHost: %s\r\nX-Big: %s\r\nContent-Length: %d\r\n\r\n%s",
		u.Host, bigHeader, len(bigBody), bigBody)

	targets := []Target{
		{ID: 1, Scheme: "https", Host: u.Host, Raw: []byte(raw)},
		{ID: 2, Scheme: "https", Host: u.Host, Raw: []byte(raw)},
	}
	flows, err := engine.SendRace(t.Context(), targets, "single_packet")
	if err != nil {
		t.Fatalf("SendRace chunked H2 failed: %v", err)
	}
	for i, f := range flows {
		if f.Error != "" || f.StatusCode != 200 {
			t.Fatalf("flow %d failed: status=%d err=%q", i, f.StatusCode, f.Error)
		}
		if string(f.Response.Body) != "hdr=24000;body=24000" {
			t.Fatalf("flow %d unexpected body %q", i, f.Response.Body)
		}
	}
}

func TestRaceSinglePacketH2PartialEOFAndCancelNoHang(t *testing.T) {
	// Generate an in-memory TLS cert for raw H2 frame test.
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		fr := http2.NewFramer(conn, conn)
		_ = fr.WriteSettings()
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if hf, ok := f.(*http2.HeadersFrame); ok && hf.StreamID == 1 {
				// Reply HEADERS with status=200 but EndStream=false, then abruptly close (partial EOF)!
				var hb bytes.Buffer
				enc := hpack.NewEncoder(&hb)
				_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      1,
					BlockFragment: hb.Bytes(),
					EndStream:     false,
					EndHeaders:    true,
				})
				time.Sleep(25 * time.Millisecond)
				return
			}
		}
	}()

	addr := ln.Addr().String()
	engine := NewEngine(true)
	engine.Timeout = 10 * time.Second // Must NOT wait 10s on abrupt EOF
	raw := []byte("GET /partial HTTP/1.1\r\nHost: " + addr + "\r\n\r\n")
	start := time.Now()
	flows, err := engine.SendRace(t.Context(), []Target{
		{ID: 1, Scheme: "https", Host: addr, Raw: raw},
		{ID: 2, Scheme: "https", Host: addr, Raw: raw},
	}, "single_packet")
	if err != nil {
		t.Fatalf("SendRace unexpected error: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("partial EOF hung for %v instead of finishing immediately", time.Since(start))
	}
	if len(flows) != 2 || flows[0].StatusCode != 200 || flows[1].Error == "" {
		t.Fatalf("unexpected flows on partial EOF: %+v / %+v", flows[0], flows[1])
	}
}

func TestRaceSinglePacketH2BoundedCapture(t *testing.T) {
	prev := proxy.MaxCaptureBytes()
	proxy.SetMaxCaptureBytes(256 << 10)
	t.Cleanup(func() { proxy.SetMaxCaptureBytes(prev) })

	payload := strings.Repeat("Z", 350<<10) // > 256 KiB cap
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	u, _ := url.Parse(server.URL)
	engine := NewEngine(true)
	raw := fmt.Appendf(nil, "GET /big HTTP/1.1\r\nHost: %s\r\n\r\n", u.Host)
	flows, err := engine.SendRace(t.Context(), []Target{{ID: 1, Scheme: "https", Host: u.Host, Raw: raw}}, "single_packet")
	if err != nil {
		t.Fatalf("SendRace bounded cap failed: %v", err)
	}
	if len(flows[0].Response.Body) != 256<<10 {
		t.Fatalf("expected capped body 256 KiB, got %d", len(flows[0].Response.Body))
	}
	if !strings.Contains(flows[0].Error, "truncated") {
		t.Fatalf("expected truncation note, got %q", flows[0].Error)
	}
}

func TestRaceLastByteH1SyncAndScopeCheck(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	engine := NewEngine(true)

	// 1. Out-of-scope target must be blocked before dialing.
	blockedRaw := fmt.Appendf(nil, "POST /redeem HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\na=11", u.Host)
	flows, err := engine.SendRace(t.Context(), []Target{{
		ID: 1, Scheme: "https", Host: u.Host, Raw: blockedRaw,
		ScopeCheck: func(scheme, host, path string) bool { return false },
	}}, "last_byte_h1")
	if err != nil {
		t.Fatalf("SendRace scope check error: %v", err)
	}
	if len(flows) != 1 || !strings.Contains(flows[0].Error, "blocked by target scope") || hits.Load() != 0 {
		t.Fatalf("expected ScopeCheck to block dial before sending, flows=%+v hits=%d", flows, hits.Load())
	}

	// 2. Explicit last_byte_h1 mode succeeds over HTTPS HTTP/1.1.
	targets := make([]Target, 4)
	for i := range 4 {
		targets[i] = Target{
			ID:     int64(i + 1),
			Scheme: "https",
			Host:   u.Host,
			Raw:    fmt.Appendf(nil, "POST /redeem?i=%d HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n\r\na=11", i, u.Host),
		}
	}
	flows, err = engine.SendRace(t.Context(), targets, "last_byte_h1")
	if err != nil {
		t.Fatalf("last_byte_h1 failed: %v", err)
	}
	if len(flows) != 4 || hits.Load() != 4 {
		t.Fatalf("expected 4 flows and 4 hits, got flows=%d hits=%d", len(flows), hits.Load())
	}
	for i, f := range flows {
		if f.Error != "" || f.StatusCode != 200 || f.Proto != "HTTP/1.1" {
			t.Fatalf("flow %d unexpected: %+v", i, f)
		}
	}
}

func TestRaceFlowIDsAreUniqueAndJSSafe(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	u, _ := url.Parse(backend.URL)
	engine := NewEngine(true)
	targets := make([]Target, 8)
	for i := range 8 {
		raw := fmt.Sprintf("GET /?id=%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, u.Host)
		targets[i] = Target{Scheme: "http", Host: u.Host, Raw: []byte(raw)}
	}

	for _, mode := range []string{"parallel", "last_byte_h1"} {
		flows, err := engine.SendRace(context.Background(), targets, mode)
		if err != nil {
			t.Fatalf("%s: SendRace failed: %v", mode, err)
		}
		seen := map[int64]bool{}
		for _, f := range flows {
			if f.ID <= 0 {
				t.Errorf("%s: flow ID %d is not positive", mode, f.ID)
			}
			if f.ID > proxy.MaxSafeFlowID {
				t.Errorf("%s: flow ID %d exceeds the JS-safe range", mode, f.ID)
			}
			if seen[f.ID] {
				t.Errorf("%s: duplicate flow ID %d", mode, f.ID)
			}
			seen[f.ID] = true
		}
	}
}
