package race

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
