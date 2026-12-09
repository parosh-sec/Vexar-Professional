package intruder

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
)

func TestAttackBaselineDiffAndRateLimitRetry(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		n := hits.Add(1)
		if q == "retry" && n == 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
			return
		}
		if q == "admin" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("admin profile long response body"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	tmpl, err := Parse([]byte("GET /?q=§guest§ HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), DefaultMarker)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	att, err := NewAttack(tmpl, Config{
		Type:             Sniper,
		Scheme:           "http",
		Host:             host,
		Payloads:         [][]string{{"retry", "admin"}},
		Concurrency:      1,
		IncludeBaseline:  true,
		RetryOnRateLimit: true,
		MaxRequests:      -1,
	})
	if err != nil {
		t.Fatalf("NewAttack: %v", err)
	}
	if att.Count() != 3 {
		t.Fatalf("Count = %d, want 3 (baseline + 2)", att.Count())
	}

	var results []Result
	for res := range att.Run(context.Background()) {
		results = append(results, res)
	}
	if len(results) != 3 {
		t.Fatalf("got %d results, want 3", len(results))
	}
	if !results[0].IsBaseline || results[0].StatusCode != 200 {
		t.Fatalf("unexpected baseline: %+v", results[0])
	}
	if results[1].StatusCode != 200 {
		t.Fatalf("expected 429 retry to succeed with 200, got %+v", results[1])
	}
	if !results[2].StatusChanged || results[2].LengthDelta <= 0 {
		t.Fatalf("expected baseline delta on admin response, got %+v", results[2])
	}
}

func TestAttackSharedPoolLimiterAcrossConcurrentRunsAndSinglePacketMiddleware(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var sawHeader atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		if r.Header.Get("X-Race-MW") == "1" {
			sawHeader.Add(1)
		}
		time.Sleep(15 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	mgr := pool.NewManager()
	mgr.Replace([]pool.Spec{{ID: "tight", Name: "Tight", Concurrency: 2}})
	sharedLim := mgr.Limiter("tight")

	tmpl, _ := Parse([]byte("GET /?p=§a§ HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), DefaultMarker)
	cfg1 := Config{
		Type:        Sniper,
		Scheme:      "http",
		Host:        host,
		Payloads:    [][]string{{"1", "2", "3", "4"}},
		Concurrency: 10,
		PoolLimiter: sharedLim,
	}
	a1, _ := NewAttack(tmpl, cfg1)
	a2, _ := NewAttack(tmpl, cfg1)

	var wg sync.WaitGroup
	for _, att := range []*Attack{a1, a2} {
		wg.Add(1)
		go func(a *Attack) {
			defer wg.Done()
			for range a.Run(t.Context()) {
			}
		}(att)
	}
	wg.Wait()
	if maxInFlight.Load() > 2 {
		t.Fatalf("expected combined concurrent in-flight <= 2 with shared pool limiter, got %d", maxInFlight.Load())
	}

	// Verify single_packet applies Middleware on outbound requests.
	attSP, _ := NewAttack(tmpl, Config{
		Type:     Sniper,
		Scheme:   "http",
		Host:     host,
		Payloads: [][]string{{"x", "y"}},
		Protocol: "single_packet",
		Middleware: &proxy.SenderMiddleware{
			PrepareRequestCtx: func(ctx context.Context, tool, scheme, h string, raw []byte, skip bool) ([]byte, bool, error) {
				return []byte(strings.Replace(string(raw), "\r\n\r\n", "\r\nX-Race-MW: 1\r\n\r\n", 1)), false, nil
			},
		},
	})
	for range attSP.Run(t.Context()) {
	}
	if sawHeader.Load() != 2 {
		t.Fatalf("expected single_packet Intruder middleware header on both requests, got %d", sawHeader.Load())
	}
}
