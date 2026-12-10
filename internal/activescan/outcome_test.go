package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunWithStatsCountsTimeoutsAndOpensCircuit(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte("baseline ok"))
			return
		}
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("too slow"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	_, stats, err := RunWithStats(context.Background(), Config{
		Scheme:                    "http",
		Host:                      u.Host,
		Raw:                       raw,
		RequestTimeout:            60 * time.Millisecond,
		ResponseHeaderTimeout:     60 * time.Millisecond,
		TransportFailureThreshold: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stats.BaselineOutcome != "response" {
		t.Fatalf("baseline outcome = %q", stats.BaselineOutcome)
	}
	if stats.Timeouts == 0 {
		t.Fatalf("expected timeouts in stats: %+v", stats)
	}
	if !stats.CircuitOpen {
		t.Fatalf("circuit breaker did not open: %+v", stats)
	}
	if stats.InconclusiveChecks == 0 {
		t.Fatalf("expected inconclusive checks, not silent negatives: %+v", stats)
	}
	if stats.SkippedAttempts == 0 && stats.SkippedChecks == 0 {
		t.Fatalf("expected skipped work after the breaker opened: %+v", stats)
	}
	if stats.Responses == 0 {
		t.Fatalf("baseline response was not counted: %+v", stats)
	}
}

func TestRunWithStatsHealthyTargetCompletesChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ordinary response"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	_, stats, err := RunWithStats(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	if stats.CircuitOpen || stats.Timeouts != 0 || stats.InconclusiveChecks != 0 {
		t.Fatalf("healthy target produced failure stats: %+v", stats)
	}
	if stats.Responses == 0 || stats.CompletedChecks == 0 {
		t.Fatalf("healthy target stats incomplete: %+v", stats)
	}
	if !strings.Contains("response", stats.BaselineOutcome) {
		t.Fatalf("baseline outcome = %q", stats.BaselineOutcome)
	}
}
