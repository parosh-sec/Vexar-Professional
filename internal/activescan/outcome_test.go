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

func TestRunWithStatsResumeAndBaselineCacheSkipWork(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ordinary response"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	cache := NewBaselineCache(0)
	done := map[string]bool{}
	_, stats1, err := RunWithStats(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw, BaselineCache: cache,
		OnTaskDone: func(label string) { done[label] = true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(done) == 0 {
		t.Fatal("no task-done checkpoints recorded")
	}
	afterFirst := calls.Load()
	_, stats2, err := RunWithStats(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw, BaselineCache: cache, SkipTasks: done,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != afterFirst {
		t.Fatalf("resumed scan sent %d more requests (baseline cache + skip-tasks broken)", got-afterFirst)
	}
	if stats2.SkippedChecks == 0 {
		t.Fatalf("resumed run skipped no checks: %+v", stats2)
	}
	if stats1.CompletedChecks == 0 {
		t.Fatalf("first run completed no checks: %+v", stats1)
	}
}

func TestBrowserConfirmUpgradesDOMLead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><script>var q=(new URLSearchParams(location.search)).get('q');document.write(q);</script></html>`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, _, err := RunWithStats(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw,
		BrowserConfirm: func(ctx context.Context, target string) (bool, string, error) {
			return true, "alert dialog fired", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "Confirmed DOM XSS") && f.Kind == "issue" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected confirmed DOM XSS finding, got %+v", findings)
	}
}

func TestScopeCheckRejectsBeforeBaseline(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	_, _, err := RunWithStats(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw,
		ScopeCheck: func(scheme, authority, path string) bool { return false },
	})
	if err == nil || !strings.Contains(err.Error(), "outside the configured scope") {
		t.Fatalf("expected scope rejection, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("scope-rejected scan sent %d requests", calls.Load())
	}
}

func TestBooleanSQLDetectedInStandardMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("category")
		switch {
		case strings.Contains(q, "1'='1"):
			_, _ = w.Write([]byte("<html>all products including hidden ones a b c d e f g h</html>"))
		case strings.Contains(q, "1'='2"):
			_, _ = w.Write([]byte("<html>no products</html>"))
		default:
			_, _ = w.Write([]byte("<html>all products including hidden ones a b c d e f g h</html>"))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?category=Gifts HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, _, err := RunWithStats(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "boolean-based SQL injection") && f.Kind == "issue" {
			found = true
		}
	}
	if !found {
		t.Fatalf("boolean SQLi not detected in standard mode: %+v", findings)
	}
}
