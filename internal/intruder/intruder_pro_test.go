package intruder

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
