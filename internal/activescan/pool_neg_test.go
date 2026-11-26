package activescan

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vexar/vexar/internal/pool"
)

func TestConcurrentPoolExecutionAndNormalizedBooleanSQL(t *testing.T) {
	var seq atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		id := r.URL.Query().Get("id")
		// Inject dynamic UUID + timestamp noise on every response so raw length fluctuates.
		noise := fmt.Sprintf(`{"ts":"2026-11-26T12:00:%02d.123Z","uuid":"12345678-1234-1234-1234-%012d"}`, n%60, n)
		if strings.Contains(id, "'1'='2") || strings.Contains(id, "'2'='3") {
			_, _ = w.Write([]byte("not found " + noise))
			return
		}
		_, _ = w.Write([]byte("profile page for user alice " + noise))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	raw := []byte("GET /user?id=1&sort=asc&view=full HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	findings, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           raw,
		Aggressive:    true,
		EnabledChecks: []string{"reflection", "sql_error", "boolean_sql"},
		Pool:          pool.Spec{Concurrency: 6},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var gotBool bool
	for _, f := range findings {
		if strings.Contains(f.Title, "boolean-based SQL injection") {
			gotBool = true
			if f.Confidence != "firm" {
				t.Fatalf("expected normalized boolean_sql to reach firm confidence, got %+v", f)
			}
		}
	}
	if !gotBool {
		t.Fatalf("expected normalized boolean_sql finding under dynamic UUID/timestamp noise, got %+v", findings)
	}
}

func TestBCheckSuppressesSPACatchAllFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every unknown path returns 200 OK with identical SPA HTML shell.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body><div id='app'>Welcome SPA</div></body></html>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	checks, err := ParseBCheckYAML(`
id: env-spa-trap
name: Env File Exposed
enabled: true
severity: high
method: GET
pathSuffix: .env
matchStatus: 200
`)
	if err != nil {
		t.Fatalf("ParseBCheckYAML: %v", err)
	}
	findings, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"cors"},
		BChecks:       checks,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "Env File Exposed") {
			t.Fatalf("expected SPA catch-all negative control to suppress BCheck false positive, got %+v", f)
		}
	}
}
