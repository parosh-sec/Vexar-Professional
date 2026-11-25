package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoverySoft404Calibration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("DB_PASSWORD=demo-value-only\nAPP_ENV=staging"))
			return
		}
		// Simulate an SPA soft-404 returning 200 OK with constant HTML shell.
		if strings.HasPrefix(r.URL.Path, "/_vexar") || r.URL.Path != "/.env" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><body>Custom Soft 404 Page Shell</body></html>"))
		}
	}))
	defer srv.Close()

	hits, err := Run(t.Context(), Config{
		BaseURL:     srv.URL,
		CustomPaths: []string{".env", "does-not-exist", "also-missing"},
		Concurrency: 2,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(hits) != 1 || hits[0].Path != "/.env" {
		t.Fatalf("expected only /.env to pass soft-404 filter, got %+v", hits)
	}
}
