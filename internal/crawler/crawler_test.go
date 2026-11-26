package crawler

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestCrawlHTTPSpiderDiscoversLinksAndScripts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><a href="/api/users">Users</a><script src="/app.js"></script></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch("/api/secret-config").then(r=>r.json())`))
		case "/api/users":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/secret-config":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"env":"test"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	var recorded atomic.Int64
	res, err := Crawl(t.Context(), Config{
		SeedURL:          srv.URL + "/",
		MaxDepth:         2,
		MaxPages:         20,
		Concurrency:      2,
		UseBrowser:       false,
		InsecureUpstream: true,
	}, func(f *proxy.Flow) {
		if f != nil {
			recorded.Add(1)
		}
	}, nil)
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Visited < 4 || recorded.Load() < 4 {
		t.Fatalf("expected all 4 endpoints discovered, got visited=%d recorded=%d urls=%v", res.Visited, recorded.Load(), res.URLs)
	}
}
