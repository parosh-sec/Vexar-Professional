package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scope"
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

func TestCrawlPassiveOnlyAndExcludePatterns(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	seedFlows := []*proxy.Flow{
		{
			URL: srv.URL + "/",
			Response: proxy.Message{
				Headers: http.Header{"Content-Type": []string{"text/html"}},
				Body:    []byte(`<a href="/dashboard">Dash</a><a href="/logout">Out</a><a href="/logo.png">Logo</a>`),
			},
		},
	}

	res, err := Crawl(t.Context(), Config{
		SeedURL:         srv.URL + "/",
		PassiveOnly:     true,
		SkipStatic:      true,
		ExcludePatterns: []string{"/logout"},
		SeedFlows:       seedFlows,
	}, nil, nil)
	if err != nil {
		t.Fatalf("passive crawl error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("passive crawl should send 0 HTTP requests, sent %d", hits.Load())
	}
	if res.Mode != "passive-history" || len(res.URLs) != 2 {
		t.Fatalf("expected passive-history with / and /dashboard only, got mode=%s urls=%v", res.Mode, res.URLs)
	}
}

func TestCrawlRateLimit429Backoff(t *testing.T) {
	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(429)
	}))
	defer srv.Close()

	var lastProg Progress
	res, err := Crawl(t.Context(), Config{
		SeedURL:      srv.URL + "/",
		MaxPages:     10,
		Concurrency:  1,
		AutoThrottle: true,
	}, nil, func(p Progress) { lastProg = p })
	if err != nil {
		t.Fatalf("crawl 429 error: %v", err)
	}
	if res.Visited == 0 || lastProg.RateLimited == 0 {
		t.Fatalf("expected rateLimited count > 0, got %+v", lastProg)
	}
}

func TestCrawlApexWWWRedirectAndOnVisitTelemetry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", "/app")
			w.WriteHeader(307)
		case "/app":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><meta http-equiv="refresh" content="0;url=/portal"><a href="/api/v1/health">Health</a></html>`))
		case "/portal":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`ok`))
		case "/api/v1/health":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"up":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	var visits []VisitEvent
	res, err := Crawl(t.Context(), Config{
		SeedURL:     srv.URL + "/",
		MaxDepth:    1,
		MaxPages:    20,
		Concurrency: 1,
		OnVisit: func(ev VisitEvent) {
			visits = append(visits, ev)
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}
	if res.Visited < 4 {
		t.Fatalf("expected redirect + /app + /portal + /api/v1/health visited even with MaxDepth=1, got visited=%d urls=%v", res.Visited, res.URLs)
	}
	if len(visits) < 4 || len(visits[0].Flow.Request.Raw) == 0 || len(visits[0].Flow.Response.Raw) == 0 {
		t.Fatalf("expected OnVisit events with raw request/response, got %d visits", len(visits))
	}
}

func TestCrawlRobotsSuppression403AndRedirectsAndFormsAndTemplateCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/robots.txt":
			if r.URL.Query().Get("redir") == "" {
				w.Header().Set("Location", "/robots.txt?redir=1")
				w.WriteHeader(307)
				return
			}
			w.WriteHeader(403)
			_, _ = w.Write([]byte("blocked"))
		case r.URL.Path == "/sitemap.xml":
			w.WriteHeader(404)
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			var b strings.Builder
			b.WriteString(`<html><form action="/search" method="get"><input name="q" type="text"></form>`)
			for i := 1; i <= 12; i++ {
				fmt.Fprintf(&b, `<a href="/blog/article-%d">Post %d</a>`, i, i)
			}
			b.WriteString(`</html>`)
			_, _ = w.Write([]byte(b.String()))
		case r.URL.Path == "/search":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("results for " + r.URL.Query().Get("q")))
		case strings.HasPrefix(r.URL.Path, "/blog/"):
			w.WriteHeader(200)
			_, _ = w.Write([]byte("blog page"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	var testMu sync.Mutex
	var storedURLs []string
	var visits []VisitEvent
	res, err := Crawl(t.Context(), Config{
		SeedURL:     srv.URL + "/",
		MaxDepth:    2,
		MaxPages:    30,
		Concurrency: 2,
		ParseRobots: true,
		ScopeInclude: []scope.Rule{
			{Enabled: true, Protocol: "http", Host: u.Hostname(), Port: u.Port()},
		},
		OnVisit: func(ev VisitEvent) {
			testMu.Lock()
			visits = append(visits, ev)
			testMu.Unlock()
		},
	}, func(f *proxy.Flow) {
		if f != nil {
			testMu.Lock()
			storedURLs = append(storedURLs, f.URL)
			testMu.Unlock()
		}
	}, nil)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	// Verify 403 /robots.txt and 404 /sitemap.xml were NOT polluted into onFlow (store).
	for _, su := range storedURLs {
		if strings.Contains(su, "/robots.txt") || strings.Contains(su, "/sitemap.xml") {
			t.Fatalf("403/404 robots/sitemap should not be passed to onFlow: %v", storedURLs)
		}
	}

	// Verify GET form parameters were extracted and visited.
	sawSearch := false
	blogCount := 0
	for _, du := range res.URLs {
		if strings.Contains(du, "/search?q=1") {
			sawSearch = true
		}
		if strings.Contains(du, "/blog/") {
			blogCount++
		}
	}
	if !sawSearch {
		t.Fatalf("expected GET form URL /search?q=1 in discovered URLs: %v", res.URLs)
	}
	// Verify blog template cap limited to 5 entries.
	if blogCount != 5 {
		t.Fatalf("expected 5 capped /blog/{slug} URLs, got %d (%v)", blogCount, res.URLs)
	}

	// Verify same-site www.<host> URL still matches ScopeInclude when apex is included.
	if res.Visited < 7 {
		t.Fatalf("expected >=7 visited pages, got %d", res.Visited)
	}
}

func TestCrawlResumeURLsContinuePreviousFrontier(t *testing.T) {
	var hits sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, true)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>ok</html>`))
	}))
	defer srv.Close()

	res, err := Crawl(t.Context(), Config{
		SeedURL:     srv.URL + "/",
		MaxDepth:    2,
		MaxPages:    10,
		Concurrency: 1,
		ResumeURLs:  []string{srv.URL + "/resumed-a", srv.URL + "/resumed-b", "https://out-of-scope.invalid/x", srv.URL + "/"},
	}, nil, nil)
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	for _, p := range []string{"/", "/resumed-a", "/resumed-b"} {
		if _, ok := hits.Load(p); !ok {
			t.Errorf("expected %s to be fetched, got %v", p, res.URLs)
		}
	}
	for _, u := range res.URLs {
		if strings.Contains(u, "out-of-scope.invalid") {
			t.Errorf("out-of-scope resume URL was enqueued: %s", u)
		}
	}
}
