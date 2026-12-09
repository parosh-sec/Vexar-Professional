package activescan

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// TestFalsePositiveCorpus runs the full standard check set against endpoints
// that look suspicious but are not vulnerable. A finding here is a false
// positive that would waste a bug-bounty triager's time.
func TestFalsePositiveCorpus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'self'")
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/escaped":
			// Reflected but correctly HTML-escaped.
			_, _ = w.Write([]byte("<html><script src=/app.js></script><p>" + html.EscapeString(q) + "</p></html>"))
		case "/generic-error":
			// A generic 500 that is not an interpreter error.
			if q != "" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("<html><body>Error: something went wrong, try again</body></html>"))
				return
			}
			_, _ = w.Write([]byte("ok"))
		case "/same-body":
			// 200 with the same body a 403 would return.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Forbidden"))
		default:
			_, _ = w.Write([]byte("static page"))
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	cases := []string{
		"/escaped?q=" + url.QueryEscape(`<script>alert(1)</script>`),
		"/escaped?q=" + url.QueryEscape(`"><img src=x onerror=alert(1)>`),
		"/generic-error?q='",
		"/generic-error?q=1%20or%201=1",
		"/same-body",
		"/static",
	}
	for _, c := range cases {
		raw := []byte("GET " + c + " HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
		findings, err := Run(context.Background(), Config{
			Scheme: "http", Host: u.Host, Raw: raw, InsecureUpstream: true,
			OnExchange: func(_ string, _ []byte, _ *proxy.Flow) int64 { return 1 },
		})
		if err != nil {
			t.Fatalf("%s: Run: %v", c, err)
		}
		// Informational observations (e.g. escaped reflection) are allowed;
		// anything at Low+ or an issue/lead is not.
		bad := 0
		for _, f := range findings {
			if f.Severity == scanner.Info && f.Kind == "observation" {
				continue
			}
			bad++
			t.Errorf("%s false positive: [%s] %s (confidence %s): %s", c, f.Severity, f.Title, f.Confidence, f.Detail)
		}
		_ = bad
	}
}

func TestDedupeFindings(t *testing.T) {
	in := []scanner.Finding{
		{Severity: "high", Title: "X", URL: "u", Kind: "issue"},
		{Severity: "high", Title: "X", URL: "u", Kind: "lead"},
		{Severity: "high", Title: "X", URL: "u", Kind: "issue"},
		{Severity: "low", Title: "X", URL: "u", Kind: "issue"},
	}
	out := dedupeFindings(in)
	if len(out) != 3 {
		t.Fatalf("dedupe kept %d, want 3: %+v", len(out), out)
	}
	if out[0].Kind != "issue" {
		t.Errorf("dedupe did not keep the first (confirmed) entry: %+v", out[0])
	}
}

func TestParamMinerFindsHiddenParameter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") != "" {
			_, _ = w.Write([]byte("debug mode enabled: verbose internal state, stack traces, configuration dump"))
			return
		}
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, InsecureUpstream: true,
		Raw:           []byte("GET /?q=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n"),
		Plus:          true,
		EnabledChecks: []string{"param_miner"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 || !strings.Contains(findings[0].Title, "debug") {
		t.Fatalf("expected the debug parameter to be discovered, got %+v", findings)
	}
}

func TestParamMinerIgnoresUnchangedResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, InsecureUpstream: true,
		Raw:           []byte("GET /?q=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n"),
		Plus:          true,
		EnabledChecks: []string{"param_miner"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
