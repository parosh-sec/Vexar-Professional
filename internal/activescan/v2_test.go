package activescan

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCachePoisonGraphQLAndBChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fhost := r.Header.Get("X-Forwarded-Host"); fhost != "" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("canonical=" + fhost))
			return
		}
		switch {
		case r.URL.Path == "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		case r.URL.Path == "/admin-check":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("exposed admin metrics"))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	checks, err := ParseBCheckYAML(`
id: admin-probe
name: Exposed Admin Check
enabled: true
severity: medium
method: GET
pathSuffix: admin-check
matchStatus: 200
matchRegex: exposed admin metrics
`)
	if err != nil {
		t.Fatalf("ParseBCheckYAML: %v", err)
	}

	raw := []byte("GET /graphql HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	findings, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           raw,
		EnabledChecks: []string{"cache_poison", "graphql"},
		BChecks:       checks,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var gotCache, gotGQL, gotBC bool
	for _, f := range findings {
		if strings.Contains(f.Title, "cache-buster") || strings.Contains(f.Title, "Unkeyed header") {
			gotCache = true
		}
		if strings.Contains(f.Title, "GraphQL") {
			gotGQL = true
		}
		if strings.Contains(f.Title, "Exposed Admin Check") {
			gotBC = true
		}
	}
	if !gotCache || !gotGQL || !gotBC {
		t.Fatalf("missing expected findings: cache=%v gql=%v bcheck=%v all=%+v", gotCache, gotGQL, gotBC, findings)
	}
}
