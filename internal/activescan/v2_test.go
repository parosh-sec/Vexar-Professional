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

func TestGraphQLBatchHintsAndOAuthChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"__typename":"Query"},{"__typename":"Query"}],"errors":[{"message":"Cannot query field. Did you mean id?"}]}`))
		case "/oauth/authorize":
			q := r.URL.Query()
			if redir := q.Get("redirect_uri"); strings.Contains(redir, oobHost) {
				w.Header().Set("Location", redir+"?code=abc")
				w.WriteHeader(http.StatusFound)
				return
			}
			if q.Get("response_type") == "token" {
				w.Header().Set("Location", "https://client.example/cb#access_token=tok123")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	gqlFindings, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("POST /graphql HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\n\r\n{\"query\":\"{__typename}\"}"),
		EnabledChecks: []string{"graphql"},
	})
	if err != nil {
		t.Fatalf("GraphQL Run: %v", err)
	}
	var gotBatch, gotHint bool
	for _, f := range gqlFindings {
		if strings.Contains(f.Title, "batching") {
			gotBatch = true
		}
		if strings.Contains(f.Title, "suggestion") {
			gotHint = true
		}
	}
	if !gotBatch || !gotHint {
		t.Fatalf("expected GraphQL batching & hints findings, got %+v", gqlFindings)
	}

	oauthFindings, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("GET /oauth/authorize?client_id=app1&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"oauth"},
	})
	if err != nil {
		t.Fatalf("OAuth Run: %v", err)
	}
	var gotState, gotRedir, gotTok bool
	for _, f := range oauthFindings {
		if strings.Contains(f.Title, "missing state") {
			gotState = true
		}
		if strings.Contains(f.Title, "external domain") {
			gotRedir = true
		}
		if strings.Contains(f.Title, "response_type=token") {
			gotTok = true
		}
	}
	if !gotState || !gotRedir || !gotTok {
		t.Fatalf("expected all 3 OAuth findings, got %+v", oauthFindings)
	}
}
