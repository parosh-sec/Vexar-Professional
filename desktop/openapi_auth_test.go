package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
)

func TestParseOpenAPISpecAndAuthCompare(t *testing.T) {
	spec := `{
		"openapi": "3.0.0",
		"servers": [{"url": "https://api.example.com/v1"}],
		"paths": {
			"/users": {
				"get": {"summary": "List Users"},
				"post": {"summary": "Create User", "requestBody": {}}
			}
		}
	}`
	tabs, err := parseOpenAPISpec(spec)
	if err != nil || len(tabs) != 2 {
		t.Fatalf("parseOpenAPISpec failed: tabs=%d err=%v", len(tabs), err)
	}
	if !strings.Contains(tabs[1].Raw, "POST /v1/users HTTP/1.1") || !strings.Contains(tabs[1].Raw, "Content-Type: application/json") {
		t.Fatalf("unexpected POST seed: %q", tabs[1].Raw)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"secret":"admin-data"}`))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	store := history.New(100)
	store.Add(&proxy.Flow{
		ID:         1,
		Scheme:     "http",
		Method:     "GET",
		Host:       host,
		Path:       "/admin",
		URL:        srv.URL + "/admin",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /admin HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer admin-tok\r\n\r\n"),
		},
		Response: proxy.Message{Body: []byte(`{"secret":"admin-data"}`)},
	})
	a := &App{store: store, scopeHosts: []string{hostOnlyApp(host)}}
	rows, err := a.RunAuthCompare([]AuthRoleSpec{
		{Name: "Anonymous"},
		{Name: "SameAdmin", Authorization: "Bearer admin-tok"},
	}, []int64{1})
	if err != nil || len(rows) != 1 || len(rows[0].Outcomes) != 2 {
		t.Fatalf("RunAuthCompare failed: rows=%+v err=%v", rows, err)
	}
	if rows[0].Outcomes[0].Verdict != "DENIED" || rows[0].Outcomes[1].Verdict != "SAME_ACCESS" {
		t.Fatalf("unexpected verdicts: %+v", rows[0].Outcomes)
	}
}
