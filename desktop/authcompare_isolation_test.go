package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/session"
)

func TestAuthCompareIsolatesRolesFromSharedCookieJar(t *testing.T) {
	var seenCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookie = r.Header.Get("Cookie")
		w.Header().Set("Set-Cookie", "leaked_role=bad; Path=/")
		if seenCookie != "" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("authenticated"))
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte("unauthorized"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	a.SetCookieJarEnabled(true)
	a.SetCookieJar([]session.StoredCookie{
		{Name: "admin_sid", Value: "SECRET", Domain: "127.0.0.1", Path: "/"},
	})

	flow := &proxy.Flow{
		Scheme:     "http",
		Method:     "GET",
		Host:       host,
		Path:       "/admin",
		URL:        srv.URL + "/admin",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /admin HTTP/1.1\r\nHost: " + host + "\r\nCookie: admin_sid=SECRET\r\n\r\n"),
		},
		Response: proxy.Message{
			Body: []byte("authenticated"),
		},
	}
	a.store.Add(flow)
	a.AddTarget("127.0.0.1")

	rows, err := a.RunAuthCompare([]AuthRoleSpec{
		{Name: "Unauth", Unauthenticated: true},
	}, []int64{flow.ID})
	if err != nil {
		t.Fatalf("RunAuthCompare: %v", err)
	}
	if seenCookie != "" {
		t.Fatalf("expected unauthenticated AuthCompare replay to send no Cookie, got %q", seenCookie)
	}
	if len(rows) != 1 || len(rows[0].Outcomes) != 1 || rows[0].Outcomes[0].StatusCode != 401 {
		t.Fatalf("expected 401 denied outcome, got %+v", rows)
	}
	for _, c := range a.GetCookieJar() {
		if c.Name == "leaked_role" {
			t.Fatalf("AuthCompare response Set-Cookie leaked into shared jar: %+v", c)
		}
	}
}
