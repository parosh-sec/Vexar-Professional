package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestJarCaptureAndInject(t *testing.T) {
	jar := NewJar()
	jar.SetEnabled(true)

	hdr := http.Header{}
	hdr.Add("Set-Cookie", "sid=abc123; Path=/api; HttpOnly")
	hdr.Add("Set-Cookie", "other=xyz; Domain=other.com") // mismatch must be rejected
	jar.CaptureFromResponse("https", "app.example.test", hdr)

	cookies := jar.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Value != "abc123" {
		t.Fatalf("unexpected jar cookies: %+v", cookies)
	}

	raw := []byte("GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nCookie: sid=stale; theme=dark\r\n\r\n")
	out := string(jar.InjectIntoRaw("https", "app.example.test", "/api/me", raw))
	if !strings.Contains(out, "sid=abc123") || !strings.Contains(out, "theme=dark") {
		t.Fatalf("cookie injection failed: %s", out)
	}

	noMatch := string(jar.InjectIntoRaw("https", "app.example.test", "/public", []byte("GET /public HTTP/1.1\r\nHost: app.example.test\r\n\r\n")))
	if strings.Contains(noMatch, "sid=abc123") {
		t.Fatalf("cookie should not inject outside Path=/api: %s", noMatch)
	}
}

func TestSessionMacroRecoveryOn401(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"fresh-bearer"}`))
		case "/protected":
			if r.Header.Get("Authorization") != "Bearer fresh-bearer" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte("expired"))
				return
			}
			attempts.Add(1)
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	eng := NewEngine(true, "")
	err := eng.SetRules([]Rule{{
		Name:          "Refresh token on 401",
		Enabled:       true,
		Tools:         []string{"repeater"},
		Trigger:       "on_status",
		MatchStatuses: []int{401},
		Macro: Macro{Steps: []MacroStep{{
			Name:        "Get token",
			Scheme:      "http",
			Host:        host,
			Raw:         "GET /auth HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
			ExtractType: "json",
			ExtractExpr: "token",
			TargetType:  "header",
			TargetKey:   "X-Token",
		}}},
	}})
	if err != nil {
		t.Fatalf("SetRules: %v", err)
	}

	reqRaw := []byte("GET /protected HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer old\r\n\r\n")
	updated, vars, err := eng.RunMacro(t.Context(), eng.Rules()[0].Macro, reqRaw)
	if err != nil {
		t.Fatalf("RunMacro: %v", err)
	}
	if vars["X-Token"] != "fresh-bearer" || !strings.Contains(string(updated), "X-Token: fresh-bearer") {
		t.Fatalf("macro extraction/injection failed: vars=%+v updated=%s", vars, string(updated))
	}
}
