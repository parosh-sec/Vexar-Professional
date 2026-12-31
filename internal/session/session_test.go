package session

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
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

func TestPrepareRequestCtxRespectsCancellation(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"token":"abc"}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	eng := NewEngine(true, "")
	if err := eng.SetRules([]Rule{{
		Name:    "Before send",
		Enabled: true,
		Tools:   []string{"repeater"},
		Trigger: "before_send",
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
	}}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reqRaw := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	out := eng.PrepareRequestCtx(ctx, "repeater", "http", host, reqRaw)
	if hits.Load() != 0 {
		t.Fatalf("expected cancelled ctx to skip macro HTTP call, got %d hits", hits.Load())
	}
	if strings.Contains(string(out), "X-Token:") {
		t.Fatalf("did not expect token injected after cancel: %s", string(out))
	}
}

func TestCookieJarHostOnlyAndRFC6265PathBoundary(t *testing.T) {
	jar := NewJar()
	jar.SetEnabled(true)

	// Cookie without Domain attribute must be host-only; path=/admin must not match /admin2
	hdr := http.Header{}
	hdr.Add("Set-Cookie", "sid=hostonly; Path=/admin")
	hdr.Add("Set-Cookie", "org=subok; Domain=example.com; Path=/api/")
	jar.CaptureFromResponse("https", "example.com", hdr)

	subReq := jar.InjectIntoRaw("https", "sub.example.com", "/admin", []byte("GET /admin HTTP/1.1\r\nHost: sub.example.com\r\n\r\n"))
	if strings.Contains(string(subReq), "sid=hostonly") {
		t.Fatalf("host-only cookie leaked to subdomain: %s", string(subReq))
	}
	boundaryReq := jar.InjectIntoRaw("https", "example.com", "/admin2", []byte("GET /admin2 HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if strings.Contains(string(boundaryReq), "sid=hostonly") {
		t.Fatalf("path=/admin cookie matched non-boundary /admin2: %s", string(boundaryReq))
	}
	exactReq := jar.InjectIntoRaw("https", "example.com", "/admin/users?x=1", []byte("GET /admin/users?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if !strings.Contains(string(exactReq), "sid=hostonly") {
		t.Fatalf("expected path=/admin cookie on /admin/users, got: %s", string(exactReq))
	}
	apiSubReq := jar.InjectIntoRaw("https", "sub.example.com", "/api/v1", []byte("GET /api/v1 HTTP/1.1\r\nHost: sub.example.com\r\n\r\n"))
	if !strings.Contains(string(apiSubReq), "org=subok") {
		t.Fatalf("expected Domain=example.com cookie on sub.example.com/api/v1, got: %s", string(apiSubReq))
	}
}

func TestCookieJarRejectsPSLAndRespectsSpecificPathPrecedence(t *testing.T) {
	jar := NewJar()
	jar.SetEnabled(true)

	hdr := http.Header{}
	hdr.Add("Set-Cookie", "evil=1; Domain=co.uk")
	hdr.Add("Set-Cookie", "sid=root; Path=/")
	hdr.Add("Set-Cookie", "sid=api; Path=/api")
	jar.CaptureFromResponse("https", "app.example.co.uk", hdr)

	for _, c := range jar.Cookies() {
		if c.Domain == "co.uk" {
			t.Fatalf("public suffix supercookie stored in jar: %+v", c)
		}
	}

	req := string(jar.InjectIntoRaw("https", "app.example.co.uk", "/api/users", []byte("GET /api/users HTTP/1.1\r\nHost: app.example.co.uk\r\n\r\n")))
	if !strings.Contains(req, "sid=api") || strings.Contains(req, "sid=root") {
		t.Fatalf("expected specific Path=/api cookie to override Path=/, got: %s", req)
	}
}

func TestRunMacroMultiStepVarChainingCRLFAndJSONBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf":
			_, _ = w.Write([]byte(`{"csrf":"c123"}`))
		case "/exchange":
			if r.Header.Get("X-CSRF") != "c123" {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write([]byte(`{"auth":"tok999"}`))
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	eng := NewEngine(true, "")
	m := Macro{Steps: []MacroStep{
		{
			Name: "Get CSRF", Scheme: "http", Host: host,
			Raw:         "GET /csrf HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
			ExtractType: "json", ExtractExpr: "csrf",
			TargetType: "header", TargetKey: "X-CSRF",
		},
		{
			Name: "Exchange Auth", Scheme: "http", Host: host,
			Raw:         "GET /exchange HTTP/1.1\r\nHost: " + host + "\r\nX-CSRF: {{X-CSRF}}\r\n\r\n",
			ExtractType: "json", ExtractExpr: "auth",
			TargetType: "json", TargetKey: "auth.token",
		},
	}}
	orig := []byte("POST /submit HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"a\":\"b\"}")
	updated, vars, err := eng.RunMacro(t.Context(), m, orig)
	if err != nil {
		t.Fatalf("RunMacro: %v", err)
	}
	if vars["auth.token"] != "tok999" || !strings.Contains(string(updated), `"token":"tok999"`) {
		t.Fatalf("multi-step JSON macro update failed: vars=%+v updated=%s", vars, string(updated))
	}

	// Verify CRLF stripping protects header target.
	safeOut := string(applyExtractedTarget([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), "header", "X-Test", "abc\r\nX-Evil: 1"))
	if strings.Contains(safeOut, "\r\nX-Evil:") {
		t.Fatalf("expected CRLF stripped from header injection, got:\n%s", safeOut)
	}
}

func TestConcurrentOnStatusRefreshCoalesces(t *testing.T) {
	var refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshes.Add(1)
		time.Sleep(30 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"fresh-` + string(rune('0'+n)) + `"}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	eng := NewEngine(true, "")
	if err := eng.SetRules([]Rule{{
		ID:            "refresh-401",
		Name:          "Coalesce 401 refresh",
		Enabled:       true,
		Tools:         []string{"intruder"},
		Trigger:       "on_status",
		MatchStatuses: []int{401},
		Macro: Macro{Steps: []MacroStep{{
			Name:        "Refresh",
			Scheme:      "http",
			Host:        host,
			Raw:         "GET /refresh HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
			ExtractType: "json",
			ExtractExpr: "token",
			TargetType:  "header",
			TargetKey:   "X-Token",
		}}},
	}}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}

	const workers = 10
	var wg sync.WaitGroup
	var okRetries atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reqRaw := []byte("GET /api HTTP/1.1\r\nHost: " + host + "\r\nX-Token: stale\r\n\r\n")
			failFlow := &proxy.Flow{StatusCode: 401}
			res := eng.ProcessResponseCtx(t.Context(), "intruder", "http", host, reqRaw, failFlow, func(retried []byte) *proxy.Flow {
				if strings.Contains(string(retried), "X-Token: fresh-1") {
					okRetries.Add(1)
					return &proxy.Flow{StatusCode: 200}
				}
				return &proxy.Flow{StatusCode: 401}
			})
			if res.StatusCode != 200 {
				t.Errorf("expected retry 200, got %d", res.StatusCode)
			}
		}()
	}
	wg.Wait()
	if got := refreshes.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced refresh call, got %d", got)
	}
	if got := okRetries.Load(); got != workers {
		t.Fatalf("expected %d retries with fresh-1, got %d", workers, got)
	}
}

func TestRegexExtractionUsesDecodedGzipBody(t *testing.T) {
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte(`<input name="csrf" value="gz-secret-42">`))
	_ = gw.Close()

	hdr := http.Header{}
	hdr.Set("Content-Encoding", "gzip")
	f := &proxy.Flow{
		Response: proxy.Message{
			Headers: hdr,
			Raw:     append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"), gz.Bytes()...),
			Body:    gz.Bytes(),
		},
	}
	val := extractValueFromFlow(MacroStep{
		ExtractType: "regex",
		ExtractExpr: `value="([^"]+)"`,
	}, f)
	if val != "gz-secret-42" {
		t.Fatalf("expected gz-secret-42 from gzip response, got %q", val)
	}
}

func TestLFRequestsMultipleCookiesAndIPv6(t *testing.T) {
	jar := NewJar()
	jar.SetEnabled(true)
	hdr := http.Header{}
	hdr.Add("Set-Cookie", "sid=new; Path=/api")
	jar.CaptureFromResponse("http", "[::1]:8080", hdr)

	if got := hostWithoutPort("[::1]:8080"); got != "::1" {
		t.Fatalf("hostWithoutPort([::1]:8080) = %q, want ::1", got)
	}
	lfReq := []byte("GET /api/data HTTP/1.1\nHost: [::1]:8080\nCookie: sid=old\nCookie: theme=dark\n\n")
	if got := extractPath(lfReq); got != "/api/data" {
		t.Fatalf("extractPath(LF) = %q, want /api/data", got)
	}
	out := string(jar.InjectIntoRaw("http", "[::1]:8080", extractPath(lfReq), lfReq))
	if !strings.Contains(out, "sid=new") || !strings.Contains(out, "theme=dark") || strings.Contains(out, "sid=old") {
		t.Fatalf("expected merged Cookie header on LF IPv6 request, got:\n%s", out)
	}
	if got := strings.Count(strings.ToLower(out), "cookie:"); got != 1 {
		t.Fatalf("expected single merged Cookie header, got %d:\n%s", got, out)
	}
	macroOut := string(applyExtractedTarget(lfReq, "cookie", "csrf", "tok1"))
	if !strings.Contains(macroOut, "csrf=tok1") || !strings.Contains(macroOut, "theme=dark") || strings.Count(strings.ToLower(macroOut), "cookie:") != 1 {
		t.Fatalf("expected applyExtractedTarget to merge multiple Cookie lines on LF request, got:\n%s", macroOut)
	}
}
