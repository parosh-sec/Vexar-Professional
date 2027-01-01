package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestSmartStateTokenDetectionAndSkipReason(t *testing.T) {
	raw := []byte("POST /submit HTTP/1.1\r\n" +
		"Host: app.test\r\n" +
		"Cookie: custom_sid=AbCdEf1234567890XyZ; prefs=compact\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 100\r\n\r\n" +
		"comment=hello&form_nonce=a9f8c7d6e5b4a3928170&req_sig=K9mN2pQ4rS6tU8vW&user_note=shortnonce1")

	pts := DiscoverPointsForSeed(raw, 0, Config{})
	byKey := map[string]InsertionPoint{}
	for _, p := range pts {
		byKey[p.Location+":"+p.Name] = p
	}
	for _, skipKey := range []string{"cookie:custom_sid", "form:form_nonce", "form:req_sig"} {
		pt, ok := byKey[skipKey]
		if !ok {
			t.Fatalf("missing point %q", skipKey)
		}
		if pt.Selected || pt.Mutable {
			t.Errorf("expected %q to be skipped, got selected=%v mutable=%v", skipKey, pt.Selected, pt.Mutable)
		}
		if pt.SkipReason != "anti-csrf/session token" {
			t.Errorf("expected skipReason=anti-csrf/session token for %q, got %q", skipKey, pt.SkipReason)
		}
	}
	for _, keepKey := range []string{"cookie:prefs", "form:comment", "form:user_note"} {
		pt, ok := byKey[keepKey]
		if !ok || !pt.Selected || !pt.Mutable {
			t.Errorf("expected %q to remain selected/mutable, got %+v", keepKey, pt)
		}
	}
}

func TestExtractTokenValueAndReplaceContentLength(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		hdr   http.Header
		token string
		want  string
	}{
		{"input name first", `<input type="hidden" name="csrf" value="tok123456789">`, nil, "csrf", "tok123456789"},
		{"input value first", `<input value='tokREV987654' type='hidden' name='form_nonce'>`, nil, "form_nonce", "tokREV987654"},
		{"meta tag", `<meta name="csrf-token" content="metaTOK112233">`, nil, "csrf-token", "metaTOK112233"},
		{"json body", `{"ok":true,"csrf_token":"jsonTOK445566"}`, nil, "csrf_token", "jsonTOK445566"},
		{"set-cookie", "", http.Header{"Set-Cookie": []string{"XSRF-TOKEN=ckTOK778899; Path=/"}}, "XSRF-TOKEN", "ckTOK778899"},
	}
	for _, tc := range cases {
		got, ok := extractTokenValue([]byte(tc.body), tc.hdr, tc.token)
		if !ok || got != tc.want {
			t.Errorf("%s: got (%q, %v), want (%q, true)", tc.name, got, ok, tc.want)
		}
	}

	raw := []byte("POST /update HTTP/1.1\r\n" +
		"Host: app.test\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 21\r\n\r\n" +
		"name=bob&csrf=old1234")
	patched, ok := replacePointValue(raw, "form", "csrf", "newMuchLongerToken9999")
	if !ok {
		t.Fatal("expected replacePointValue to succeed")
	}
	s := string(patched)
	if !strings.Contains(s, "csrf=newMuchLongerToken9999") {
		t.Fatalf("missing updated token in %q", s)
	}
	if !strings.Contains(s, "Content-Length: 36") {
		t.Fatalf("expected updated Content-Length: 36 in %q", s)
	}
}

func TestRunnerSingleUseCSRFAutoRefreshAndDisable(t *testing.T) {
	var mu sync.Mutex
	seq := 0
	validTokens := map[string]bool{}
	issue := func() string {
		mu.Lock()
		defer mu.Unlock()
		seq++
		tok := fmt.Sprintf("SingleUseTok%06d", seq)
		validTokens[tok] = true
		return tok
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/form" {
			tok := issue()
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body><form><input type="hidden" name="form_nonce" value="%s"></form></body></html>`, tok)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/submit" {
			_ = r.ParseForm()
			tok := r.FormValue("form_nonce")
			mu.Lock()
			ok := validTokens[tok]
			if ok {
				delete(validTokens, tok) // single-use!
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, "Invalid CSRF token")
				return
			}
			name := r.FormValue("name")
			if strings.Contains(name, "'") {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
				return
			}
			fmt.Fprintf(w, "<html>saved %s</html>", name)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	initialTok := issue()
	body := "name=alice&form_nonce=" + initialTok
	raw := fmt.Sprintf("POST /submit HTTP/1.1\r\nHost: %s\r\nReferer: %s/form\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
		u.Host, srv.URL, len(body), body)
	seed := SeedRequest{FlowID: 1, Scheme: "http", Host: u.Host, URL: srv.URL + "/submit", Raw: []byte(raw)}

	// 1. Default (auto-refresh enabled): recovers single-use token and finds SQLi.
	var findings []scanner.Finding
	var refreshed int
	runner := &Runner{
		Sender: proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		OnFinding: func(f scanner.Finding) {
			findings = append(findings, f)
		},
		OnEvent: func(ev ScanEvent) {
			if ev.Kind == "csrf_token_refreshed" {
				refreshed++
			}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	runner.Run(ctx, &Task{ID: "csrf-refresh-on"}, Config{
		Preset:      "fast",
		Checks:      []string{"sqli"},
		Concurrency: 1,
	}, []SeedRequest{seed})
	if refreshed == 0 {
		t.Fatalf("expected csrf_token_refreshed events during single-use CSRF scan")
	}
	if len(findings) == 0 {
		t.Fatalf("expected SQLi finding after auto-refreshing single-use CSRF token, got 0")
	}

	// 2. DisableAutoRefreshCSRF=true: never refreshes, emits csrf_session_invalid warning.
	var refreshedOff int
	var warnedOff int
	runnerOff := &Runner{
		Sender: proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		OnEvent: func(ev ScanEvent) {
			if ev.Kind == "csrf_token_refreshed" {
				refreshedOff++
			}
			if ev.Kind == "csrf_session_invalid" {
				warnedOff++
			}
		},
	}
	runnerOff.Run(ctx, &Task{ID: "csrf-refresh-off"}, Config{
		Preset:                 "fast",
		Checks:                 []string{"sqli"},
		Concurrency:            1,
		DisableAutoRefreshCSRF: true,
	}, []SeedRequest{seed})
	if refreshedOff != 0 {
		t.Fatalf("expected 0 refreshes when DisableAutoRefreshCSRF=true, got %d", refreshedOff)
	}
	if warnedOff != 1 {
		t.Fatalf("expected 1 csrf_session_invalid warning when auto-refresh disabled, got %d", warnedOff)
	}
}

func TestCustomDeclarativeChecksAndVolatileBaselineGuard(t *testing.T) {
	dir := t.TempDir()
	tplJSON := `{
		"id": "custom_debug_leak",
		"title": "Custom Debug Marker Leak",
		"severity": "medium",
		"level": 1,
		"match_locations": ["query"],
		"require_not_in_baseline": true,
		"probes": [
			{"payload": "vxdebug", "body_contains": "DEBUG_TRACE_OPEN"}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, "debug_leak.json"), []byte(tplJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCustomChecksDir(dir)
	if err != nil {
		t.Fatalf("LoadCustomChecksDir: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 custom check, got %d", len(loaded))
	}

	reqSeq := 0
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqSeq++
		n := reqSeq
		mu.Unlock()
		switch r.URL.Path {
		case "/tp":
			if r.URL.Query().Get("q") == "vxdebug" {
				fmt.Fprint(w, "DEBUG_TRACE_OPEN stack=ok")
				return
			}
			fmt.Fprintf(w, "<html>ts=%d nonce=N%06d</html>", n, n)
		case "/fp":
			// Marker already present in baseline — require_not_in_baseline must suppress it.
			fmt.Fprintf(w, "DEBUG_TRACE_OPEN ts=%d nonce=N%06d", n, n)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	runCase := func(path string) []scanner.Finding {
		raw := fmt.Sprintf("GET %s?q=test HTTP/1.1\r\nHost: %s\r\n\r\n", path, u.Host)
		var out []scanner.Finding
		r := &Runner{
			Sender:    proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
			OnFinding: func(f scanner.Finding) { out = append(out, f) },
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r.Run(ctx, &Task{ID: "custom-" + path}, Config{
			Preset:       "lightweight",
			Checks:       []string{"__none__"},
			CustomChecks: loaded,
			Concurrency:  1,
		}, []SeedRequest{{
			Scheme: "http", Host: u.Host, URL: srv.URL + path + "?q=test", Raw: []byte(raw),
		}})
		return out
	}

	if got := runCase("/tp"); len(got) != 1 || got[0].Title != "Custom Debug Marker Leak" {
		t.Fatalf("expected 1 TP custom finding, got %+v", got)
	}
	if got := runCase("/fp"); len(got) != 0 {
		t.Fatalf("expected 0 FP custom findings when marker exists in baseline, got %+v", got)
	}
}
