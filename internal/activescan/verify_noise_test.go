package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestCmdAndSSIIgnoreUUIDMarker(t *testing.T) {
	mk := func(payload, body string) *ProbeResult {
		return &ProbeResult{
			Payload: payload,
			Flow: &proxy.Flow{
				StatusCode: 200,
				Response:   proxy.Message{Body: []byte(body)},
			},
		}
	}
	pt := InsertionPoint{Location: "query", Name: "q"}
	base := mk("", `{"status":"ok"}`)

	uuidResp := mk(";id", `{"uuid=550e8400-e29b-41d4-a716-446655440000":"ok","uid=guest":"no"}`)
	if a := analyzeCmdInjection(base, cmdInjectionCheck.Groups, Config{}, [][]*ProbeResult{{uuidResp}}, pt); a != nil && a.Found {
		t.Fatalf("cmd_injection falsely matched uuid=/non-POSIX uid=: %+v", a)
	}
	if a := analyzeSSI(base, ssiCheck.Groups, Config{}, [][]*ProbeResult{{uuidResp}}, pt); a != nil && a.Found {
		t.Fatalf("ssi_injection falsely matched uuid=/non-POSIX uid=: %+v", a)
	}

	realID := mk(";id", "uid=33(www-data) gid=33(www-data)")
	if a := analyzeCmdInjection(base, cmdInjectionCheck.Groups, Config{}, [][]*ProbeResult{{realID}}, pt); a == nil || !a.Found || a.Confidence != "certain" {
		t.Fatalf("expected certain POSIX uid match for cmd_injection, got %+v", a)
	}
	if a := analyzeSSI(base, ssiCheck.Groups, Config{}, [][]*ProbeResult{{realID}}, pt); a == nil || !a.Found || a.Confidence != "certain" {
		t.Fatalf("expected certain POSIX uid match for ssi_injection, got %+v", a)
	}
}

func TestTimingMatchesUsesProperDurationUnits(t *testing.T) {
	base := &ProbeResult{Duration: 40 * time.Millisecond}
	// A 4.9s response satisfies a 5s sleep window; previously sqli.go subtracted
	// 1ns instead of seconds and rejected genuine 4.95s delays.
	nearFive := &ProbeResult{Duration: 4850 * time.Millisecond}
	if !timingMatches(base, nearFive, 5) {
		t.Fatalf("expected 4.85s vs 40ms baseline to satisfy 5s sleep")
	}
	jitter := &ProbeResult{Duration: 2500 * time.Millisecond}
	if timingMatches(base, jitter, 5) {
		t.Fatalf("2.5s jitter must not satisfy 5s sleep")
	}
	slowBase := &ProbeResult{Duration: 4000 * time.Millisecond}
	if timingMatches(slowBase, &ProbeResult{Duration: 5100 * time.Millisecond}, 5) {
		t.Fatalf("slow 4s baseline must not confirm 5.1s probe as 5s sleep")
	}
}

func TestSingleShotTimingJitterRejectedAndRepeatableConfirmed(t *testing.T) {
	if testing.Short() {
		t.Skip("slow timing verification fixture")
	}
	var jitterOnce atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/jitter":
			if strings.Contains(q, "SLEEP(5)") && jitterOnce.Add(1) == 1 {
				time.Sleep(5 * time.Second)
			}
			_, _ = w.Write([]byte("ok"))
		case "/sleep":
			if strings.Contains(q, "sleep(3)") {
				time.Sleep(3 * time.Second)
			}
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	run := func(path string, checkID string) ([]scanner.Finding, []ScanEvent) {
		u, _ := url.Parse(srv.URL)
		raw := fmt.Sprintf("GET %s?q=hello HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, u.Host)
		var mu sync.Mutex
		var fnds []scanner.Finding
		var evs []ScanEvent
		task := &Task{ID: "t-" + checkID, Target: u.Host, Preset: "deep", Status: StatusQueued}
		runner := &Runner{
			Sender:    proxy.NewSender(proxy.SenderConfig{Tool: "activescan-verify-test"}),
			Limiter:   pool.NewLimiter(pool.Spec{ID: "std", Concurrency: 4}),
			OnFinding: func(f scanner.Finding) { mu.Lock(); fnds = append(fnds, f); mu.Unlock() },
			OnEvent:   func(ev ScanEvent) { mu.Lock(); evs = append(evs, ev); mu.Unlock() },
		}
		runner.Run(context.Background(), task, Config{Preset: "deep", Checks: []string{checkID}}, []SeedRequest{{
			FlowID: 1, Scheme: "http", Host: u.Host, URL: srv.URL + path + "?q=hello", Raw: []byte(raw),
		}})
		return fnds, evs
	}

	jf, jev := run("/jitter", "sqli")
	for _, f := range jf {
		if strings.Contains(f.Detail, "Time-based SQLi") {
			t.Fatalf("single-shot 5s jitter must NOT emit time-based SQLi finding, got %+v", f)
		}
	}
	sawUnconfirmed := false
	for _, ev := range jev {
		if ev.Kind == "timing_unconfirmed" {
			sawUnconfirmed = true
		}
	}
	if !sawUnconfirmed {
		t.Fatalf("expected timing_unconfirmed event on single-shot jitter, got %+v", jev)
	}

	sf, sev := run("/sleep", "php_injection")
	sawConfirmed := false
	for _, f := range sf {
		if f.RuleID == "active-php_injection" && strings.Contains(f.Detail, "Time-based PHP") {
			sawConfirmed = true
		}
	}
	if !sawConfirmed {
		t.Fatalf("expected repeatable sleep(3) to confirm php_injection, got %+v events=%+v", sf, sev)
	}
}

func TestDynamicBaselineMasksVolatileLinesAndJSON(t *testing.T) {
	mk := func(body string) *ProbeResult {
		return &ProbeResult{Flow: &proxy.Flow{StatusCode: 200, Response: proxy.Message{Body: []byte(body)}}}
	}
	// Multi-line HTML with changing CSRF token and timestamp.
	base := mk("<html>\n<h1>Catalog</h1>\n<meta name='csrf' value='aaa'>\n<p>items: 4</p>\n<span class='ts'>1700000001</span>\n</html>")
	base.Baseline2 = mk("<html>\n<h1>Catalog</h1>\n<meta name='csrf' value='bbbbbbbbbbbbbbbbbbbbbbbb'>\n<p>items: 4</p>\n<span class='ts'>1700000002999999</span>\n</html>")
	tr := mk("<html>\n<h1>Catalog</h1>\n<meta name='csrf' value='cccccccccccccccccccccccccccccccccccc'>\n<p>items: 4</p>\n<span class='ts'>1700000003</span>\n</html>")
	fa := mk("<html>\n<h1>Catalog</h1>\n<meta name='csrf' value='ddd'>\n<p>items: 0</p>\n<span class='ts'>1700000004</span>\n</html>")
	if !similarMasked(base, tr, base) {
		t.Fatalf("expected dynamic CSRF/ts HTML page to match baseline after volatile-line masking")
	}
	if similarMasked(base, fa, tr) {
		t.Fatalf("expected same-length flip ('items: 4' vs 'items: 0') to diverge after volatile-line masking")
	}

	// Single-line JSON with changing request_id / ts.
	jbase := mk(`{"ts":1,"request_id":"r1","user":"alice","active":true}`)
	jbase.Baseline2 = mk(`{"ts":200000000,"request_id":"r2-longer-token","user":"alice","active":true}`)
	jtr := mk(`{"ts":300,"request_id":"r3","user":"alice","active":true}`)
	jfa := mk(`{"ts":400,"request_id":"r4","user":"","active":false}`)
	if !similarMasked(jbase, jtr, jbase) {
		t.Fatalf("expected JSON with volatile ts/request_id to match baseline")
	}
	if similarMasked(jbase, jfa, jtr) {
		t.Fatalf("expected JSON boolean flip to diverge")
	}
}

func TestPerCheckWAFBlocksOnlyNoisyCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.Contains(next, "attacker.invalid") {
			w.Header().Set("Location", "https://attacker.invalid/")
			w.WriteHeader(302)
			return
		}
		if strings.Contains(r.URL.Path, "attacker.invalid") {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
			return
		}
		if r.URL.Path == "/go" && next == "/home" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok"))
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte("blocked by waf rule 942100"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf("GET /go?next=/home HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host)
	var mu sync.Mutex
	var fnds []scanner.Finding
	var evs []ScanEvent
	task := &Task{ID: "t-waf", Target: u.Host, Preset: "balanced", Status: StatusQueued}
	runner := &Runner{
		Sender:       proxy.NewSender(proxy.SenderConfig{Tool: "activescan-waf-test"}),
		Limiter:      pool.NewLimiter(pool.Spec{ID: "std", Concurrency: 1}),
		AttackerHost: "attacker.invalid",
		OnFinding:    func(f scanner.Finding) { mu.Lock(); fnds = append(fnds, f); mu.Unlock() },
		OnEvent:      func(ev ScanEvent) { mu.Lock(); evs = append(evs, ev); mu.Unlock() },
	}
	runner.Run(context.Background(), task, Config{
		Preset:       "balanced",
		Checks:       []string{"sqli", "open_redirect"},
		AttackerHost: "attacker.invalid",
	}, []SeedRequest{{
		FlowID: 1, Scheme: "http", Host: u.Host, URL: srv.URL + "/go?next=/home", Raw: []byte(raw),
	}})

	if task.Stage == StatusFailed {
		t.Fatalf("single blocked check must not abort entire scan: err=%s", task.Error)
	}
	sawRedirect := false
	for _, f := range fnds {
		if f.RuleID == "active-open_redirect" {
			sawRedirect = true
		}
	}
	if !sawRedirect {
		t.Fatalf("expected open_redirect to still succeed despite sqli hitting 403s, findings=%+v events=%+v", fnds, evs)
	}
	sawBlocked := false
	for _, ev := range evs {
		if ev.Kind == "check_waf_blocked" && ev.CheckID == "sqli" {
			sawBlocked = true
		}
	}
	if !sawBlocked {
		t.Fatalf("expected check_waf_blocked event for sqli, events=%+v", evs)
	}
}

func TestSSRFRejectsValidationAndWAFTentativeStatuses(t *testing.T) {
	mk := func(st int, payload, body string) *ProbeResult {
		return &ProbeResult{
			Payload: payload,
			Flow:    &proxy.Flow{StatusCode: st, Response: proxy.Message{Body: []byte(body)}},
		}
	}
	pt := InsertionPoint{Location: "query", Name: "url"}
	base := mk(200, "", strings.Repeat("normal page content ", 10))
	for _, st := range []int{302, 400, 401, 403, 404, 405, 422, 429} {
		probe := mk(st, "http://127.0.0.1/", "err")
		if a := analyzeSSRF(base, ssrfCheck.Groups, Config{}, [][]*ProbeResult{{probe}}, pt); a != nil && a.Found {
			t.Fatalf("status %d must not trigger tentative SSRF: %+v", st, a)
		}
	}
	// Drifting baseline status also suppresses tentative SSRF.
	unstable := mk(200, "", strings.Repeat("normal page content ", 10))
	unstable.Baseline2 = mk(503, "", "transient")
	probe200 := mk(500, "http://127.0.0.1/", "x")
	if a := analyzeSSRF(unstable, ssrfCheck.Groups, Config{}, [][]*ProbeResult{{probe200}}, pt); a != nil && a.Found {
		t.Fatalf("unstable baseline must suppress tentative SSRF: %+v", a)
	}
}
