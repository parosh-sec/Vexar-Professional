package intruder

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAndRender(t *testing.T) {
	raw := []byte("GET /?id=§1§&q=§two§ HTTP/1.1\r\nHost: x\r\n\r\n")
	tmpl, err := Parse(raw, DefaultMarker)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if tmpl.Positions() != 2 {
		t.Fatalf("positions = %d", tmpl.Positions())
	}
	if got := tmpl.BaseValues(); len(got) != 2 || got[0] != "1" || got[1] != "two" {
		t.Fatalf("base values = %v, want [1 two]", got)
	}
	out := string(tmpl.Render([]string{"99", "z"}))
	if !strings.Contains(out, "id=99&q=z") {
		t.Fatalf("render = %q", out)
	}
	// Missing values fall back to the captured base value.
	if out := string(tmpl.Render([]string{"99"})); !strings.Contains(out, "id=99&q=two") {
		t.Fatalf("fallback render = %q", out)
	}
}

func TestParseSinglePairIsOnePosition(t *testing.T) {
	tmpl, err := Parse([]byte("id=§1§"), DefaultMarker)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if tmpl.Positions() != 1 {
		t.Fatalf("positions = %d, want 1", tmpl.Positions())
	}
	if bv := tmpl.BaseValues(); len(bv) != 1 || bv[0] != "1" {
		t.Fatalf("base values = %v, want [1]", bv)
	}
}

func TestParseRejectsUnbalancedMarkers(t *testing.T) {
	if _, err := Parse([]byte("id=§1 HTTP/1.1"), DefaultMarker); err == nil {
		t.Fatal("Parse accepted an unclosed marker")
	}
	// An unbalanced § must not fall through to the FUZZ syntax.
	if _, err := Parse([]byte("id=§1&q=FUZZ HTTP/1.1"), DefaultMarker); err == nil {
		t.Fatal("Parse accepted an unclosed marker alongside FUZZ")
	}
}

func TestParseKeepsLegacyFUZZKeyword(t *testing.T) {
	tmpl, err := Parse([]byte("GET /?id=FUZZ&q=FUZZ HTTP/1.1"), DefaultMarker)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if tmpl.Positions() != 2 {
		t.Fatalf("positions = %d, want 2", tmpl.Positions())
	}
	if got := tmpl.BaseValues(); len(got) != 2 || got[0] != "" || got[1] != "" {
		t.Fatalf("legacy base values = %v, want empty", got)
	}
	if out := string(tmpl.Render([]string{"a", "b"})); out != "GET /?id=a&q=b HTTP/1.1" {
		t.Fatalf("legacy render = %q", out)
	}
	// An explicit FUZZ marker is the legacy keyword syntax, not a pair.
	if legacy, err := Parse([]byte("id=FUZZ&q=FUZZ"), "FUZZ"); err != nil || legacy.Positions() != 2 {
		t.Fatalf("explicit FUZZ marker: positions=%d err=%v", legacy.Positions(), err)
	}
	// A custom marker is explicit: FUZZ stays literal text.
	if other, err := Parse([]byte("id=FUZZ"), "%%"); err != nil || other.Positions() != 0 {
		t.Fatalf("custom marker parsed FUZZ: positions=%d err=%v", other.Positions(), err)
	}
}

func TestSniperKeepsOtherPositionsAtBase(t *testing.T) {
	raw := []byte("GET /?a=§A§&b=§B§ HTTP/1.1\r\nHost: x\r\n\r\n")
	tmpl, err := Parse(raw, DefaultMarker)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	a, err := NewAttack(tmpl, Config{
		Type:     Sniper,
		Payloads: [][]string{{"x"}},
		Scheme:   "http",
		Host:     "x",
	})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	jobs := a.plan()
	if len(jobs) != 2 {
		t.Fatalf("jobs = %d, want 2", len(jobs))
	}
	if got := string(tmpl.Render(jobs[0].values)); !strings.Contains(got, "a=x&b=B") {
		t.Fatalf("first job = %q, want sibling base value preserved", got)
	}
	if got := string(tmpl.Render(jobs[1].values)); !strings.Contains(got, "a=A&b=x") {
		t.Fatalf("second job = %q, want sibling base value preserved", got)
	}
}

func TestParseWithoutMarkerHasNoPositions(t *testing.T) {
	tmpl, err := Parse([]byte("GET /?id=1 HTTP/1.1\r\nHost: x\r\n\r\n"), DefaultMarker)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if tmpl.Positions() != 0 {
		t.Fatalf("positions = %d, want 0", tmpl.Positions())
	}
}

func TestPlanCounts(t *testing.T) {
	raw := []byte("GET /?a=§1§&b=§1§ HTTP/1.1\r\nHost: x\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	set := []string{"p", "q", "r"} // 3 payloads

	cases := []struct {
		typ  AttackType
		sets [][]string
		want int
	}{
		{Sniper, [][]string{set}, 2 * 3},                        // positions * payloads
		{BatteringRam, [][]string{set}, 3},                      // payloads
		{Pitchfork, [][]string{{"a", "b"}, {"c", "d", "e"}}, 2}, // min length
		{ClusterBomb, [][]string{{"a", "b"}, {"c", "d", "e"}}, 6},
	}
	for _, tc := range cases {
		a, err := NewAttack(tmpl, Config{Type: tc.typ, Payloads: tc.sets, Scheme: "http", Host: "x"})
		if err != nil {
			t.Fatalf("%s: new: %v", tc.typ, err)
		}
		if got := a.Count(); got != tc.want {
			t.Fatalf("%s: count = %d, want %d", tc.typ, got, tc.want)
		}
	}
}

func TestAttackRunsAgainstServer(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		id := r.URL.Query().Get("id")
		if id == "admin" {
			fmt.Fprint(w, "SECRET-FLAG")
			return
		}
		fmt.Fprint(w, "denied")
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)

	raw := []byte("GET /?id=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	a, err := NewAttack(tmpl, Config{
		Type:        Sniper,
		Scheme:      "http",
		Host:        u.Host,
		Payloads:    [][]string{{"user", "admin", "guest"}},
		GrepMatch:   "SECRET-FLAG",
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}

	var matched int
	for res := range a.Run(context.Background()) {
		if res.Error != "" {
			t.Fatalf("request error: %s", res.Error)
		}
		if res.Matched {
			matched++
			if res.Payloads[0] != "admin" {
				t.Fatalf("unexpected match payload %v", res.Payloads)
			}
		}
	}
	if matched != 1 {
		t.Fatalf("matched = %d, want 1", matched)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("backend hits = %d, want 3", got)
	}
}

func TestGrepMatchLooksInsideCompressedResponses(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		body := strings.Repeat("<li>row</li>", 100) + "denied"
		if r.URL.Query().Get("id") == "admin" {
			body = strings.Repeat("<li>row</li>", 100) + "SECRET-FLAG"
		}
		fmt.Fprint(zw, body)
		zw.Close()
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	tmpl, _ := Parse([]byte("GET /?id=§1§ HTTP/1.1\r\nHost: "+u.Host+"\r\nAccept-Encoding: gzip, br\r\n\r\n"), DefaultMarker)
	a, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host,
		Payloads: [][]string{{"user", "admin"}}, GrepMatch: "SECRET-FLAG", Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	var matched []string
	for res := range a.Run(context.Background()) {
		if res.Matched {
			matched = append(matched, res.Payloads[0])
		}
	}
	if len(matched) != 1 || matched[0] != "admin" {
		t.Fatalf("grep should match inside gzip responses, matched %v", matched)
	}
}

func TestClusterBombCapped(t *testing.T) {
	raw := []byte("GET /?a=§1§&b=§1§&c=§1§ HTTP/1.1\r\nHost: x\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	big := make([]string, 0, 300)
	for i := range 300 {
		big = append(big, fmt.Sprintf("p%d", i))
	}
	a, err := NewAttack(tmpl, Config{Type: ClusterBomb, Payloads: [][]string{big, big, big}, Scheme: "http", Host: "x"})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	if got := a.Count(); got != MaxPlannedRequests {
		t.Fatalf("count = %d, want cap %d", got, MaxPlannedRequests)
	}
	if !a.Truncated() {
		t.Fatal("Truncated() = false, want true for a 27M combination space")
	}
	// Every planned job must carry one value per position (full arity).
	for _, j := range a.plan() {
		if len(j.values) != 3 {
			t.Fatalf("job has %d values, want 3 (full arity)", len(j.values))
		}
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)

	raw := []byte("GET /?id=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	payloads := make([]string, 0, 500)
	for i := range 500 {
		payloads = append(payloads, fmt.Sprintf("v%d", i))
	}
	a, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host, Payloads: [][]string{payloads}, Concurrency: 2})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled before the first job is planned
	n := 0
	for range a.Run(ctx) {
		n++
		if n > 4 {
			t.Fatalf("run kept dispatching after cancel: %d results", n)
		}
	}
}

func TestExtractGrepHarvestsFirstGroup(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `session abcdef1234567890 ok`)
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	raw := []byte("GET /?id=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	a, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host, Payloads: [][]string{{"1"}}, ExtractGrep: `session ([a-z0-9]+)`})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	n := 0
	for res := range a.Run(context.Background()) {
		n++
		if res.Extracted != "abcdef1234567890" {
			t.Fatalf("extracted = %q, want the captured token", res.Extracted)
		}
	}
	if n != 1 {
		t.Fatalf("results = %d, want 1", n)
	}
}

func TestMultipleExtractorsKeepPatternOrder(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "user alice; session abc123") }))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	tmpl, _ := Parse([]byte("GET /?id=§1§ HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"), DefaultMarker)
	attack, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host, Payloads: [][]string{{"1"}}, ExtractGreps: []string{`user ([a-z]+)`, `session ([a-z0-9]+)`}})
	if err != nil {
		t.Fatal(err)
	}
	for result := range attack.Run(context.Background()) {
		if len(result.ExtractedValues) != 2 || result.ExtractedValues[0] != "alice" || result.ExtractedValues[1] != "abc123" || result.Extracted != "alice" {
			t.Fatalf("extractor order: %+v", result)
		}
	}
}

func TestExtractGrepCapsGreedyMatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "prefix "+strings.Repeat("y", 500)+" suffix")
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	raw := []byte("GET /?a=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	a, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host, Payloads: [][]string{{"1"}}, ExtractGrep: `prefix (.+) suffix`})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	for res := range a.Run(context.Background()) {
		if len(res.Extracted) != maxExtractLen {
			t.Fatalf("extracted len = %d, want cap %d", len(res.Extracted), maxExtractLen)
		}
	}
}

func TestPauseFreezesDispatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(15 * time.Millisecond)
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	raw := []byte("GET /?id=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	payloads := make([]string, 0, 60)
	for i := range 60 {
		payloads = append(payloads, fmt.Sprintf("v%d", i))
	}
	a, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host, Payloads: [][]string{payloads}, Concurrency: 2})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	ctx := t.Context()
	a.SetPaused(true)
	if !a.Paused() {
		t.Fatal("Paused() = false after SetPaused(true)")
	}
	ch := a.Run(ctx)
	// While paused, (almost) nothing may dispatch: allow in-flight slack.
	time.Sleep(120 * time.Millisecond)
	select {
	case <-ch:
		t.Fatal("Run dispatched while paused")
	default:
	}
	a.SetPaused(false)
	n := 0
	done := make(chan struct{})
	go func() {
		for range ch {
			n++
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run did not finish after resume")
	}
	if n != 60 {
		t.Fatalf("results = %d, want 60 after resume", n)
	}
}

func TestDelaySlowsDispatch(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	raw := []byte("GET /?id=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	payloads := []string{"a", "b", "c", "d"}
	a, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: u.Host, Payloads: [][]string{payloads}, Concurrency: 4, DelayMs: 60})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}
	start := time.Now()
	n := 0
	for range a.Run(context.Background()) {
		n++
	}
	// 4 dispatches with a 60ms pre-delay each need ~240ms of pacing.
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("4 delayed dispatches took %v, want >= 150ms", elapsed)
	}
	if n != 4 {
		t.Fatalf("results = %d, want 4", n)
	}
}

func TestExtractRulesRegexAndDelim(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><input name="csrf" value="secret-csrf-123"/><span id="uid">user-456</span></body></html>`)
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	raw := []byte("GET /?id=§1§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)

	a, err := NewAttack(tmpl, Config{
		Type:     Sniper,
		Scheme:   "http",
		Host:     u.Host,
		Payloads: [][]string{{"test"}},
		ExtractRules: []ExtractRule{
			{Name: "CSRF", Type: "delim", StartDelim: `name="csrf" value="`, EndDelim: `"/>`},
			{Name: "UID", Type: "regex", Regex: `id="uid">(user-\d+)</span>`},
		},
	})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}

	var results []Result
	for res := range a.Run(context.Background()) {
		results = append(results, res)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	res := results[0]
	if len(res.ExtractedValues) != 2 {
		t.Fatalf("extracted values len = %d, want 2", len(res.ExtractedValues))
	}
	if res.ExtractedValues[0] != "secret-csrf-123" {
		t.Errorf("extracted delim = %q, want 'secret-csrf-123'", res.ExtractedValues[0])
	}
	if res.ExtractedValues[1] != "user-456" {
		t.Errorf("extracted regex = %q, want 'user-456'", res.ExtractedValues[1])
	}
	if res.ExtractedMap["CSRF"] != "secret-csrf-123" || res.ExtractedMap["UID"] != "user-456" {
		t.Errorf("extracted map mismatch: %v", res.ExtractedMap)
	}
}

func TestRecursiveChaining(t *testing.T) {
	var step atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		curr := step.Add(1)
		switch curr {
		case 1:
			if token != "seed-tok" {
				t.Errorf("request 1 expected seed-tok, got %q", token)
			}
			fmt.Fprint(w, `{"next": "tok-stage-2"}`)
		case 2:
			if token != "tok-stage-2" {
				t.Errorf("request 2 expected tok-stage-2, got %q", token)
			}
			fmt.Fprint(w, `{"next": "tok-stage-3"}`)
		case 3:
			if token != "tok-stage-3" {
				t.Errorf("request 3 expected tok-stage-3, got %q", token)
			}
			fmt.Fprint(w, `{"next": "tok-stage-4"}`)
		}
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	raw := []byte("GET /?token=§initial§ HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)

	a, err := NewAttack(tmpl, Config{
		Type:     Sniper,
		Scheme:   "http",
		Host:     u.Host,
		Payloads: [][]string{{"1", "2", "3"}},
		ExtractRules: []ExtractRule{
			{Name: "NextTok", Type: "delim", StartDelim: `{"next": "`, EndDelim: `"}`},
		},
		Chaining: &RecursiveChain{
			Enabled:      true,
			ExtractIndex: 0,
			TargetPos:    0,
			InitialValue: "seed-tok",
		},
	})
	if err != nil {
		t.Fatalf("new attack: %v", err)
	}

	var results []Result
	for res := range a.Run(context.Background()) {
		results = append(results, res)
	}
	if len(results) != 3 {
		t.Fatalf("results len = %d, want 3", len(results))
	}
	if results[0].Payloads[0] != "seed-tok" {
		t.Errorf("result 0 payload = %q, want seed-tok", results[0].Payloads[0])
	}
	if results[1].Payloads[0] != "tok-stage-2" {
		t.Errorf("result 1 payload = %q, want tok-stage-2", results[1].Payloads[0])
	}
	if results[2].Payloads[0] != "tok-stage-3" {
		t.Errorf("result 2 payload = %q, want tok-stage-3", results[2].Payloads[0])
	}
}

func TestIntruderSinglePacketDispatchesBurst(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("burst-ok:" + r.URL.Query().Get("p")))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	tmpl, err := Parse([]byte("GET /?p=§seed§ HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"), DefaultMarker)
	if err != nil {
		t.Fatal(err)
	}
	att, err := NewAttack(tmpl, Config{
		Type:             Sniper,
		Scheme:           "https",
		Host:             u.Host,
		Payloads:         [][]string{{"one", "two", "three"}},
		Concurrency:      3,
		Protocol:         "single_packet",
		InsecureUpstream: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var results []Result
	for r := range att.Run(context.Background()) {
		results = append(results, r)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	for _, r := range results {
		if r.Error != "" || r.StatusCode != 200 {
			t.Fatalf("unexpected single_packet failure: %+v", r)
		}
	}
}
