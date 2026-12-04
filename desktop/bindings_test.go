package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
)

func testApp() *App {
	return &App{store: history.New(0), scanner: scanner.New(), rules: rules.NewSet()}
}

func TestEmptyBridgeListsAreArrays(t *testing.T) {
	a := testApp()
	if a.GetPendingHeld() == nil {
		t.Fatal("pending holds serialized as null")
	}
	if a.GetArmedIntercepts() == nil {
		t.Fatal("armed requests serialized as null")
	}
	if a.GetScanActivity() == nil {
		t.Fatal("scan activity serialized as null")
	}
}

func TestSetFindingStatusBinding(t *testing.T) {
	a := testApp()
	if err := a.SetFindingStatus(1, "confirmed"); err == nil {
		t.Fatal("SetFindingStatus accepted an unknown ID")
	}
	a.scanner.Add(scanner.Finding{Severity: scanner.Low, Title: "T", Host: "h", URL: "http://h/"})
	id := a.scanner.Findings()[0].ID
	if err := a.SetFindingStatus(id, "bogus"); err == nil {
		t.Fatal("SetFindingStatus accepted an invalid status")
	}
	if err := a.SetFindingStatus(id, "resolved"); err != nil {
		t.Fatalf("SetFindingStatus: %v", err)
	}
	if got := a.scanner.Findings()[0].Status; got != scanner.StatusResolved {
		t.Fatalf("status = %q", got)
	}
}

func TestAnnotateFlowBinding(t *testing.T) {
	a := testApp()
	if err := a.AnnotateFlow(9, "x", "red"); err == nil {
		t.Fatal("AnnotateFlow accepted an unknown ID")
	}
	a.store.Add(&proxy.Flow{ID: 9, Method: "GET", Host: "h", Path: "/"})
	if err := a.AnnotateFlow(9, "look", "red"); err != nil {
		t.Fatalf("AnnotateFlow: %v", err)
	}
	f, _ := a.store.Get(9)
	if f.Comment != "look" || f.Highlight != "red" {
		t.Fatalf("annotation lost: %+v", f)
	}
}

func TestJWTBindingsRoundTrip(t *testing.T) {
	a := testApp()
	tok, err := a.SignJWT(`{"typ":"JWT"}`, `{"sub":9007199254740993}`, "HS256", "s3cret")
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	dec, err := a.DecodeJWT(tok)
	if err != nil {
		t.Fatalf("DecodeJWT: %v", err)
	}
	if dec.Algorithm != "HS256" {
		t.Fatalf("decoded wrong: %+v", dec)
	}
	if !strings.Contains(dec.PayloadJSON, "9007199254740993") {
		t.Fatalf("64-bit claim lost precision: %s", dec.PayloadJSON)
	}
	ok, err := a.VerifyJWT(tok, "s3cret")
	if err != nil || !ok {
		t.Fatalf("VerifyJWT good = %v, %v", ok, err)
	}
	if ok, _ := a.VerifyJWT(tok, "wrong"); ok {
		t.Fatal("VerifyJWT accepted a wrong secret")
	}
	if _, err := a.DecodeJWT("garbage"); err == nil {
		t.Fatal("DecodeJWT accepted garbage")
	}
	if _, err := a.SignJWT("{bad", "{}", "HS256", "s"); err == nil {
		t.Fatal("SignJWT accepted bad header JSON")
	}
}

func TestDiffTextCapBinding(t *testing.T) {
	a := testApp()
	big := strings.Repeat("abcdefghij\n", 6000)
	res := a.DiffText(big, big+"x\n")
	if len(res.Lines) == 0 {
		t.Fatal("empty diff")
	}
	// Bounded: 4M cells max plus marker lines, never the full 6000+6000.
	if len(res.Lines) > 20000 {
		t.Fatalf("diff lines = %d, want bounded", len(res.Lines))
	}
}

func TestPreviewRulesUsesDraftOrderWithoutSaving(t *testing.T) {
	a := testApp()
	proposed := []rules.Rule{
		{Name: "first", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders, Match: "one", Replace: "two"},
		{Name: "second", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders, Match: "two", Replace: "three"},
	}
	preview, err := a.PreviewRules("request", "example.com", "GET / HTTP/1.1\r\nHost: example.com\r\nX-A: one\r\n\r\n", proposed)
	if err != nil || !strings.Contains(preview.Output, "X-A: three") || len(preview.Steps) != 2 || !preview.Steps[0].Changed || !preview.Steps[1].Changed {
		t.Fatalf("rule preview: %+v, %v", preview, err)
	}
	if len(a.GetRules()) != 0 {
		t.Fatal("preview changed live rules")
	}
}

func TestListHistoryHideStatusBinding(t *testing.T) {
	a := testApp()
	a.store.Add(&proxy.Flow{ID: 1, Method: "GET", Host: "h", Path: "/ok", StatusCode: 200})
	a.store.Add(&proxy.Flow{ID: 2, Method: "GET", Host: "h", Path: "/missing", StatusCode: 404})
	a.store.Add(&proxy.Flow{ID: 3, Method: "POST", Host: "h", Path: "/api", StatusCode: 201})
	all := a.ListHistory("", nil, false, nil)
	if len(all) != 3 {
		t.Fatalf("unfiltered = %d, want 3", len(all))
	}
	hidden := a.ListHistory("", nil, false, []int{404})
	if len(hidden) != 2 {
		t.Fatalf("hide-404 = %d, want 2", len(hidden))
	}
	for _, e := range hidden {
		if e.StatusCode == 404 {
			t.Fatalf("404 leaked: %+v", e)
		}
	}
	posts := a.ListHistory("", []string{"POST"}, false, nil)
	if len(posts) != 1 || posts[0].ID != 3 {
		t.Fatalf("method filter wrong: %+v", posts)
	}
}

func TestListHistoryPageBinding(t *testing.T) {
	a := testApp()
	for i := int64(1); i <= 5; i++ {
		a.store.Add(&proxy.Flow{ID: i, Method: "GET", Host: "api.example.com", Path: "/x", StatusCode: 200, Duration: i * 10, Response: proxy.Message{Body: make([]byte, i)}})
	}
	page := a.ListHistoryPage(HistoryQuery{ScopeHosts: []string{"example.com"}, MinLength: 2, MaxLength: 4, MaxLengthSet: true, MinDuration: 20, Offset: 1, Limit: 1})
	if page.Total != 3 || len(page.Entries) != 1 || page.Entries[0].ID != 3 {
		t.Fatalf("page = %+v", page)
	}
	selected := a.HistoryEntriesByID([]int64{5, 1})
	if len(selected) != 2 || selected[0].ID != 5 || selected[1].ID != 1 {
		t.Fatalf("selected entries = %+v", selected)
	}
}

func TestPauseStopIdleNoPanic(t *testing.T) {
	a := testApp()
	a.PauseIntruder(true) // no attack running: must be a no-op, not a panic
	a.PauseIntruder(false)
	a.StopActiveScan(123) // unknown flow: no-op
	a.StopIntruder()      // nothing running: no-op
}

func TestConcurrentIntruderAttacks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.URL.RawQuery))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a := testApp()
	a.rep = nil
	r1, err := a.StartIntruderAttack(IntruderConfig{
		Type:     "sniper",
		Scheme:   "http",
		Host:     host,
		Template: "GET /one?q=§a§ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		Marker:   "§",
		Payloads: [][]string{{"1", "2", "3"}},
		Threads:  2,
	})
	if err != nil {
		t.Fatalf("run 1 failed: %v", err)
	}
	r2, err := a.StartIntruderAttack(IntruderConfig{
		Type:     "sniper",
		Scheme:   "http",
		Host:     host,
		Template: "GET /two?k=§b§ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		Marker:   "§",
		Payloads: [][]string{{"x", "y"}},
		Threads:  2,
	})
	if err != nil {
		t.Fatalf("run 2 failed: %v", err)
	}
	if r1.ID == r2.ID || r1.Seq == r2.Seq {
		t.Fatalf("expected distinct run IDs/seqs, got r1=%+v r2=%+v", r1, r2)
	}
	const jsMaxSafeInt = int64(9007199254740991)
	if r1.ID <= 0 || r1.ID > jsMaxSafeInt || r2.ID <= 0 || r2.ID > jsMaxSafeInt {
		t.Fatalf("run IDs must fit JS MAX_SAFE_INTEGER to avoid Wails precision loss, got r1=%d r2=%d", r1.ID, r2.ID)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		runs := a.ListIntruderRuns()
		if len(runs) == 2 && runs[0].Status == "completed" && runs[1].Status == "completed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	runs := a.ListIntruderRuns()
	if len(runs) != 2 || runs[0].Status != "completed" || runs[1].Status != "completed" {
		t.Fatalf("expected both concurrent runs to complete independently, got: %+v", runs)
	}
	p1 := a.GetIntruderRunResultsPage(r1.ID, 0, 20)
	p2 := a.GetIntruderRunResultsPage(r2.ID, 0, 20)
	if p1.Total != 3 || p2.Total != 2 {
		t.Fatalf("unexpected result totals: p1=%d p2=%d", p1.Total, p2.Total)
	}
	fv, err := a.GetIntruderRunFlow(r1.ID, 0)
	if err != nil || fv == nil || !strings.Contains(fv.RequestRaw, "GET /one") {
		t.Fatalf("expected retained flow for r1[0], got fv=%+v err=%v", fv, err)
	}
	a.CloseIntruderRun(r1.ID)
	if len(a.ListIntruderRuns()) != 1 {
		t.Fatalf("expected 1 run remaining after CloseIntruderRun, got %d", len(a.ListIntruderRuns()))
	}
}

func TestDesktopMCPIntegrationParity(t *testing.T) {
	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><form action="/auth" method="POST"><input name="csrf" value="c1"/><input name="user"/></form></body></html>`))
		case "/item":
			if r.URL.Query().Get("id") == "2" {
				w.Header().Set("X-Changed", "yes")
				w.WriteHeader(403)
				_, _ = w.Write([]byte("forbidden"))
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("item=1"))
		default:
			w.WriteHeader(200)
			_, _ = w.Write([]byte("ok-" + r.URL.Path))
		}
	}))
	defer srvHTTP.Close()
	host := strings.TrimPrefix(srvHTTP.URL, "http://")

	a := testApp()
	a.mcpCfg = mcp.Config{Level: mcp.LevelReadWrite, Mask: false, AllowScopeMutation: true}
	a.SetScope(ScopeConfig{
		Enabled: true,
		Hosts:   []string{"127.0.0.1"},
		Include: []scope.Rule{{ID: "inc-1", Enabled: true, Protocol: "http", Host: "127.0.0.1"}},
	})
	a.store.Add(&proxy.Flow{
		ID: 500, Method: "GET", Scheme: "http", Host: host, Path: "/login", URL: srvHTTP.URL + "/login", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /login HTTP/1.1\r\nHost: " + host + "\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form action=\"/auth\" method=\"POST\"><input name=\"csrf\" value=\"c1\"/></form>"), Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: []byte(`<form action="/auth" method="POST"><input name="csrf" value="c1"/></form>`)},
	})

	mcpSrv := a.newMCPServer()
	call := func(name string, args any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		})
		rawReply, ok := mcpSrv.HandleMessage(b)
		if !ok {
			t.Fatalf("expected JSON-RPC reply for %s", name)
		}
		var out map[string]any
		if err := json.Unmarshal(rawReply, &out); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		res, _ := out["result"].(map[string]any)
		return res
	}

	// 1. send_request baseline then compare_to_flow_id
	r1 := call("send_request", map[string]any{"scheme": "http", "host": host, "raw": "GET /item?id=1 HTTP/1.1\r\nHost: " + host + "\r\n\r\n"})
	if r1["isError"] == true {
		t.Fatalf("baseline send_request failed: %+v", r1)
	}
	baseID := r1["structuredContent"].(map[string]any)["flow_id"].(float64)
	r2 := call("send_request", map[string]any{
		"scheme": "http", "host": host,
		"raw":                "GET /item?id=2 HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"compare_to_flow_id": int64(baseID),
	})
	if r2["isError"] == true || !strings.Contains(r2["content"].([]any)[0].(map[string]any)["text"].(string), "Status: 200 -> 403") {
		t.Fatalf("compare_to_flow_id diff failed: %+v", r2)
	}

	// 2. Concurrent Intruder attack + unknown run_id returns not_found + get_intruder_flow works
	badRun := call("get_intruder_results", map[string]any{"run_id": "invalid-run"})
	if badRun["structuredContent"].(map[string]any)["status"] != "not_found" {
		t.Fatalf("expected invalid run_id status not_found, got %+v", badRun)
	}
	startRes := call("start_intruder_attack", map[string]any{
		"scheme": "http", "host": host, "include_baseline": true,
		"template": "GET /item?id=§1§ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"payloads": [][]string{{"1", "2"}},
	})
	if startRes["isError"] == true {
		t.Fatalf("start_intruder_attack failed: %+v", startRes)
	}
	runID := startRes["structuredContent"].(map[string]any)["run_id"].(string)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		polled := call("get_intruder_results", map[string]any{"run_id": runID, "only_changed": true})
		sc := polled["structuredContent"].(map[string]any)
		if sc["status"] == "completed" && len(sc["results"].([]any)) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	polled := call("get_intruder_results", map[string]any{"run_id": runID, "only_changed": true})
	if len(polled["structuredContent"].(map[string]any)["results"].([]any)) == 0 {
		t.Fatalf("expected changed intruder results, got: %+v", polled)
	}
	hitIdx := int(polled["structuredContent"].(map[string]any)["results"].([]any)[0].(map[string]any)["index"].(float64))
	flowHit := call("get_intruder_flow", map[string]any{"run_id": runID, "index": hitIdx})
	if flowHit["isError"] == true || !strings.Contains(flowHit["content"].([]any)[0].(map[string]any)["text"].(string), "forbidden") {
		t.Fatalf("get_intruder_flow failed: %+v", flowHit)
	}

	// 3. grep_flows, extract_attack_surface, add_rule, manage_session_rules, transform_data, intercept_control (when proxy stopped)
	if res := call("extract_attack_surface", map[string]any{"flow_id": 500}); res["isError"] == true || !strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), "/auth") {
		t.Fatalf("extract_attack_surface failed: %+v", res)
	}
	if res := call("add_rule", map[string]any{"name": "R1", "phase": "request", "part": "headers", "match": "A", "replace": "B"}); res["isError"] == true || len(a.GetRules()) != 1 {
		t.Fatalf("add_rule failed: %+v", res)
	}
	if res := call("manage_session_rules", map[string]any{"action": "add", "rule": map[string]any{"name": "S1", "trigger": "before_send", "macro": map[string]any{"steps": []any{}}}}); res["isError"] == true || len(a.GetSessionRules()) != 1 {
		t.Fatalf("manage_session_rules failed: %+v", res)
	}
	if res := call("transform_data", map[string]any{"input": "aGVsbG8", "ops": []string{"base64_decode", "sha256"}}); res["isError"] == true || len(res["content"].([]any)[0].(map[string]any)["text"].(string)) != 64 {
		t.Fatalf("transform_data unpadded base64_decode failed: %+v", res)
	}
	if res := call("intercept_control", map[string]any{"action": "set_enabled", "intercept_requests": true}); res["isError"] != true {
		t.Fatalf("expected intercept_control set_enabled to report error when proxy is off, got: %+v", res)
	}
}
