package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

func TestCLIProjectSaveLoadAndOneShotCIScan(t *testing.T) {
	dir := t.TempDir()
	projPath := filepath.Join(dir, "session.vexar.gz")

	st := history.New(100)
	sc := scanner.New()
	rep := repeater.New(true)
	rs := rules.NewSet()
	se := session.NewEngine(true, "")
	te := tamper.NewEngine()
	var sm sync.RWMutex
	scfg := scope.Config{Enabled: true, Hosts: []string{"example.com"}}

	st.Add(&proxy.Flow{ID: 1, Method: "GET", Scheme: "https", Host: "example.com", Path: "/v1", URL: "https://example.com/v1", StatusCode: 200})
	if err := st.SetAutoTagRules([]history.BambdaRule{{ID: "b1", Name: "v1", Enabled: true, Script: "flow.path === '/v1'", Highlight: "blue"}}); err != nil {
		t.Fatal(err)
	}
	if err := saveCLIProject(projPath, st, sc, rep, rs, se, te, &sm, &scfg); err != nil {
		t.Fatalf("saveCLIProject: %v", err)
	}

	st2 := history.New(100)
	sc2 := scanner.New()
	rep2 := repeater.New(true)
	rs2 := rules.NewSet()
	se2 := session.NewEngine(true, "")
	te2 := tamper.NewEngine()
	var sm2 sync.RWMutex
	var scfg2 scope.Config
	if err := loadCLIProject(projPath, st2, sc2, rep2, rs2, se2, te2, &sm2, &scfg2); err != nil {
		t.Fatalf("loadCLIProject: %v", err)
	}
	if st2.Len() != 1 || len(st2.AutoTagRules()) != 1 || len(scfg2.Hosts) != 1 {
		t.Fatalf("restored CLI state incomplete: flows=%d bambda=%d hosts=%v", st2.Len(), len(st2.AutoTagRules()), scfg2.Hosts)
	}

	// One-shot CI scan with SARIF output and fail-on gate
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("echo=" + r.URL.Query().Get("q")))
	}))
	defer srv.Close()

	outReport := filepath.Join(dir, "report.sarif")
	code, err := runOneShotCIScan(context.Background(), ciScanConfig{
		TargetURL: srv.URL + "/?q=test",
		Export:    "sarif",
		OutPath:   outReport,
		FailOn:    "low",
		Insecure:  true,
	})
	if err != nil {
		t.Fatalf("runOneShotCIScan err: %v", err)
	}
	if code != 2 {
		t.Fatalf("expected exit code 2 when fail-on low matches reflection/missing headers, got %d", code)
	}
	raw, err := os.ReadFile(outReport)
	if err != nil || !strings.Contains(string(raw), "2.1.0") {
		t.Fatalf("expected SARIF 2.1.0 report file, err=%v raw=%q", err, string(raw))
	}
}

func TestLoadCLIProjectMissingPathAndCIScanHTML(t *testing.T) {
	dir := t.TempDir()
	st := history.New(10)
	sc := scanner.New()
	rep := repeater.New(true)
	rs := rules.NewSet()
	se := session.NewEngine(true, "")
	te := tamper.NewEngine()
	var sm sync.RWMutex
	var scfg scope.Config

	if err := loadCLIProject(filepath.Join(dir, "does-not-exist.vexar.gz"), st, sc, rep, rs, se, te, &sm, &scfg); err != nil {
		t.Fatalf("expected missing project path to be a no-op, got: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	htmlPath := filepath.Join(dir, "report.html")
	code, err := runOneShotCIScan(context.Background(), ciScanConfig{
		TargetURL: srv.URL + "/",
		Export:    "html",
		OutPath:   htmlPath,
		FailOn:    "critical",
		Insecure:  true,
	})
	if err != nil {
		t.Fatalf("runOneShotCIScan(html) err: %v", err)
	}
	if code != 0 {
		t.Fatalf("expected exit code 0 with fail-on critical on benign response, got %d", code)
	}
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(strings.ToLower(string(htmlBytes)), "<html") {
		t.Fatalf("expected HTML report output, err=%v len=%d", err, len(htmlBytes))
	}
}

func TestCLIMCPProToolRegistrationAndExecution(t *testing.T) {
	st := history.New(50)
	sc := scanner.New()
	rep := repeater.New(true)
	rs := rules.NewSet()
	se := session.NewEngine(true, "")
	te := tamper.NewEngine()
	var sm sync.RWMutex
	scfg := scope.Config{Enabled: true, Hosts: []string{"allowed.example"}}
	var upstream string
	var insecure bool

	st.Add(&proxy.Flow{
		ID: 1, Method: "GET", Scheme: "https", Host: "allowed.example", Path: "/login", URL: "https://allowed.example/login", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /login HTTP/1.1\r\nHost: allowed.example\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n<form action=/login><input type=password></form>")},
	})

	srv := buildCLIMCPServer(cliMCPParams{
		Store:     st,
		Findings:  sc,
		Repeater:  rep,
		RuleSet:   rs,
		SessEng:   se,
		ScopeMu:   &sm,
		ScopeCfg:  &scfg,
		TamperEng: te,
		Upstream:  &upstream,
		Insecure:  &insecure,
		Opts: func() mcp.Options {
			return mcp.Options{Level: mcp.LevelReadWrite, Budget: 50}
		},
	})

	callMCP := func(id int, method string, params any) map[string]any {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		raw, isReq := srv.HandleMessageCtx(context.Background(), payload)
		if !isReq {
			t.Fatalf("expected response for %s", method)
		}
		var resp map[string]any
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatalf("unmarshal %s: %v", method, err)
		}
		return resp
	}

	// Verify Pro tools are registered in tools/list.
	listResp := callMCP(1, "tools/list", map[string]any{})
	toolsRaw, _ := json.Marshal(listResp["result"])
	toolsJSON := string(toolsRaw)
	for _, tool := range []string{
		"start_crawl_task", "control_crawl_task", "start_discovery_task", "search_wordlists",
		"start_active_scan", "run_passive_audit", "manage_bchecks",
		"control_intruder_run", "filter_intruder_results", "oast_poll", "set_tamper_enabled", "extract_target_discovery",
	} {
		if !strings.Contains(toolsJSON, `"`+tool+`"`) {
			t.Fatalf("CLI MCP missing Pro tool %q in tools/list", tool)
		}
	}

	// Verify execution: search_wordlists & run_passive_audit & manage_bchecks.
	presetsResp := callMCP(2, "tools/call", map[string]any{"name": "search_wordlists", "arguments": map[string]any{}})
	if res, _ := presetsResp["result"].(map[string]any); res["isError"] == true {
		t.Fatalf("search_wordlists errored: %v", res)
	}
	auditResp := callMCP(3, "tools/call", map[string]any{"name": "run_passive_audit", "arguments": map[string]any{"host": "allowed.example"}})
	if res, _ := auditResp["result"].(map[string]any); res["isError"] == true {
		t.Fatalf("run_passive_audit errored: %v", res)
	}
	bcheckResp := callMCP(6, "tools/call", map[string]any{"name": "manage_bchecks", "arguments": map[string]any{"action": "list"}})
	if res, _ := bcheckResp["result"].(map[string]any); res["isError"] == true {
		t.Fatalf("manage_bchecks errored: %v", res)
	}

	// Verify security restrictions: arbitrary wordlist_path & out-of-scope target are rejected.
	wlResp := callMCP(4, "tools/call", map[string]any{
		"name":      "start_discovery_task",
		"arguments": map[string]any{"base_url": "https://allowed.example/", "wordlist_path": "/etc/passwd"},
	})
	if res, _ := wlResp["result"].(map[string]any); res["isError"] != true {
		t.Fatalf("expected arbitrary wordlist_path to be rejected, got: %v", res)
	}
	scopeResp := callMCP(5, "tools/call", map[string]any{
		"name":      "start_discovery_task",
		"arguments": map[string]any{"base_url": "https://evil.example/", "preset": "common"},
	})
	if res, _ := scopeResp["result"].(map[string]any); res["isError"] != true {
		t.Fatalf("expected out-of-scope discovery target to be rejected, got: %v", res)
	}
}
