package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
)

func TestMCPProAutomationToolsAndSecurityFixes(t *testing.T) {
	store := history.New(100)
	store.Add(&proxy.Flow{
		ID: 1, Scheme: "https", Host: "app.example.com", Method: "GET", Path: "/api/users?id=1",
		URL: "https://app.example.com/api/users?id=1", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /api/users?id=1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n")},
		Response: proxy.Message{Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(`{"ok":true}`)},
	})
	scn := scanner.New()

	var startedCrawlID string
	var pausedCrawl bool
	var crawlStatus = "running"
	var tamperEnabled bool
	var bchecks []BCheckRule

	eng := session.NewEngine(false, "")
	_ = eng.SetRules([]session.Rule{{
		ID: "auth", Name: "Refresh", Enabled: true, Trigger: "before_send",
		Macro: session.Macro{Steps: []session.MacroStep{{Name: "login", Scheme: "https", Host: "app.example.com", Raw: "POST /login HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer real-secret-token\r\n\r\n"}}},
	}})

	s := NewServer(Deps{
		Store:   store,
		Scanner: scn,
		GetScopeConfig: func() scope.Config {
			return scope.NormalizeConfig(scope.Config{
				Enabled: true,
				Include: []scope.Rule{{Enabled: true, Protocol: "https", Host: "app.example.com"}},
				Exclude: []scope.Rule{{Enabled: true, Protocol: "any", Host: "app.example.com", File: "/admin"}},
			})
		},
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			return true, eng.Jar().Cookies(), eng.Rules()
		},
		StartCrawlTask: func(taskID string, cfg crawler.Config) error {
			startedCrawlID = taskID
			return nil
		},
		PauseCrawlTask: func(taskID string, paused bool) crawler.Progress {
			pausedCrawl = paused
			if paused {
				crawlStatus = "paused"
			} else {
				crawlStatus = "running"
			}
			return crawler.Progress{Status: crawlStatus, Visited: 4, Found: 12}
		},
		GetCrawlProgress: func(taskID string) crawler.Progress {
			return crawler.Progress{Status: crawlStatus, Visited: 4, Found: 12}
		},
		GetCrawlEntries: func(taskID string) []TaskFlowSummary {
			return []TaskFlowSummary{{ID: 1, Method: "GET", URL: "https://app.example.com/home?token=abc", Path: "/home", Kind: "page", StatusCode: 200, FlowID: 1}}
		},
		RunPassiveAudit: func(seedOrHost string) (int, int, error) {
			return 1, 2, nil
		},
		GetBChecks:       func() []BCheckRule { return bchecks },
		SetBChecks:       func(in []BCheckRule) error { bchecks = in; return nil },
		TamperSetEnabled: func(e bool) { tamperEnabled = e },
		FilterIntruderRun: func(runID string, filter IntruderFilterRequest) ([]IntruderResultSummary, error) {
			return []IntruderResultSummary{{Index: 7, StatusCode: 200, Length: 400, Matched: true, Payloads: []string{"secret=xyz"}, Extracted: "admin_tok"}}, nil
		},
		OASTPoll: func() (int, error) { return 3, nil },
		ExtractTargetSecrets: func() []scanner.DiscoveryItem {
			return []scanner.DiscoveryItem{{Kind: "secret", Label: "API Key", Host: "app.example.com", Value: "sk_live_123456"}}
		},
	}, func() Options {
		return Options{Level: LevelReadWrite, Mask: true, Budget: 100}
	})

	// 1. P0 Scope Exclusion guard: allowedURL must reject /admin despite cfg.Hosts including app.example.com
	if _, ok := s.allowedURL("https", "app.example.com", "/admin/users"); ok {
		t.Fatal("allowedURL must reject excluded /admin path even when host is included")
	}
	if _, ok := s.allowed("app.example.com"); ok == false {
		t.Fatal("allowed(host) should permit app.example.com root")
	}
	if _, ok := s.allowedURL("https", "app.example.com", "/login"); !ok {
		t.Fatal("allowedURL should permit non-excluded /login path")
	}

	// 2. P0 Session slice isolation: masking manage_session_rules list must NOT corrupt eng.Rules()
	resSess, ok := s.callTool("manage_session_rules", json.RawMessage(`{"action":"list"}`))
	if !ok || resSess.IsError || !strings.Contains(resSess.Content[0]["text"], "VEXAR_SECRET_") {
		t.Fatalf("expected masked session rule list, got %+v", resSess)
	}
	liveRules := eng.Rules()
	if !strings.Contains(liveRules[0].Macro.Steps[0].Raw, "real-secret-token") {
		t.Fatalf("live session macro was corrupted by MCP masking: %s", liveRules[0].Macro.Steps[0].Raw)
	}

	// 3. list_flows negative offset guard
	if resList, ok := s.callTool("list_flows", json.RawMessage(`{"offset":-1}`)); !ok || !resList.IsError {
		t.Fatalf("expected negative offset error, got %+v", resList)
	}

	// 4. Crawler task tools reject excluded seed paths cleanly & run/pause valid targets
	if resCrawlBad, ok := s.callTool("start_crawl_task", json.RawMessage(`{"seed_url":"https://app.example.com/admin"}`)); !ok || !resCrawlBad.IsError {
		t.Fatalf("expected excluded crawl path to be rejected, got %+v", resCrawlBad)
	}
	if resCrawl, ok := s.callTool("start_crawl_task", json.RawMessage(`{"task_id":"c1","seed_url":"https://app.example.com/","mode":"http"}`)); !ok || resCrawl.IsError || startedCrawlID != "c1" {
		t.Fatalf("start_crawl_task failed: %+v startedCrawlID=%s", resCrawl, startedCrawlID)
	}
	if resPause, ok := s.callTool("control_crawl_task", json.RawMessage(`{"task_id":"c1","action":"pause"}`)); !ok || resPause.IsError || !pausedCrawl {
		t.Fatalf("control_crawl_task pause failed: %+v", resPause)
	}
	if resEntries, ok := s.callTool("get_crawl_entries", json.RawMessage(`{"task_id":"c1"}`)); !ok || resEntries.IsError || !strings.Contains(resEntries.Content[0]["text"], "VEXAR_SECRET_") {
		t.Fatalf("get_crawl_entries failed or leaked secret: %+v", resEntries)
	}

	// 5. Passive audit, BChecks, Intruder filter, OAST poll, Tamper toggle, Target discovery
	if r, ok := s.callTool("run_passive_audit", json.RawMessage(`{"target":"app.example.com","extract_discovery":true}`)); !ok || r.IsError || !strings.Contains(r.Content[0]["text"], "2 new finding") {
		t.Fatalf("run_passive_audit failed: %+v", r)
	}
	if r, ok := s.callTool("manage_bchecks", json.RawMessage(`{"action":"set","rules":[{"id":"b1","name":"Env","enabled":true,"severity":"high","method":"GET","path_suffix":".env"}]}`)); !ok || r.IsError || len(bchecks) != 1 {
		t.Fatalf("manage_bchecks failed: %+v", r)
	}
	if r, ok := s.callTool("filter_intruder_results", json.RawMessage(`{"run_id":"1","query":"admin_tok","match_only":true}`)); !ok || r.IsError || !strings.Contains(r.Content[0]["text"], "admin_tok") {
		t.Fatalf("filter_intruder_results failed: %+v", r)
	}
	if r, ok := s.callTool("oast_poll", json.RawMessage(`{"action":"poll"}`)); !ok || r.IsError || !strings.Contains(r.Content[0]["text"], "3 new interaction") {
		t.Fatalf("oast_poll failed: %+v", r)
	}
	if r, ok := s.callTool("set_tamper_enabled", json.RawMessage(`{"enabled":true}`)); !ok || r.IsError || !tamperEnabled {
		t.Fatalf("set_tamper_enabled failed: %+v", r)
	}
	if r, ok := s.callTool("extract_target_discovery", json.RawMessage(`{"kind":"secret"}`)); !ok || r.IsError || !strings.Contains(r.Content[0]["text"], "API Key") {
		t.Fatalf("extract_target_discovery failed: %+v", r)
	}
}

func TestMCPWordlistContainmentAndWhitespaceDeleteGuards(t *testing.T) {
	dir := t.TempDir()
	store := history.New(50)
	s := NewServer(Deps{
		Store: store,
		GetScopeConfig: func() scope.Config {
			return scope.NormalizeConfig(scope.Config{
				Enabled: true,
				Include: []scope.Rule{{Enabled: true, Protocol: "https", Host: "app.example.com"}},
			})
		},
		AllowedWordlistRoots: func() []string { return []string{dir} },
		RunDiscoveryTask: func(taskID string, cfg DiscoveryTaskRequest) ([]DiscoveryHitItem, error) {
			return nil, nil
		},
	}, func() Options {
		return Options{Level: LevelReadWrite, AllowDelete: false, AllowScopeMutation: true, Budget: 100}
	})

	// Arbitrary wordlist outside allowed root must be blocked.
	if res, ok := s.callTool("start_discovery_task", json.RawMessage(`{"base_url":"https://app.example.com/","wordlist_path":"/etc/passwd"}`)); !ok || !res.IsError {
		t.Fatalf("expected /etc/passwd wordlist_path to be blocked, got: %+v", res)
	}
	// Tab/newline whitespace DELETE bypass must be blocked when AllowDelete=false.
	if res, ok := s.callTool("send_request", json.RawMessage(`{"scheme":"https","host":"app.example.com","raw":"DELETE\t/api/users/1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n"}`)); !ok || !res.IsError {
		t.Fatalf("expected DELETE+tab request to be blocked by AllowDelete=false, got: %+v", res)
	}
	// Shorthand/hex/DNS-loopback patterns must be rejected in add_scope_rule.
	for _, pat := range []string{"127.1", "2130706433", "0x7f000001", "sub.localtest.me"} {
		if res, ok := s.callTool("add_scope_rule", json.RawMessage(`{"exclude":false,"pattern":"`+pat+`"}`)); !ok || !res.IsError {
			t.Fatalf("expected loopback alias %q to be rejected by add_scope_rule, got: %+v", pat, res)
		}
	}
}

func TestSequencerAnalyzeMCPTool(t *testing.T) {
	st := history.New(100)
	f1 := &proxy.Flow{
		ID: 1, Method: "GET", Host: "app.example.com", Path: "/login", Scheme: "https",
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nSet-Cookie: sid=tokA11111111; Path=/\r\n\r\n")},
	}
	f2 := &proxy.Flow{
		ID: 2, Method: "GET", Host: "app.example.com", Path: "/login", Scheme: "https",
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nSet-Cookie: sid=tokB22222222; Path=/\r\n\r\n")},
	}
	st.Add(f1)
	st.Add(f2)

	s := NewServer(Deps{Store: st}, func() Options { return Options{Level: LevelReadWrite} })
	res, ok := s.callTool("sequencer_analyze", json.RawMessage(`{"flow_ids":[1,2],"extract_mode":"cookie","extract_param":"sid"}`))
	if !ok || res.IsError {
		t.Fatalf("sequencer_analyze failed: %+v", res)
	}
	txt := res.Content[0]["text"]
	if !strings.Contains(txt, "Sequencer Analysis (2 samples, confidence: Insufficient)") {
		t.Fatalf("unexpected sequencer_analyze output: %s", txt)
	}
}

func TestStage1MCPSecurityHardening(t *testing.T) {
	st := history.New(20)
	sRead := NewServer(Deps{
		Store:              st,
		SaveProjectToPath:  func(string) error { t.Fatal("SaveProjectToPath must not run in LevelRead"); return nil },
		ForwardHeldWSFrame: func(int64, string, string) error { t.Fatal("ForwardHeldWSFrame must not run in LevelRead"); return nil },
	}, func() Options { return Options{Level: LevelRead} })

	for _, tc := range []struct {
		tool string
		args string
	}{
		{"save_project", `{"path":"/tmp/x.vexar.db"}`},
		{"resolve_ws_intercept", `{"id":1,"action":"forward"}`},
		{"disconnect_websocket", `{"session_id":1}`},
	} {
		if res, ok := sRead.callTool(tc.tool, json.RawMessage(tc.args)); !ok || !res.IsError {
			t.Fatalf("expected %s to be blocked in LevelRead / outside root, got: %+v", tc.tool, res)
		}
	}

	sWrite := NewServer(Deps{
		Store: st,
		GetScopeConfig: func() scope.Config {
			return scope.NormalizeConfig(scope.Config{
				Enabled: true,
				Include: []scope.Rule{{Enabled: true, Protocol: "https", Host: "app.example.com"}},
			})
		},
		SaveProjectToPath: func(string) error { t.Fatal("SaveProjectToPath must block /etc"); return nil },
		ConnectWebSocket: func(string, map[string]string) (int64, error) {
			t.Fatal("ConnectWebSocket must block metadata")
			return 0, nil
		},
		SendWithOptionsCtx: func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
			t.Fatalf("unexpected outbound request to %s://%s", scheme, host)
			return nil
		},
	}, func() Options { return Options{Level: LevelReadWrite, Budget: 100} })

	if res, ok := sWrite.callTool("save_project", json.RawMessage(`{"path":"/etc/cron.d/pwn"}`)); !ok || !res.IsError {
		t.Fatalf("expected save_project to /etc to be blocked: %+v", res)
	}
	if res, ok := sWrite.callTool("connect_websocket", json.RawMessage(`{"url":"ws://169.254.169.254/latest"}`)); !ok || !res.IsError {
		t.Fatalf("expected metadata connect_websocket to be blocked: %+v", res)
	}
	if res, ok := sWrite.callTool("record_login", json.RawMessage(`{"url":"http://169.254.169.254/login","username":"a","password":"b"}`)); !ok || !res.IsError {
		t.Fatalf("expected metadata record_login to be blocked: %+v", res)
	}
}
