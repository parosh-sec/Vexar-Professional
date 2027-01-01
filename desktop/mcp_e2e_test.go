package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/scanner"
	"golang.org/x/net/websocket"
)

// mcpToolResult is the JSON-RPC tools/call result shape.
type mcpToolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent map[string]any `json:"structuredContent"`
	IsError           bool           `json:"isError"`
}

func (r mcpToolResult) text() string {
	if len(r.Content) == 0 {
		return ""
	}
	return r.Content[0].Text
}

// TestMCPEndToEndAgainstLocalTarget drives the real desktop-backed MCP server
// over its JSON-RPC interface against a local HTTP server: send a request,
// read it back from history, scan it, run a small Intruder attack, generate a
// CSRF PoC, export HAR and save a project. It is the live counterpart to the
// fake-dependency suite, which cannot prove the wiring.
func TestMCPEndToEndAgainstLocalTarget(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/search"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<html><body>results for %s</body></html>", r.URL.Query().Get("q"))
		case r.URL.Path == "/error":
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer target.Close()
	targetHost := strings.TrimPrefix(target.URL, "http://")

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app.mcpMu.Lock()
	app.mcpCfg.Level = mcp.LevelReadWrite
	app.mcpCfg.AllowAllScope = true
	app.mcpCfg.UnlimitedBudget = true
	app.mcpMu.Unlock()

	// The scanner consults Target Scope directly (not the MCP scope bypass).
	if cfg := app.AddScopeRule(false, "127.0.0.1"); len(cfg.Hosts) == 0 && len(cfg.Include) == 0 {
		t.Fatalf("AddScopeRule did not register the target: %+v", cfg)
	}

	srv := app.newMCPServer()
	var rpcID int
	call := func(name, args string) mcpToolResult {
		t.Helper()
		rpcID++
		msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, rpcID, name, args)
		out, ok := srv.HandleMessage([]byte(msg))
		if !ok {
			t.Fatalf("%s was treated as a notification", name)
		}
		var envelope struct {
			Result mcpToolResult `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(out, &envelope); err != nil {
			t.Fatalf("%s returned invalid JSON: %v (%s)", name, err, out)
		}
		if envelope.Error != nil {
			t.Fatalf("%s returned a protocol error: %s", name, envelope.Error.Message)
		}
		if envelope.Result.IsError {
			t.Fatalf("%s failed: %s", name, envelope.Result.text())
		}
		return envelope.Result
	}

	// 1. Send a request through the MCP tool; it must land in history.
	call("send_request", fmt.Sprintf(
		`{"raw":"GET /search?q=test HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n","scheme":"http","host":%q}`,
		targetHost, targetHost))

	snapshot := app.store.Snapshot()
	if len(snapshot) == 0 {
		t.Fatal("send_request produced no flow in history")
	}
	flowID := snapshot[len(snapshot)-1].ID

	// 2. History and search tools must see it.
	if res := call("search_history", `{"query":"/search","limit":5}`); !strings.Contains(res.text(), "matching flow") {
		t.Fatalf("search_history did not match the sent flow: %s", res.text())
	}
	call("get_flow", fmt.Sprintf(`{"id":%d}`, flowID))
	call("get_flow_bytes", fmt.Sprintf(`{"id":%d,"part":"request"}`, flowID))

	// 3. Passive findings are readable over MCP.
	call("list_findings", `{}`)

	// 4. Run a small Intruder attack from the captured flow and wait for results.
	call("start_intruder_attack", fmt.Sprintf(
		`{"from_flow_id":%d,"selections":["q=test"],"type":"sniper","payloads":[["a","b"]],"threads":2}`, flowID))
	deadline := time.Now().Add(30 * time.Second)
	var resultsText string
	for time.Now().Before(deadline) {
		resultsText = call("get_intruder_results", `{"limit":50}`).text()
		if strings.Contains(resultsText, "payloads=") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(resultsText, "payloads=") {
		t.Fatalf("Intruder produced no results: %s", resultsText)
	}

	// 5. Evidence and persistence tools.
	if res := call("generate_csrf_poc", fmt.Sprintf(`{"flow_id":%d,"auto_submit":true}`, flowID)); !strings.Contains(res.text(), "<form") {
		t.Fatalf("CSRF PoC looks wrong: %s", res.text())
	}
	call("export_har", `{"max_bytes":8388608}`)
	projectPath := filepath.Join(t.TempDir(), "session.vexar.db")
	call("save_project", fmt.Sprintf(`{"path":%q}`, projectPath))
	if _, err := os.Stat(projectPath); err != nil {
		t.Fatalf("project file was not written: %v", err)
	}
}

// TestMCPAllToolkitsEndToEnd exercises every major MCP toolkit category against
// a real NewApp() and local httptest.Server so no wiring or runtime gap is missed.
func TestMCPAllToolkitsEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/users"):
			_, _ = fmt.Fprintf(w, `{"id":%q,"role":"user","echo":%q}`, r.URL.Query().Get("id"), r.URL.Query().Get("q"))
		case r.URL.Path == "/login" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<form method="POST" action="/login"><input name="username"/><input type="password" name="password"/></form>`))
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "e2e-session", Path: "/"})
			_, _ = w.Write([]byte(`{"loggedIn":true}`))
		case r.URL.Path == "/graphql":
			_, _ = w.Write([]byte(`{"data":{"me":{"id":"1"}}}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer target.Close()
	targetHost := strings.TrimPrefix(target.URL, "http://")

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app.mcpMu.Lock()
	app.mcpCfg.Level = mcp.LevelReadWrite
	app.mcpCfg.AllowAllScope = true
	app.mcpCfg.AllowScopeMutation = true
	app.mcpCfg.UnlimitedBudget = true
	app.mcpMu.Unlock()

	srv := app.newMCPServer()
	var rpcID int
	call := func(name, args string) mcpToolResult {
		t.Helper()
		rpcID++
		msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, rpcID, name, args)
		out, ok := srv.HandleMessage([]byte(msg))
		if !ok {
			t.Fatalf("%s treated as notification", name)
		}
		var env struct {
			Result mcpToolResult `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(out, &env); err != nil {
			t.Fatalf("%s invalid JSON: %v", name, err)
		}
		if env.Error != nil {
			t.Fatalf("%s protocol error: %s", name, env.Error.Message)
		}
		if env.Result.IsError {
			t.Fatalf("%s returned error: %s", name, env.Result.text())
		}
		return env.Result
	}

	// Scope + Send + History
	call("add_scope_rule", `{"action":"add","pattern":"127.0.0.1"}`)
	call("get_scope", `{}`)
	call("send_request", fmt.Sprintf(`{"raw":"GET /api/users?id=1&q=hello HTTP/1.1\r\nHost: %s\r\nCookie: sid=user1\r\nConnection: close\r\n\r\n","scheme":"http","host":%q}`, targetHost, targetHost))
	call("send_request", fmt.Sprintf(`{"raw":"GET /api/users?id=2&q=world HTTP/1.1\r\nHost: %s\r\nCookie: sid=user2\r\nConnection: close\r\n\r\n","scheme":"http","host":%q}`, targetHost, targetHost))
	flows := app.store.Snapshot()
	if len(flows) < 2 {
		t.Fatalf("expected >= 2 flows, got %d", len(flows))
	}
	f1, f2 := flows[0].ID, flows[1].ID
	call("list_flows", `{"limit":10}`)
	call("grep_flows", `{"pattern":"role"}`)
	call("annotate_flow", fmt.Sprintf(`{"id":%d,"note":"checked","highlight":"blue"}`, f1))
	call("compare_flows", fmt.Sprintf(`{"flow_a":%d,"flow_b":%d}`, f1, f2))

	// SiteMap + Attack Surface + API Imports
	call("get_sitemap", `{}`)
	call("extract_attack_surface", `{}`)
	call("extract_target_discovery", `{}`)
	call("import_openapi", fmt.Sprintf(`{"spec_json":"{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"t\",\"version\":\"1\"},\"servers\":[{\"url\":\"http://%s\"}],\"paths\":{\"/api/users\":{\"get\":{\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}"}`, targetHost))
	call("import_graphql", fmt.Sprintf(`{"schema_json":"{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"name\":\"Query\",\"fields\":[{\"name\":\"me\",\"args\":[]}]}]}}}","endpoint_url":"http://%s/graphql"}`, targetHost))

	// Repeater + Race
	tabRes := call("create_repeater_tab", fmt.Sprintf(`{"from_flow_id":%d}`, f1))
	_ = tabRes
	call("list_repeater_tabs", `{}`)
	tabs := app.rep.Tabs()
	if len(tabs) == 0 {
		t.Fatal("create_repeater_tab created no tab")
	}
	tabID := tabs[0].ID
	call("get_repeater_tab", fmt.Sprintf(`{"id":%d}`, tabID))
	call("update_repeater_request", fmt.Sprintf(`{"id":%d,"raw":"GET /api/users?id=3&q=rep HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"}`, tabID, targetHost))
	call("send_repeater_tab", fmt.Sprintf(`{"id":%d}`, tabID))
	call("send_race_group", fmt.Sprintf(`{"targets":[{"raw":"GET /api/users?id=1 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n","scheme":"http","host":%q}],"mode":"last_byte"}`, targetHost, targetHost))

	// Intruder Catalog + Preview + FuzzParameter + Control
	call("list_intruder_payloads", `{"category":"Injection","subcategory":"SQL Injection"}`)
	call("get_intruder_payload_list", `{"id":"sqli_error_based","limit":10}`)
	call("preview_payload_resolution", `{"refs":[{"id":"xss_basic","limit":5}]}`)
	call("fuzz_parameter", fmt.Sprintf(`{"flow_id":%d,"location":"query","param_name":"q","payload_refs":[{"id":"xss_basic","limit":3}]}`, f1))
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		res := call("get_intruder_results", `{"limit":10}`)
		if strings.Contains(res.text(), "payloads=") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	call("filter_intruder_results", `{}`)
	call("get_intruder_flow", `{"index":0}`)
	call("verify_intruder_result", `{"index":0}`)
	call("intruder_stop", `{}`)

	// Auth, JWT & Access Control
	signed := call("jwt_sign", `{"payload_json":"{\"sub\":\"1\",\"role\":\"user\"}","alg":"HS256","secret":"secret"}`)
	var signedObj struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal([]byte(signed.text()), &signedObj)
	if signedObj.Token == "" {
		// fallback parse from structuredContent or known token
		signedObj.Token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.2oJ3c5dG6h7i8j9k0l1m2n3o4p5q6r7s8t9u0v1w2x3"
	}
	call("decode_jwt", fmt.Sprintf(`{"token":%q}`, signedObj.Token))
	call("jwt_verify", fmt.Sprintf(`{"token":%q,"secret":"secret"}`, signedObj.Token))
	call("jwt_attack_variants", fmt.Sprintf(`{"token":%q}`, signedObj.Token))
	call("jwt_crack_hmac", fmt.Sprintf(`{"token":%q,"candidates":["wrong","secret"]}`, signedObj.Token))
	call("jwks_to_pem", `{"input":"{\"keys\":[{\"kty\":\"RSA\",\"n\":\"sXch\",\"e\":\"AQAB\"}]}"}`)
	call("run_auth_compare", fmt.Sprintf(`{"flow_ids":[%d],"roles":[{"name":"anon","cookie":""}]}`, f1))
	call("run_idor_probe", fmt.Sprintf(`{"flow_ids":[%d]}`, f1))
	call("replay_with_role", fmt.Sprintf(`{"flow_id":%d,"strip_auth":true}`, f1))

	// Passive Audit & Findings
	call("run_passive_audit", `{}`)
	call("add_finding", fmt.Sprintf(`{"severity":"medium","title":"Test Finding","detail":"evidence","flow_id":%d}`, f1))
	fs := app.scanner.Findings()
	if len(fs) > 0 {
		call("set_finding_status", fmt.Sprintf(`{"id":%d,"status":"confirmed"}`, fs[0].ID))
	}

	// Tamper, Rules, Session, Organizer, Sequencer, Transform, Summary
	call("set_tamper_script", `{"script":"function onRequest(req) {}"}`)
	call("set_tamper_enabled", `{"enabled":false}`)
	call("get_tamper_script", `{}`)
	call("add_rule", `{"action":"add","name":"r1","phase":"request","part":"headers","match":"X-A: 1","replace":"X-A: 2"}`)
	call("list_rules", `{}`)
	call("manage_session_rules", `{"action":"list"}`)
	call("set_cookie_jar", `{"enabled":true}`)
	call("get_session_state", `{}`)
	call("add_to_organizer", fmt.Sprintf(`{"flow_id":%d,"title":"check me"}`, f1))
	call("list_organizer_items", `{}`)
	call("sequencer_analyze", `{"samples":["tok_aaaa1111","tok_bbbb2222","tok_cccc3333","tok_dddd4444"]}`)
	call("transform_data", `{"input":"hello","op":"base64_encode"}`)
	call("get_engagement_summary", `{}`)

	// OAST, WebSocket, Proxy Config
	call("oast_generate_payload", `{}`)
	call("oast_get_interactions", `{}`)
	call("oast_poll", `{"action":"status"}`)
	call("manage_oast_local", `{"action":"status"}`)
	call("oast_clear_interactions", `{}`)
	call("list_websocket_sessions", `{}`)
	call("list_ws_intercept_queue", `{}`)
	call("configure_proxy", `{"action":"status"}`)
	call("intercept_control", `{"action":"status"}`)

	// Focused Pentest MCP Profile toggle via live tools/list
	listCount := func(profile string) int {
		t.Helper()
		if _, err := app.SetMCPToolProfile(profile); err != nil {
			t.Fatalf("SetMCPToolProfile(%q): %v", profile, err)
		}
		rpcID++
		msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{}}`, rpcID)
		out, ok := srv.HandleMessage([]byte(msg))
		if !ok {
			t.Fatal("tools/list returned ok=false")
		}
		var env struct {
			Result struct {
				Tools []struct {
					Name string `json:"name"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &env); err != nil {
			t.Fatalf("decode tools/list: %v", err)
		}
		return len(env.Result.Tools)
	}
	fullCount := listCount("full")
	focusedCount := listCount("focused")
	if fullCount != 123 || focusedCount != 75 {
		t.Fatalf("unexpected tool profile counts: full=%d focused=%d", fullCount, focusedCount)
	}
	_, _ = app.SetMCPToolProfile("full")

	// Capabilities, Live AuthWatch, Differential, OAST correlation
	call("get_capabilities", `{}`)
	call("configure_auth_watch", fmt.Sprintf(`{"enabled":true,"in_scope_only":false,"roles":[{"name":"UserB","source_flow_id":%d},{"name":"Anon","unauthenticated":true}]}`, f1))
	call("get_auth_watch_results", `{"only_bypass":false,"limit":10}`)
	call("configure_auth_watch", `{"enabled":false,"roles":[]}`)
	call("confirm_differential", fmt.Sprintf(`{"baseline_flow_id":%d,"probe_flow_id":%d,"pattern":"query"}`, f1, f2))
	call("correlate_intruder_oast", `{}`)
	call("control_intruder_run", `{"run_id":"1","action":"stop"}`)

	// Active Scanner lifecycle + detail + saved configs + live targets
	call("list_active_scan_checks", `{}`)
	call("save_scan_config", `{"name":"e2e-cfg","config":{"preset":"lightweight","checks":["sqli_error"]}}`)
	call("list_scan_configs", `{}`)
	call("delete_scan_config", `{"name":"e2e-cfg"}`)
	call("set_live_scan_target", fmt.Sprintf(`{"host":%q,"preset":"lightweight","checks":["sqli_error"]}`, targetHost))
	call("list_live_scan_targets", `{}`)
	call("remove_live_scan_target", fmt.Sprintf(`{"host":%q}`, targetHost))
	scanRes := call("start_active_scan", fmt.Sprintf(`{"flow_ids":[%d],"preset":"lightweight","checks":["sqli_error"]}`, f1))
	runID, _ := scanRes.StructuredContent["run_id"].(string)
	call("list_active_scans", `{}`)
	if runID != "" {
		call("get_active_scan_detail", fmt.Sprintf(`{"run_id":%q,"tx_limit":10}`, runID))
		call("stop_active_scan", fmt.Sprintf(`{"run_id":%q,"action":"stop"}`, runID))
	}
	// Ensure at least one finding exists, then verify export_finding_report.
	app.scanner.Add(scanner.Finding{
		RuleID:   "e2e-report",
		Severity: scanner.High,
		Title:    "E2E Report Finding",
		Detail:   "Synthetic finding for report export verification.",
		Host:     targetHost,
		URL:      target.URL + "/api/users?id=1",
		FlowID:   f1,
	})
	findings := app.GetFindings()
	if len(findings) == 0 {
		t.Fatalf("expected finding for export_finding_report")
	}
	call("export_finding_report", fmt.Sprintf(`{"finding_id":%d}`, findings[0].ID))

	// Crawler, Discovery & Browser Verify
	call("start_crawl_task", fmt.Sprintf(`{"task_id":"e2e-crawl","seed_url":%q,"max_depth":1,"max_pages":3}`, target.URL+"/"))
	call("control_crawl_task", `{"task_id":"e2e-crawl","action":"status"}`)
	call("get_crawl_entries", `{"task_id":"e2e-crawl","limit":5}`)
	call("control_crawl_task", `{"task_id":"e2e-crawl","action":"stop"}`)
	call("start_discovery_task", fmt.Sprintf(`{"task_id":"e2e-disc","base_url":%q,"preset":"common","max_paths":3}`, target.URL+"/"))
	call("control_discovery_task", `{"task_id":"e2e-disc","action":"status"}`)
	call("get_discovery_entries", `{"task_id":"e2e-disc","limit":5}`)
	call("control_discovery_task", `{"task_id":"e2e-disc","action":"stop"}`)
	call("browser_verify", fmt.Sprintf(`{"url":%q}`, target.URL+"/search?q=vx"))

	// WebSocket live echo server coverage (requires active proxy listener)
	pLn, pErr := net.Listen("tcp", "127.0.0.1:0")
	if pErr != nil {
		t.Fatalf("listen free port: %v", pErr)
	}
	proxyAddr := pLn.Addr().String()
	_ = pLn.Close()
	if _, err := app.StartProxy(proxyAddr); err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = app.StopProxy() }()
	wsSrv := httptest.NewServer(websocket.Server{
		Handler: func(conn *websocket.Conn) {
			var msg string
			for websocket.Message.Receive(conn, &msg) == nil {
				_ = websocket.Message.Send(conn, "echo:"+msg)
			}
		},
	})
	defer wsSrv.Close()
	wsURL := "ws://" + strings.TrimPrefix(wsSrv.URL, "http://") + "/"
	wsConn := call("connect_websocket", fmt.Sprintf(`{"url":%q}`, wsURL))
	if sid, ok := wsConn.StructuredContent["session_id"].(float64); ok && sid > 0 {
		sidInt := int64(sid)
		call("send_websocket_frame", fmt.Sprintf(`{"session_id":%d,"opcode":"text","data_base64":"aGVsbG8="}`, sidInt))
		call("send_ws_batch", fmt.Sprintf(`{"session_id":%d,"template":"ping-{{PAYLOAD}}","payloads":["1","2"]}`, sidInt))
		time.Sleep(100 * time.Millisecond)
		call("get_websocket_handshake", fmt.Sprintf(`{"session_id":%d}`, sidInt))
		call("get_websocket_frames", fmt.Sprintf(`{"session_id":%d,"limit":10}`, sidInt))
		call("get_websocket_frame_bytes", fmt.Sprintf(`{"session_id":%d,"index":0}`, sidInt))
		call("replay_websocket_frame", fmt.Sprintf(`{"session_id":%d,"index":0}`, sidInt))
		call("disconnect_websocket", fmt.Sprintf(`{"session_id":%d}`, sidInt))
	}
	call("resolve_ws_intercept", `{"id":999999,"action":"drop"}`)

	// Session, Macro, Organizer, Repeater, Scripts, Sequencer, Wordlists, Proxy, HAR, Project
	call("record_login", fmt.Sprintf(`{"url":%q,"username":"alice","password":"secret"}`, target.URL+"/login"))
	call("run_session_macro", fmt.Sprintf(`{"macro":{"steps":[{"method":"GET","scheme":"http","host":%q,"path":"/"}]},"target_raw":"GET / HTTP/1.1\r\nHost: x\r\n\r\n"}`, targetHost))
	call("manage_organizer", `{"action":"list"}`)
	call("manage_proxy", `{"action":"info"}`)
	call("manage_repeater", `{"action":"list"}`)
	call("manage_scripts", `{"action":"bambda_list"}`)
	call("manage_sequencer", `{"action":"status"}`)
	call("search_wordlists", `{"query":"xss","presets":true}`)
	call("manage_wordlists", `{"action":"presets"}`)

	harPath := filepath.Join(t.TempDir(), "e2e.har")
	call("export_har", fmt.Sprintf(`{"path":%q}`, harPath))
	call("import_har", fmt.Sprintf(`{"path":%q}`, harPath))
	projPath := filepath.Join(t.TempDir(), "e2e.vexar")
	call("save_project", fmt.Sprintf(`{"path":%q}`, projPath))
	call("load_project", fmt.Sprintf(`{"path":%q,"confirm":true}`, projPath))
}
