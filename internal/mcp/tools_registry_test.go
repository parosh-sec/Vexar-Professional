package mcp

// TestEveryToolWithFakeData invokes every tool declared in toolDefs against a
// fully stubbed dependency set. It is the coverage net that catches a tool
// that panics, returns an error, or was added without a dispatch entry. Each
// subtest is independent: a fresh server and fixture per tool.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// argsFor returns tailored arguments for stateful tools; "" means {}.
var argsFor = map[string]func(s *Server) string{
	"get_flow":                fixed(`{"id":1}`),
	"get_flow_bytes":          fixed(`{"id":1,"part":"request"}`),
	"compare_flows":           fixed(`{"flow_a":1,"flow_b":2}`),
	"annotate_flow":           fixed(`{"id":1,"note":"reviewed","color":"blue"}`),
	"grep_flows":              fixed(`{"pattern":"users"}`),
	"extract_attack_surface":  fixed(`{}`),
	"confirm_differential":    fixed(`{"baseline_flow_id":1,"probe_flow_id":2,"pattern":"x"}`),
	"send_request":            fixed(`{"raw":"GET / HTTP/1.1\r\nHost: app.target.com\r\n\r\n","scheme":"https","host":"app.target.com"}`),
	"send_race_group":         fixed(`{"targets":[{"raw":"GET / HTTP/1.1\r\nHost: app.target.com\r\n\r\n","scheme":"https","host":"app.target.com"}],"mode":"single_packet"}`),
	"browser_verify":          fixed(`{"url":"https://app.target.com/"}`),
	"browser_navigate":        fixed(`{"url":"https://app.target.com/"}`),
	"browser_snapshot":        fixed(`{}`),
	"browser_interact":        fixed(`{"action":"click","selector":"a"}`),
	"browser_wait":            fixed(`{"kind":"idle","timeout_ms":100}`),
	"browser_eval":            fixed(`{"expression":"1+1"}`),
	"browser_state":           fixed(`{"action":"get"}`),
	"browser_screenshot":      fixed(`{}`),
	"get_intruder_flow":       fixed(`{"index":0}`),
	"filter_intruder_results": fixed(`{"run_id":"1"}`),
	"start_intruder_attack": func(s *Server) string {
		return `{"type":"sniper","scheme":"https","host":"app.target.com","template":"GET /?q=§1§ HTTP/1.1\r\nHost: app.target.com\r\n\r\n","payloads":[["x"]]}`
	},
	"control_intruder_run":      fixed(`{"action":"pause","run_id":"1"}`),
	"send_websocket_frame":      fixed(`{"session_id":1,"opcode":"text","data":"aGVsbG8="}`),
	"get_websocket_frames":      fixed(`{"session_id":1}`),
	"wait_for_ws_frame":         fixed(`{"session_id":1,"timeout_ms":100}`),
	"get_websocket_frame_bytes": fixed(`{"session_id":1,"index":0}`),
	"start_crawl_task":          fixed(`{"seed_url":"https://app.target.com/"}`),
	"control_crawl_task":        fixed(`{"action":"status"}`),
	"start_discovery_task":      fixed(`{"base_url":"https://app.target.com/"}`),
	"control_discovery_task":    fixed(`{"action":"status"}`),
	"run_passive_audit":         fixed(`{"seed":"app.target.com"}`),
	"add_finding":               fixed(`{"severity":"high","title":"Reflected XSS","detail":"q reflected","flow_id":1}`),
	"set_finding_status": func(s *Server) string {
		fs := s.deps.Scanner.Findings()
		if len(fs) == 0 {
			return `{"id":1,"status":"confirmed"}`
		}
		return fmt.Sprintf(`{"id":%d,"status":"confirmed"}`, fs[0].ID)
	},
	"set_tamper_script":    fixed(`{"script":"function onRequest(req) { req.setHeader(\"X-Test\", \"1\"); }"}`),
	"set_tamper_enabled":   fixed(`{"enabled":true}`),
	"add_rule":             fixed(`{"action":"add","name":"rule1","phase":"request","part":"headers","match":"X-Test: (.*)","replace":"X-Test: $1"}`),
	"manage_session_rules": fixed(`{"action":"list"}`),
	"add_to_organizer":     fixed(`{"flow_id":1,"title":"interesting"}`),
	"run_session_macro":    fixed(`{"macro":{"steps":[{"name":"login","scheme":"https","host":"app.target.com","raw":"GET /login HTTP/1.1\r\nHost: app.target.com\r\n\r\n","extractType":"regex","extractExpr":"csrf=([a-z0-9]+)","targetType":"query","targetKey":"csrf"}]},"target_raw":"GET / HTTP/1.1\r\nHost: app.target.com\r\n\r\n"}`),
	"send_repeater_tab": func(s *Server) string {
		return fmt.Sprintf(`{"id":%d}`, firstTabID(s))
	},
	"update_repeater_request": func(s *Server) string {
		return fmt.Sprintf(`{"id":%d,"raw":"GET /x HTTP/1.1\r\nHost: app.target.com\r\n\r\n"}`, firstTabID(s))
	},
	"get_repeater_tab": func(s *Server) string {
		return fmt.Sprintf(`{"id":%d}`, firstTabID(s))
	},
	"create_repeater_tab":        fixed(`{"from_flow_id":1}`),
	"decode_jwt":                 fixed(`{"token":"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."}`),
	"jwt_sign":                   fixed(`{"payload_json":"{\"sub\":\"1\"}","alg":"HS256","secret":"secret"}`),
	"jwt_verify":                 fixed(`{"token":"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.","secret":"secret"}`),
	"jwt_attack_variants":        fixed(`{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"}`),
	"jwt_crack_hmac":             fixed(`{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc","candidates":["secret"]}`),
	"jwks_to_pem":                fixed(`{"input":"{\"keys\":[{\"kty\":\"RSA\",\"n\":\"abc\",\"e\":\"AQAB\"}]}"}`),
	"import_openapi":             fixed(`{"spec_json":"{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"t\",\"version\":\"1\"},\"paths\":{\"/x\":{\"get\":{\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}"}`),
	"import_graphql":             fixed(`{"schema_json":"{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"name\":\"Query\",\"fields\":[{\"name\":\"me\",\"args\":[]}]}]}}}","endpoint_url":"https://app.target.com/graphql"}`),
	"run_auth_compare":           fixed(`{"flow_ids":[1],"roles":[{"name":"admin","cookie":"sid=abc"}]}`),
	"configure_auth_watch":       fixed(`{"enabled":false,"roles":[{"name":"anon","unauthenticated":true}]}`),
	"get_auth_watch_results":     fixed(`{"only_bypass":false,"limit":10}`),
	"oast_generate_payload":      fixed(`{}`),
	"configure_proxy":            fixed(`{"action":"status"}`),
	"intercept_control":          fixed(`{"action":"status"}`),
	"set_cookie_jar":             fixed(`{"enabled":true}`),
	"search_wordlists":           fixed(`{"root":"/tmp","query":"admin"}`),
	"export_har":                 fixed(`{"max_bytes":1000000}`),
	"import_har":                 fixed(`{"har":"{\"log\":{\"version\":\"1.2\",\"entries\":[]}}"}`),
	"save_project":               fixed(`{"path":"/tmp/opencode/test-project.vexar.db"}`),
	"load_project":               fixed(`{"path":"/tmp/opencode/test-project.vexar.db","confirm":true}`),
	"run_idor_probe":             fixed(`{"flow_ids":[1]}`),
	"send_ws_batch":              fixed(`{"session_id":1,"opcode":"text","payloads":["a","b"]}`),
	"generate_csrf_poc":          fixed(`{"flow_id":1}`),
	"add_scope_rule":             fixed(`{"action":"add","pattern":"app.target.com"}`),
	"get_intruder_payload_list":  fixed(`{"id":"xss_basic"}`),
	"list_active_scan_checks":    fixed(`{}`),
	"start_active_scan":          fixed(`{"flow_ids":[1],"preset":"balanced"}`),
	"list_active_scans":          fixed(`{}`),
	"get_active_scan_detail":     fixed(`{"run_id":"1","tx_limit":10}`),
	"export_finding_report":      fixed(`{"finding_id":1}`),
	"stop_active_scan":           fixed(`{"run_id":"1"}`),
	"set_live_scan_target":       fixed(`{"host":"app.target.com","preset":"balanced"}`),
	"remove_live_scan_target":    fixed(`{"host":"app.target.com"}`),
	"list_live_scan_targets":     fixed(`{}`),
	"save_scan_config":           fixed(`{"name":"nightly","preset":"deep","checks":["sqli"],"forced_points":["q=hello"]}`),
	"list_scan_configs":          fixed(`{}`),
	"delete_scan_config":         fixed(`{"name":"nightly"}`),
	"preview_payload_resolution": fixed(`{"refs":[{"id":"xss_basic"}]}`),
	"sequencer_analyze":          fixed(`{"samples":["abc123","def456","ghi789"]}`),
	"transform_data":             fixed(`{"input":"abc","op":"base64_encode"}`),
	"verify_intruder_result":     fixed(`{"index":0}`),
	"replay_websocket_frame":     fixed(`{"session_id":1,"index":0}`),
	"list_ws_intercept_queue":    fixed(`{}`),
	"resolve_ws_intercept":       fixed(`{"id":7,"action":"forward"}`),
	"record_login":               fixed(`{"url":"https://app.target.com/login","username":"wiener","password":"peter"}`),
	"get_websocket_handshake":    fixed(`{"session_id":1}`),
	"connect_websocket":          fixed(`{"url":"wss://app.target.com/socket"}`),
	"disconnect_websocket":       fixed(`{"session_id":1}`),
	"get_engagement_summary":     fixed(`{}`),
	"replay_with_role":           fixed(`{"flow_id":1,"strip_auth":true}`),
	"fuzz_parameter":             fixed(`{"flow_id":1,"location":"query","param_name":"id","vuln_classes":["sql-injection"]}`),
}

func fixed(args string) func(*Server) string {
	return func(*Server) string { return args }
}

func firstTabID(s *Server) int64 {
	if s.deps.Repeater == nil {
		return 1
	}
	tabs := s.deps.Repeater.Tabs()
	if len(tabs) == 0 {
		return 1
	}
	return tabs[0].ID
}

func TestEveryToolWithFakeData(t *testing.T) {
	names := make([]string, 0, len(toolDefs))
	for _, td := range toolDefs {
		names = append(names, td.Name)
	}
	sort.Strings(names)
	for _, name := range names {
		name := name
		t.Run(name, func(t *testing.T) {
			s := NewServer(fullFakeDeps(), func() Options {
				return Options{Level: LevelReadWrite, Budget: 10000, UnlimitedBudget: true, AllowScopeMutation: true, AllowDelete: true}
			})
			args := "{}"
			if fn, ok := argsFor[name]; ok {
				args = fn(s)
			}
			// Enforce the schema's required properties so a tool cannot pass
			// this suite with arguments its real clients could never send.
			for _, td := range toolDefs {
				if td.Name != name {
					continue
				}
				var argMap map[string]any
				if err := json.Unmarshal([]byte(args), &argMap); err != nil {
					t.Fatalf("%s: args are not a JSON object: %s", name, args)
				}
				required, _ := td.InputSchema["required"].([]string)
				for _, r := range required {
					if _, present := argMap[r]; !present {
						t.Fatalf("%s: args %s are missing schema-required %q", name, args, r)
					}
				}
			}
			res, ok := s.callTool(name, json.RawMessage(args))
			if !ok {
				t.Fatalf("%s was not dispatched (missing from tools_dispatch)", name)
			}
			if res.IsError {
				text := ""
				if len(res.Content) > 0 {
					text = res.Content[0]["text"]
				}
				t.Fatalf("%s returned an error with args %s: %s", name, args, text)
			}
			if len(res.Content) == 0 {
				t.Fatalf("%s returned no content", name)
			}
			if len(res.Content[0]["text"]) == 0 && res.StructuredContent == nil {
				t.Fatalf("%s returned empty content", name)
			}
		})
	}
}

// TestEveryToolHasDispatchEntry is implied by the loop above but stated
// explicitly: a definition without a dispatch case fails here even if the
// fake-data test is skipped.
func TestEveryToolHasDispatchEntry(t *testing.T) {
	s := NewServer(fullFakeDeps(), func() Options {
		return Options{Level: LevelReadWrite, Budget: 10000, UnlimitedBudget: true, AllowScopeMutation: true}
	})
	for _, td := range toolDefs {
		args := "{}"
		if fn, ok := argsFor[td.Name]; ok {
			args = fn(s)
		}
		if _, ok := s.callTool(td.Name, json.RawMessage(args)); !ok {
			t.Errorf("%s has a definition but no dispatch entry", td.Name)
		}
	}
}

var _ = strings.TrimSpace
