package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

type toolResult struct {
	Content           []map[string]string `json:"content"`
	StructuredContent map[string]any      `json:"structuredContent,omitempty"`
	IsError           bool                `json:"isError,omitempty"`
}

func textResult(format string, a ...any) toolResult {
	return toolResult{Content: []map[string]string{{"type": "text", "text": fmt.Sprintf(format, a...)}}}
}

func errorResult(format string, a ...any) toolResult {
	r := textResult(format, a...)
	r.IsError = true
	return r
}

// callTool runs a tool and records it in the activity log; ok is false when
// the name is unknown.
func (s *Server) callTool(name string, args json.RawMessage) (toolResult, bool) {
	return s.callToolCtx(context.Background(), name, args)
}

// callToolCtx runs a tool under ctx (cancelling upstream IO cleanly when HTTP clients disconnect).
func (s *Server) callToolCtx(ctx context.Context, name string, args json.RawMessage) (toolResult, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}
	r, ok := s.runTool(ctx, name, args)
	if ok {
		activity := Activity{
			At: time.Now(), Tool: name, Action: describeCall(name, args),
			Result: firstLine(r), Error: r.IsError,
		}
		if !r.IsError && (name == "get_flow" || name == "get_flow_bytes") {
			var source struct {
				ID int64 `json:"id"`
			}
			if json.Unmarshal(args, &source) == nil && source.ID > 0 {
				activity.FlowID = source.ID
			}
		}
		if !r.IsError && name == "send_request" {
			activity.FlowID, _ = r.StructuredContent["flow_id"].(int64)
		}
		s.record(activity)
	}
	return r, ok
}

func withToolTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (s *Server) runTool(ctx context.Context, name string, args json.RawMessage) (toolResult, bool) {
	return s.dispatchTool(ctx, name, args)
}

// describeCall summarises a tool call for the activity log.
func describeCall(name string, args json.RawMessage) string {
	var a struct {
		ID        int64  `json:"id"`
		FlowID    int64  `json:"flow_id"`
		FromFlow  int64  `json:"from_flow_id"`
		Filter    string `json:"filter"`
		Host      string `json:"host"`
		Raw       string `json:"raw"`
		RawBase64 string `json:"raw_base64"`
		Title     string `json:"title"`
		Severity  string `json:"severity"`
		Aggr      bool   `json:"aggressive"`
		Plus      bool   `json:"plus"`
	}
	_ = json.Unmarshal(args, &a)
	switch name {
	case "list_flows":
		if a.Filter != "" {
			return fmt.Sprintf("Listed flows matching %q", a.Filter)
		}
		if a.Host != "" {
			return "Listed flows for " + a.Host
		}
		return "Listed flows"
	case "search_history":
		if a.Filter != "" {
			return fmt.Sprintf("Searched history for %q", a.Filter)
		}
		return "Searched Proxy History"
	case "get_flow":
		return fmt.Sprintf("Read flow #%d", a.ID)
	case "get_flow_bytes":
		return fmt.Sprintf("Read bytes of flow #%d", a.ID)
	case "get_sitemap":
		if a.Host != "" {
			return "Read the site map of " + a.Host
		}
		return "Read the site map"
	case "list_findings":
		return "Read findings"
	case "get_scope":
		return "Read the targets"
	case "send_request":
		if strings.TrimSpace(a.Raw) == "" && strings.TrimSpace(a.RawBase64) != "" {
			host := a.Host
			if host == "" && a.FromFlow != 0 {
				host = fmt.Sprintf("flow #%d's host", a.FromFlow)
			}
			return clip("Sent raw binary request to "+host, 200)
		}
		head, _, _ := strings.Cut(strings.ReplaceAll(strings.TrimLeft(a.Raw, "\r\n"), "\r\n", "\n"), "\n\n")
		line, _, _ := strings.Cut(head, "\n")
		method, target, _ := strings.Cut(strings.TrimSpace(line), " ")
		target, _, _ = strings.Cut(target, " ") // drop the HTTP version
		host := a.Host
		if host == "" {
			host = headerValue(strings.ReplaceAll(head, "\n", "\r\n"), "Host")
		}
		if host == "" && a.FromFlow != 0 {
			host = fmt.Sprintf("flow #%d's host", a.FromFlow)
		}
		return clip(fmt.Sprintf("Sent %s %s to %s", method, target, host), 200)
	case "add_finding":
		return fmt.Sprintf("Reported [%s] %s", strings.ToUpper(a.Severity), a.Title)
	case "annotate_flow":
		return fmt.Sprintf("Annotated flow #%d", a.ID)
	case "set_finding_status":
		return fmt.Sprintf("Triaged finding #%d", a.ID)
	case "list_repeater_tabs":
		return "Listed Repeater tabs"
	case "get_repeater_tab":
		return fmt.Sprintf("Read Repeater tab #%d", a.ID)
	case "create_repeater_tab":
		return fmt.Sprintf("Created Repeater tab from flow #%d", a.FromFlow)
	case "update_repeater_request":
		return fmt.Sprintf("Edited Repeater tab #%d", a.ID)
	case "send_repeater_tab":
		return fmt.Sprintf("Sent Repeater tab #%d", a.ID)
	case "list_websocket_sessions":
		return "Listed WebSocket sessions"
	case "get_websocket_frames":
		return "Read WebSocket frames"
	case "wait_for_ws_frame":
		return "Waited for WebSocket frame"
	case "oast_generate_payload":
		return "Generated OAST callback payload"
	case "oast_get_interactions":
		return "Checked OAST interactions"
	case "oast_clear_interactions":
		return "Cleared OAST interactions"
	case "send_race_group":
		return "Dispatched race condition attack"
	case "get_tamper_script":
		return "Read tamper script"
	case "set_tamper_script":
		return "Updated tamper script"
	case "add_scope_rule":
		return "Updated scope rules"
	case "configure_proxy":
		return "Configured global proxy"
	case "start_intruder_attack":
		return "Started Intruder attack"
	case "get_intruder_results":
		return "Read Intruder results"
	case "get_intruder_flow":
		return "Inspected Intruder result flow"
	case "list_intruder_payloads":
		return "Listed Intruder payload catalog"
	case "get_intruder_payload_list":
		return "Returned Intruder payload list"
	case "preview_payload_resolution":
		return "Previewed Intruder payload resolution"
	case "correlate_intruder_oast":
		return "Correlated Intruder results with OAST callbacks"
	case "verify_intruder_result":
		return "Verified Intruder result in headless Chromium"
	case "get_capabilities":
		return "Read MCP capabilities"
	case "run_idor_probe":
		return "Ran IDOR probe"
	case "jwt_crack_hmac":
		return "Cracked JWT HMAC secret"
	case "jwks_to_pem":
		return "Converted JWKS to PEM"
	case "get_ca_info":
		return "Read root CA info"
	case "export_root_ca":
		return "Exported root CA"
	case "install_ca":
		return "Installed root CA"
	case "regenerate_ca":
		return "Regenerated root CA"
	case "list_scan_profiles":
		return "Listed scan profiles"
	case "save_scan_profile":
		return "Saved scan profile"
	case "delete_scan_profile":
		return "Deleted scan profile"
	case "get_resource_pools":
		return "Read resource pools"
	case "set_resource_pools":
		return "Updated resource pools"
	case "get_custom_scan_rules":
		return "Read custom scan rules"
	case "set_custom_scan_rules":
		return "Updated custom scan rules"
	case "start_oast_local":
		return "Started local OAST responder"
	case "stop_oast_local":
		return "Stopped local OAST responder"
	case "get_oast_local_status":
		return "Read local OAST status"
	case "get_oast_responder":
		return "Read OAST responder config"
	case "set_oast_responder":
		return "Updated OAST responder config"
	case "sequencer_status":
		return "Read Sequencer status"
	case "sequencer_start_live":
		return "Started live Sequencer sampling"
	case "sequencer_stop":
		return "Stopped Sequencer"
	case "sequencer_export":
		return "Exported Sequencer samples"
	case "sequencer_import_samples":
		return "Imported Sequencer samples"
	case "sequencer_extract_from_history":
		return "Extracted Sequencer samples from history"
	case "record_login":
		return "Recorded login into the Cookie Jar"
	case "connect_websocket":
		return "Connected WebSocket client"
	case "disconnect_websocket":
		return "Disconnected WebSocket client"
	case "replay_websocket_frame":
		return "Replayed WebSocket frame"
	case "list_ws_intercept_queue":
		return "Listed held WebSocket frames"
	case "resolve_ws_intercept":
		return "Resolved held WebSocket frame"
	case "send_ws_batch":
		return "Sent WebSocket batch"
	case "arm_intercept":
		return "Armed intercept"
	case "cancel_armed_intercept":
		return "Cancelled armed intercept"
	case "get_armed_intercepts":
		return "Read armed intercepts"
	case "export_har":
		return "Exported HAR"
	case "import_har":
		return "Imported HAR"
	case "save_project":
		return "Saved project"
	case "load_project":
		return "Loaded project"
	case "generate_csrf_poc":
		return "Generated CSRF PoC"
	case "open_browser":
		return "Opened VEXAR browser"
	case "get_network_settings":
		return "Read network settings"
	case "set_network_settings":
		return "Updated network settings"
	case "start_extra_listener":
		return "Started extra listener"
	case "stop_extra_listener":
		return "Stopped extra listener"
	case "list_extra_listeners":
		return "Listed extra listeners"
	case "organizer_update":
		return "Updated Organizer item"
	case "organizer_delete":
		return "Deleted Organizer item"
	case "organizer_clear":
		return "Cleared Organizer"
	case "get_scan_defaults":
		return "Read scan defaults"
	case "set_scan_defaults":
		return "Updated scan defaults"
	case "get_scan_retention":
		return "Read scan retention"
	case "set_scan_retention":
		return "Updated scan retention"
	case "get_bambda_rules":
		return "Listed Bambda rules"
	case "set_bambda_rules":
		return "Updated Bambda rules"
	case "validate_bambda":
		return "Validated Bambda expression"
	case "get_performance_settings":
		return "Read performance settings"
	case "set_performance_settings":
		return "Updated performance settings"
	case "apply_performance_preset":
		return "Applied performance preset"
	case "get_cookie_jar_enabled":
		return "Read Cookie Jar state"
	case "set_cookie_jar_enabled":
		return "Toggled Cookie Jar"
	case "get_intercept_rules":
		return "Listed intercept rules"
	case "set_intercept_rules":
		return "Updated intercept rules"
	case "get_intercept_responses":
		return "Read response-intercept state"
	case "set_intercept_responses":
		return "Toggled response intercept"
	case "get_ws_intercept":
		return "Read WebSocket-intercept state"
	case "set_ws_intercept":
		return "Toggled WebSocket intercept"
	case "get_tamper_library":
		return "Listed tamper library"
	case "set_tamper_library":
		return "Updated tamper library"
	case "get_tamper_logs":
		return "Read tamper logs"
	case "clear_tamper_logs":
		return "Cleared tamper logs"
	case "test_tamper":
		return "Tested tamper script"
	case "close_repeater_tab":
		return "Closed Repeater tab"
	case "repeater_abort":
		return "Aborted Repeater request"
	case "send_repeater_group":
		return "Sent Repeater group"
	case "get_history_stats":
		return "Read history statistics"
	case "clear_history":
		return "Cleared history"
	case "test_scope_url":
		return "Tested URL against scope"
	case "sequencer_clear":
		return "Cleared Sequencer"
	case "preview_wordlist_file":
		return "Previewed wordlist file"
	case "load_wordlist_file":
		return "Loaded wordlist file"
	case "validate_history_query":
		return "Validated history query"
	case "import_openapi_to_repeater":
		return "Imported OpenAPI to Repeater"
	case "import_graphql_to_repeater":
		return "Imported GraphQL to Repeater"
	case "confirm_differential":
		return "Checked differential evidence"
	case "compare_flows":
		return "Compared two captured flows"
	case "decode_jwt":
		return "Decoded JWT claims"
	case "list_organizer_items":
		return "Listed Organizer items"
	case "add_to_organizer":
		return fmt.Sprintf("Added flow #%d to Organizer", a.FlowID)
	case "list_rules":
		return "Listed Match & Replace rules"
	case "add_rule":
		return "Updated Match & Replace rules"
	case "manage_session_rules":
		return "Updated session handling rules"
	case "intercept_control":
		return "Controlled Proxy Intercept"
	case "get_session_state":
		return "Read session & cookie jar state"
	case "set_cookie_jar":
		return "Updated Cookie Jar state"
	case "send_websocket_frame":
		return "Sent live WebSocket frame"
	case "run_auth_compare":
		return "Ran Auth Compare BOLA matrix"
	case "configure_auth_watch":
		return "Configured Live AuthZ Watch"
	case "get_auth_watch_results":
		return "Read Live AuthZ Watch results"
	case "get_active_scan_detail":
		return "Inspected active scan detail"
	case "export_finding_report":
		return "Exported finding Markdown report"
	case "jwt_attack_variants":
		return "Generated JWT attack variants"
	case "import_openapi":
		return "Parsed OpenAPI specification"
	case "import_graphql":
		return "Parsed GraphQL introspection schema"
	case "run_session_macro":
		return "Executed session macro"
	case "jwt_sign":
		return "Signed JWT token"
	case "jwt_verify":
		return "Verified JWT signature"
	case "intruder_stop":
		return "Stopped Intruder attack"
	case "grep_flows":
		return "Grepped captured flows"
	case "extract_attack_surface":
		return "Extracted attack surface"
	case "browser_verify":
		return "Verified exploit in headless Chromium"
	case "transform_data":
		return "Transformed payload data"
	}
	return name
}

func firstLine(r toolResult) string {
	if len(r.Content) == 0 {
		return ""
	}
	line, _, _ := strings.Cut(strings.TrimSpace(r.Content[0]["text"]), "\n")
	return clip(strings.TrimSuffix(line, ":"), 200)
}

// clip shortens s to at most n bytes without splitting a UTF-8 sequence.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
