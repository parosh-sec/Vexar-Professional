package mcp

import (
	"context"
	"encoding/json"
	"sort"
)

// Handler is the implementation of one MCP tool. It receives the server so the
// registry can be built without capturing a specific instance.
type Handler func(ctx context.Context, s *Server, args json.RawMessage) toolResult

// toolEntry couples an advertised schema with its handler and activity label.
// The registry is the single source of truth: a tool exists only if it is in
// both toolDefs and handlerTable, and the contract tests enforce that.
type toolEntry struct {
	Def      tool
	Handler  Handler
	Describe func(args json.RawMessage) string
	Group    string
}

// registry is built once at init from toolDefs + handlerTable.
var registry map[string]*toolEntry

func buildRegistry() {
	registry = make(map[string]*toolEntry, len(toolDefs))
	for _, d := range toolDefs {
		if d.Name == "" {
			continue
		}
		d := d
		regName := d.Name
		registry[d.Name] = &toolEntry{
			Def: d,
			Describe: func(args json.RawMessage) string {
				return describeCall(regName, args)
			},
		}
	}
	for name, h := range handlerTable {
		name, h := name, h
		e, ok := registry[name]
		if !ok {
			// A handler without a schema is a bug, not a hidden tool. Keep it
			// out of the advertised list; the contract test reports it.
			registry[name] = &toolEntry{Handler: h}
			continue
		}
		e.Handler = h
	}
}

func init() {
	toolDefs = append(toolDefs, controlToolDefs...)
	buildRegistry()
}

// focusedPentestTools is the curated ~52-tool surface for AI pentesting when
// ToolProfile == "focused", omitting stateless terminal utilities and UI chores.
var focusedPentestTools = map[string]bool{
	// Recon, Traffic & Attack Surface
	"get_engagement_summary":   true,
	"manage_test_plan":         true,
	"get_scope":                true,
	"add_scope_rule":           true,
	"list_flows":               true,
	"search_history":           true,
	"grep_flows":               true,
	"get_flow":                 true,
	"get_flow_bytes":           true,
	"get_sitemap":              true,
	"extract_attack_surface":   true,
	"extract_target_discovery": true,
	// Replay, Smuggling, Race & Diff
	"send_request":         true,
	"send_race_group":      true,
	"confirm_differential": true,
	"compare_flows":        true,
	"intercept_control":    true,
	"create_repeater_tab":  true,
	"list_repeater_tabs":   true,
	"list_rules":           true,
	// AuthZ, IDOR & Sessions
	"run_auth_compare":       true,
	"replay_with_role":       true,
	"run_idor_probe":         true,
	"configure_auth_watch":   true,
	"get_auth_watch_results": true,
	"get_session_state":      true,
	"set_cookie_jar":         true,
	"record_login":           true,
	"run_session_macro":      true,
	"manage_session_rules":   true,
	// OAST
	"oast_generate_payload":   true,
	"oast_get_interactions":   true,
	"oast_poll":               true,
	"oast_clear_interactions": true,
	// Active/Passive Scanner, Crawler & Discovery
	"run_passive_audit":       true,
	"list_active_scan_checks": true,
	"start_active_scan":       true,
	"list_active_scans":       true,
	"get_active_scan_detail":  true,
	"export_finding_report":   true,
	"stop_active_scan":        true,
	"start_crawl_task":        true,
	"control_crawl_task":      true,
	"get_crawl_entries":       true,
	"start_discovery_task":    true,
	"control_discovery_task":  true,
	"get_discovery_entries":   true,
	// Intruder
	"fuzz_parameter":          true,
	"start_intruder_attack":   true,
	"get_intruder_results":    true,
	"filter_intruder_results": true,
	"get_intruder_flow":       true,
	"correlate_intruder_oast": true,
	"verify_intruder_result":  true,
	"control_intruder_run":    true,
	// Browser, WebSockets & Tamper
	"browser_verify":          true,
	"browser_navigate":        true,
	"browser_snapshot":        true,
	"browser_interact":        true,
	"browser_wait":            true,
	"browser_eval":            true,
	"browser_state":           true,
	"browser_screenshot":      true,
	"list_websocket_sessions": true,
	"get_websocket_frames":    true,
	"wait_for_ws_frame":       true,
	"connect_websocket":       true,
	"send_websocket_frame":    true,
	"send_ws_batch":           true,
	"get_tamper_script":       true,
	"set_tamper_script":       true,
	"set_tamper_enabled":      true,
	// Findings
	"list_findings":      true,
	"add_finding":        true,
	"set_finding_status": true,
}

// listTools returns the advertised schemas (sorted by name) from the registry.
func listTools() []tool {
	return listToolsForProfile("full")
}

// listToolsForProfile returns either all tools ("full") or the curated
// focused pentest subset ("focused").
func listToolsForProfile(profile string) []tool {
	focused := profile == "focused"
	out := make([]tool, 0, len(registry))
	for _, e := range registry {
		if e.Def.Name == "" {
			continue
		}
		if focused && !focusedPentestTools[e.Def.Name] {
			continue
		}
		out = append(out, e.Def)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// dispatchTool routes a tool name through the registry.
func (s *Server) dispatchTool(ctx context.Context, name string, args json.RawMessage) (toolResult, bool) {
	e, ok := registry[name]
	if !ok || e.Handler == nil {
		return toolResult{}, false
	}
	return e.Handler(ctx, s, args), true
}
