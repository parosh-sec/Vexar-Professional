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
		s.record(Activity{
			At: time.Now(), Tool: name, Action: describeCall(name, args),
			Result: firstLine(r), Error: r.IsError,
		})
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
	switch name {
	case "search_history":
		return s.searchHistory(args), true
	case "list_scan_jobs":
		return s.listScanJobs(), true
	case "cancel_scan_job":
		return s.cancelScanJob(args), true
	case "pause_scan_job":
		return s.pauseScanJob(args), true
	case "list_scan_activity":
		return s.listScanActivity(args), true
	case "list_scan_exchanges":
		return s.listScanExchanges(args), true
	case "get_scan_exchange":
		return s.getScanExchange(args), true
	case "list_flows":
		return s.listFlows(args), true
	case "get_flow":
		return s.getFlow(args), true
	case "get_flow_bytes":
		return s.getFlowBytes(args), true
	case "get_sitemap":
		return s.getSitemap(args), true
	case "list_findings":
		return s.listFindings(args), true
	case "get_scope":
		return s.getScope(), true
	case "send_request":
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.sendRequest(tctx, args), true
	case "active_scan":
		tctx, cancel := withToolTimeout(ctx, 3*time.Minute)
		defer cancel()
		return s.activeScan(tctx, args), true
	case "site_scan":
		tctx, cancel := withToolTimeout(ctx, 3*time.Minute)
		defer cancel()
		return s.siteScanTool(tctx, args), true
	case "add_finding":
		return s.addFinding(args), true
	case "annotate_flow":
		return s.annotateFlow(args), true
	case "set_finding_status":
		return s.setFindingStatus(args), true
	case "list_repeater_tabs":
		return s.listRepeaterTabs(), true
	case "get_repeater_tab":
		return s.getRepeaterTab(args), true
	case "create_repeater_tab":
		return s.createRepeaterTab(args), true
	case "update_repeater_request":
		return s.updateRepeaterRequest(args), true
	case "send_repeater_tab":
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.sendRepeaterTab(tctx, args), true
	case "list_websocket_sessions":
		return s.listWebSocketSessions(), true
	case "get_websocket_frames":
		return s.getWebSocketFrames(args), true
	case "get_websocket_frame_bytes":
		return s.getWebSocketFrameBytes(args), true
	case "ws_intercept":
		return s.wsInterceptTool(args), true
	case "oast_generate_payload":
		return s.oastGeneratePayload(args), true
	case "oast_get_interactions":
		return s.oastGetInteractions(args), true
	case "oast_clear_interactions":
		return s.oastClearInteractions(), true
	case "send_race_group":
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.sendRaceGroup(tctx, args), true
	case "get_tamper_script":
		return s.getTamperScript(), true
	case "set_tamper_script":
		return s.setTamperScript(args), true
	case "list_scope":
		return s.listScope(), true
	case "add_scope_rule":
		return s.addScopeRule(args), true
	case "start_intruder_attack":
		return s.startIntruderAttack(args), true
	case "intruder_stop":
		return s.stopIntruderTool(), true
	case "get_intruder_results":
		return s.getIntruderResults(args), true
	case "compare_flows":
		return s.compareFlows(args), true
	case "decode_jwt":
		return s.decodeJWT(args), true
	case "jwt_sign":
		return s.jwtSignTool(args), true
	case "jwt_verify":
		return s.jwtVerifyTool(args), true
	case "export_scan_report":
		return s.exportScanReportTool(args), true
	case "crawl_target":
		tctx, cancel := withToolTimeout(ctx, 3*time.Minute)
		defer cancel()
		return s.crawlTargetTool(tctx, args), true
	case "run_content_discovery":
		tctx, cancel := withToolTimeout(ctx, 3*time.Minute)
		defer cancel()
		return s.runContentDiscoveryTool(tctx, args), true
	case "run_bcheck":
		tctx, cancel := withToolTimeout(ctx, 2*time.Minute)
		defer cancel()
		return s.runBCheckTool(tctx, args), true
	case "configure_oast_responder":
		return s.configureOASTResponderTool(args), true
	case "list_organizer_items":
		return s.listOrganizerItemsTool(), true
	case "add_to_organizer":
		return s.addToOrganizerTool(args), true
	case "list_rules":
		return s.listRulesTool(), true
	case "add_rule":
		return s.addRuleTool(args), true
	case "get_session_state":
		return s.getSessionStateTool(), true
	case "set_cookie_jar":
		return s.setCookieJarTool(args), true
	case "send_websocket_frame":
		return s.sendWSFrameTool(args), true
	case "fuzz_websocket":
		return s.fuzzWebSocketTool(args), true
	case "run_auth_compare":
		tctx, cancel := withToolTimeout(ctx, 2*time.Minute)
		defer cancel()
		return s.runAuthCompareTool(tctx, args), true
	case "jwt_attack_variants":
		return s.jwtAttackVariantsTool(args), true
	case "jwt_crack_hmac":
		return s.jwtCrackHMACTool(args), true
	case "import_openapi":
		return s.importOpenAPITool(args), true
	case "import_graphql":
		return s.importGraphQLTool(args), true
	case "list_bchecks":
		return s.listBChecksTool(), true
	case "save_bchecks":
		return s.saveBChecksTool(args), true
	case "run_session_macro":
		tctx, cancel := withToolTimeout(ctx, 2*time.Minute)
		defer cancel()
		return s.runSessionMacroTool(tctx, args), true
	}
	return toolResult{}, false
}

// describeCall summarises a tool call for the activity log.
func describeCall(name string, args json.RawMessage) string {
	var a struct {
		ID       int64  `json:"id"`
		FlowID   int64  `json:"flow_id"`
		FromFlow int64  `json:"from_flow_id"`
		Filter   string `json:"filter"`
		Host     string `json:"host"`
		Raw      string `json:"raw"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Aggr     bool   `json:"aggressive"`
		Plus     bool   `json:"plus"`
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
	case "active_scan":
		kind := "an active scan"
		if a.Aggr {
			kind = "an aggressive active scan"
		}
		if a.Plus {
			kind += " with ActiveScan++ checks"
		}
		return fmt.Sprintf("Ran %s of flow #%d", kind, a.FlowID)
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
	case "list_scope":
		return "Listed scope configuration"
	case "add_scope_rule":
		return "Added scope rule"
	case "start_intruder_attack":
		return "Started Intruder attack"
	case "get_intruder_results":
		return "Read Intruder results"
	case "compare_flows":
		return "Compared two captured flows"
	case "decode_jwt":
		return "Decoded JWT claims"
	case "export_scan_report":
		return "Exported scan report"
	case "crawl_target":
		return "Crawled target"
	case "run_content_discovery":
		return "Ran content discovery"
	case "run_bcheck":
		return fmt.Sprintf("Ran BCheck on flow #%d", a.FlowID)
	case "configure_oast_responder":
		return "Configured local OAST responder"
	case "list_organizer_items":
		return "Listed Organizer items"
	case "add_to_organizer":
		return fmt.Sprintf("Added flow #%d to Organizer", a.FlowID)
	case "list_rules":
		return "Listed Match & Replace rules"
	case "add_rule":
		return "Added Match & Replace rule"
	case "get_session_state":
		return "Read session & cookie jar state"
	case "set_cookie_jar":
		return "Updated Cookie Jar state"
	case "send_websocket_frame":
		return "Sent live WebSocket frame"
	case "fuzz_websocket":
		return "Fuzzed WebSocket session"
	case "run_auth_compare":
		return "Ran Auth Compare BOLA matrix"
	case "jwt_attack_variants":
		return "Generated JWT attack variants"
	case "jwt_crack_hmac":
		return "Tested JWT HMAC secrets"
	case "import_openapi":
		return "Parsed OpenAPI specification"
	case "import_graphql":
		return "Parsed GraphQL introspection schema"
	case "list_bchecks":
		return "Listed active BCheck rules"
	case "save_bchecks":
		return "Saved active BCheck rules"
	case "run_session_macro":
		return "Executed session macro"
	case "site_scan":
		return fmt.Sprintf("Site-scanned host %s", a.Host)
	case "jwt_sign":
		return "Signed JWT token"
	case "jwt_verify":
		return "Verified JWT signature"
	case "ws_intercept":
		return "Managed WebSocket interception"
	case "intruder_stop":
		return "Stopped Intruder attack"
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
