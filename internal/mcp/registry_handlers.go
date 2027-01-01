package mcp

// Code generated from the historical dispatch switches; maintained by hand now.
// The registry is the single source of truth: every advertised tool must have
// exactly one handler here, and every handler must be advertised.

import (
	"context"
	"encoding/json"
	"time"
)

// handlerTable maps an MCP tool name to its implementation.
var handlerTable = map[string]Handler{
	"search_history": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.searchHistory(args) },
	"list_flows":     func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.listFlows(args) },
	"get_flow":       func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.getFlow(args) },
	"get_flow_bytes": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.getFlowBytes(args) },
	"get_sitemap":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.getSitemap(args) },
	"list_findings":  func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.listFindings(args) },
	"get_scope": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.getScope()
	},
	"send_request": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.sendRequest(tctx, args)
	},
	"add_finding":        func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.addFinding(args) },
	"annotate_flow":      func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.annotateFlow(args) },
	"set_finding_status": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.setFindingStatus(args) },
	"list_repeater_tabs": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.listRepeaterTabs()
	},
	"get_repeater_tab": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.getRepeaterTab(args) },
	"create_repeater_tab": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.createRepeaterTab(args)
	},
	"update_repeater_request": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.updateRepeaterRequest(args)
	},
	"send_repeater_tab": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.sendRepeaterTab(tctx, args)
	},
	"list_websocket_sessions": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.listWebSocketSessions()
	},
	"get_websocket_handshake": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getWebSocketHandshake(args)
	},
	"get_websocket_frames": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getWebSocketFrames(args)
	},
	"wait_for_ws_frame": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.waitForWSFrame(ctx, args)
	},
	"get_websocket_frame_bytes": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getWebSocketFrameBytes(args)
	},
	"oast_generate_payload": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.oastGeneratePayload(args)
	},
	"oast_get_interactions": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.oastGetInteractions(args)
	},
	"oast_clear_interactions": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.oastClearInteractions()
	},
	"send_race_group": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.sendRaceGroup(tctx, args)
	},
	"get_tamper_script": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.getTamperScript()
	},
	"set_tamper_script": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.setTamperScript(args) },
	"add_scope_rule":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.addScopeRule(args) },
	"configure_proxy": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.configureProxyTool(args)
	},
	"start_intruder_attack": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.startIntruderAttack(args)
	},
	"intruder_stop": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.stopIntruderTool(args) },
	"get_intruder_results": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getIntruderResults(args)
	},
	"get_intruder_flow": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.getIntruderFlow(args) },
	"correlate_intruder_oast": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.correlateIntruderOASTTool(args)
	},
	"verify_intruder_result": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 45*time.Second)
		defer cancel()
		return s.verifyIntruderResultTool(tctx, args)
	},
	"list_intruder_payloads": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.listIntruderPayloadsTool(args)
	},
	"get_intruder_payload_list": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getIntruderPayloadListTool(args)
	},
	"preview_payload_resolution": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.previewPayloadResolutionTool(args)
	},
	"compare_flows": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.compareFlows(args) },
	"decode_jwt":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.decodeJWT(args) },
	"jwt_sign":      func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.jwtSignTool(args) },
	"jwt_verify":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.jwtVerifyTool(args) },
	"list_organizer_items": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.listOrganizerItemsTool()
	},
	"add_to_organizer": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.addToOrganizerTool(args)
	},
	"list_rules": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.listRulesTool()
	},
	"add_rule": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.addRuleTool(args) },
	"manage_session_rules": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageSessionRulesTool(args)
	},
	"intercept_control": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.interceptControlTool(args)
	},
	"get_session_state": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		_ = ctx
		_ = args
		return s.getSessionStateTool()
	},
	"set_cookie_jar":       func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.setCookieJarTool(args) },
	"send_websocket_frame": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.sendWSFrameTool(args) },
	"run_auth_compare": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 2*time.Minute)
		defer cancel()
		return s.runAuthCompareTool(tctx, args)
	},
	"configure_auth_watch": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.configureAuthWatchTool(args)
	},
	"get_auth_watch_results": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getAuthWatchResultsTool(args)
	},
	"jwt_attack_variants": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.jwtAttackVariantsTool(args)
	},
	"import_openapi": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.importOpenAPITool(args)
	},
	"import_graphql": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.importGraphQLTool(args)
	},
	"run_session_macro": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 2*time.Minute)
		defer cancel()
		return s.runSessionMacroTool(tctx, args)
	},
	"grep_flows": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.grepFlowsTool(args) },
	"extract_attack_surface": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.extractAttackSurfaceTool(args)
	},
	"browser_verify": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 30*time.Second)
		defer cancel()
		return s.browserVerifyTool(tctx, args)
	},
	"browser_navigate": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 35*time.Second)
		defer cancel()
		return s.browserNavigateTool(tctx, args)
	},
	"browser_snapshot": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 15*time.Second)
		defer cancel()
		return s.browserSnapshotTool(tctx, args)
	},
	"browser_interact": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 30*time.Second)
		defer cancel()
		return s.browserInteractTool(tctx, args)
	},
	"browser_wait": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 35*time.Second)
		defer cancel()
		return s.browserWaitTool(tctx, args)
	},
	"browser_eval": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 20*time.Second)
		defer cancel()
		return s.browserEvalTool(tctx, args)
	},
	"browser_state": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 20*time.Second)
		defer cancel()
		return s.browserStateTool(tctx, args)
	},
	"browser_screenshot": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 20*time.Second)
		defer cancel()
		return s.browserScreenshotTool(tctx, args)
	},
	"transform_data": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.transformDataTool(args)
	},
	"start_crawl_task": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.startCrawlTaskTool(args)
	},
	"control_crawl_task": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.controlCrawlTaskTool(args)
	},
	"get_crawl_entries": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getCrawlEntriesTool(args)
	},
	"start_discovery_task": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		tctx, cancel := withToolTimeout(ctx, 2*time.Minute)
		defer cancel()
		return s.startDiscoveryTaskTool(tctx, args)
	},
	"control_discovery_task": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.controlDiscoveryTaskTool(args)
	},
	"get_discovery_entries": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getDiscoveryEntriesTool(args)
	},
	"search_wordlists": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.searchWordlistsTool(args)
	},
	"run_passive_audit": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.runPassiveAuditTool(args)
	},
	"list_active_scan_checks": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.listActiveScanChecksTool(args)
	},
	"start_active_scan": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.startActiveScanTool(args)
	},
	"list_active_scans": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.listActiveScansTool(args)
	},
	"get_active_scan_detail": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getActiveScanDetailTool(args)
	},
	"export_finding_report": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.exportFindingReportTool(args)
	},
	"stop_active_scan": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.stopActiveScanTool(args)
	},
	"set_live_scan_target": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.setLiveScanTargetTool(args)
	},
	"remove_live_scan_target": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.removeLiveScanTargetTool(args)
	},
	"list_live_scan_targets": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.listLiveScanTargetsTool(args)
	},
	"save_scan_config": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.saveScanConfigTool(args)
	},
	"list_scan_configs": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.listScanConfigsTool(args)
	},
	"delete_scan_config": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.deleteScanConfigTool(args)
	},
	"control_intruder_run": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.controlIntruderRunTool(args)
	},
	"filter_intruder_results": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.filterIntruderResultsTool(args)
	},
	"oast_poll": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.oastPollTool(args) },
	"set_tamper_enabled": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.setTamperEnabledTool(args)
	},
	"extract_target_discovery": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.extractTargetDiscoveryTool(args)
	},
	"sequencer_analyze": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.sequencerAnalyzeTool(args)
	},
	"confirm_differential": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.confirmDifferentialTool(args)
	},
	"get_capabilities": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getCapabilitiesTool(args)
	},
	"manage_test_plan": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageTestPlanTool(args)
	},
	"run_idor_probe": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.runIDORProbeTool(args) },
	"jwt_crack_hmac": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.jwtCrackHMACTool(args) },
	"jwks_to_pem":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.jwksToPEMTool(args) },
	"connect_websocket": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.connectWebSocketTool(args)
	},
	"disconnect_websocket": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.disconnectWebSocketTool(args)
	},
	"record_login": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.recordLoginTool(ctx, args)
	},
	"replay_websocket_frame": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.replayWSFrameTool(args)
	},
	"list_ws_intercept_queue": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.listWSInterceptQueueTool(args)
	},
	"resolve_ws_intercept": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.resolveWSInterceptTool(args)
	},
	"send_ws_batch": func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.sendWSBatchTool(args) },
	"export_har":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.exportHARTool(args) },
	"import_har":    func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.importHARTool(args) },
	"save_project":  func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.saveProjectTool(args) },
	"load_project":  func(ctx context.Context, s *Server, args json.RawMessage) toolResult { return s.loadProjectTool(args) },
	"generate_csrf_poc": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.generateCSRFPoCTool(args)
	},
	"get_engagement_summary": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.getEngagementSummaryTool(args)
	},
	"replay_with_role": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.replayWithRoleTool(ctx, args)
	},
	"fuzz_parameter": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.fuzzParameterTool(args)
	},
	"manage_proxy": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageProxyTool(args)
	},
	"manage_scripts": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageScriptsTool(args)
	},
	"manage_oast_local": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageOASTLocalTool(args)
	},
	"manage_wordlists": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageWordlistsTool(args)
	},
	"manage_sequencer": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageSequencerTool(args)
	},
	"manage_organizer": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageOrganizerTool(args)
	},
	"manage_repeater": func(ctx context.Context, s *Server, args json.RawMessage) toolResult {
		return s.manageRepeaterTool(args)
	},
}
