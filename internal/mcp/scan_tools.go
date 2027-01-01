package mcp

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
)

// Active scanner MCP tools. Mirrors the desktop Scanner: seeds are captured
// flows (or a raw request), checks/preset/pool come from the caller, and
// findings land in the shared Findings store.

func (s *Server) listActiveScanChecksTool(args json.RawMessage) toolResult {
	checks := make([]activescan.CheckMeta, 0)
	for _, c := range activescan.AllChecks() {
		checks = append(checks, activescan.MetaOf(c))
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("%d active check(s) available.", len(checks))}},
		StructuredContent: map[string]any{"checks": checks, "presets": activescan.Presets()},
	}
}

func (s *Server) startActiveScanTool(args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("start_active_scan requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.StartActiveScan == nil {
		return errorResult("active scanner not available in this session")
	}
	// MCP args are snake_case; activescan.Config tags are camelCase (Wails).
	var raw struct {
		Checks          []string `json:"checks"`
		Preset          string   `json:"preset"`
		PoolID          string   `json:"pool_id"`
		Concurrency     int      `json:"concurrency"`
		RequestsPerSec  int      `json:"requests_per_sec"`
		FlowIDs         []int64  `json:"flow_ids"`
		RawRequest      string   `json:"raw_request"`
		Scheme          string   `json:"scheme"`
		Host            string   `json:"host"`
		Name            string   `json:"name"`
		OASTDomain      string   `json:"oast_domain"`
		AttackerHost    string   `json:"attacker_host"`
		CrawlTaskID     string   `json:"crawl_task_id"`
		MaxSeeds        int      `json:"max_seeds"`
		ForcedPoints       []string `json:"forced_points"`
		IncludePointTypes  []string `json:"include_point_types"`
		ExcludeParams      []string `json:"exclude_params"`
		IncludeStateTokens     bool     `json:"include_state_tokens"`
		DisableAutoRefreshCSRF bool     `json:"disable_auto_refresh_csrf"`
		JWTPublicKeyPEM        string   `json:"jwt_public_key_pem"`
		JWKSURL            string   `json:"jwks_url"`
	}
	if err := json.Unmarshal(args, &raw); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	cfg := activescan.Config{
		Checks: raw.Checks, Preset: raw.Preset, PoolID: raw.PoolID,
		Concurrency: raw.Concurrency, RequestsPerSec: raw.RequestsPerSec,
		FlowIDs: raw.FlowIDs, RawRequest: raw.RawRequest,
		Scheme: raw.Scheme, Host: raw.Host, Name: raw.Name,
		OASTDomain: raw.OASTDomain, AttackerHost: raw.AttackerHost,
		CrawlTaskID: raw.CrawlTaskID, MaxSeeds: raw.MaxSeeds,
		JWTPublicKeyPEM: raw.JWTPublicKeyPEM, JWKSURL: raw.JWKSURL,
		ForcedPoints:       raw.ForcedPoints,
		IncludePointTypes:  raw.IncludePointTypes,
		ExcludeParams:      raw.ExcludeParams,
		IncludeStateTokens:     raw.IncludeStateTokens,
		DisableAutoRefreshCSRF: raw.DisableAutoRefreshCSRF,
	}
	cfg.RawRequest = s.secrets.unmask(cfg.RawRequest)
	if len(cfg.FlowIDs) == 0 && strings.TrimSpace(cfg.RawRequest) == "" && strings.TrimSpace(cfg.CrawlTaskID) == "" {
		return errorResult("provide flow_ids (captured flows to audit), crawl_task_id, or raw_request+scheme+host")
	}
	// Scope guard for raw seeds, matching Intruder behaviour.
	if strings.TrimSpace(cfg.RawRequest) != "" && cfg.Host != "" {
		scheme := cfg.Scheme
		if scheme == "" {
			scheme = "https"
		}
		if msg, ok := s.allowedURL(scheme, cfg.Host, requestPath([]byte(cfg.RawRequest))); !ok {
			return errorResult("%s", msg)
		}
	}
	if cfg.Concurrency < 0 {
		cfg.Concurrency = 0
	}
	if cfg.Concurrency > 50 {
		cfg.Concurrency = 50
	}
	if cfg.RequestsPerSec < 0 {
		cfg.RequestsPerSec = 0
	}
	runID, err := s.deps.StartActiveScan(cfg)
	if err != nil {
		return errorResult("start_active_scan: %s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Active scan %q started (preset %s). Poll list_active_scans; findings appear in Findings.", runID, activescan.PresetByID(cfg.Preset).ID)}},
		StructuredContent: map[string]any{"run_id": runID, "preset": activescan.PresetByID(cfg.Preset).ID},
	}
}

func (s *Server) listActiveScansTool(args json.RawMessage) toolResult {
	if s.deps.ListActiveScans == nil {
		return errorResult("active scanner not available in this session")
	}
	runs := s.deps.ListActiveScans()
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("%d active scan task(s).", len(runs))}},
		StructuredContent: map[string]any{"runs": runs},
	}
}

func (s *Server) getActiveScanDetailTool(args json.RawMessage) toolResult {
	if s.deps.GetActiveScanDetail == nil {
		return errorResult("active scan detail unavailable in this session")
	}
	var a struct {
		RunID   string `json:"run_id"`
		TxLimit int    `json:"tx_limit"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.RunID) == "" {
		return errorResult("run_id is required")
	}
	if a.TxLimit <= 0 || a.TxLimit > 200 {
		a.TxLimit = 50
	}
	snap, txs, err := s.deps.GetActiveScanDetail(strings.TrimSpace(a.RunID), a.TxLimit)
	if err != nil {
		return errorResult("get_active_scan_detail: %s", err.Error())
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": fmt.Sprintf(
			"Scan %s: stage=%s status=%s requests=%d/%d findings=%d transactions=%d",
			snap.Task.ID, snap.Task.Stage, snap.Task.Status,
			snap.Task.Counters.ResponsesReceived, snap.Task.Counters.RequestsDispatched,
			snap.Task.Findings, len(txs),
		)}},
		StructuredContent: map[string]any{"snapshot": snap, "transactions": txs},
	}
}

func (s *Server) exportFindingReportTool(args json.RawMessage) toolResult {
	if s.deps.ExportFindingReport == nil {
		return errorResult("export_finding_report unavailable in this session")
	}
	var a struct {
		FindingID int64 `json:"finding_id"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.FindingID <= 0 {
		return errorResult("finding_id must be a positive integer")
	}
	md, err := s.deps.ExportFindingReport(a.FindingID)
	if err != nil {
		return errorResult("export_finding_report: %s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": md}},
		StructuredContent: map[string]any{"finding_id": a.FindingID, "markdown": md},
	}
}

func (s *Server) setLiveScanTargetTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("set_live_scan_target requires read-and-test access")
	}
	if s.deps.SetLiveScanTarget == nil {
		return errorResult("live scan targets unavailable in this session")
	}
	var raw struct {
		Host           string   `json:"host"`
		Preset         string   `json:"preset"`
		Checks         []string `json:"checks"`
		PoolID         string   `json:"pool_id"`
		Concurrency    int      `json:"concurrency"`
		RequestsPerSec int      `json:"requests_per_sec"`
	}
	if err := json.Unmarshal(args, &raw); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	t := activescan.LiveScanTarget{
		Host: raw.Host, Preset: raw.Preset, Checks: raw.Checks, PoolID: raw.PoolID,
		Concurrency: raw.Concurrency, RequestsPerSec: raw.RequestsPerSec,
	}
	if err := s.deps.SetLiveScanTarget(t); err != nil {
		return errorResult("%s", err.Error())
	}
	return textResult("Live scan target enabled for %q.", raw.Host)
}

func (s *Server) removeLiveScanTargetTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("remove_live_scan_target requires read-and-test access")
	}
	if s.deps.RemoveLiveScanTarget == nil {
		return errorResult("live scan targets unavailable in this session")
	}
	var a struct {
		Host string `json:"host"`
	}
	_ = json.Unmarshal(args, &a)
	if err := s.deps.RemoveLiveScanTarget(strings.TrimSpace(a.Host)); err != nil {
		return errorResult("%s", err.Error())
	}
	return textResult("Live scan target removed for %q.", a.Host)
}

func (s *Server) listLiveScanTargetsTool(args json.RawMessage) toolResult {
	if s.deps.ListLiveScanTargets == nil {
		return errorResult("live scan targets unavailable in this session")
	}
	targets := s.deps.ListLiveScanTargets()
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("%d live scan target(s).", len(targets))}},
		StructuredContent: map[string]any{"targets": targets},
	}
}

func (s *Server) saveScanConfigTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("save_scan_config requires read-and-test access")
	}
	if s.deps.SaveScanConfig == nil {
		return errorResult("scan configuration library unavailable in this session")
	}
	var raw struct {
		Name            string   `json:"name"`
		Checks          []string `json:"checks"`
		Preset          string   `json:"preset"`
		PoolID          string   `json:"pool_id"`
		Concurrency     int      `json:"concurrency"`
		RequestsPerSec  int      `json:"requests_per_sec"`
		ForcedPoints    []string `json:"forced_points"`
		OASTDomain      string   `json:"oast_domain"`
		AttackerHost    string   `json:"attacker_host"`
		JWTPublicKeyPEM string   `json:"jwt_public_key_pem"`
		JWKSURL         string   `json:"jwks_url"`
	}
	if err := json.Unmarshal(args, &raw); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	cfg := activescan.Config{
		Checks: raw.Checks, Preset: raw.Preset, PoolID: raw.PoolID,
		Concurrency: raw.Concurrency, RequestsPerSec: raw.RequestsPerSec,
		ForcedPoints: raw.ForcedPoints, OASTDomain: raw.OASTDomain,
		AttackerHost: raw.AttackerHost, JWTPublicKeyPEM: raw.JWTPublicKeyPEM,
		JWKSURL: raw.JWKSURL,
	}
	saved, err := s.deps.SaveScanConfig(raw.Name, cfg)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Saved scan configuration %q.", saved.Name)}},
		StructuredContent: map[string]any{"saved": saved},
	}
}

func (s *Server) listScanConfigsTool(args json.RawMessage) toolResult {
	if s.deps.ListScanConfigs == nil {
		return errorResult("scan configuration library unavailable in this session")
	}
	list, err := s.deps.ListScanConfigs()
	if err != nil {
		return errorResult("%s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("%d saved scan configuration(s).", len(list))}},
		StructuredContent: map[string]any{"configs": list},
	}
}

func (s *Server) deleteScanConfigTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("delete_scan_config requires read-and-test access")
	}
	if s.deps.DeleteScanConfig == nil {
		return errorResult("scan configuration library unavailable in this session")
	}
	var a struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(args, &a)
	if err := s.deps.DeleteScanConfig(strings.TrimSpace(a.Name)); err != nil {
		return errorResult("%s", err.Error())
	}
	return textResult("Deleted scan configuration %q.", a.Name)
}

func (s *Server) stopActiveScanTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("stop_active_scan requires read-and-test access")
	}
	var a struct {
		RunID  string `json:"run_id"`
		Action string `json:"action"`
	}
	_ = json.Unmarshal(args, &a)
	id := strings.TrimSpace(a.RunID)
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "", "stop":
		if s.deps.StopActiveScan == nil {
			return errorResult("active scanner not available in this session")
		}
		if err := s.deps.StopActiveScan(id); err != nil {
			return errorResult("%s", err.Error())
		}
		return textResult("Stopped active scan %q.", a.RunID)
	case "pause":
		if s.deps.PauseActiveScan == nil {
			return errorResult("pause active scan not available in this session")
		}
		if err := s.deps.PauseActiveScan(id, true); err != nil {
			return errorResult("%s", err.Error())
		}
		return textResult("Paused active scan %q.", a.RunID)
	case "resume":
		if s.deps.PauseActiveScan == nil {
			return errorResult("resume active scan not available in this session")
		}
		if err := s.deps.PauseActiveScan(id, false); err != nil {
			return errorResult("%s", err.Error())
		}
		return textResult("Resumed active scan %q.", a.RunID)
	default:
		return errorResult("invalid action %q (want stop, pause, or resume)", a.Action)
	}
}
