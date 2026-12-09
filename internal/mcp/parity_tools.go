package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

func validateSafeMCPFilePath(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", fmt.Errorf("path is required")
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	parent := filepath.Dir(abs)
	if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
		abs = filepath.Join(resolvedParent, filepath.Base(abs))
	}
	for _, blocked := range []string{"/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/usr", "/bin", "/sbin", "/lib", "/var/run"} {
		if abs == blocked || strings.HasPrefix(abs, blocked+string(filepath.Separator)) {
			return "", fmt.Errorf("access to system directory %q is blocked", blocked)
		}
	}
	for _, dot := range []string{"/.ssh/", "/.gnupg/", "/.aws/", "/.kube/", "/.docker/", "/.config/"} {
		if strings.Contains(abs+"/", dot) {
			return "", fmt.Errorf("access to sensitive directory %q is blocked", strings.Trim(dot, "/"))
		}
	}
	return abs, nil
}

func jsonResult(v any) toolResult {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errorResult("cannot encode result: %v", err)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": string(raw)}},
		StructuredContent: map[string]any{"result": v},
	}
}

func (s *Server) startCrawlAuditTool(args json.RawMessage) toolResult {
	if s.deps.StartCrawlAudit == nil {
		return errorResult("Crawl & Audit is unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("start_crawl_audit requires read-and-test access in VEXAR's AI settings")
	}
	var req CrawlAuditRequest
	if err := json.Unmarshal(args, &req); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(req.SeedURL) == "" {
		return errorResult("seed_url is required")
	}
	u, uerr := url.Parse(strings.TrimSpace(req.SeedURL))
	if uerr != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errorResult("seed_url must be a valid http(s) URL")
	}
	if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}
	if msg, ok := s.reserveBudget(10); !ok {
		return errorResult("%s", msg)
	}
	if err := s.deps.StartCrawlAudit(req); err != nil {
		return errorResult("could not start Crawl & Audit: %v", err)
	}
	return textResult("Started Crawl & Audit for %s. Poll get_crawl_audit_state for phase changes.", req.SeedURL)
}

func (s *Server) controlCrawlAuditTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("control_crawl_audit requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "pause":
		if s.deps.PauseCrawlAudit == nil {
			return errorResult("pausing Crawl & Audit is unavailable in this session")
		}
		return jsonResult(s.deps.PauseCrawlAudit(true))
	case "resume":
		if s.deps.PauseCrawlAudit == nil {
			return errorResult("resuming Crawl & Audit is unavailable in this session")
		}
		return jsonResult(s.deps.PauseCrawlAudit(false))
	case "stop":
		if s.deps.StopCrawlAudit == nil {
			return errorResult("stopping Crawl & Audit is unavailable in this session")
		}
		s.deps.StopCrawlAudit()
		return textResult("Stopped Crawl & Audit.")
	case "proceed":
		if s.deps.ProceedCrawlToAudit == nil {
			return errorResult("proceeding to audit is unavailable in this session")
		}
		if s.deps.ProceedCrawlToAudit() {
			return textResult("Crawl finished; audit phase started.")
		}
		return textResult("Crawl is not ready to proceed yet.")
	default:
		return errorResult("action must be one of pause, resume, stop, proceed")
	}
}

func (s *Server) getCrawlAuditStateTool(args json.RawMessage) toolResult {
	if s.deps.GetCrawlAuditState == nil {
		return errorResult("Crawl & Audit state is unavailable in this session")
	}
	return jsonResult(s.deps.GetCrawlAuditState())
}

func (s *Server) runIDORProbeTool(args json.RawMessage) toolResult {
	if s.deps.RunIDORProbe == nil {
		return errorResult("IDOR probing is unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("run_idor_probe requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		FlowIDs []int64 `json:"flow_ids"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if len(a.FlowIDs) == 0 {
		return errorResult("flow_ids is required")
	}
	if s.deps.Store != nil {
		for _, id := range a.FlowIDs {
			if f, ok := s.deps.Store.Get(id); ok && f != nil {
				if msg, ok := s.allowedURL(f.Scheme, f.Host, f.Path); !ok {
					return errorResult("%s", msg)
				}
			}
		}
	}
	if msg, ok := s.reserveBudget(len(a.FlowIDs)); !ok {
		return errorResult("%s", msg)
	}
	n, err := s.deps.RunIDORProbe(a.FlowIDs)
	if err != nil {
		return errorResult("IDOR probe failed: %v", err)
	}
	return textResult("Queued %d IDOR probe(s) across %d flow(s).", n, len(a.FlowIDs))
}

func (s *Server) jwtCrackHMACTool(args json.RawMessage) toolResult {
	if s.deps.JWTCrackHMAC == nil {
		return errorResult("JWT HMAC cracking is unavailable in this session")
	}
	var a struct {
		Token      string   `json:"token"`
		Candidates []string `json:"candidates"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(a.Token) == "" {
		return errorResult("token is required")
	}
	res, err := s.deps.JWTCrackHMAC(a.Token, a.Candidates)
	if err != nil {
		return errorResult("JWT crack failed: %v", err)
	}
	if !res.Found {
		return jsonResult(map[string]any{"found": false, "message": "no candidate matched the signature"})
	}
	return jsonResult(map[string]any{"found": true, "secret": res.Secret})
}

func (s *Server) jwksToPEMTool(args json.RawMessage) toolResult {
	if s.deps.ParseJWKSToPEM == nil {
		return errorResult("JWKS conversion is unavailable in this session")
	}
	var a struct {
		Input string `json:"input"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	pems, err := s.deps.ParseJWKSToPEM(a.Input)
	if err != nil {
		return errorResult("JWKS parse failed: %v", err)
	}
	return jsonResult(map[string]any{"count": len(pems), "pem": pems})
}

func (s *Server) sendWSBatchTool(args json.RawMessage) toolResult {
	if s.deps.SendWSBatch == nil {
		return errorResult("WebSocket batch sending is unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("send_ws_batch requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		SessionID int64    `json:"session_id"`
		Opcode    string   `json:"opcode"`
		Payloads  []string `json:"payloads"`
		Template  string   `json:"template,omitempty"`
		DelayMs   int      `json:"delay_ms"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.SessionID <= 0 {
		return errorResult("session_id is required")
	}
	var (
		n   int
		err error
	)
	if a.Template != "" {
		if s.deps.SendWSBatchFuzz == nil {
			return errorResult("WebSocket batch fuzzing is unavailable in this session")
		}
		n, err = s.deps.SendWSBatchFuzz(a.SessionID, a.Opcode, a.Template, a.Payloads, a.DelayMs)
	} else {
		n, err = s.deps.SendWSBatch(a.SessionID, a.Opcode, a.Payloads, a.DelayMs)
	}
	if err != nil {
		return errorResult("WebSocket batch failed: %v", err)
	}
	return textResult("Queued %d WebSocket frame(s).", n)
}

func (s *Server) siteScanFromSchemaTool(args json.RawMessage) toolResult {
	if s.deps.SiteScanFromSchema == nil {
		return errorResult("schema-driven site scan is unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("site_scan_from_schema requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		SchemaJSON  string          `json:"schema_json"`
		IsGraphQL   bool            `json:"is_graphql"`
		EndpointURL string          `json:"endpoint_url"`
		Options     json.RawMessage `json:"options,omitempty"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(a.SchemaJSON) == "" {
		return errorResult("schema_json is required")
	}
	if strings.TrimSpace(a.EndpointURL) != "" {
		if u, uerr := url.Parse(strings.TrimSpace(a.EndpointURL)); uerr == nil && u.Host != "" {
			if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
				return errorResult("%s", msg)
			}
		}
	}
	if msg, ok := s.reserveBudget(15); !ok {
		return errorResult("%s", msg)
	}
	n, err := s.deps.SiteScanFromSchema(a.SchemaJSON, a.IsGraphQL, a.EndpointURL, a.Options)
	if err != nil {
		return errorResult("schema site scan failed: %v", err)
	}
	return textResult("Queued %d endpoint(s) from the schema for audit.", n)
}

// exportHARTool writes captured history as HAR to a path, or returns it inline
// when no path is supplied.
func (s *Server) exportHARTool(args json.RawMessage) toolResult {
	var a struct {
		Path     string `json:"path"`
		MaxBytes int    `json:"max_bytes"`
	}
	_ = json.Unmarshal(args, &a)
	if strings.TrimSpace(a.Path) != "" {
		if !s.canEdit() {
			return errorResult("export_har to a file path requires read-and-test access in VEXAR's AI settings")
		}
		safePath, err := validateSafeMCPFilePath(a.Path)
		if err != nil {
			return errorResult("HAR export path blocked: %v", err)
		}
		if s.deps.ExportHARToPath == nil {
			return errorResult("HAR export to a path is unavailable in this session")
		}
		if err := s.deps.ExportHARToPath(safePath); err != nil {
			return errorResult("HAR export failed: %v", err)
		}
		return textResult("Wrote HAR to %s.", safePath)
	}
	if s.deps.ExportHARData == nil {
		return errorResult("HAR export is unavailable in this session")
	}
	data, err := s.deps.ExportHARData()
	if err != nil {
		return errorResult("HAR export failed: %v", err)
	}
	limit := a.MaxBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	if len(data) > limit {
		return errorResult("HAR is %d bytes, over the %d-byte inline limit; pass a path to write it to disk", len(data), limit)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": string(data)}},
		StructuredContent: map[string]any{"har": string(data), "bytes": len(data)},
	}
}

// importHARTool loads HAR entries from a path or inline document.
func (s *Server) importHARTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("import_har requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		Path string `json:"path"`
		HAR  string `json:"har"`
	}
	_ = json.Unmarshal(args, &a)
	hasPath := strings.TrimSpace(a.Path) != ""
	if hasPath == (strings.TrimSpace(a.HAR) != "") {
		return errorResult("supply exactly one of path or har")
	}
	if hasPath {
		safePath, err := validateSafeMCPFilePath(a.Path)
		if err != nil {
			return errorResult("HAR import path blocked: %v", err)
		}
		if s.deps.ImportHARFromPath == nil {
			return errorResult("HAR import from a path is unavailable in this session")
		}
		if err := s.deps.ImportHARFromPath(safePath); err != nil {
			return errorResult("HAR import failed: %v", err)
		}
		return textResult("Imported HAR from %s.", safePath)
	}
	if s.deps.ImportHARData == nil {
		return errorResult("HAR import is unavailable in this session")
	}
	if err := s.deps.ImportHARData([]byte(a.HAR)); err != nil {
		return errorResult("HAR import failed: %v", err)
	}
	return textResult("Imported inline HAR (%d bytes).", len(a.HAR))
}

func (s *Server) saveProjectTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("save_project requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.SaveProjectToPath == nil {
		return errorResult("project saving is unavailable in this session")
	}
	var a struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal(args, &a)
	safePath, err := validateSafeMCPFilePath(a.Path)
	if err != nil {
		return errorResult("project save path blocked: %v", err)
	}
	if err := s.deps.SaveProjectToPath(safePath); err != nil {
		return errorResult("project save failed: %v", err)
	}
	return textResult("Saved project to %s.", safePath)
}

func (s *Server) loadProjectTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("load_project requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.LoadProjectFromPath == nil {
		return errorResult("project loading is unavailable in this session")
	}
	var a struct {
		Path    string `json:"path"`
		Confirm bool   `json:"confirm"`
	}
	_ = json.Unmarshal(args, &a)
	safePath, err := validateSafeMCPFilePath(a.Path)
	if err != nil {
		return errorResult("project load path blocked: %v", err)
	}
	if !a.Confirm {
		return errorResult("load_project replaces the current workspace; pass confirm=true to proceed")
	}
	if err := s.deps.LoadProjectFromPath(safePath); err != nil {
		return errorResult("project load failed: %v", err)
	}
	return textResult("Loaded project from %s.", safePath)
}

// handleParityDispatch routes desktop-parity tool names. It returns (result, true)
// when the name is handled.
func (s *Server) handleParityDispatch(ctx context.Context, name string, args json.RawMessage) (toolResult, bool) {
	switch name {
	case "start_crawl_audit":
		return s.startCrawlAuditTool(args), true
	case "control_crawl_audit":
		return s.controlCrawlAuditTool(args), true
	case "get_crawl_audit_state":
		return s.getCrawlAuditStateTool(args), true
	case "run_idor_probe":
		return s.runIDORProbeTool(args), true
	case "jwt_crack_hmac":
		return s.jwtCrackHMACTool(args), true
	case "jwks_to_pem":
		return s.jwksToPEMTool(args), true
	case "connect_websocket":
		return s.connectWebSocketTool(args), true
	case "disconnect_websocket":
		return s.disconnectWebSocketTool(args), true
	case "record_login":
		return s.recordLoginTool(ctx, args), true
	case "replay_websocket_frame":
		return s.replayWSFrameTool(args), true
	case "list_ws_intercept_queue":
		return s.listWSInterceptQueueTool(args), true
	case "resolve_ws_intercept":
		return s.resolveWSInterceptTool(args), true
	case "send_ws_batch":
		return s.sendWSBatchTool(args), true
	case "site_scan_from_schema":
		return s.siteScanFromSchemaTool(args), true
	case "export_har":
		return s.exportHARTool(args), true
	case "import_har":
		return s.importHARTool(args), true
	case "save_project":
		return s.saveProjectTool(args), true
	case "load_project":
		return s.loadProjectTool(args), true
	case "generate_csrf_poc":
		return s.generateCSRFPoCTool(args), true
	case "get_engagement_summary":
		return s.getEngagementSummaryTool(args), true
	case "replay_with_role":
		return s.replayWithRoleTool(ctx, args), true
	case "fuzz_parameter":
		return s.fuzzParameterTool(args), true
	}
	_ = ctx
	return toolResult{}, false
}
