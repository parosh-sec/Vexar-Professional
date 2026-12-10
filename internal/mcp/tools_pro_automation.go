package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/sequencer"
)

func resolveAllowedWordlistPath(rootsFn func() []string, rawPath string, wantDir bool) (string, error) {
	cleaned := strings.TrimSpace(rawPath)
	if cleaned == "" {
		return "", nil
	}
	if rootsFn == nil {
		return "", fmt.Errorf("custom wordlist paths are disabled because no allowed wordlist roots are configured; use built-in preset names")
	}
	roots := rootsFn()
	if len(roots) == 0 {
		return "", fmt.Errorf("no local wordlist directories are configured/detected; add a SecLists folder in Desktop settings or use preset")
	}
	absTarget, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid wordlist path: %w", err)
	}
	resolvedTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return "", fmt.Errorf("wordlist path unavailable: %w", err)
	}
	info, err := os.Stat(resolvedTarget)
	if err != nil {
		return "", fmt.Errorf("wordlist path stat failed: %w", err)
	}
	if !wantDir && info.IsDir() {
		return "", fmt.Errorf("wordlist_path must be a file, not a directory")
	}
	if wantDir && !info.IsDir() {
		return "", fmt.Errorf("wordlist root must be a directory")
	}
	for _, root := range roots {
		absRoot, err := filepath.Abs(strings.TrimSpace(root))
		if err != nil {
			continue
		}
		resolvedRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			resolvedRoot = filepath.Clean(absRoot)
		}
		rel, err := filepath.Rel(resolvedRoot, resolvedTarget)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return resolvedTarget, nil
		}
	}
	return "", fmt.Errorf("wordlist path %q is outside configured wordlist directories", rawPath)
}

func (s *Server) normalizeTargetOrigin(rawURL string) (scheme, hostPort, path string, err error) {
	u, perr := url.Parse(strings.TrimSpace(rawURL))
	if perr != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", "", fmt.Errorf("valid http:// or https:// URL is required")
	}
	hostPort = u.Host
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		port := "443"
		if u.Scheme == "http" {
			port = "80"
		}
		hostPort = net.JoinHostPort(strings.Trim(u.Hostname(), "[]"), port)
	}
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	return u.Scheme, hostPort, reqPath, nil
}

func (s *Server) startCrawlTaskTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("start_crawl_task requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.StartCrawlTask == nil {
		return errorResult("crawler engine is unavailable in this session")
	}
	var a struct {
		TaskID            string   `json:"task_id"`
		SeedURL           string   `json:"seed_url"`
		Mode              string   `json:"mode"`
		MaxDepth          int      `json:"max_depth"`
		MaxPages          int      `json:"max_pages"`
		Concurrency       int      `json:"concurrency"`
		RateLimitMs       int      `json:"rate_limit_ms"`
		AutoThrottle      *bool    `json:"auto_throttle"`
		SkipStatic        *bool    `json:"skip_static"`
		ParseRobots       *bool    `json:"parse_robots"`
		ExcludePatterns   []string `json:"exclude_patterns"`
		SubmitForms       bool     `json:"submit_forms"`
		SubmitUnsafeForms bool     `json:"submit_unsafe_forms"`
		SubmitFiles       bool     `json:"submit_files"`
		MaxForms          int      `json:"max_forms"`
		FormMarker        string   `json:"form_marker"`
		FetchScripts      *bool    `json:"fetch_scripts"`
		MaxScripts        int      `json:"max_scripts"`
		ResumeURLs        []string `json:"resume_urls"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.SeedURL) == "" {
		return errorResult("seed_url is required")
	}
	scheme, hostPort, path, err := s.normalizeTargetOrigin(a.SeedURL)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	mode := strings.ToLower(strings.TrimSpace(a.Mode))
	if mode == "" {
		mode = "http"
	}
	if mode != "http" && mode != "browser" && mode != "passive" {
		return errorResult("invalid crawl mode %q (use http, browser, or passive)", a.Mode)
	}
	if mode != "passive" {
		if msg, ok := s.allowedURL(scheme, hostPort, path); !ok {
			return errorResult("%s", msg)
		}
		maxPages := a.MaxPages
		if maxPages <= 0 || maxPages > 500 {
			maxPages = 100
		}
		if msg, ok := s.reserveBudget(min(maxPages, 25)); !ok {
			return errorResult("%s", msg)
		}
	}
	taskID := strings.TrimSpace(a.TaskID)
	if taskID == "" {
		taskID = "mcp-crawl"
	}
	cfg := crawler.Config{
		SeedURL:           strings.TrimSpace(a.SeedURL),
		MaxDepth:          a.MaxDepth,
		MaxPages:          a.MaxPages,
		Concurrency:       a.Concurrency,
		RateLimitMs:       a.RateLimitMs,
		AutoThrottle:      a.AutoThrottle == nil || *a.AutoThrottle,
		SkipStatic:        a.SkipStatic == nil || *a.SkipStatic,
		ParseRobots:       a.ParseRobots == nil || *a.ParseRobots,
		PassiveOnly:       mode == "passive",
		UseBrowser:        mode == "browser",
		ExcludePatterns:   a.ExcludePatterns,
		SubmitForms:       a.SubmitForms,
		SubmitUnsafeForms: a.SubmitUnsafeForms,
		SubmitFiles:       a.SubmitFiles,
		MaxForms:          a.MaxForms,
		FormMarker:        a.FormMarker,
		FetchScripts:      a.FetchScripts == nil || *a.FetchScripts,
		MaxScripts:        a.MaxScripts,
		ResumeURLs:        a.ResumeURLs,
	}
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = 100
	}
	if err := s.deps.StartCrawlTask(taskID, cfg); err != nil {
		return errorResult("failed to start crawl task: %s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Started %s crawl task %q on %s. Poll control_crawl_task / get_crawl_entries.", mode, taskID, s.maskTarget(cfg.SeedURL))}},
		StructuredContent: map[string]any{"task_id": taskID, "mode": mode, "seed_url": s.maskTarget(cfg.SeedURL)},
	}
}

func (s *Server) controlCrawlTaskTool(args json.RawMessage) toolResult {
	if s.deps.GetCrawlProgress == nil {
		return errorResult("crawler engine is unavailable in this session")
	}
	var a struct {
		TaskID string `json:"task_id"`
		Action string `json:"action"`
	}
	_ = json.Unmarshal(args, &a)
	taskID := strings.TrimSpace(a.TaskID)
	if taskID == "" {
		taskID = "mcp-crawl"
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "status"
	}
	if action != "status" && !s.canEdit() {
		return errorResult("control_crawl_task (%s) requires read-and-test access in VEXAR's AI settings", action)
	}
	var prog crawler.Progress
	switch action {
	case "status":
		prog = s.deps.GetCrawlProgress(taskID)
	case "pause", "resume":
		if s.deps.PauseCrawlTask == nil {
			return errorResult("crawl pause/resume unavailable")
		}
		prog = s.deps.PauseCrawlTask(taskID, action == "pause")
	case "stop":
		if s.deps.StopCrawlTask == nil {
			return errorResult("crawl stop unavailable")
		}
		s.deps.StopCrawlTask(taskID)
		prog = s.deps.GetCrawlProgress(taskID)
	case "clear":
		if s.deps.ClearCrawlTaskLog == nil {
			return errorResult("crawl clear unavailable")
		}
		s.deps.ClearCrawlTaskLog(taskID)
		prog = s.deps.GetCrawlProgress(taskID)
	default:
		return errorResult("unknown action %q (use status, pause, resume, stop, or clear)", a.Action)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Crawl task %q (%s): status=%s visited=%d queued=%d found=%d mode=%s", taskID, action, prog.Status, prog.Visited, prog.Queued, prog.Found, prog.Mode)}},
		StructuredContent: map[string]any{"task_id": taskID, "progress": prog},
	}
}

func (s *Server) getCrawlEntriesTool(args json.RawMessage) toolResult {
	if s.deps.GetCrawlEntries == nil {
		return errorResult("crawler entries unavailable in this session")
	}
	var a struct {
		TaskID  string `json:"task_id"`
		EntryID int64  `json:"entry_id"`
		Offset  int    `json:"offset"`
		Limit   int    `json:"limit"`
		MaxBody *int   `json:"max_body_bytes"`
	}
	_ = json.Unmarshal(args, &a)
	taskID := strings.TrimSpace(a.TaskID)
	if taskID == "" {
		taskID = "mcp-crawl"
	}
	if a.EntryID > 0 {
		if s.deps.GetCrawlEntry == nil {
			return errorResult("crawl entry detail unavailable")
		}
		d, err := s.deps.GetCrawlEntry(taskID, a.EntryID)
		if err != nil {
			return errorResult("%s", err.Error())
		}
		reqRaw, respRaw := d.RequestRaw, d.ResponseRaw
		if s.maskingEnabled() {
			d.URL = s.maskTarget(d.URL)
			reqRaw = s.secrets.maskMessage(reqRaw)
			respRaw = s.secrets.maskMessage(respRaw)
		}
		capBytes := s.maxBody(a.MaxBody)
		return toolResult{
			Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("Crawl entry #%d %s %s -> HTTP %d (%d B)\n\n%s\n\n%s",
				d.ID, d.Method, d.URL, d.StatusCode, d.Length,
				wrapUntrustedBlock("HTTP_REQUEST", clip(reqRaw, capBytes)),
				wrapUntrustedBlock("HTTP_RESPONSE", clip(respRaw, capBytes)),
			)}},
			StructuredContent: map[string]any{"entry": d, "request_raw": clip(reqRaw, capBytes), "response_raw": clip(respRaw, capBytes)},
		}
	}
	if a.Offset < 0 {
		a.Offset = 0
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	all := s.deps.GetCrawlEntries(taskID)
	total := len(all)
	if a.Offset > total {
		a.Offset = total
	}
	page := all[a.Offset:]
	if len(page) > a.Limit {
		page = page[:a.Limit]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Crawl task %q: %d entry(s) total (showing %d from %d):\n", taskID, total, len(page), a.Offset)
	for i := range page {
		if s.maskingEnabled() {
			page[i].URL = s.maskTarget(page[i].URL)
		}
		fmt.Fprintf(&b, "- #%d [%s] %s %s -> HTTP %d (%d B, %d ms, +%d links, flow=#%d)\n",
			page[i].ID, page[i].Kind, page[i].Method, page[i].URL, page[i].StatusCode, page[i].Length, page[i].DurationMs, page[i].LinksFound, page[i].FlowID)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"task_id": taskID, "total": total, "entries": page},
	}
}

func (s *Server) startDiscoveryTaskTool(ctx context.Context, args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("start_discovery_task requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.RunDiscoveryTask == nil {
		return errorResult("content discovery engine is unavailable in this session")
	}
	var a DiscoveryTaskRequest
	var wrapper struct {
		TaskID string `json:"task_id"`
		Wait   bool   `json:"wait"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	_ = json.Unmarshal(args, &wrapper)
	scheme, hostPort, path, err := s.normalizeTargetOrigin(a.BaseURL)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	if msg, ok := s.allowedURL(scheme, hostPort, path); !ok {
		return errorResult("%s", msg)
	}
	if a.MaxRequests <= 0 || a.MaxRequests > 5000 {
		a.MaxRequests = 250
	}
	taskID := strings.TrimSpace(wrapper.TaskID)
	if taskID == "" {
		taskID = "mcp-discovery"
	}
	if a.Preset == "" && a.WordlistPath == "" && len(a.CustomPaths) == 0 {
		a.Preset = "common"
	}
	if strings.TrimSpace(a.WordlistPath) != "" {
		safePath, err := resolveAllowedWordlistPath(s.deps.AllowedWordlistRoots, a.WordlistPath, false)
		if err != nil {
			return errorResult("%s", err.Error())
		}
		a.WordlistPath = safePath
	}
	if msg, ok := s.reserveBudget(min(a.MaxRequests, 50)); !ok {
		return errorResult("%s", msg)
	}
	if !wrapper.Wait {
		go func() {
			_, _ = s.deps.RunDiscoveryTask(taskID, a)
		}()
		return toolResult{
			Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Started Content Discovery task %q against %s (preset=%q, max_requests=%d). Poll control_discovery_task / get_discovery_entries.", taskID, s.maskTarget(a.BaseURL), a.Preset, a.MaxRequests)}},
			StructuredContent: map[string]any{"task_id": taskID, "base_url": s.maskTarget(a.BaseURL), "preset": a.Preset},
		}
	}
	hits, err := s.deps.RunDiscoveryTask(taskID, a)
	if err != nil && err != context.Canceled {
		return errorResult("discovery failed: %s", err.Error())
	}
	if s.maskingEnabled() {
		for i := range hits {
			hits[i].URL = s.maskTarget(hits[i].URL)
		}
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Discovery task %q finished with %d hit(s).", taskID, len(hits))}},
		StructuredContent: map[string]any{"task_id": taskID, "hits": hits},
	}
}

func (s *Server) controlDiscoveryTaskTool(args json.RawMessage) toolResult {
	if s.deps.GetDiscoveryProgress == nil {
		return errorResult("content discovery engine unavailable")
	}
	var a struct {
		TaskID string `json:"task_id"`
		Action string `json:"action"`
	}
	_ = json.Unmarshal(args, &a)
	taskID := strings.TrimSpace(a.TaskID)
	if taskID == "" {
		taskID = "mcp-discovery"
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "status"
	}
	if action != "status" && !s.canEdit() {
		return errorResult("control_discovery_task (%s) requires read-and-test access", action)
	}
	var prog DiscoveryTaskProgress
	switch action {
	case "status":
		prog = s.deps.GetDiscoveryProgress(taskID)
	case "pause", "resume":
		if s.deps.PauseDiscoveryTask == nil {
			return errorResult("discovery pause/resume unavailable")
		}
		prog = s.deps.PauseDiscoveryTask(taskID, action == "pause")
	case "stop":
		if s.deps.StopDiscoveryTask == nil {
			return errorResult("discovery stop unavailable")
		}
		s.deps.StopDiscoveryTask(taskID)
		prog = s.deps.GetDiscoveryProgress(taskID)
	case "clear":
		if s.deps.ClearDiscoveryTaskLog == nil {
			return errorResult("discovery clear unavailable")
		}
		s.deps.ClearDiscoveryTaskLog(taskID)
		prog = s.deps.GetDiscoveryProgress(taskID)
	default:
		return errorResult("unknown action %q", a.Action)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Discovery task %q (%s): status=%s done=%d/%d hits=%d", taskID, action, prog.Status, prog.Done, prog.Total, prog.Found)}},
		StructuredContent: map[string]any{"task_id": taskID, "progress": prog},
	}
}

func (s *Server) getDiscoveryEntriesTool(args json.RawMessage) toolResult {
	if s.deps.GetDiscoveryEntries == nil {
		return errorResult("discovery entries unavailable")
	}
	var a struct {
		TaskID   string `json:"task_id"`
		EntryID  int64  `json:"entry_id"`
		OnlyHits bool   `json:"only_hits"`
		Offset   int    `json:"offset"`
		Limit    int    `json:"limit"`
		MaxBody  *int   `json:"max_body_bytes"`
	}
	_ = json.Unmarshal(args, &a)
	taskID := strings.TrimSpace(a.TaskID)
	if taskID == "" {
		taskID = "mcp-discovery"
	}
	if a.EntryID > 0 {
		if s.deps.GetDiscoveryEntry == nil {
			return errorResult("discovery entry detail unavailable")
		}
		d, err := s.deps.GetDiscoveryEntry(taskID, a.EntryID)
		if err != nil {
			return errorResult("%s", err.Error())
		}
		reqRaw, respRaw := d.RequestRaw, d.ResponseRaw
		if s.maskingEnabled() {
			d.URL = s.maskTarget(d.URL)
			reqRaw = s.secrets.maskMessage(reqRaw)
			respRaw = s.secrets.maskMessage(respRaw)
		}
		capBytes := s.maxBody(a.MaxBody)
		return toolResult{
			Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("Discovery entry #%d [%s] %s -> HTTP %d (%d B)\n\n%s\n\n%s",
				d.ID, d.Kind, d.URL, d.StatusCode, d.Length,
				wrapUntrustedBlock("HTTP_REQUEST", clip(reqRaw, capBytes)),
				wrapUntrustedBlock("HTTP_RESPONSE", clip(respRaw, capBytes)),
			)}},
			StructuredContent: map[string]any{"entry": d, "request_raw": clip(reqRaw, capBytes), "response_raw": clip(respRaw, capBytes)},
		}
	}
	all := s.deps.GetDiscoveryEntries(taskID)
	if a.OnlyHits {
		filtered := all[:0]
		for _, item := range all {
			if item.Kind == "hit" {
				filtered = append(filtered, item)
			}
		}
		all = filtered
	}
	total := len(all)
	if a.Offset < 0 {
		a.Offset = 0
	}
	if a.Offset > total {
		a.Offset = total
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	page := all[a.Offset:]
	if len(page) > a.Limit {
		page = page[:a.Limit]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Discovery task %q: %d entry(s) (showing %d from %d):\n", taskID, total, len(page), a.Offset)
	for i := range page {
		if s.maskingEnabled() {
			page[i].URL = s.maskTarget(page[i].URL)
		}
		fmt.Fprintf(&b, "- #%d [%s] %s -> HTTP %d (%d B, %d ms)\n", page[i].ID, page[i].Kind, page[i].Path, page[i].StatusCode, page[i].Length, page[i].DurationMs)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"task_id": taskID, "total": total, "entries": page},
	}
}

func (s *Server) searchWordlistsTool(args json.RawMessage) toolResult {
	var a struct {
		Root     string `json:"root"`
		Category string `json:"category"`
		Query    string `json:"query"`
		Presets  bool   `json:"presets"`
	}
	_ = json.Unmarshal(args, &a)
	if a.Presets || (a.Query == "" && a.Category == "" && a.Root == "" && s.deps.GetDiscoveryPresets != nil) {
		var presets map[string][]string
		if s.deps.GetDiscoveryPresets != nil {
			presets = s.deps.GetDiscoveryPresets()
		}
		if a.Presets || s.deps.SearchWordlists == nil {
			names := make([]string, 0, len(presets))
			for k, v := range presets {
				names = append(names, fmt.Sprintf("%s (%d paths)", k, len(v)))
			}
			return toolResult{
				Content:           []map[string]string{{"type": "text", "text": "Built-in Discovery presets: " + strings.Join(names, ", ")}},
				StructuredContent: map[string]any{"presets": presets},
			}
		}
	}
	if s.deps.SearchWordlists == nil {
		return errorResult("SecLists/wordlists search is unavailable")
	}
	root := strings.TrimSpace(a.Root)
	if root != "" {
		safeRoot, err := resolveAllowedWordlistPath(s.deps.AllowedWordlistRoots, root, true)
		if err != nil {
			return errorResult("%s", err.Error())
		}
		root = safeRoot
	} else if s.deps.AllowedWordlistRoots != nil {
		roots := s.deps.AllowedWordlistRoots()
		if len(roots) > 0 {
			root = roots[0]
		}
	}
	if root == "" {
		return errorResult("no SecLists/wordlists directory available; pass presets=true for built-in presets")
	}
	items, totalMatched, totalIndexed, err := s.deps.SearchWordlists(root, a.Category, a.Query)
	if err != nil {
		return errorResult("wordlist search failed: %s", err.Error())
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Matched %d wordlist(s) out of %d indexed:\n", totalMatched, totalIndexed)
	for _, it := range items {
		fmt.Fprintf(&b, "- [%s] %s (%d B) -> %s\n", it.Category, it.RelPath, it.SizeBytes, it.Path)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"items": items, "total_matched": totalMatched, "total_indexed": totalIndexed},
	}
}

func (s *Server) runPassiveAuditTool(args json.RawMessage) toolResult {
	if s.deps.RunPassiveAudit == nil {
		return errorResult("passive audit is unavailable")
	}
	var a struct {
		Target           string `json:"target"`
		ExtractDiscovery bool   `json:"extract_discovery"`
	}
	_ = json.Unmarshal(args, &a)
	inspected, newFindings, err := s.deps.RunPassiveAudit(a.Target)
	if err != nil {
		return errorResult("passive audit failed: %s", err.Error())
	}
	var artifacts int
	if a.ExtractDiscovery && s.deps.ExtractTargetSecrets != nil {
		artifacts = len(s.deps.ExtractTargetSecrets())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Passive audit inspected %d captured flow(s): %d new finding(s), %d extracted artifact(s).", inspected, newFindings, artifacts)}},
		StructuredContent: map[string]any{"flows_inspected": inspected, "new_findings": newFindings, "artifacts_count": artifacts},
	}
}

func (s *Server) controlIntruderRunTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("control_intruder_run requires read-and-test access")
	}
	var a struct {
		RunID  string `json:"run_id"`
		Action string `json:"action"`
	}
	_ = json.Unmarshal(args, &a)
	action := strings.ToLower(strings.TrimSpace(a.Action))
	switch action {
	case "pause", "resume":
		if s.deps.PauseIntruderRun == nil {
			return errorResult("intruder pause/resume unavailable")
		}
		if err := s.deps.PauseIntruderRun(strings.TrimSpace(a.RunID), action == "pause"); err != nil {
			return errorResult("%s", err.Error())
		}
		return textResult("Intruder run %q %sd.", a.RunID, action)
	case "stop":
		if s.deps.StopIntruderRun != nil {
			s.deps.StopIntruderRun(strings.TrimSpace(a.RunID))
			return textResult("Stopped Intruder run %q.", a.RunID)
		}
		return errorResult("intruder stop unavailable")
	case "close":
		if s.deps.CloseIntruderRun == nil {
			return errorResult("intruder close unavailable")
		}
		if err := s.deps.CloseIntruderRun(strings.TrimSpace(a.RunID)); err != nil {
			return errorResult("%s", err.Error())
		}
		return textResult("Closed Intruder run %q.", a.RunID)
	default:
		return errorResult("unknown action %q (use pause, resume, stop, or close)", a.Action)
	}
}

func (s *Server) filterIntruderResultsTool(args json.RawMessage) toolResult {
	if s.deps.FilterIntruderRun == nil {
		return errorResult("Intruder backend full-text filtering unavailable")
	}
	var a struct {
		RunID      string `json:"run_id"`
		Query      string `json:"query"`
		Regex      bool   `json:"regex"`
		Scope      string `json:"scope"`
		MatchOnly  bool   `json:"match_only"`
		HasExtract bool   `json:"has_extract"`
		StatusExpr string `json:"status_expr"`
		Offset     int    `json:"offset"`
		Limit      int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &a)
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	all, err := s.deps.FilterIntruderRun(strings.TrimSpace(a.RunID), IntruderFilterRequest{
		Query: a.Query, Regex: a.Regex, Scope: a.Scope, MatchOnly: a.MatchOnly,
		HasExtract: a.HasExtract, StatusExpr: a.StatusExpr, Offset: max(0, a.Offset), Limit: a.Limit,
	})
	if err != nil {
		return errorResult("filter failed: %s", err.Error())
	}
	total := len(all)
	off := min(max(0, a.Offset), total)
	page := all[off:]
	if len(page) > a.Limit {
		page = page[:a.Limit]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Filtered Intruder results: %d matched (showing %d from offset %d):\n", total, len(page), off)
	for i := range page {
		r := &page[i]
		if s.maskingEnabled() {
			for j := range r.Payloads {
				r.Payloads[j] = s.secrets.mask(r.Payloads[j])
			}
			r.Extracted = s.secrets.maskPayload(r.Extracted)
		}
		fmt.Fprintf(&b, "- #%d HTTP %d (%d B, %d ms) matched=%v payloads=%q extract=%q\n",
			r.Index, r.StatusCode, r.Length, r.DurationMs, r.Matched, strings.Join(r.Payloads, "|"), r.Extracted)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"total": total, "results": page},
	}
}

func (s *Server) oastPollTool(args json.RawMessage) toolResult {
	var a struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(args, &a)
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "poll"
	}
	switch action {
	case "status":
		if s.deps.OASTGetStatus == nil {
			return errorResult("OAST status unavailable")
		}
		st := s.deps.OASTGetStatus()
		b, _ := json.MarshalIndent(st, "", "  ")
		return toolResult{Content: []map[string]string{{"type": "text", "text": string(b)}}, StructuredContent: st}
	case "payloads":
		if s.deps.OASTGetPayloads == nil {
			return errorResult("OAST payload list unavailable")
		}
		list := s.deps.OASTGetPayloads()
		return toolResult{
			Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("%d generated OAST payload(s).", len(list))}},
			StructuredContent: map[string]any{"payloads": list},
		}
	case "poll":
		if s.deps.OASTPoll == nil {
			return errorResult("OAST polling unavailable")
		}
		n, err := s.deps.OASTPoll()
		if err != nil {
			return errorResult("OAST poll failed: %s", err.Error())
		}
		return toolResult{
			Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("OAST poll fetched %d new interaction(s).", n)}},
			StructuredContent: map[string]any{"fetched": n},
		}
	default:
		return errorResult("unknown action %q (use poll, status, or payloads)", a.Action)
	}
}

func (s *Server) setTamperEnabledTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("set_tamper_enabled requires read-and-test access")
	}
	if s.deps.TamperSetEnabled == nil {
		return errorResult("tamper enable toggle unavailable")
	}
	var a struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.Enabled == nil {
		return errorResult("enabled boolean is required")
	}
	s.deps.TamperSetEnabled(*a.Enabled)
	if s.deps.NotifyTamperChanged != nil {
		s.deps.NotifyTamperChanged()
	}
	return textResult("Tamper engine enabled=%v.", *a.Enabled)
}

func (s *Server) extractTargetDiscoveryTool(args json.RawMessage) toolResult {
	if s.deps.ExtractTargetSecrets == nil {
		return errorResult("target discovery artifact extraction unavailable")
	}
	var a struct {
		Kind  string `json:"kind"`
		Limit int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &a)
	items := s.deps.ExtractTargetSecrets()
	if a.Kind != "" {
		kept := items[:0]
		for _, it := range items {
			if strings.EqualFold(it.Kind, a.Kind) {
				kept = append(kept, it)
			}
		}
		items = kept
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 80
	}
	total := len(items)
	if len(items) > a.Limit {
		items = items[:a.Limit]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Extracted %d passive artifact(s) (showing %d):\n", total, len(items))
	for i := range items {
		if s.maskingEnabled() {
			items[i].Value = s.secrets.mask(items[i].Value)
		}
		fmt.Fprintf(&b, "- [%s / %s] %s -> %s (flow=#%d)\n", items[i].Kind, items[i].Label, items[i].Host, items[i].Value, items[i].FlowID)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"total": total, "artifacts": items},
	}
}

func (s *Server) sequencerAnalyzeTool(args json.RawMessage) toolResult {
	var a struct {
		Samples       []string `json:"samples"`
		FlowIDs       []int64  `json:"flow_ids"`
		ExtractMode   string   `json:"extract_mode"`
		ExtractParam  string   `json:"extract_param"`
		ExtractTarget string   `json:"extract_target"`
	}
	_ = json.Unmarshal(args, &a)

	samples := append([]string{}, a.Samples...)
	var extractErrors int
	if len(a.FlowIDs) > 0 {
		if s.deps.Store == nil {
			return errorResult("history store unavailable")
		}
		cfg := sequencer.ExtractConfig{
			Mode:   a.ExtractMode,
			Param:  a.ExtractParam,
			Target: a.ExtractTarget,
		}
		for _, id := range a.FlowIDs {
			f, ok := s.deps.Store.Get(id)
			if !ok || f == nil {
				extractErrors++
				continue
			}
			tok, err := sequencer.ExtractFromResponse(string(f.Response.Raw), cfg)
			if err != nil {
				extractErrors++
				continue
			}
			samples = append(samples, tok)
		}
	}
	if len(samples) == 0 {
		return errorResult("provide samples or flow_ids with extract_mode and extract_param")
	}
	rep := sequencer.Analyze(samples)
	var b strings.Builder
	fmt.Fprintf(&b, "Sequencer Analysis (%d samples, confidence: %s)\n", rep.SampleCount, rep.Confidence)
	fmt.Fprintf(&b, "- Unique: %d | Duplicates: %d | Charset: %s\n", rep.UniqueCount, rep.DuplicateCount, rep.Charset)
	fmt.Fprintf(&b, "- Length: min=%d max=%d avg=%.2f\n", rep.MinLength, rep.MaxLength, rep.AvgLength)
	fmt.Fprintf(&b, "- Shannon entropy: %.3f bits/char | Est. total: %.2f bits\n", rep.ShannonBitsPerChar, rep.EstimatedTotalEntropyBits)
	fmt.Fprintf(&b, "- Monobit ratio: %.4f (pass=%v) | Runs ratio: %.4f (pass=%v) | Chi2: %.2f\n", rep.MonobitRatio, rep.MonobitPass, rep.RunsRatio, rep.RunsPass, rep.ByteChiSquared)
	if extractErrors > 0 {
		fmt.Fprintf(&b, "- Extraction errors: %d\n", extractErrors)
	}
	fmt.Fprintf(&b, "Summary: %s\nNote: %s", rep.Summary, rep.Limitations)

	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"report": rep, "extract_errors": extractErrors},
	}
}
