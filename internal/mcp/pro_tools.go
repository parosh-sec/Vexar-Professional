package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/discovery"
	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/session"
)

func (s *Server) listScope() toolResult {
	if s.deps.GetScopeConfig == nil {
		return s.getScope()
	}
	cfg := s.deps.GetScopeConfig()
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return textResult("%s", string(b))
}

func (s *Server) addScopeRule(args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("add_scope_rule requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.AddScopeRule == nil {
		return errorResult("scope mutation not wired")
	}
	var a struct {
		Exclude bool   `json:"exclude"`
		Pattern string `json:"pattern"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Pattern) == "" {
		return errorResult("provide a non-empty 'pattern' string")
	}
	if err := s.deps.AddScopeRule(a.Exclude, strings.TrimSpace(a.Pattern)); err != nil {
		return errorResult("failed to update scope rule: %s", err.Error())
	}
	kind := "include"
	if a.Exclude {
		kind = "exclude"
	}
	return textResult("Added %s scope rule: %s", kind, a.Pattern)
}

func (s *Server) startIntruderAttack(args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("start_intruder_attack requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.StartIntruder == nil {
		return errorResult("intruder engine not available")
	}
	var a struct {
		Type     string     `json:"type"`
		Scheme   string     `json:"scheme"`
		Host     string     `json:"host"`
		Template string     `json:"template"`
		Payloads [][]string `json:"payloads"`
		Threads  int        `json:"threads"`
		DelayMs  int        `json:"delay_ms"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.Host == "" || a.Template == "" || len(a.Payloads) == 0 {
		return errorResult("host, template, and payloads are required")
	}
	if msg, ok := s.allowed(a.Host); !ok {
		return errorResult("%s", msg)
	}
	if a.Type == "" {
		a.Type = "sniper"
	}
	if a.Scheme == "" {
		a.Scheme = "https"
	}
	if a.Threads <= 0 {
		a.Threads = 5
	}
	total, err := s.deps.StartIntruder(a.Type, a.Scheme, a.Host, a.Template, a.Payloads, a.Threads, a.DelayMs)
	if err != nil {
		return errorResult("failed to start intruder: %s", err.Error())
	}
	return textResult("Started %s Intruder attack against %s (%d planned requests). Poll get_intruder_results to read findings.", a.Type, a.Host, total)
}

func (s *Server) getIntruderResults(args json.RawMessage) toolResult {
	if s.deps.GetIntruderResults == nil {
		return errorResult("intruder engine not available")
	}
	var a struct {
		Offset int `json:"offset"`
		Limit  int `json:"limit"`
	}
	_ = json.Unmarshal(args, &a)
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	status, total, items := s.deps.GetIntruderResults(a.Offset, a.Limit)
	var b strings.Builder
	fmt.Fprintf(&b, "Intruder status: %s (%d total results; showing %d from offset %d)\n", status, total, len(items), a.Offset)
	for _, r := range items {
		fmt.Fprintf(&b, "#%d payloads=%v -> status=%d len=%dB time=%dms matched=%v err=%q\n",
			r.Index, r.Payloads, r.StatusCode, r.Length, r.DurationMs, r.Matched, r.Error)
	}
	return textResult("%s", b.String())
}

func (s *Server) compareFlows(args json.RawMessage) toolResult {
	var a struct {
		FlowA int64  `json:"flow_a"`
		FlowB int64  `json:"flow_b"`
		Part  string `json:"part"`
		Mode  string `json:"mode"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments")
	}
	fa, okA := s.deps.Store.Get(a.FlowA)
	fb, okB := s.deps.Store.Get(a.FlowB)
	if !okA || !okB {
		return errorResult("flow_a or flow_b not found")
	}
	textA, textB := string(fa.Response.Raw), string(fb.Response.Raw)
	if a.Part == "request" {
		textA, textB = string(fa.Request.Raw), string(fb.Request.Raw)
	}
	if s.maskingEnabled() {
		textA = s.secrets.maskMessage(textA)
		textB = s.secrets.maskMessage(textB)
	}
	if a.Mode == "" {
		a.Mode = "lines"
	}
	res := diff.Compare(diff.CapInput(textA, 1<<20), diff.CapInput(textB, 1<<20), a.Mode)
	var b strings.Builder
	fmt.Fprintf(&b, "Diff (%s mode) flow #%d vs #%d: +%d / -%d\n\n", a.Mode, a.FlowA, a.FlowB, res.Stats.Added, res.Stats.Removed)
	limit := len(res.Lines)
	if !s.opts().FullRaw && limit > 120 {
		limit = 120
	}
	for _, ln := range res.Lines[:limit] {
		prefix := "  "
		if ln.Op == diff.Insert {
			prefix = "+ "
		} else if ln.Op == diff.Delete {
			prefix = "- "
		}
		b.WriteString(prefix)
		b.WriteString(ln.Text)
		b.WriteByte('\n')
	}
	return textResult("%s", b.String())
}

func (s *Server) decodeJWT(args json.RawMessage) toolResult {
	var a struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Token) == "" {
		return errorResult("token is required")
	}
	tok, err := kjwt.Decode(strings.TrimSpace(a.Token))
	if err != nil {
		return errorResult("invalid JWT: %s", err.Error())
	}
	out := map[string]any{
		"alg":      tok.Algorithm,
		"unsigned": tok.Unsigned,
		"header":   tok.Header,
		"payload":  tok.Payload,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return textResult("%s", string(b))
}

func (s *Server) exportScanReportTool(args json.RawMessage) toolResult {
	var a struct {
		Format string `json:"format"`
	}
	_ = json.Unmarshal(args, &a)
	if a.Format == "" {
		a.Format = "markdown"
	}
	report, err := scanner.ExportReport(s.deps.Scanner.Findings(), a.Format)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	capBytes := 80000
	if s.opts().FullRaw {
		capBytes = fullRawMaxBody
	}
	return textResult("%s", clip(report, capBytes))
}

func (s *Server) crawlTargetTool(args json.RawMessage) toolResult {
	var a struct {
		URL        string `json:"url"`
		MaxDepth   int    `json:"max_depth"`
		MaxPages   int    `json:"max_pages"`
		UseBrowser bool   `json:"use_browser"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return errorResult("url is required")
	}
	u, err := url.Parse(strings.TrimSpace(a.URL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errorResult("invalid http(s) url: %s", a.URL)
	}
	if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}
	insecure := true
	if s.deps.InsecureUpstream != nil {
		insecure = s.deps.InsecureUpstream()
	}
	upstream := ""
	if s.deps.UpstreamProxy != nil {
		upstream = s.deps.UpstreamProxy()
	}
	cfg := crawler.Config{
		SeedURL:          a.URL,
		MaxDepth:         a.MaxDepth,
		MaxPages:         a.MaxPages,
		UseBrowser:       a.UseBrowser,
		InsecureUpstream: insecure,
		UpstreamProxy:    upstream,
	}
	if !s.opts().AllowAllScope && s.deps.GetScopeConfig != nil {
		sc := s.deps.GetScopeConfig()
		if sc.Enabled {
			cfg.ScopeInclude = sc.Include
			cfg.ScopeExclude = sc.Exclude
		}
	}
	res, err := crawler.Crawl(context.Background(), cfg, func(f *proxy.Flow) {
		if f != nil && s.deps.Store != nil {
			s.deps.Store.Add(f)
		}
	}, nil)
	if err != nil {
		return errorResult("crawl error: %s", err.Error())
	}
	return textResult("Crawled %d pages (%s); discovered %d URL(s):\n%s", res.Visited, res.Mode, len(res.URLs), strings.Join(res.URLs, "\n"))
}

func (s *Server) runContentDiscoveryTool(args json.RawMessage) toolResult {
	var a struct {
		BaseURL     string   `json:"base_url"`
		Preset      string   `json:"preset"`
		CustomPaths []string `json:"custom_paths"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.BaseURL) == "" {
		return errorResult("base_url is required")
	}
	u, err := url.Parse(strings.TrimSpace(a.BaseURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errorResult("invalid http(s) base_url: %s", a.BaseURL)
	}
	if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}
	insecure := true
	if s.deps.InsecureUpstream != nil {
		insecure = s.deps.InsecureUpstream()
	}
	upstream := ""
	if s.deps.UpstreamProxy != nil {
		upstream = s.deps.UpstreamProxy()
	}
	hits, err := discovery.Run(context.Background(), discovery.Config{
		BaseURL:          a.BaseURL,
		Preset:           a.Preset,
		CustomPaths:      a.CustomPaths,
		InsecureUpstream: insecure,
		UpstreamProxy:    upstream,
	}, nil, func(f *proxy.Flow) {
		if f != nil && s.deps.Store != nil {
			s.deps.Store.Add(f)
		}
	})
	if err != nil {
		return errorResult("discovery error: %s", err.Error())
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d discovered endpoint(s) under %s:\n", len(hits), a.BaseURL)
	for _, h := range hits {
		fmt.Fprintf(&b, "- [%d] %s (%dB, %dms)\n", h.StatusCode, h.Path, h.Length, h.DurationMs)
	}
	return textResult("%s", b.String())
}

func (s *Server) runBCheckTool(args json.RawMessage) toolResult {
	var a struct {
		FlowID   int64  `json:"flow_id"`
		YAMLRule string `json:"yaml_rule"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.FlowID <= 0 || strings.TrimSpace(a.YAMLRule) == "" {
		return errorResult("flow_id and yaml_rule are required")
	}
	f, ok := s.deps.Store.Get(a.FlowID)
	if !ok {
		return errorResult("flow #%d not found", a.FlowID)
	}
	if msg, allowed := s.allowedURL(f.Scheme, f.Host, f.Path); !allowed {
		return errorResult("%s", msg)
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}
	checks, err := activescan.ParseBCheckYAML(a.YAMLRule)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	insecure := s.deps.InsecureUpstream != nil && s.deps.InsecureUpstream()
	upstream := ""
	if s.deps.UpstreamProxy != nil {
		upstream = s.deps.UpstreamProxy()
	}
	findings, err := activescan.Run(context.Background(), activescan.Config{
		FlowID:           f.ID,
		Scheme:           f.Scheme,
		Host:             f.Host,
		Raw:              f.Request.Raw,
		InsecureUpstream: insecure,
		UpstreamProxy:    upstream,
		EnabledChecks:    []string{"reflection"},
		BChecks:          checks,
	})
	if err != nil {
		return errorResult("%s", err.Error())
	}
	for _, fnd := range findings {
		if s.deps.Scanner != nil {
			s.deps.Scanner.Add(fnd)
		}
	}
	return textResult("Executed BCheck (%d rule(s)) against flow #%d: %d finding(s).", len(checks), a.FlowID, len(findings))
}

func (s *Server) configureOASTResponderTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("configure_oast_responder requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.StartLocalOAST == nil {
		return errorResult("local OAST responder unavailable in this session")
	}
	var a struct {
		HTTPAddr   string `json:"http_addr"`
		DNSAddr    string `json:"dns_addr"`
		StatusCode int    `json:"status_code"`
		Body       string `json:"body"`
	}
	_ = json.Unmarshal(args, &a)
	boundAddr, err := s.deps.StartLocalOAST(a.HTTPAddr, a.DNSAddr, a.StatusCode, a.Body)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	return textResult("Local OAST responder active at http://%s (DNS: %q).", boundAddr, a.DNSAddr)
}

func (s *Server) listOrganizerItemsTool() toolResult {
	if s.deps.ListOrganizer == nil {
		return errorResult("Organizer is unavailable in this session")
	}
	items := s.deps.ListOrganizer()
	b, _ := json.MarshalIndent(items, "", "  ")
	return textResult("%s", string(b))
}

func (s *Server) addToOrganizerTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("add_to_organizer requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.AddOrganizer == nil {
		return errorResult("Organizer is unavailable in this session")
	}
	var a struct {
		FlowID   int64  `json:"flow_id"`
		Title    string `json:"title"`
		Priority string `json:"priority"`
		Notes    string `json:"notes"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.FlowID <= 0 {
		return errorResult("valid flow_id is required")
	}
	item, err := s.deps.AddOrganizer(a.FlowID, a.Title, a.Priority, a.Notes)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	return textResult("Saved flow #%d to Organizer as item #%d (%s).", a.FlowID, item.ID, item.Title)
}

func (s *Server) listRulesTool() toolResult {
	if s.deps.ListRules == nil {
		return errorResult("Match & Replace rules unavailable in this session")
	}
	all := s.deps.ListRules()
	b, _ := json.MarshalIndent(all, "", "  ")
	return textResult("%s", string(b))
}

func (s *Server) addRuleTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("add_rule requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.AddRule == nil {
		return errorResult("Match & Replace rules mutation unavailable in this session")
	}
	var a struct {
		Name    string `json:"name"`
		Phase   string `json:"phase"`
		Part    string `json:"part"`
		Match   string `json:"match"`
		Replace string `json:"replace"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Match) == "" {
		return errorResult("name, phase, part, and match are required")
	}
	enabled := true
	if a.Enabled != nil {
		enabled = *a.Enabled
	}
	if err := s.deps.AddRule(rules.Rule{
		Name:    a.Name,
		Enabled: enabled,
		Phase:   rules.Phase(a.Phase),
		Part:    rules.Part(a.Part),
		Match:   a.Match,
		Replace: a.Replace,
	}); err != nil {
		return errorResult("failed to add rule: %s", err.Error())
	}
	return textResult("Added Match & Replace rule %q (%s/%s).", a.Name, a.Phase, a.Part)
}

func (s *Server) getSessionStateTool() toolResult {
	if s.deps.GetSessionState == nil {
		return errorResult("Session & Cookie Jar state unavailable in this session")
	}
	jarOn, cookies, sessRules := s.deps.GetSessionState()
	if s.maskingEnabled() {
		for i := range cookies {
			cookies[i].Value = s.secrets.mask(cookies[i].Value)
		}
	}
	b, _ := json.MarshalIndent(map[string]any{
		"cookieJarEnabled": jarOn,
		"cookies":          cookies,
		"sessionRules":     sessRules,
	}, "", "  ")
	return textResult("%s", string(b))
}

func (s *Server) setCookieJarTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("set_cookie_jar requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.SetCookieJarEnabled == nil {
		return errorResult("Cookie Jar unavailable in this session")
	}
	var a struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.Enabled == nil {
		return errorResult("enabled boolean is required")
	}
	s.deps.SetCookieJarEnabled(*a.Enabled)
	return textResult("Cookie Jar enabled: %v.", *a.Enabled)
}

func (s *Server) sendWSFrameTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("send_websocket_frame requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.SendWSFrame == nil || s.deps.WebSockets == nil {
		return errorResult("live WebSocket frame sending is unavailable in this session")
	}
	var a struct {
		SessionID  int64  `json:"session_id"`
		Opcode     string `json:"opcode"`
		Text       string `json:"text"`
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.SessionID <= 0 {
		return errorResult("valid session_id is required")
	}
	var targetHost, targetURL string
	for _, sess := range s.deps.WebSockets() {
		if sess.ID == a.SessionID {
			targetHost, targetURL = sess.Host, sess.URL
			break
		}
	}
	if targetHost == "" {
		return errorResult("WebSocket session #%d not found", a.SessionID)
	}
	if msg, ok := s.allowed(targetHost); !ok {
		return errorResult("%s", msg)
	}
	opcode := a.Opcode
	if opcode == "" {
		opcode = "text"
	}
	payloadB64 := a.DataBase64
	if payloadB64 == "" && a.Text != "" {
		rawText := s.secrets.unmask(a.Text)
		payloadB64 = base64.StdEncoding.EncodeToString([]byte(rawText))
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}
	if err := s.deps.SendWSFrame(a.SessionID, opcode, payloadB64); err != nil {
		return errorResult("failed to send WebSocket frame: %s", err.Error())
	}
	return textResult("Sent %s WebSocket frame on session #%d (%s).", opcode, a.SessionID, s.maskTarget(targetURL))
}

func (s *Server) fuzzWebSocketTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("fuzz_websocket requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.SendWSFrame == nil || s.deps.WebSockets == nil {
		return errorResult("live WebSocket fuzzing is unavailable in this session")
	}
	var a struct {
		SessionID int64    `json:"session_id"`
		Opcode    string   `json:"opcode"`
		Payloads  []string `json:"payloads"`
		DelayMs   int      `json:"delay_ms"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.SessionID <= 0 || len(a.Payloads) == 0 {
		return errorResult("session_id and non-empty payloads array are required")
	}
	if len(a.Payloads) > 200 {
		return errorResult("fuzz_websocket supports at most 200 payloads per batch")
	}
	var targetHost, targetURL string
	var isOpen bool
	for _, sess := range s.deps.WebSockets() {
		if sess.ID == a.SessionID {
			targetHost, targetURL, isOpen = sess.Host, sess.URL, sess.Open
			break
		}
	}
	if targetHost == "" {
		return errorResult("WebSocket session #%d not found", a.SessionID)
	}
	if !isOpen {
		return errorResult("WebSocket session #%d is closed", a.SessionID)
	}
	if msg, ok := s.allowed(targetHost); !ok {
		return errorResult("%s", msg)
	}
	opcode := a.Opcode
	if opcode == "" {
		opcode = "text"
	}
	if opcode != "text" && opcode != "binary" {
		return errorResult("opcode must be text or binary")
	}
	if msg, ok := s.reserveBudget(len(a.Payloads)); !ok {
		return errorResult("%s", msg)
	}
	delay := max(0, min(a.DelayMs, 5000))
	sent := 0
	for i, item := range a.Payloads {
		b64 := item
		if opcode == "text" {
			b64 = base64.StdEncoding.EncodeToString([]byte(s.secrets.unmask(item)))
		}
		if err := s.deps.SendWSFrame(a.SessionID, opcode, b64); err != nil {
			return errorResult("sent %d of %d frames before failure: %s", sent, len(a.Payloads), err.Error())
		}
		sent++
		if delay > 0 && i+1 < len(a.Payloads) {
			time.Sleep(time.Duration(delay) * time.Millisecond)
		}
	}
	return textResult("Fuzzed %d %s frame(s) on WebSocket session #%d (%s). Use get_websocket_frames to inspect responses.", sent, opcode, a.SessionID, s.maskTarget(targetURL))
}

func (s *Server) runAuthCompareTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("run_auth_compare requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		FlowIDs []int64 `json:"flow_ids"`
		Roles   []struct {
			Name            string            `json:"name"`
			Cookie          string            `json:"cookie"`
			Authorization   string            `json:"authorization"`
			Headers         map[string]string `json:"headers"`
			StripHeaders    []string          `json:"strip_headers"`
			Unauthenticated bool              `json:"unauthenticated"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.FlowIDs) == 0 || len(a.Roles) == 0 {
		return errorResult("flow_ids and roles arrays are required")
	}
	if len(a.FlowIDs) > 50 || len(a.Roles) > 10 {
		return errorResult("auth compare supports up to 50 flows and 10 roles per call")
	}
	if msg, ok := s.reserveBudget(len(a.FlowIDs) * len(a.Roles)); !ok {
		return errorResult("%s", msg)
	}

	roles := make([]authcompare.RoleSpec, len(a.Roles))
	for i, r := range a.Roles {
		hdrs := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			hdrs[k] = s.secrets.unmask(v)
		}
		roles[i] = authcompare.RoleSpec{
			Name:            r.Name,
			Cookie:          s.secrets.unmask(r.Cookie),
			Authorization:   s.secrets.unmask(r.Authorization),
			Headers:         hdrs,
			StripHeaders:    r.StripHeaders,
			Unauthenticated: r.Unauthenticated,
		}
	}
	insecure := s.deps.InsecureUpstream != nil && s.deps.InsecureUpstream()
	upstream := ""
	if s.deps.UpstreamProxy != nil {
		upstream = s.deps.UpstreamProxy()
	}
	sender := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: insecure, UpstreamProxy: upstream})

	rows, err := authcompare.Run(context.Background(), authcompare.Options{
		Sender:     sender,
		LookupFlow: s.deps.Store.Get,
		CheckTarget: func(host string) error {
			if msg, ok := s.allowed(host); !ok {
				return fmt.Errorf("%s", msg)
			}
			return nil
		},
		OnReplay: func(role authcompare.RoleSpec, baseline *proxy.Flow, res *proxy.Flow) {
			if res != nil {
				res.Highlight = aiHighlight
				res.Comment = "MCP Auth Compare (" + role.Name + ")"
				s.deps.Store.Add(res)
			}
		},
	}, roles, a.FlowIDs)
	if err != nil {
		return errorResult("auth compare failed: %s", err.Error())
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Auth Compare completed for %d flow(s) x %d role(s):\n\n", len(rows), len(roles))
	for i := range rows {
		rows[i].URL = s.maskTarget(rows[i].URL)
		if s.maskingEnabled() {
			rows[i].BaselinePreview = s.secrets.maskPayload(rows[i].BaselinePreview)
		}
		fmt.Fprintf(&b, "Flow #%d %s %s (Baseline HTTP %d, %d B):\n", rows[i].FlowID, rows[i].Method, rows[i].URL, rows[i].BaselineStatus, rows[i].BaselineLen)
		for j := range rows[i].Outcomes {
			o := &rows[i].Outcomes[j]
			if s.maskingEnabled() {
				o.ResponsePreview = s.secrets.maskPayload(o.ResponsePreview)
			}
			fmt.Fprintf(&b, "  - %-16s -> %-11s (HTTP %d, delta %+d B) %s\n", o.RoleName, o.Verdict, o.StatusCode, o.DeltaLen, o.Reason)
		}
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"rows": rows},
	}
}

func (s *Server) jwtAttackVariantsTool(args json.RawMessage) toolResult {
	var a struct {
		Token     string `json:"token"`
		PublicPEM string `json:"public_pem"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Token) == "" {
		return errorResult("token is required")
	}
	variants, err := kjwt.AttackVariants(s.secrets.unmask(a.Token), a.PublicPEM)
	if err != nil {
		return errorResult("failed to generate JWT attack variants: %s", err.Error())
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Generated %d JWT attack variant(s):\n\n", len(variants))
	for _, v := range variants {
		fmt.Fprintf(&b, "- %s: %s\n  token: %s\n", v.Name, v.Description, v.Token)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"variants": variants},
	}
}

func (s *Server) jwtCrackHMACTool(args json.RawMessage) toolResult {
	var a struct {
		Token      string   `json:"token"`
		Candidates []string `json:"candidates"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Token) == "" {
		return errorResult("token is required")
	}
	candidates := a.Candidates
	if len(candidates) == 0 {
		candidates = []string{"secret", "password", "123456", "12345678", "admin", "jwt_secret", "changeme", "default", "supersecret", "dev", "test", "key", "qwerty", "vexar", ""}
	}
	secret, found, err := kjwt.CrackHMAC(s.secrets.unmask(a.Token), candidates)
	if err != nil {
		return errorResult("JWT crack error: %s", err.Error())
	}
	if !found {
		return toolResult{
			Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("No matching HMAC secret found across %d candidates.", len(candidates))}},
			StructuredContent: map[string]any{"found": false, "tested": len(candidates)},
		}
	}
	shownSecret := secret
	if s.maskingEnabled() && secret != "" {
		shownSecret = s.secrets.mask(secret)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Cracked weak JWT HMAC secret: %q", shownSecret)}},
		StructuredContent: map[string]any{"found": true, "secret": shownSecret, "tested": len(candidates)},
	}
}

func (s *Server) importOpenAPITool(args json.RawMessage) toolResult {
	var a struct {
		SpecJSON   string `json:"spec_json"`
		CreateTabs bool   `json:"create_tabs"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.SpecJSON) == "" {
		return errorResult("spec_json is required")
	}
	seeds, err := apischema.ParseOpenAPI(a.SpecJSON)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	return s.finishSchemaImport("OpenAPI", seeds, a.CreateTabs)
}

func (s *Server) importGraphQLTool(args json.RawMessage) toolResult {
	var a struct {
		SchemaJSON  string `json:"schema_json"`
		EndpointURL string `json:"endpoint_url"`
		CreateTabs  bool   `json:"create_tabs"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.SchemaJSON) == "" {
		return errorResult("schema_json is required")
	}
	seeds, err := apischema.ParseGraphQL(a.SchemaJSON, a.EndpointURL)
	if err != nil {
		return errorResult("%s", err.Error())
	}
	return s.finishSchemaImport("GraphQL", seeds, a.CreateTabs)
}

func (s *Server) finishSchemaImport(kind string, seeds []apischema.Seed, createTabs bool) toolResult {
	var createdIDs []int64
	if createTabs {
		if !s.canEdit() {
			return errorResult("create_tabs=true requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.Repeater == nil {
			return errorResult("Repeater is unavailable")
		}
		for _, seed := range seeds {
			if msg, ok := s.allowed(seed.Host); !ok {
				return errorResult("%s", msg)
			}
		}
		for _, seed := range seeds {
			t := s.deps.Repeater.NewTab(seed.Name, seed.Scheme, seed.Host, []byte(seed.Raw))
			if t != nil {
				s.deps.Repeater.UpdateMeta(t.ID, seed.Name, seed.Group, "", "auto", false, false)
				createdIDs = append(createdIDs, t.ID)
				if s.deps.OnRepeaterChanged != nil {
					s.deps.OnRepeaterChanged(t.ID)
				}
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Parsed %d %s request(s)", len(seeds), kind)
	if len(createdIDs) > 0 {
		fmt.Fprintf(&b, " and created %d Repeater tab(s)", len(createdIDs))
	}
	b.WriteString(":\n")
	for i, seed := range seeds {
		if i >= 50 {
			fmt.Fprintf(&b, "… and %d more.\n", len(seeds)-50)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s (%s)\n", seed.Method, s.maskTarget(seed.URL), seed.Name)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"count": len(seeds), "created_tab_ids": createdIDs, "seeds": seeds},
	}
}

func (s *Server) listBChecksTool() toolResult {
	var rules []activescan.BCheck
	if s.deps.GetBChecks != nil {
		rules = s.deps.GetBChecks()
	} else {
		rules = activescan.GetBChecks()
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("%d saved active BCheck rule(s).", len(rules))}},
		StructuredContent: map[string]any{"bchecks": rules},
	}
}

func (s *Server) saveBChecksTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("save_bchecks requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		YAMLSource string `json:"yaml_source"`
		Append     bool   `json:"append"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.YAMLSource) == "" {
		return errorResult("yaml_source is required")
	}
	parsed, err := activescan.ParseBCheckYAML(a.YAMLSource)
	if err != nil {
		return errorResult("invalid BCheck source: %s", err.Error())
	}
	next := parsed
	if a.Append {
		var existing []activescan.BCheck
		if s.deps.GetBChecks != nil {
			existing = s.deps.GetBChecks()
		} else {
			existing = activescan.GetBChecks()
		}
		next = append(append([]activescan.BCheck(nil), existing...), parsed...)
	}
	if s.deps.SetBChecks != nil {
		if err := s.deps.SetBChecks(next); err != nil {
			return errorResult("failed to save BChecks: %s", err.Error())
		}
	} else if err := activescan.SetBChecks(next); err != nil {
		return errorResult("failed to save BChecks: %s", err.Error())
	}
	return textResult("Saved %d BCheck rule(s) (total active: %d).", len(parsed), len(next))
}

func (s *Server) runSessionMacroTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("run_session_macro requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.RunSessionMacro == nil {
		return errorResult("session macro execution is unavailable in this session")
	}
	var a struct {
		Macro     session.Macro `json:"macro"`
		TargetRaw string        `json:"target_raw"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Macro.Steps) == 0 {
		return errorResult("macro with at least one step is required")
	}
	for i, step := range a.Macro.Steps {
		if strings.TrimSpace(step.Host) == "" {
			return errorResult("macro step #%d missing host", i+1)
		}
		scheme := step.Scheme
		if scheme == "" {
			scheme = "https"
		}
		if msg, ok := s.allowedURL(scheme, step.Host, requestPath([]byte(step.Raw))); !ok {
			return errorResult("macro step #%d: %s", i+1, msg)
		}
	}
	if msg, ok := s.reserveBudget(len(a.Macro.Steps)); !ok {
		return errorResult("%s", msg)
	}
	vars, updatedRaw, err := s.deps.RunSessionMacro(context.Background(), a.Macro, s.secrets.unmask(a.TargetRaw))
	if err != nil {
		return errorResult("session macro failed: %s", err.Error())
	}
	if s.maskingEnabled() {
		updatedRaw = s.secrets.maskMessage(updatedRaw)
		for k, v := range vars {
			vars[k] = s.secrets.mask(v)
		}
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Executed %d-step session macro; extracted %d variable(s).", len(a.Macro.Steps), len(vars))}},
		StructuredContent: map[string]any{"variables": vars, "updated_raw": updatedRaw},
	}
}
