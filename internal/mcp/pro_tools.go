package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/discovery"
	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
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
