package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/intruder"
	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
)

func (s *Server) addScopeRule(args json.RawMessage) toolResult {
	o := s.opts()
	if o.Level != LevelReadWrite {
		return errorResult("add_scope_rule requires read-and-test access in VEXAR's AI settings")
	}
	if !o.AllowScopeMutation && !o.AllowAllScope {
		return errorResult("add_scope_rule is disabled unless AllowScopeMutation (or AllowAllScope) is explicitly enabled in MCP settings")
	}
	var a struct {
		Action  string `json:"action"`
		Exclude bool   `json:"exclude"`
		Pattern string `json:"pattern"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" && a.Enabled != nil && strings.TrimSpace(a.Pattern) == "" {
		if *a.Enabled {
			action = "enable"
		} else {
			action = "disable"
		}
	}
	if action == "" {
		action = "add"
	}
	pat := strings.TrimSpace(a.Pattern)
	switch action {
	case "add":
		if pat == "" {
			return errorResult("provide a non-empty 'pattern' string")
		}
		if !o.AllowAllScope {
			patHost := hostOnly(pat)
			if parsed := scope.ParseInput(pat); parsed.Host != "" {
				patHost = parsed.Host
			}
			if isMetadataHost(patHost) || isLoopbackOrUnspecifiedHost(patHost) || pat == "*" || patHost == "*" {
				return errorResult("refusing to add loopback, metadata, or catch-all pattern %q via MCP; add it manually in Scope settings or enable AllowAllScope", pat)
			}
		}
		switch {
		case s.deps.AddScopeRule != nil:
			if err := s.deps.AddScopeRule(a.Exclude, pat); err != nil {
				return errorResult("failed to update scope rule: %s", err.Error())
			}
		case s.deps.ManageScope != nil:
			if err := s.deps.ManageScope("add", a.Exclude, pat); err != nil {
				return errorResult("failed to update scope rule: %s", err.Error())
			}
		default:
			return errorResult("scope mutation not wired")
		}
		if a.Enabled != nil && s.deps.ManageScope != nil {
			flagAct := "disable"
			if *a.Enabled {
				flagAct = "enable"
			}
			_ = s.deps.ManageScope(flagAct, false, "")
		}
		kind := "include"
		if a.Exclude {
			kind = "exclude"
		}
		return textResult("Added %s scope rule: %s", kind, pat)
	case "remove", "clear", "enable", "disable":
		if action == "remove" && pat == "" {
			return errorResult("provide a non-empty 'pattern' (or rule ID) to remove")
		}
		if s.deps.ManageScope == nil {
			return errorResult("scope action %q is unavailable in this session", action)
		}
		if err := s.deps.ManageScope(action, a.Exclude, pat); err != nil {
			return errorResult("failed to %s scope rule: %s", action, err.Error())
		}
		if a.Enabled != nil && action != "enable" && action != "disable" {
			flagAct := "disable"
			if *a.Enabled {
				flagAct = "enable"
			}
			_ = s.deps.ManageScope(flagAct, false, "")
		}
		if pat != "" {
			return textResult("Scope %s applied for %q.", action, pat)
		}
		return textResult("Scope %s completed.", action)
	default:
		return errorResult("unsupported scope action %q (use add, remove, clear, enable, disable)", action)
	}
}

func (s *Server) configureProxyTool(args json.RawMessage) toolResult {
	var a ProxyConfigUpdate
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return errorResult("invalid arguments: %v", err)
		}
	}
	readCurrent := func() ProxyConfigState {
		if s.deps.GetProxyConfig != nil {
			return s.deps.GetProxyConfig()
		}
		st := ProxyConfigState{}
		if s.deps.UpstreamProxy != nil {
			st.UpstreamProxy = s.deps.UpstreamProxy()
		}
		if s.deps.InsecureUpstream != nil {
			st.InsecureUpstream = s.deps.InsecureUpstream()
		}
		return st
	}
	hasMutation := a.UpstreamProxy != nil || a.InsecureUpstream != nil || a.InterceptRequests != nil || a.InterceptResponses != nil
	if !hasMutation {
		st := readCurrent()
		res := textResult("Proxy running=%v addr=%q upstream=%q insecure_upstream=%v intercept_requests=%v intercept_responses=%v",
			st.Running, st.ListenerAddr, st.UpstreamProxy, st.InsecureUpstream, st.InterceptRequests, st.InterceptResponses)
		res.StructuredContent = map[string]any{
			"running":             st.Running,
			"listener_addr":       st.ListenerAddr,
			"upstream_proxy":      st.UpstreamProxy,
			"insecure_upstream":   st.InsecureUpstream,
			"intercept_requests":  st.InterceptRequests,
			"intercept_responses": st.InterceptResponses,
		}
		return res
	}
	o := s.opts()
	if o.Level != LevelReadWrite {
		return errorResult("configure_proxy mutations require read-and-test access in VEXAR's AI settings")
	}
	if !o.AllowScopeMutation && !o.AllowAllScope {
		return errorResult("configure_proxy mutations are disabled unless AllowScopeMutation (or AllowAllScope) is explicitly enabled in MCP settings")
	}
	if a.UpstreamProxy != nil {
		trimmed := strings.TrimSpace(*a.UpstreamProxy)
		a.UpstreamProxy = &trimmed
		if trimmed != "" {
			u, err := url.Parse(trimmed)
			if err != nil || u.Host == "" {
				return errorResult("invalid upstream_proxy URL %q (expected http://host:port or socks5://host:port)", trimmed)
			}
			switch strings.ToLower(u.Scheme) {
			case "http", "https", "socks5", "socks5h":
			default:
				return errorResult("unsupported upstream_proxy scheme %q", u.Scheme)
			}
		}
	}
	if s.deps.ConfigureProxy == nil {
		return errorResult("proxy configuration is unavailable in this session")
	}
	st, err := s.deps.ConfigureProxy(a)
	if err != nil {
		return errorResult("configure_proxy failed: %s", err.Error())
	}
	res := textResult("Updated proxy configuration: running=%v addr=%q upstream=%q insecure_upstream=%v intercept_requests=%v intercept_responses=%v",
		st.Running, st.ListenerAddr, st.UpstreamProxy, st.InsecureUpstream, st.InterceptRequests, st.InterceptResponses)
	res.StructuredContent = map[string]any{
		"running":             st.Running,
		"listener_addr":       st.ListenerAddr,
		"upstream_proxy":      st.UpstreamProxy,
		"insecure_upstream":   st.InsecureUpstream,
		"intercept_requests":  st.InterceptRequests,
		"intercept_responses": st.InterceptResponses,
	}
	return res
}

func estimateIntruderRequests(attackType string, payloads [][]string) int {
	if len(payloads) == 0 {
		return 1
	}
	switch strings.ToLower(strings.TrimSpace(attackType)) {
	case "cluster_bomb":
		total := 1
		for _, p := range payloads {
			if len(p) == 0 {
				continue
			}
			total *= len(p)
			if total > 50000 {
				return 50000
			}
		}
		return max(1, total)
	case "pitchfork":
		best := len(payloads[0])
		for _, p := range payloads[1:] {
			if len(p) < best {
				best = len(p)
			}
		}
		return max(1, best)
	default:
		sum := 0
		for _, p := range payloads {
			sum += len(p)
		}
		return max(1, sum)
	}
}

func applyIntruderSelections(raw, marker string, selections []string) (string, int) {
	if marker == "" {
		marker = intruder.DefaultMarker
	}
	if len(selections) == 0 {
		return raw, 0
	}
	out := raw
	count := 0
	searchFrom := 0
	for _, sel := range selections {
		if sel == "" {
			continue
		}
		idx := strings.Index(out[searchFrom:], sel)
		if idx < 0 {
			idx = strings.Index(out, sel)
			if idx < 0 {
				continue
			}
		} else {
			idx += searchFrom
		}
		wrapped := marker + sel + marker
		out = out[:idx] + wrapped + out[idx+len(sel):]
		searchFrom = idx + len(wrapped)
		count++
	}
	return out, count
}

func (s *Server) startIntruderAttack(args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("start_intruder_attack requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.StartIntruder == nil {
		return errorResult("intruder engine not available")
	}
	var a IntruderAttackRequest
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.FromFlowID > 0 && s.deps.Store != nil {
		fl, ok := s.deps.Store.Get(a.FromFlowID)
		if !ok {
			return errorResult("flow #%d not found", a.FromFlowID)
		}
		if a.Scheme == "" {
			a.Scheme = fl.Scheme
		}
		if a.Host == "" {
			a.Host = fl.Host
		}
		if strings.TrimSpace(a.Template) == "" {
			a.Template = string(fl.Request.Raw)
		}
	}
	if strings.TrimSpace(a.Host) == "" {
		return errorResult("host (or from_flow_id) is required")
	}
	if msg, ok := s.allowed(a.Host); !ok {
		return errorResult("%s", msg)
	}
	if strings.TrimSpace(a.Template) == "" {
		return errorResult("template (or from_flow_id) is required")
	}
	if a.Type == "" {
		a.Type = "sniper"
	}
	if a.Marker == "" {
		a.Marker = intruder.DefaultMarker
	}
	if a.Threads <= 0 {
		a.Threads = 10
	} else if a.Threads > 50 {
		a.Threads = 50
	}
	if a.DelayMs < 0 {
		a.DelayMs = 0
	}
	if a.Scheme == "" {
		a.Scheme = "https"
	}

	rawTemplate := s.secrets.unmask(a.Template)
	if len(a.Selections) > 0 {
		rawTemplate, _ = applyIntruderSelections(rawTemplate, a.Marker, a.Selections)
	}
	if strings.EqualFold(strings.SplitN(strings.TrimSpace(rawTemplate), " ", 2)[0], "DELETE") && !s.opts().AllowDelete {
		return errorResult("DELETE requests are disabled in MCP settings")
	}
	tmpl, err := intruder.Parse([]byte(rawTemplate), a.Marker)
	if err != nil {
		return errorResult("invalid intruder template: %s", err.Error())
	}
	if tmpl.Positions() == 0 {
		return errorResult("intruder template has 0 payload markers (%q); wrap target values like %sfoo%s or pass selections", a.Marker, a.Marker, a.Marker)
	}
	a.Template = rawTemplate

	for i := range a.Payloads {
		for j := range a.Payloads[i] {
			a.Payloads[i][j] = s.secrets.unmask(a.Payloads[i][j])
		}
	}
	for i := range a.Specs {
		for j := range a.Specs[i].List {
			a.Specs[i].List[j] = s.secrets.unmask(a.Specs[i].List[j])
		}
	}

	effective := a.Payloads
	if len(a.Specs) > 0 {
		effective = make([][]string, 0, len(a.Specs))
		for _, spec := range a.Specs {
			effective = append(effective, spec.Generate())
		}
	}
	if len(effective) == 0 {
		return errorResult("provide non-empty payloads or specs for Intruder")
	}

	est := estimateIntruderRequests(a.Type, effective)
	if a.MaxRequests > 0 && est > a.MaxRequests {
		est = a.MaxRequests
	}
	if a.IncludeBaseline {
		est++
	}
	if msg, ok := s.reserveBudget(est); !ok {
		return errorResult("%s", msg)
	}
	total, err := s.deps.StartIntruder(a)
	if err != nil {
		s.refundBudget(est)
		return errorResult("failed to start intruder: %s", err.Error())
	}
	if total < est {
		s.refundBudget(est - total)
	} else if total > est {
		if msg, ok := s.reserveBudget(total - est); !ok {
			if s.deps.StopIntruder != nil {
				s.deps.StopIntruder()
			}
			s.refundBudget(est)
			return errorResult("%s", msg)
		}
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("Started %s Intruder attack against %s (%d position(s), %d planned requests). Poll get_intruder_results to read findings.", a.Type, a.Host, tmpl.Positions(), total)}},
		StructuredContent: map[string]any{
			"type":             a.Type,
			"scheme":           a.Scheme,
			"host":             a.Host,
			"positions":        tmpl.Positions(),
			"planned_requests": total,
			"marker":           a.Marker,
		},
	}
}

func (s *Server) stopIntruderTool() toolResult {
	if !s.canEdit() {
		return errorResult("intruder_stop requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.StopIntruder == nil {
		return errorResult("intruder cancellation is unavailable in this session")
	}
	s.deps.StopIntruder()
	return textResult("Stopped any running Intruder attack.")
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
	for i := range items {
		r := &items[i]
		if s.maskingEnabled() {
			r.Extracted = s.secrets.maskPayload(r.Extracted)
		}
		extra := ""
		if r.LengthDelta != 0 || r.StatusChanged {
			extra += fmt.Sprintf(" delta=%+dB changed=%v", r.LengthDelta, r.StatusChanged)
		}
		if r.Extracted != "" {
			extra += fmt.Sprintf(" extracted=%q", clip(r.Extracted, 120))
		}
		fmt.Fprintf(&b, "#%d payloads=%v -> status=%d len=%dB time=%dms matched=%v%s err=%q\n",
			r.Index, r.Payloads, r.StatusCode, r.Length, r.DurationMs, r.Matched, extra, r.Error)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"status": status, "total": total, "offset": a.Offset, "results": items},
	}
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
	var diffBody strings.Builder
	for _, ln := range res.Lines[:limit] {
		prefix := "  "
		if ln.Op == diff.Insert {
			prefix = "+ "
		} else if ln.Op == diff.Delete {
			prefix = "- "
		}
		diffBody.WriteString(prefix)
		diffBody.WriteString(ln.Text)
		diffBody.WriteByte('\n')
	}
	b.WriteString(wrapUntrustedBlock("FLOW_DIFF", diffBody.String()))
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
		s.refundBudget(1)
		return errorResult("failed to send WebSocket frame: %s", err.Error())
	}
	return textResult("Sent %s WebSocket frame on session #%d (%s).", opcode, a.SessionID, s.maskTarget(targetURL))
}

func (s *Server) runAuthCompareTool(ctx context.Context, args json.RawMessage) toolResult {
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

	rows, err := authcompare.Run(ctx, authcompare.Options{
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
		if len(rows) == 0 {
			s.refundBudget(len(a.FlowIDs) * len(a.Roles))
		}
		return errorResult("auth compare failed: %s", err.Error())
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Auth Compare completed for %d flow(s) x %d role(s):\n\n", len(rows), len(roles))
	for i := range rows {
		rows[i].URL = s.maskTarget(rows[i].URL)
		if s.maskingEnabled() {
			rows[i].BaselinePreview = s.secrets.maskPayload(rows[i].BaselinePreview)
		}
		var authSummary strings.Builder
		fmt.Fprintf(&authSummary, "Flow #%d %s %s (Baseline HTTP %d, %d B):\n", rows[i].FlowID, rows[i].Method, rows[i].URL, rows[i].BaselineStatus, rows[i].BaselineLen)
		for j := range rows[i].Outcomes {
			o := &rows[i].Outcomes[j]
			if s.maskingEnabled() {
				o.ResponsePreview = s.secrets.maskPayload(o.ResponsePreview)
			}
			fmt.Fprintf(&authSummary, "  - %-16s -> %-11s (HTTP %d, delta %+d B) %s\n", o.RoleName, o.Verdict, o.StatusCode, o.DeltaLen, o.Reason)
		}
		fmt.Fprintf(&b, "%s\n", wrapUntrustedBlock("AUTH_COMPARE_OUTPUT", authSummary.String()))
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

func (s *Server) runSessionMacroTool(ctx context.Context, args json.RawMessage) toolResult {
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
	vars, updatedRaw, err := s.deps.RunSessionMacro(ctx, a.Macro, s.secrets.unmask(a.TargetRaw))
	if err != nil {
		s.refundBudget(len(a.Macro.Steps))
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

func (s *Server) jwtSignTool(args json.RawMessage) toolResult {
	var a struct {
		HeaderJSON  string `json:"header_json"`
		PayloadJSON string `json:"payload_json"`
		Alg         string `json:"alg"`
		Secret      string `json:"secret"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.PayloadJSON) == "" || strings.TrimSpace(a.Alg) == "" {
		return errorResult("payload_json and alg are required")
	}
	hdr := strings.TrimSpace(a.HeaderJSON)
	if hdr == "" {
		hdr = fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, a.Alg)
	}
	tok, err := kjwt.Sign([]byte(hdr), []byte(a.PayloadJSON), a.Alg, []byte(s.secrets.unmask(a.Secret)))
	if err != nil {
		return errorResult("jwt_sign error: %s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Signed JWT (%s): %s", a.Alg, tok)}},
		StructuredContent: map[string]any{"alg": a.Alg, "token": tok},
	}
}

func (s *Server) jwtVerifyTool(args json.RawMessage) toolResult {
	var a struct {
		Token  string `json:"token"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Token) == "" {
		return errorResult("token and secret are required")
	}
	ok, err := kjwt.Verify(s.secrets.unmask(strings.TrimSpace(a.Token)), []byte(s.secrets.unmask(a.Secret)))
	if err != nil {
		return errorResult("jwt_verify error: %s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("JWT signature valid: %v", ok)}},
		StructuredContent: map[string]any{"valid": ok},
	}
}
