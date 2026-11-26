package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/scanner"
)

// Markers on flows the assistant sent, so the user can tell them apart.
const (
	aiHighlight = "ai"
	aiComment   = "Sent via MCP"
)

func (s *Server) budget(o Options) int {
	if o.Budget > 0 {
		return o.Budget
	}
	return DefaultBudget
}

func (s *Server) reserveBudget(count int) (string, bool) {
	if count <= 0 {
		count = 1
	}
	o := s.opts()
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.UnlimitedBudget {
		s.sent += count
		return "", true
	}
	limit := s.budget(o)
	if s.sent+count > limit {
		if count == 1 {
			return fmt.Sprintf("request budget for this session (%d) is used up; the user can reset it or raise/remove the limit in VEXAR's MCP tab", limit), false
		}
		return fmt.Sprintf("operation would exceed remaining request budget (%d of %d left)", limit-s.sent, limit), false
	}
	s.sent += count
	return "", true
}

func (s *Server) refundBudget(count int) {
	if count <= 0 {
		return
	}
	s.mu.Lock()
	s.sent = max(0, s.sent-count)
	s.mu.Unlock()
}

func (s *Server) makeBudgetMeter() (beforeSend func() bool, used *int, stopped *bool, limit int, o Options) {
	o = s.opts()
	limit = s.budget(o)
	var u int
	var st bool
	beforeSend = func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !o.UnlimitedBudget && s.sent >= limit {
			st = true
			return false
		}
		s.sent++
		u++
		return true
	}
	return beforeSend, &u, &st, limit, o
}

func isMetadataHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return false
	}
	if h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLinkLocalUnicast()
}

func isLoopbackOrUnspecifiedHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func hasExactScopeHost(hosts []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, h := range hosts {
		pat := strings.ToLower(hostOnly(strings.TrimSpace(h)))
		if pat != "" && !strings.ContainsAny(pat, "*?") && pat == target {
			return true
		}
	}
	return false
}

// allowed checks that the assistant may send traffic to host.
func (s *Server) allowed(host string) (string, bool) {
	return s.allowedURL("", host, "")
}

func (s *Server) allowedURL(scheme, host, path string) (string, bool) {
	o := s.opts()
	if o.Level != LevelReadWrite {
		return "VEXAR gives you read-only access, so requests can't be sent. The user can allow it in the MCP tab.", false
	}
	if o.AllowAllScope {
		return "", true
	}
	hOnly := hostOnly(host)
	if isMetadataHost(hOnly) {
		return fmt.Sprintf("%s targets a restricted link-local/cloud-metadata address; enable AllowAllScope to override.", hOnly), false
	}
	if s.deps.URLScope != nil && scheme != "" && path != "" {
		if !s.deps.URLScope(scheme, host, path) {
			return fmt.Sprintf("%s://%s%s is excluded or out of scope; only in-scope targets may be tested.", scheme, host, path), false
		}
		if isLoopbackOrUnspecifiedHost(hOnly) && !hasExactScopeHost(s.deps.ScopeHosts(), hOnly) {
			return fmt.Sprintf("%s targets loopback/localhost without an explicit exact target host rule; add the exact host or enable AllowAllScope.", hOnly), false
		}
		return "", true
	}
	inScope := s.deps.Scope()
	if inScope == nil {
		return "No targets are set. Ask the user to add the site as a target in VEXAR's Scanner tab before testing.", false
	}
	if !inScope(hOnly) {
		return fmt.Sprintf("%s is not one of the user's targets (%s); only targets may be tested.", hOnly, strings.Join(s.deps.ScopeHosts(), ", ")), false
	}
	if isLoopbackOrUnspecifiedHost(hOnly) && !hasExactScopeHost(s.deps.ScopeHosts(), hOnly) {
		return fmt.Sprintf("%s targets loopback/localhost without an explicit exact target host rule; add the exact host or enable AllowAllScope.", hOnly), false
	}
	return "", true
}

func (s *Server) sendRequest(ctx context.Context, args json.RawMessage) toolResult {
	var a struct {
		Raw      string `json:"raw"`
		FromFlow int64  `json:"from_flow_id"`
		Scheme   string `json:"scheme"`
		Host     string `json:"host"`
		MaxBody  *int   `json:"max_body_bytes"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Raw) == "" {
		return errorResult("raw (the full HTTP request) is required")
	}
	raw := normalizeRaw(s.secrets.unmask(a.Raw))
	scheme, host := a.Scheme, a.Host
	if a.FromFlow != 0 {
		base, ok := s.deps.Store.Get(a.FromFlow)
		if !ok {
			return errorResult("flow #%d not found", a.FromFlow)
		}
		if scheme == "" {
			scheme = base.Scheme
		}
		if host == "" {
			host = base.Host
		}
	}
	if host == "" {
		host, _, _ = strings.Cut(headerValue(strings.SplitN(string(raw), "\r\n\r\n", 2)[0], "Host"), " ")
	}
	if scheme == "" {
		scheme = "https"
	}
	if host == "" {
		return errorResult("can't tell which host to send to: add a Host header or the host argument")
	}
	if !strings.Contains(host, ":") || strings.HasSuffix(host, "]") {
		port := "443"
		if scheme == "http" {
			port = "80"
		}
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	if msg, ok := s.allowedURL(scheme, host, requestPath(raw)); !ok {
		return errorResult("%s", msg)
	}
	o := s.opts()
	method, _, _ := strings.Cut(strings.TrimSpace(string(raw)), " ")
	if strings.EqualFold(method, "DELETE") && !o.AllowDelete {
		return errorResult("DELETE requests are disabled; the user can allow them in VEXAR's AI settings")
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}

	var f *proxy.Flow
	if s.deps.SendCtx != nil {
		f = s.deps.SendCtx(ctx, raw, scheme, host)
	} else {
		f = s.deps.Send(raw, scheme, host)
	}
	if f == nil {
		s.refundBudget(1)
		return errorResult("request dispatcher returned nil")
	}
	f.Highlight = aiHighlight
	f.Comment = aiComment
	s.deps.Store.Add(f)
	if f.Error != "" {
		return errorResult("request failed (recorded as flow #%d): %s", f.ID, f.Error)
	}
	return textResult("Recorded as flow #%d.\n\n--- Response ---\n%s", f.ID, wrapUntrustedBlock("HTTP_RESPONSE", s.render(f.Response, s.maxBody(a.MaxBody))))
}

func requestPath(raw []byte) string {
	line, _, _ := strings.Cut(string(raw), "\r\n")
	if _, rest, ok := strings.Cut(line, " "); ok {
		if path, _, ok := strings.Cut(rest, " "); ok {
			return path
		}
		return rest
	}
	return "/"
}

// normalizeRaw makes a hand-written request parseable: CRLF line endings in
// the head and a Content-Length that matches the body.
func normalizeRaw(raw string) []byte {
	var head, body string
	if h, bd, ok := strings.Cut(raw, "\r\n\r\n"); ok {
		head, body = h, bd
	} else if h, bd, ok := strings.Cut(raw, "\n\n"); ok {
		head, body = h, bd
	} else {
		head = strings.TrimRight(raw, "\r\n")
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	out := []string{strings.TrimSpace(lines[0])}
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if k, _, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			continue
		}
		out = append(out, l)
	}
	method, _, _ := strings.Cut(out[0], " ")
	if body != "" || method == "POST" || method == "PUT" || method == "PATCH" {
		out = append(out, fmt.Sprintf("Content-Length: %d", len(body)))
	}
	return []byte(strings.Join(out, "\r\n") + "\r\n\r\n" + body)
}

func (s *Server) activeScan(ctx context.Context, args json.RawMessage) toolResult {
	var a struct {
		FlowID     int64 `json:"flow_id"`
		Aggressive bool  `json:"aggressive"`
		Plus       bool  `json:"plus"`
		SkipQuery  bool  `json:"skip_query"`
		SkipBody   bool  `json:"skip_body"`
		SkipJSON   bool  `json:"skip_json"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	f, ok := s.deps.Store.Get(a.FlowID)
	if !ok {
		return errorResult("flow #%d not found", a.FlowID)
	}
	if msg, ok := s.allowedURL(f.Scheme, f.Host, f.Path); !ok {
		return errorResult("%s", msg)
	}
	if strings.EqualFold(f.Method, "DELETE") && !s.opts().AllowDelete {
		return errorResult("DELETE requests are disabled; the user can allow them in VEXAR's AI settings (each probe repeats the deletion)")
	}
	// Every probe counts against the session's request budget.
	beforeSend, usedPtr, stoppedPtr, limit, o := s.makeBudgetMeter()
	insecure := s.deps.InsecureUpstream != nil && s.deps.InsecureUpstream()
	upstream := ""
	if s.deps.UpstreamProxy != nil {
		upstream = s.deps.UpstreamProxy()
	}
	var bchecks []activescan.BCheck
	if s.deps.GetBChecks != nil {
		bchecks = s.deps.GetBChecks()
	}
	var onExchange func(string, []byte, *proxy.Flow) int64
	if s.deps.RecordScanExchange != nil {
		onExchange = func(check string, reqRaw []byte, ex *proxy.Flow) int64 {
			return s.deps.RecordScanExchange("mcp", f.ID, check, reqRaw, ex)
		}
	}
	var oastGen func(int64, string) string
	if s.deps.OASTGeneratePayload != nil {
		oastGen = func(fid int64, rid string) string {
			p, _ := s.deps.OASTGeneratePayload(fid, rid)
			return p
		}
	}
	found, err := activescan.Run(ctx, activescan.Config{
		FlowID: f.ID, Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw,
		InsecureUpstream: insecure, UpstreamProxy: upstream, BChecks: bchecks,
		Aggressive: a.Aggressive, Plus: a.Plus, BeforeSend: beforeSend, OnExchange: onExchange,
		OASTGenerator: oastGen,
		SkipQuery:     a.SkipQuery, SkipBody: a.SkipBody, SkipJSON: a.SkipJSON,
	})
	used, stopped := *usedPtr, *stoppedPtr
	if err != nil {
		if stopped {
			return errorResult("request budget for this session (%d) is used up; the user can reset it or raise/remove the limit in VEXAR's MCP tab", limit)
		}
		return errorResult("active scan failed: %v", err)
	}
	s.mu.Lock()
	var cost string
	if o.UnlimitedBudget {
		cost = fmt.Sprintf("%d requests; unlimited budget", used)
	} else {
		cost = fmt.Sprintf("%d requests; %d left this session", used, limit-s.sent)
		if stopped {
			cost += "; stopped early because the request budget ran out"
		}
	}
	s.mu.Unlock()
	if len(found) == 0 {
		return textResult("Active scan of flow #%d found nothing (%s).", a.FlowID, cost)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Active scan of flow #%d found %d lead(s) (%s), added to VEXAR's Findings:\n", a.FlowID, len(found), cost)
	for _, fnd := range found {
		fnd.FlowID = a.FlowID
		s.deps.Scanner.Add(fnd)
		fmt.Fprintf(&b, "[%s] %s: %s\n", strings.ToUpper(string(fnd.Severity)), fnd.Title, fnd.Detail)
	}
	return textResult("%s", b.String())
}

func (s *Server) addFinding(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("read-and-test access is required to record findings")
	}
	var a struct {
		Severity string `json:"severity"`
		Title    string `json:"title"`
		Detail   string `json:"detail"`
		FlowID   int64  `json:"flow_id"`
		Host     string `json:"host"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	sev := scanner.Severity(strings.ToLower(a.Severity))
	switch sev {
	case scanner.Info, scanner.Low, scanner.Medium, scanner.High:
	default:
		return errorResult("severity must be info, low, medium or high")
	}
	if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Detail) == "" {
		return errorResult("title and detail are required")
	}
	fnd := scanner.Finding{Severity: sev, Title: a.Title, Detail: a.Detail, Host: a.Host, Source: "ai"}
	if a.FlowID != 0 {
		f, ok := s.deps.Store.Get(a.FlowID)
		if !ok {
			return errorResult("flow #%d not found", a.FlowID)
		}
		fnd.FlowID, fnd.Host, fnd.URL = f.ID, f.Host, f.URL
	}
	if fnd.Host == "" {
		return errorResult("give flow_id (preferred) or host")
	}
	if !s.deps.Scanner.Add(fnd) {
		return textResult("A finding with this severity and title already exists for %s.", fnd.Host)
	}
	return textResult("Recorded \"%s\" (%s) in VEXAR's Findings for the user to review.", a.Title, sev)
}

func (s *Server) canEdit() bool { return s.opts().Level == LevelReadWrite }

func (s *Server) annotateFlow(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("read-and-test access is required to annotate history")
	}
	var a struct {
		ID        int64   `json:"id"`
		Comment   *string `json:"comment"`
		Highlight *string `json:"highlight"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.ID <= 0 {
		return errorResult("valid flow id is required")
	}
	comment, highlight, ok := s.deps.Store.Annotation(a.ID)
	if !ok {
		return errorResult("flow #%d not found", a.ID)
	}
	if a.Comment != nil {
		comment = *a.Comment
	}
	if a.Highlight != nil {
		highlight = *a.Highlight
	}
	switch highlight {
	case "", "red", "orange", "yellow", "green", "blue", "purple":
	default:
		return errorResult("invalid highlight color")
	}
	if !s.deps.Store.Annotate(a.ID, comment, highlight) {
		return errorResult("flow #%d not found", a.ID)
	}
	if s.deps.OnFlowChanged != nil {
		s.deps.OnFlowChanged(a.ID)
	}
	return textResult("Annotated flow #%d.", a.ID)
}

func (s *Server) setFindingStatus(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("read-and-test access is required to triage findings")
	}
	var a struct {
		ID     int64          `json:"id"`
		Status scanner.Status `json:"status"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.ID <= 0 {
		return errorResult("valid finding id is required")
	}
	switch a.Status {
	case scanner.StatusNew, scanner.StatusConfirmed, scanner.StatusResolved, scanner.StatusFalsePos:
	default:
		return errorResult("invalid finding status")
	}
	if !s.deps.Scanner.SetStatus(a.ID, a.Status) {
		return errorResult("finding #%d not found", a.ID)
	}
	if s.deps.OnFindingChanged != nil {
		s.deps.OnFindingChanged(a.ID)
	}
	return textResult("Finding #%d is %s.", a.ID, a.Status)
}

func (s *Server) oastGeneratePayload(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("oast_generate_payload requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.OASTGeneratePayload == nil {
		return errorResult("OAST service is not available")
	}
	var a struct {
		RuleID string `json:"rule_id"`
		FlowID int64  `json:"flow_id"`
	}
	_ = json.Unmarshal(args, &a)
	payload, err := s.deps.OASTGeneratePayload(a.FlowID, a.RuleID)
	if err != nil {
		return errorResult("failed to generate OAST payload: %s", err.Error())
	}
	return textResult("Generated OAST Callback Domain: %s\nRule / Correlation: %s\nFlow ID: %d", payload, a.RuleID, a.FlowID)
}

func (s *Server) oastGetInteractions(args json.RawMessage) toolResult {
	if s.deps.OASTGetInteractions == nil {
		return errorResult("OAST service is not available")
	}
	var a struct {
		CorrelationID string `json:"correlation_id"`
	}
	_ = json.Unmarshal(args, &a)
	interactions := s.deps.OASTGetInteractions(a.CorrelationID)
	if len(interactions) == 0 {
		return textResult("No out-of-band interactions captured yet.")
	}
	rawCap := 500
	if s.opts().FullRaw {
		rawCap = s.maxBody(nil)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Captured %d out-of-band interaction(s):\n\n", len(interactions))
	for i, in := range interactions {
		fmt.Fprintf(&b, "#%d [%s] Time: %s, Protocol: %s, Client IP: %s\n",
			i+1, in.CorrelationID, in.Timestamp.Format(time.RFC3339), in.Protocol, in.ClientIP)
		if in.RawQuery != "" {
			q := in.RawQuery
			if s.maskingEnabled() {
				q = s.secrets.maskPayload(q)
			}
			fmt.Fprintf(&b, "  Query:\n%s\n", wrapUntrustedBlock("OAST_QUERY", fmt.Sprintf("%s (Type: %s)", q, in.QueryType)))
		}
		if in.RawRequest != "" {
			reqText := in.RawRequest
			if s.maskingEnabled() {
				reqText = s.secrets.maskMessage(reqText)
			}
			fmt.Fprintf(&b, "  Request Preview:\n%s\n", wrapUntrustedBlock("OAST_INTERACTION", clip(reqText, rawCap)))
		}
	}
	return textResult("%s", b.String())
}

func (s *Server) oastClearInteractions() toolResult {
	if !s.canEdit() {
		return errorResult("oast_clear_interactions requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.OASTClear == nil {
		return errorResult("OAST service is not available")
	}
	s.deps.OASTClear()
	return textResult("Cleared all OAST interactions.")
}

func (s *Server) sendRaceGroup(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.SendRaceGroup == nil {
		return errorResult("race engine is not available")
	}
	var a struct {
		Targets []struct {
			Raw    string `json:"raw"`
			Scheme string `json:"scheme"`
			Host   string `json:"host"`
		} `json:"targets"`
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Targets) == 0 {
		return errorResult("targets list cannot be empty")
	}
	if a.Mode == "" {
		a.Mode = "single_packet"
	}
	o := s.opts()
	raceTargets := make([]race.Target, 0, len(a.Targets))
	for i, t := range a.Targets {
		raw := normalizeRaw(s.secrets.unmask(t.Raw))
		host := t.Host
		if host == "" {
			host, _, _ = strings.Cut(headerValue(strings.SplitN(string(raw), "\r\n\r\n", 2)[0], "Host"), " ")
		}
		if host == "" {
			return errorResult("target #%d missing host", i+1)
		}
		scheme := t.Scheme
		if scheme == "" {
			scheme = "https"
		}
		if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
			port := "443"
			if scheme == "http" {
				port = "80"
			}
			host = net.JoinHostPort(strings.Trim(host, "[]"), port)
		}
		method, _, _ := strings.Cut(strings.TrimSpace(string(raw)), " ")
		if strings.EqualFold(method, "DELETE") && !o.AllowDelete {
			return errorResult("target #%d: DELETE requests are disabled in MCP settings", i+1)
		}
		if msg, ok := s.allowedURL(scheme, host, requestPath(raw)); !ok {
			return errorResult("target #%d: %s", i+1, msg)
		}
		raceTargets = append(raceTargets, race.Target{
			ID:     int64(i + 1),
			Scheme: scheme,
			Host:   host,
			Raw:    raw,
		})
	}
	if msg, ok := s.reserveBudget(len(raceTargets)); !ok {
		return errorResult("%s", msg)
	}

	flows, err := s.deps.SendRaceGroup(ctx, raceTargets, a.Mode)
	if err != nil {
		if len(flows) == 0 {
			s.refundBudget(len(raceTargets))
		}
		return errorResult("race attack failed: %s", err.Error())
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Dispatched race attack with %d requests (mode: %s).\n\n", len(flows), a.Mode)
	for i, f := range flows {
		if f == nil {
			fmt.Fprintf(&b, "#%d: No response\n", i+1)
			continue
		}
		f.Highlight = aiHighlight
		f.Comment = "Sent via MCP race attack"
		s.deps.Store.Add(f)
		status := fmt.Sprintf("%d", f.StatusCode)
		if f.Error != "" {
			status = "ERR (" + f.Error + ")"
		}
		fmt.Fprintf(&b, "%s\n", wrapUntrustedBlock("RACE_RESULT", fmt.Sprintf("#%d [Flow #%d]: %s %s -> Status: %s, Time: %dms, Body: %d bytes",
			i+1, f.ID, f.Method, s.maskTarget(f.URL), status, f.Duration, len(f.Response.Body))))
	}
	return textResult("%s", b.String())
}

func (s *Server) getTamperScript() toolResult {
	if s.deps.TamperGetScript == nil {
		return errorResult("tamper engine is not available")
	}
	script := s.deps.TamperGetScript()
	if strings.TrimSpace(script) == "" {
		return textResult("// No active tamper script configured.")
	}
	return textResult("%s", script)
}

func (s *Server) setTamperScript(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("set_tamper_script requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.TamperSetScript == nil {
		return errorResult("tamper engine is not available")
	}
	var a struct {
		Script string `json:"script"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments")
	}
	if err := s.deps.TamperSetScript(a.Script); err != nil {
		return errorResult("failed to set tamper script: %s", err.Error())
	}
	if s.deps.NotifyTamperChanged != nil {
		s.deps.NotifyTamperChanged()
	}
	return textResult("Tamper script successfully validated and activated.")
}
