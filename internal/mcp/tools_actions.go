package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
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

func parseFlexibleIP(h string) net.IP {
	h = strings.TrimSpace(strings.Trim(h, "[]"))
	if ip := net.ParseIP(h); ip != nil {
		return ip
	}
	// Single-integer decimal or hex form (e.g. 2130706433 or 0x7f000001).
	if v, err := strconv.ParseUint(h, 0, 32); err == nil {
		return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	// Shorthand / octal / hex dotted forms (e.g. 127.1, 127.0.1, 0177.0.0.1, 0x7f.0.0.1).
	parts := strings.Split(h, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return nil
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil
		}
		v, err := strconv.ParseUint(part, 0, 32)
		if err != nil {
			return nil
		}
		vals[i] = v
	}
	switch len(vals) {
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]>>16), byte(vals[1]>>8), byte(vals[1]))
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]), byte(vals[2]>>8), byte(vals[2]))
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return nil
			}
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]), byte(vals[2]), byte(vals[3]))
	}
	return nil
}

func isMetadataHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(strings.Trim(h, "[]")))
	if h == "" {
		return false
	}
	if h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	ip := parseFlexibleIP(h)
	return ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast())
}

func isLoopbackOrUnspecifiedHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(strings.Trim(h, "[]")))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "localtest.me" || strings.HasSuffix(h, ".localtest.me") {
		return true
	}
	ip := parseFlexibleIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func rawRequestMethod(raw []byte) string {
	s := strings.TrimLeft(string(raw), "\r\n \t")
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToUpper(fields[0])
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

func hasExactScopeRule(cfg scope.Config, target string) bool {
	if hasExactScopeHost(cfg.Hosts, target) {
		return true
	}
	target = strings.ToLower(strings.TrimSpace(target))
	for _, r := range cfg.Include {
		if !r.Enabled {
			continue
		}
		if !r.Regex {
			pat := strings.ToLower(hostOnly(strings.TrimSpace(r.Host)))
			if pat != "" && !strings.ContainsAny(pat, "*?") && pat == target {
				return true
			}
		} else if strings.TrimSpace(r.Host) == "^"+strings.ReplaceAll(target, ".", `\.`)+"$" {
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
	if s.deps.GetScopeConfig != nil {
		cfg := scope.NormalizeConfig(s.deps.GetScopeConfig())
		if len(cfg.Include) == 0 && len(cfg.Hosts) == 0 {
			return "No targets are set. Add the site in Target > Scope (or enable AllowAllScope in MCP settings).", false
		}
		if scheme != "" && path != "" {
			if um := scope.URLMatcher(cfg.Include, cfg.Exclude); um != nil {
				if !um(scheme, host, path) {
					return fmt.Sprintf("%s://%s%s is excluded or out of scope; only in-scope targets may be tested.", scheme, host, path), false
				}
			} else if m := scope.Matcher(cfg.Hosts); m == nil || !m(hOnly) {
				return fmt.Sprintf("%s is not one of the user's targets (%s); only targets may be tested.", hOnly, strings.Join(cfg.Hosts, ", ")), false
			}
		} else {
			matched := false
			if um := scope.URLMatcher(cfg.Include, cfg.Exclude); um != nil {
				matched = um("https", host, "/") || um("http", host, "/")
			} else if m := scope.Matcher(cfg.Hosts); m != nil {
				matched = m(hOnly)
			}
			if !matched {
				return fmt.Sprintf("%s is not one of the user's targets (%s); only targets may be tested.", hOnly, strings.Join(cfg.Hosts, ", ")), false
			}
		}
		if isLoopbackOrUnspecifiedHost(hOnly) && !hasExactScopeRule(cfg, hOnly) {
			return fmt.Sprintf("%s targets loopback/localhost without an explicit exact target host rule; add the exact host or enable AllowAllScope.", hOnly), false
		}
		return "", true
	}
	var scopeHosts []string
	if s.deps.ScopeHosts != nil {
		scopeHosts = s.deps.ScopeHosts()
	}
	var inScope func(string) bool
	if s.deps.Scope != nil {
		inScope = s.deps.Scope()
	}
	if s.deps.URLScope != nil && scheme != "" && path != "" {
		if (s.deps.ScopeHosts != nil || s.deps.Scope != nil) && len(scopeHosts) == 0 && inScope == nil {
			return "No targets are set. Ask the user to add the site as a target in Target > Scope before testing.", false
		}
		if !s.deps.URLScope(scheme, host, path) {
			return fmt.Sprintf("%s://%s%s is excluded or out of scope; only in-scope targets may be tested.", scheme, host, path), false
		}
		if isLoopbackOrUnspecifiedHost(hOnly) && !hasExactScopeHost(scopeHosts, hOnly) {
			return fmt.Sprintf("%s targets loopback/localhost without an explicit exact target host rule; add the exact host or enable AllowAllScope.", hOnly), false
		}
		return "", true
	}
	if inScope == nil {
		return "No targets are set. Ask the user to add the site as a target in Target > Scope before testing.", false
	}
	if !inScope(hOnly) {
		return fmt.Sprintf("%s is not one of the user's targets (%s); only targets may be tested.", hOnly, strings.Join(scopeHosts, ", ")), false
	}
	if isLoopbackOrUnspecifiedHost(hOnly) && !hasExactScopeHost(scopeHosts, hOnly) {
		return fmt.Sprintf("%s targets loopback/localhost without an explicit exact target host rule; add the exact host or enable AllowAllScope.", hOnly), false
	}
	return "", true
}

func (s *Server) sendRequest(ctx context.Context, args json.RawMessage) toolResult {
	var a struct {
		Raw             string `json:"raw"`
		RawBase64       string `json:"raw_base64"`
		FromFlow        int64  `json:"from_flow_id"`
		InheritCookies  bool   `json:"inherit_cookies"`
		Scheme          string `json:"scheme"`
		Host            string `json:"host"`
		Protocol        string `json:"protocol"`
		FollowRedirects bool   `json:"follow_redirects"`
		RedirectPolicy  string `json:"redirect_policy"`
		MaxRedirects    int    `json:"max_redirects"`
		PreserveCL      bool   `json:"preserve_cl"`
		SkipMiddleware  bool   `json:"skip_middleware"`
		TimeoutMs       int    `json:"timeout_ms"`
		CompareToFlow   int64  `json:"compare_to_flow_id"`
		MaxBody         *int   `json:"max_body_bytes"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(a.Raw) == "" && strings.TrimSpace(a.RawBase64) == "" {
		return errorResult("raw (or raw_base64) is required")
	}
	proto := strings.ToLower(strings.TrimSpace(a.Protocol))
	switch proto {
	case "", "auto", "http1", "http2", "raw":
	default:
		return errorResult("invalid protocol %q (use auto, http1, http2, or raw)", a.Protocol)
	}
	if proto == "raw" {
		a.PreserveCL = true
	}

	var raw []byte
	if strings.TrimSpace(a.RawBase64) != "" {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.RawBase64))
		if err != nil {
			return errorResult("invalid raw_base64: %v", err)
		}
		if len(dec) == 0 {
			return errorResult("raw_base64 decoded to empty request")
		}
		rawStr := string(dec)
		if strings.Contains(rawStr, "[[VEXAR_SECRET_") {
			raw = []byte(s.secrets.unmask(rawStr))
		} else {
			raw = dec
		}
	} else {
		raw = normalizeRawWithOptions(s.secrets.unmask(a.Raw), a.PreserveCL)
	}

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
		if a.InheritCookies && len(raw) > 0 {
			cookieHdr := strings.Join(base.Request.Headers.Values("Cookie"), "; ")
			if cookieHdr != "" {
				raw = injectCookieIfMissing(raw, cookieHdr)
			}
		}
	}
	var compareBase *proxy.Flow
	if a.CompareToFlow != 0 {
		var ok bool
		compareBase, ok = s.deps.Store.Get(a.CompareToFlow)
		if !ok {
			return errorResult("compare_to_flow_id #%d not found", a.CompareToFlow)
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
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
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
	method := rawRequestMethod(raw)
	if method == "DELETE" && !o.AllowDelete {
		return errorResult("DELETE requests are disabled; the user can allow them in VEXAR's AI settings")
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}

	policy := proxy.NormalizeRedirectPolicy(a.RedirectPolicy, a.FollowRedirects)
	sendOpts := proxy.SendOptions{
		Protocol:        proto,
		FollowRedirects: policy != proxy.RedirectPolicyNever,
		RedirectPolicy:  policy,
		MaxRedirects:    a.MaxRedirects,
		ScopeCheck:      s.mcpScopeCheck(),
		PreserveCL:      a.PreserveCL,
		SkipMiddleware:  a.SkipMiddleware,
		TimeoutMs:       a.TimeoutMs,
		Tool:            "mcp",
	}
	f := s.dispatchSend(ctx, raw, scheme, host, sendOpts)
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

	respText := fmt.Sprintf("Recorded as flow #%d.\n\n--- Response ---\n%s", f.ID, wrapUntrustedBlock("HTTP_RESPONSE", s.render(f.Response, s.maxBody(a.MaxBody))))
	structured := map[string]any{
		"flow_id":     f.ID,
		"status_code": f.StatusCode,
		"length":      len(f.Response.Body),
		"duration_ms": f.Duration,
	}
	if compareBase != nil {
		diffSummary, diffMeta := s.summarizeFlowDiff(compareBase, f)
		respText += "\n\n--- Diff vs Baseline Flow #" + fmt.Sprintf("%d", compareBase.ID) + " ---\n" + diffSummary
		structured["baseline_diff"] = diffMeta
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": respText}},
		StructuredContent: structured,
	}
}

func (s *Server) mcpScopeCheck() func(scheme, host, path string) bool {
	return func(scheme, host, path string) bool {
		_, ok := s.allowedURL(scheme, host, path)
		return ok
	}
}

func (s *Server) dispatchSend(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
	hasCustom := (opts.Protocol != "" && opts.Protocol != "auto") || opts.FollowRedirects || (opts.RedirectPolicy != "" && opts.RedirectPolicy != proxy.RedirectPolicyNever) || opts.MaxRedirects > 0 || opts.PreserveCL || opts.SkipMiddleware || opts.TimeoutMs > 0 || opts.SkipSession
	if s.deps.SendWithOptionsCtx != nil {
		return s.deps.SendWithOptionsCtx(ctx, raw, scheme, host, opts)
	}
	if hasCustom {
		insecure := s.deps.InsecureUpstream != nil && s.deps.InsecureUpstream()
		upstream := ""
		if s.deps.UpstreamProxy != nil {
			upstream = s.deps.UpstreamProxy()
		}
		return proxy.NewSender(proxy.SenderConfig{
			InsecureUpstream: insecure,
			UpstreamProxy:    upstream,
		}).SendWithOptions(ctx, raw, scheme, host, opts)
	}
	if s.deps.SendCtx != nil {
		return s.deps.SendCtx(ctx, raw, scheme, host)
	}
	return s.deps.Send(raw, scheme, host)
}

func parseHeaderMultiMap(raw []byte) map[string][]string {
	out := make(map[string][]string)
	head, _, _ := cutFirstBlankLine(string(raw))
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		out[key] = append(out[key], strings.TrimSpace(v))
	}
	return out
}

func (s *Server) summarizeFlowDiff(base, cur *proxy.Flow) (string, map[string]any) {
	statusChanged := base.StatusCode != cur.StatusCode
	lenDelta := len(cur.Response.Body) - len(base.Response.Body)
	durDelta := cur.Duration - base.Duration

	baseHeaders := parseHeaderMultiMap(base.Response.Raw)
	curHeaders := parseHeaderMultiMap(cur.Response.Raw)
	maskHdrJoined := func(k string, vals []string) string {
		if !s.maskingEnabled() {
			return strings.Join(vals, " | ")
		}
		masked := make([]string, len(vals))
		for i, v := range vals {
			masked[i] = s.secrets.maskHeader(k, v)
		}
		return strings.Join(masked, " | ")
	}
	var hdrDiffs []string
	for k, vals := range curHeaders {
		curJoined := maskHdrJoined(k, vals)
		if bvals, ok := baseHeaders[k]; !ok {
			hdrDiffs = append(hdrDiffs, "+ "+k+": "+curJoined)
		} else {
			baseJoined := maskHdrJoined(k, bvals)
			if baseJoined != curJoined {
				hdrDiffs = append(hdrDiffs, "~ "+k+": "+baseJoined+" -> "+curJoined)
			}
		}
	}
	for k := range baseHeaders {
		if _, ok := curHeaders[k]; !ok {
			hdrDiffs = append(hdrDiffs, "- "+k)
		}
	}

	textA, textB := string(base.Response.DecodedBody()), string(cur.Response.DecodedBody())
	if s.maskingEnabled() {
		textA = s.secrets.maskPayload(textA)
		textB = s.secrets.maskPayload(textB)
	}
	res := diff.Lines(diff.CapInput(textA, 256<<10), diff.CapInput(textB, 256<<10))
	var changedLines []string
	for _, ln := range res.Lines {
		if ln.Op == diff.Equal {
			continue
		}
		prefix := "- "
		if ln.Op == diff.Insert {
			prefix = "+ "
		}
		changedLines = append(changedLines, prefix+ln.Text)
		if len(changedLines) >= 60 {
			changedLines = append(changedLines, "... [truncated further diff lines]")
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Status: %d -> %d (changed=%v) | Body: %dB -> %dB (delta %+dB) | Time: %dms -> %dms (delta %+dms) | Line diff: +%d / -%d\n",
		base.StatusCode, cur.StatusCode, statusChanged,
		len(base.Response.Body), len(cur.Response.Body), lenDelta,
		base.Duration, cur.Duration, durDelta,
		res.Stats.Added, res.Stats.Removed)
	if len(hdrDiffs) > 0 {
		fmt.Fprintf(&b, "Header changes:\n%s\n", wrapUntrustedBlock("HEADER_DIFF", strings.Join(hdrDiffs, "\n")))
	}
	if len(changedLines) > 0 {
		fmt.Fprintf(&b, "Changed body lines:\n%s", wrapUntrustedBlock("BODY_DIFF", clip(strings.Join(changedLines, "\n"), 8000)))
	}
	meta := map[string]any{
		"baseline_flow_id": base.ID,
		"baseline_status":  base.StatusCode,
		"new_status":       cur.StatusCode,
		"status_changed":   statusChanged,
		"length_delta":     lenDelta,
		"duration_delta":   durDelta,
		"added_lines":      res.Stats.Added,
		"removed_lines":    res.Stats.Removed,
	}
	return b.String(), meta
}

func requestPath(raw []byte) string {
	trimmed := strings.TrimLeft(string(raw), " \t\r\n")
	trimmed = strings.ReplaceAll(trimmed, "\r\n", "\n")
	line, _, _ := strings.Cut(trimmed, "\n")
	if _, rest, ok := strings.Cut(line, " "); ok {
		target := rest
		if p, _, ok := strings.Cut(rest, " "); ok {
			target = p
		}
		target = strings.TrimSpace(target)
		if strings.Contains(target, "://") {
			if u, err := url.Parse(target); err == nil {
				if reqURI := u.RequestURI(); reqURI != "" {
					return reqURI
				}
			}
		}
		if target != "" {
			return target
		}
	}
	return "/"
}

func cutFirstBlankLine(raw string) (head, body string, found bool) {
	idxCRLF := strings.Index(raw, "\r\n\r\n")
	idxLF := strings.Index(raw, "\n\n")
	switch {
	case idxCRLF >= 0 && (idxLF < 0 || idxCRLF <= idxLF):
		return raw[:idxCRLF], raw[idxCRLF+4:], true
	case idxLF >= 0:
		return raw[:idxLF], raw[idxLF+2:], true
	default:
		return raw, "", false
	}
}

// normalizeRaw makes a hand-written request parseable: CRLF line endings in
// the head and a Content-Length that matches the body.
func normalizeRaw(raw string) []byte {
	return normalizeRawWithOptions(raw, false)
}

func normalizeRawWithOptions(raw string, preserveCL bool) []byte {
	head, body, ok := cutFirstBlankLine(raw)
	if !ok {
		head = strings.TrimRight(raw, "\r\n")
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	out := []string{strings.TrimSpace(lines[0])}
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, l)
	}
	normalized := []byte(strings.Join(out, "\r\n") + "\r\n\r\n" + body)
	if preserveCL {
		return normalized
	}
	return proxy.SyncRawContentLength(normalized)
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
	if s.deps.Scanner == nil || (a.FlowID != 0 && s.deps.Store == nil) {
		return errorResult("scanner or history store is unavailable")
	}
	sev := scanner.Severity(strings.ToLower(a.Severity))
	switch sev {
	case scanner.Info, scanner.Low, scanner.Medium, scanner.High, scanner.Critical:
	default:
		return errorResult("severity must be info, low, medium, high, or critical")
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

func injectCookieIfMissing(raw []byte, cookieHdr string) []byte {
	s := string(raw)
	sep := "\r\n\r\n"
	idx := strings.Index(s, sep)
	eol := "\r\n"
	if idx < 0 {
		sep = "\n\n"
		eol = "\n"
		idx = strings.Index(s, sep)
	}
	if idx < 0 {
		return raw
	}
	head := s[:idx]
	body := s[idx+len(sep):]
	if headerValue(head, "Cookie") != "" {
		return raw
	}
	return []byte(head + eol + "Cookie: " + cookieHdr + sep + body)
}

func (s *Server) sendRaceGroup(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.SendRaceGroup == nil {
		return errorResult("race engine is not available")
	}
	var a struct {
		Targets []struct {
			Raw        string `json:"raw"`
			RawBase64  string `json:"raw_base64"`
			PreserveCL bool   `json:"preserve_cl"`
			Scheme     string `json:"scheme"`
			Host       string `json:"host"`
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
		if strings.TrimSpace(t.Raw) == "" && strings.TrimSpace(t.RawBase64) == "" {
			return errorResult("target #%d missing raw or raw_base64", i+1)
		}
		var raw []byte
		if strings.TrimSpace(t.RawBase64) != "" {
			dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t.RawBase64))
			if err != nil {
				return errorResult("target #%d invalid raw_base64: %v", i+1, err)
			}
			rawStr := string(dec)
			if strings.Contains(rawStr, "[[VEXAR_SECRET_") {
				raw = []byte(s.secrets.unmask(rawStr))
			} else {
				raw = dec
			}
		} else {
			raw = normalizeRawWithOptions(s.secrets.unmask(t.Raw), t.PreserveCL)
		}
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
		method := rawRequestMethod(raw)
		if method == "DELETE" && !o.AllowDelete {
			return errorResult("target #%d: DELETE requests are disabled in MCP settings", i+1)
		}
		if msg, ok := s.allowedURL(scheme, host, requestPath(raw)); !ok {
			return errorResult("target #%d: %s", i+1, msg)
		}
		raceTargets = append(raceTargets, race.Target{
			ID:         int64(i + 1),
			Scheme:     scheme,
			Host:       host,
			Raw:        raw,
			PreserveCL: t.PreserveCL,
			ScopeCheck: s.mcpScopeCheck(),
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
