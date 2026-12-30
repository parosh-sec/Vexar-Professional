package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/intruder"
	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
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
			if cfg := func() *scope.Config {
				if s.deps.GetScopeConfig != nil {
					c := s.deps.GetScopeConfig()
					return &c
				}
				return nil
			}(); cfg != nil && cfg.Advanced {
				lowPat := strings.ToLower(pat)
				for _, badFrag := range []string{".*", ".+", "127.", "169.254.", "localhost", "::1", "0.0.0.0", "metadata", "localtest.me"} {
					if strings.Contains(lowPat, badFrag) {
						return errorResult("refusing regex loopback/metadata/wildcard pattern %q via MCP; enable AllowAllScope to allow", pat)
					}
				}
			}
			if _, ipNet, err := net.ParseCIDR(pat); err == nil {
				if ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsUnspecified() || strings.HasPrefix(ipNet.String(), "0.0.0.0/") {
					return errorResult("refusing CIDR covering loopback, link-local, or unspecified range %q via MCP; enable AllowAllScope to allow", pat)
				}
			}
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

func estimateIntruderRequests(attackType string, positions int, payloads [][]string) int {
	if len(payloads) == 0 {
		return 1
	}
	if positions < 1 {
		positions = 1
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
		if strings.EqualFold(strings.TrimSpace(attackType), "sniper") && len(payloads) == 1 {
			return max(1, len(payloads[0])*positions)
		}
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
	if s.deps.StartIntruderRun == nil && s.deps.StartIntruder == nil {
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
	if a.MaxRedirects < 0 {
		a.MaxRedirects = 0
	} else if a.MaxRedirects > 25 {
		a.MaxRedirects = 25
	}
	if a.Chaining != nil && a.Chaining.Enabled && a.Chaining.TargetPos < 0 {
		return errorResult("chaining.targetPos must be >= 0")
	}
	if _, err := BuildRuleSet(a.MatchReplace); err != nil {
		return errorResult("invalid match_replace rule: %s", err.Error())
	}
	if a.Scheme == "" {
		a.Scheme = "https"
	}

	rawTemplate := s.secrets.unmask(a.Template)
	if len(a.Selections) > 0 {
		rawTemplate, _ = applyIntruderSelections(rawTemplate, a.Marker, a.Selections)
	}
	if msg, ok := s.allowedURL(a.Scheme, a.Host, requestPath([]byte(rawTemplate))); !ok {
		return errorResult("%s", msg)
	}
	if rawRequestMethod([]byte(rawTemplate)) == "DELETE" && !s.opts().AllowDelete {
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
	for i := range a.MatchReplace {
		a.MatchReplace[i].Replace = s.secrets.unmask(a.MatchReplace[i].Replace)
		a.MatchReplace[i].Match = s.secrets.unmask(a.MatchReplace[i].Match)
	}

	effective := a.Payloads
	if len(a.Specs) > 0 {
		effective = make([][]string, 0, len(a.Specs))
		for _, spec := range a.Specs {
			effective = append(effective, spec.Generate())
		}
	}
	var (
		refWarnings []string
		refSkipped  int
	)
	if len(a.PayloadRefs) > 0 {
		refSets, refFlags, warnings, skipped := expandPayloadRefs(a.PayloadRefs, a.Vars, a.Scheme, a.Host, a.SafetyMax, a.AllowDestructive, a.AllowDOS)
		refWarnings = warnings
		refSkipped = skipped
		if len(refSets) > 0 {
			effective = append(append([][]string{}, refSets...), effective...)
			a.PayloadFlags = append(append([]intruder.PayloadFlag{}, refFlags...), a.PayloadFlags...)
			// Refs are already concrete payload sets. Drop generator specs so
			// the engine cannot regenerate them and discard the ref sets.
			a.Specs = nil
		}
		if strings.TrimSpace(a.Encoder) == "" {
			a.Encoder = intruder.EncoderAuto
		}
	}
	if len(effective) == 0 {
		return errorResult("provide non-empty payloads, specs, or payload_refs for Intruder")
	}
	if len(a.PayloadRefs) == 0 {
		// Also resolve {{OAST}} / {{CANARY}} / {{RANDOM:n}} placeholders in literal payloads/specs.
		var oastDomain string
		needsResolve := false
		for _, set := range effective {
			for _, p := range set {
				if strings.Contains(p, "{{") {
					needsResolve = true
					break
				}
			}
			if needsResolve {
				break
			}
		}
		if needsResolve {
			if s.deps.OASTGeneratePayload != nil {
				if dom, err := s.deps.OASTGeneratePayload(0, "intruder"); err == nil {
					oastDomain = dom
				}
			}
			rv := intruder.ResolveVars{
				TargetScheme: a.Scheme,
				TargetHost:   a.Host,
				OASTDomain:   oastDomain,
				AttackerHost: oastDomain,
			}
			for i, set := range effective {
				res := intruder.ResolveList(set, rv)
				if len(res.Payloads) > 0 {
					effective[i] = res.Payloads
				}
			}
		}
	}
	// Hand the fully expanded sets to the engine. Without this a request that
	// supplied only payload_refs or specs reached the engine with no payloads.
	a.Payloads = effective

	if !s.opts().AllowAllScope {
		policy := proxy.NormalizeRedirectPolicy(a.RedirectPolicy, a.FollowRedirects)
		if policy == proxy.RedirectPolicyAlways {
			if strings.EqualFold(strings.TrimSpace(a.RedirectPolicy), "always") {
				return errorResult("redirect_policy=\"always\" requires AllowAllScope in MCP settings; use \"in-scope\" or \"same-site\" instead")
			}
			a.RedirectPolicy = proxy.RedirectPolicyInScope
		}
	}

	est := estimateIntruderRequests(a.Type, tmpl.Positions(), effective)
	if a.MaxRequests > 0 && est > a.MaxRequests {
		est = a.MaxRequests
	}
	if a.IncludeBaseline {
		est++
	}
	if msg, ok := s.reserveBudget(est); !ok {
		return errorResult("%s", msg)
	}
	var (
		runID string
		total int
	)
	if s.deps.StartIntruderRun != nil {
		runID, total, err = s.deps.StartIntruderRun(a)
	} else {
		total, err = s.deps.StartIntruder(a)
	}
	if err != nil {
		s.refundBudget(est)
		return errorResult("failed to start intruder: %s", err.Error())
	}
	if total < est {
		s.refundBudget(est - total)
	} else if total > est {
		if msg, ok := s.reserveBudget(total - est); !ok {
			if runID != "" && s.deps.StopIntruderRun != nil {
				s.deps.StopIntruderRun(runID)
			} else if s.deps.StopIntruder != nil {
				s.deps.StopIntruder()
			}
			s.refundBudget(est)
			return errorResult("%s", msg)
		}
	}
	msgText := fmt.Sprintf("Started %s Intruder attack against %s (%d position(s), %d planned requests). Poll get_intruder_results to read findings.", a.Type, a.Host, tmpl.Positions(), total)
	if runID != "" {
		msgText = fmt.Sprintf("Started %s Intruder attack (run_id=%s) against %s (%d position(s), %d planned requests). Poll get_intruder_results / get_intruder_flow with run_id=%q.", a.Type, runID, a.Host, tmpl.Positions(), total, runID)
	}
	if len(refWarnings) > 0 {
		msgText += " Warnings: " + strings.Join(refWarnings, "; ")
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": msgText}},
		StructuredContent: map[string]any{
			"run_id":           runID,
			"type":             a.Type,
			"scheme":           a.Scheme,
			"host":             a.Host,
			"positions":        tmpl.Positions(),
			"planned_requests": total,
			"marker":           a.Marker,
			"payload_sets":     len(effective),
			"skipped_payloads": refSkipped,
			"warnings":         refWarnings,
		},
	}
}

func (s *Server) stopIntruderTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("intruder_stop requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(args, &a)
	if strings.TrimSpace(a.RunID) != "" && s.deps.StopIntruderRun != nil {
		s.deps.StopIntruderRun(strings.TrimSpace(a.RunID))
		return textResult("Stopped Intruder attack run_id=%s.", strings.TrimSpace(a.RunID))
	}
	if s.deps.StopIntruder == nil && s.deps.StopIntruderRun == nil {
		return errorResult("intruder cancellation is unavailable in this session")
	}
	if s.deps.StopIntruder != nil {
		s.deps.StopIntruder()
	} else {
		s.deps.StopIntruderRun("")
	}
	return textResult("Stopped any running Intruder attack.")
}

func (s *Server) getIntruderResults(args json.RawMessage) toolResult {
	var a struct {
		RunID         string `json:"run_id"`
		ListRuns      bool   `json:"list_runs"`
		OnlyMatched   bool   `json:"only_matched"`
		OnlyChanged   bool   `json:"only_changed"`
		OnlyConfirmed bool   `json:"only_confirmed"`
		MinConfidence string `json:"min_confidence"`
		SignalKind    string `json:"signal_kind"`
		StatusCodes   []int  `json:"status"`
		Offset        int    `json:"offset"`
		Limit         int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &a)
	if a.ListRuns {
		if s.deps.ListIntruderRuns == nil {
			return errorResult("multi-run Intruder listing is unavailable in this session")
		}
		runs := s.deps.ListIntruderRuns()
		var b strings.Builder
		fmt.Fprintf(&b, "%d Intruder run(s):\n", len(runs))
		for _, r := range runs {
			fmt.Fprintf(&b, "- run_id=%s name=%q status=%s progress=%d/%d\n", r.ID, r.Name, r.Status, r.Completed, r.Planned)
		}
		return toolResult{
			Content:           []map[string]string{{"type": "text", "text": b.String()}},
			StructuredContent: map[string]any{"runs": runs},
		}
	}
	if s.deps.GetIntruderRunResult == nil && s.deps.GetIntruderResults == nil {
		return errorResult("intruder engine not available")
	}
	if a.Offset < 0 {
		a.Offset = 0
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	fetchPage := func(off, lim int) (string, int, []IntruderResultSummary) {
		if s.deps.GetIntruderRunResult != nil && (strings.TrimSpace(a.RunID) != "" || s.deps.GetIntruderResults == nil) {
			return s.deps.GetIntruderRunResult(strings.TrimSpace(a.RunID), off, lim)
		}
		return s.deps.GetIntruderResults(off, lim)
	}

	statusFilter := make(map[int]bool, len(a.StatusCodes))
	for _, code := range a.StatusCodes {
		statusFilter[code] = true
	}
	filtering := a.OnlyMatched || a.OnlyChanged || len(statusFilter) > 0 || a.OnlyConfirmed || a.MinConfidence != "" || a.SignalKind != ""

	var (
		status       string
		total        int
		items        []IntruderResultSummary
		matchedTotal int
	)
	if !filtering {
		status, total, items = fetchPage(a.Offset, a.Limit)
		matchedTotal = total
	} else {
		const pageSize = 200
		const maxScan = 50000
		var collected []IntruderResultSummary
		for scanOff := 0; scanOff < maxScan; scanOff += pageSize {
			st, tot, batch := fetchPage(scanOff, pageSize)
			status = st
			total = tot
			for _, it := range batch {
				if a.OnlyMatched && !it.Matched {
					continue
				}
				if a.OnlyChanged && !it.StatusChanged && it.LengthDelta == 0 {
					continue
				}
				if len(statusFilter) > 0 && !statusFilter[it.StatusCode] {
					continue
				}
				if a.OnlyConfirmed && !it.Confirmed {
					continue
				}
				if a.MinConfidence != "" && confidenceRank(it.Confidence) < confidenceRank(a.MinConfidence) {
					continue
				}
				if a.SignalKind != "" && !hasSignalKind(it.Signals, a.SignalKind) {
					continue
				}
				if matchedTotal >= a.Offset && len(collected) < a.Limit {
					collected = append(collected, it)
				}
				matchedTotal++
			}
			if len(batch) < pageSize || scanOff+len(batch) >= tot {
				break
			}
		}
		items = collected
	}

	var b strings.Builder
	if filtering {
		fmt.Fprintf(&b, "Intruder status: %s (%d total results, %d matched filters; showing %d from offset %d)\n", status, total, matchedTotal, len(items), a.Offset)
	} else {
		fmt.Fprintf(&b, "Intruder status: %s (%d total results; showing %d from offset %d)\n", status, total, len(items), a.Offset)
	}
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
		if r.Confidence != "" {
			extra += fmt.Sprintf(" confidence=%s", r.Confidence)
		}
		if len(r.Signals) > 0 {
			extra += " signals=" + signalKinds(r.Signals)
		}
		fmt.Fprintf(&b, "#%d payloads=%v -> status=%d len=%dB time=%dms matched=%v%s err=%q\n",
			r.Index, r.Payloads, r.StatusCode, r.Length, r.DurationMs, r.Matched, extra, r.Error)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"run_id": strings.TrimSpace(a.RunID), "status": status, "total": total, "filtered_total": matchedTotal, "offset": a.Offset, "results": items},
	}
}

func (s *Server) getIntruderFlow(args json.RawMessage) toolResult {
	if s.deps.GetIntruderFlow == nil {
		return errorResult("Intruder full flow inspection is unavailable in this session")
	}
	var a struct {
		RunID   string `json:"run_id"`
		Index   int    `json:"index"`
		MaxBody *int   `json:"max_body_bytes"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.Index < 0 {
		return errorResult("valid non-negative index is required")
	}
	f, err := s.deps.GetIntruderFlow(strings.TrimSpace(a.RunID), a.Index)
	if err != nil {
		return errorResult("failed to load Intruder flow #%d: %s", a.Index, err.Error())
	}
	if f == nil {
		return errorResult("Intruder flow #%d not found", a.Index)
	}
	limit := s.maxBody(a.MaxBody)
	var b strings.Builder
	fmt.Fprintf(&b, "Intruder Result #%d", a.Index)
	if strings.TrimSpace(a.RunID) != "" {
		fmt.Fprintf(&b, " (run_id=%s)", strings.TrimSpace(a.RunID))
	}
	fmt.Fprintf(&b, ": %s %s -> HTTP %d (%dms)\n\n--- Request ---\n", f.Method, s.maskTarget(f.URL), f.StatusCode, f.Duration)
	b.WriteString(wrapUntrustedBlock("HTTP_REQUEST", s.render(f.Request, limit)))
	if f.Error != "" {
		fmt.Fprintf(&b, "\n\n--- Error ---\n%s\n", f.Error)
		return textResult("%s", b.String())
	}
	b.WriteString("\n\n--- Response ---\n")
	b.WriteString(wrapUntrustedBlock("HTTP_RESPONSE", s.render(f.Response, limit)))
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
	decodedMessage := func(m proxy.Message) string {
		raw := string(m.Raw)
		if len(m.Body) == 0 {
			return raw
		}
		dec, enc := proxy.DecodeBody(m.Headers, m.Body)
		if enc == "" {
			return raw
		}
		head, _, _ := splitMessage(raw)
		return head + "\r\n[decoded from " + enc + "]\r\n\r\n" + string(dec)
	}
	textA, textB := decodedMessage(fa.Response), decodedMessage(fb.Response)
	if a.Part == "request" {
		textA, textB = decodedMessage(fa.Request), decodedMessage(fb.Request)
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
	var a struct {
		Action  string `json:"action"`
		RuleID  int64  `json:"rule_id"`
		Name    string `json:"name"`
		Phase   string `json:"phase"`
		Part    string `json:"part"`
		Match   string `json:"match"`
		Replace string `json:"replace"`
		Host    string `json:"host"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "add"
	}

	if action == "add" {
		if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Match) == "" || strings.TrimSpace(a.Phase) == "" || strings.TrimSpace(a.Part) == "" {
			return errorResult("name, phase, part, and match are required")
		}
		switch rules.Phase(a.Phase) {
		case rules.PhaseRequest, rules.PhaseResponse, rules.PhaseWSClient, rules.PhaseWSServer:
		default:
			return errorResult("invalid phase %q (use request, response, ws_client, or ws_server)", a.Phase)
		}
		switch rules.Part(a.Part) {
		case rules.PartFirstLine, rules.PartHeaders, rules.PartBody:
		default:
			return errorResult("invalid part %q (use first_line, headers, or body)", a.Part)
		}
		enabled := true
		if a.Enabled != nil {
			enabled = *a.Enabled
		}
		rule := rules.Rule{
			Name:    a.Name,
			Enabled: enabled,
			Phase:   rules.Phase(a.Phase),
			Part:    rules.Part(a.Part),
			Match:   a.Match,
			Replace: s.secrets.unmask(a.Replace),
			Host:    a.Host,
		}
		switch {
		case s.deps.AddRule != nil:
			if err := s.deps.AddRule(rule); err != nil {
				return errorResult("failed to add rule: %s", err.Error())
			}
		case s.deps.ReplaceRules != nil && s.deps.ListRules != nil:
			all := append(s.deps.ListRules(), rule)
			if err := s.deps.ReplaceRules(all); err != nil {
				return errorResult("failed to add rule: %s", err.Error())
			}
		default:
			return errorResult("Match & Replace rules mutation unavailable in this session")
		}
		return textResult("Added Match & Replace rule %q (%s/%s).", a.Name, a.Phase, a.Part)
	}

	if s.deps.ListRules == nil || s.deps.ReplaceRules == nil {
		return errorResult("Match & Replace rule modification/removal is unavailable in this session")
	}
	existing := s.deps.ListRules()
	matchesTarget := func(r rules.Rule) bool {
		if a.RuleID > 0 && r.ID == a.RuleID {
			return true
		}
		if strings.TrimSpace(a.Name) != "" && strings.EqualFold(r.Name, strings.TrimSpace(a.Name)) {
			return true
		}
		return false
	}
	switch action {
	case "clear":
		if err := s.deps.ReplaceRules(nil); err != nil {
			return errorResult("failed to clear rules: %s", err.Error())
		}
		return textResult("Cleared all %d Match & Replace rule(s).", len(existing))
	case "enable", "disable":
		if a.RuleID <= 0 && strings.TrimSpace(a.Name) == "" {
			return errorResult("rule_id or name is required to %s a rule", action)
		}
		want := (action == "enable")
		changed := 0
		for i := range existing {
			if matchesTarget(existing[i]) {
				existing[i].Enabled = want
				changed++
			}
		}
		if changed == 0 {
			return errorResult("no Match & Replace rule matched rule_id=%d name=%q", a.RuleID, a.Name)
		}
		if err := s.deps.ReplaceRules(existing); err != nil {
			return errorResult("failed to update rules: %s", err.Error())
		}
		verb := "Disabled"
		if want {
			verb = "Enabled"
		}
		return textResult("%s %d Match & Replace rule(s).", verb, changed)
	case "remove":
		if a.RuleID <= 0 && strings.TrimSpace(a.Name) == "" {
			return errorResult("rule_id or name is required to remove a rule")
		}
		kept := make([]rules.Rule, 0, len(existing))
		removed := 0
		for _, r := range existing {
			if matchesTarget(r) {
				removed++
				continue
			}
			kept = append(kept, r)
		}
		if removed == 0 {
			return errorResult("no Match & Replace rule matched rule_id=%d name=%q", a.RuleID, a.Name)
		}
		if err := s.deps.ReplaceRules(kept); err != nil {
			return errorResult("failed to remove rule: %s", err.Error())
		}
		return textResult("Removed %d Match & Replace rule(s).", removed)
	default:
		return errorResult("unsupported add_rule action %q (use add, enable, disable, remove, clear)", action)
	}
}

func (s *Server) manageSessionRulesTool(args json.RawMessage) toolResult {
	var a struct {
		Action string         `json:"action"`
		RuleID string         `json:"rule_id"`
		Rule   *session.Rule  `json:"rule"`
		Rules  []session.Rule `json:"rules"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "list"
	}
	if action == "list" {
		if s.deps.GetSessionState == nil {
			return errorResult("Session state unavailable in this session")
		}
		_, _, cur := s.deps.GetSessionState()
		if s.maskingEnabled() {
			for i := range cur {
				for j := range cur[i].Macro.Steps {
					cur[i].Macro.Steps[j].Raw = s.secrets.maskMessage(cur[i].Macro.Steps[j].Raw)
				}
			}
		}
		b, _ := json.MarshalIndent(cur, "", "  ")
		return textResult("%s", string(b))
	}
	if !s.canEdit() {
		return errorResult("manage_session_rules mutations require read-and-test access in VEXAR's AI settings")
	}
	if s.deps.SetSessionRules == nil || s.deps.GetSessionState == nil {
		return errorResult("session rules mutation is unavailable in this session")
	}
	prepareRule := func(r *session.Rule) error {
		switch strings.ToLower(strings.TrimSpace(r.Trigger)) {
		case "", "before_send", "on_status":
		default:
			return fmt.Errorf("invalid session rule trigger %q (use before_send or on_status)", r.Trigger)
		}
		for j := range r.Macro.Steps {
			st := &r.Macro.Steps[j]
			st.Raw = s.secrets.unmask(st.Raw)
			if strings.TrimSpace(st.Host) == "" {
				return fmt.Errorf("macro step %q missing host", st.Name)
			}
			scheme := st.Scheme
			if scheme == "" {
				scheme = "https"
			}
			if msg, ok := s.allowedURL(scheme, st.Host, requestPath([]byte(st.Raw))); !ok {
				return fmt.Errorf("macro step %q target: %s", st.Name, msg)
			}
		}
		return nil
	}

	_, _, existing := s.deps.GetSessionState()
	switch action {
	case "replace":
		for i := range a.Rules {
			if err := prepareRule(&a.Rules[i]); err != nil {
				return errorResult("%s", err.Error())
			}
		}
		if err := s.deps.SetSessionRules(a.Rules); err != nil {
			return errorResult("failed to set session rules: %s", err.Error())
		}
		return textResult("Replaced session rules (%d active/configured rule(s)).", len(a.Rules))
	case "clear":
		if err := s.deps.SetSessionRules(nil); err != nil {
			return errorResult("failed to clear session rules: %s", err.Error())
		}
		return textResult("Cleared all session rules.")
	case "add":
		if a.Rule == nil || strings.TrimSpace(a.Rule.Name) == "" {
			return errorResult("rule object with non-empty name is required")
		}
		if err := prepareRule(a.Rule); err != nil {
			return errorResult("%s", err.Error())
		}
		next := append(existing, *a.Rule)
		if err := s.deps.SetSessionRules(next); err != nil {
			return errorResult("failed to add session rule: %s", err.Error())
		}
		return textResult("Added session rule %q (%s).", a.Rule.Name, a.Rule.Trigger)
	case "enable", "disable", "remove":
		target := strings.TrimSpace(a.RuleID)
		if target == "" {
			return errorResult("rule_id (or rule name) is required for %s", action)
		}
		matches := func(r session.Rule) bool {
			return strings.EqualFold(r.ID, target) || strings.EqualFold(r.Name, target)
		}
		if action == "remove" {
			kept := make([]session.Rule, 0, len(existing))
			removed := 0
			for _, r := range existing {
				if matches(r) {
					removed++
					continue
				}
				kept = append(kept, r)
			}
			if removed == 0 {
				return errorResult("session rule %q not found", target)
			}
			if err := s.deps.SetSessionRules(kept); err != nil {
				return errorResult("failed to remove session rule: %s", err.Error())
			}
			return textResult("Removed %d session rule(s) matching %q.", removed, target)
		}
		want := (action == "enable")
		changed := 0
		for i := range existing {
			if matches(existing[i]) {
				existing[i].Enabled = want
				changed++
			}
		}
		if changed == 0 {
			return errorResult("session rule %q not found", target)
		}
		if err := s.deps.SetSessionRules(existing); err != nil {
			return errorResult("failed to update session rules: %s", err.Error())
		}
		return textResult("Updated %d session rule(s) matching %q (enabled=%v).", changed, target, want)
	default:
		return errorResult("unsupported manage_session_rules action %q", action)
	}
}

func (s *Server) interceptControlTool(args json.RawMessage) toolResult {
	var a struct {
		Action             string          `json:"action"`
		ID                 int64           `json:"id"`
		Raw                string          `json:"raw"`
		RawBase64          string          `json:"raw_base64"`
		PreserveCL         bool            `json:"preserve_cl"`
		InterceptRequests  *bool           `json:"intercept_requests"`
		InterceptResponses *bool           `json:"intercept_responses"`
		FlowID             int64           `json:"flow_id"`
		Host               string          `json:"host"`
		Path               string          `json:"path"`
		Rules              json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "status", "list":
		if s.deps.InterceptList == nil {
			return errorResult("Proxy Intercept inspection is unavailable in this session")
		}
		items, reqOn, respOn := s.deps.InterceptList()
		var b strings.Builder
		fmt.Fprintf(&b, "Intercept status: requests=%v responses=%v | Pending held items: %d\n", reqOn, respOn, len(items))
		maskedItems := make([]map[string]any, 0, len(items))
		for _, it := range items {
			rawStr := string(it.Raw)
			if s.maskingEnabled() {
				rawStr = s.secrets.maskMessage(rawStr)
			}
			urlStr := it.URL
			if s.maskingEnabled() {
				urlStr = s.maskTarget(urlStr)
			}
			fmt.Fprintf(&b, "\n--- Held #%d (%s) %s %s ---\n%s\n", it.ID, it.Direction, it.Method, urlStr, wrapUntrustedBlock("INTERCEPT_HELD", clip(rawStr, 12000)))
			maskedItems = append(maskedItems, map[string]any{
				"id":        it.ID,
				"direction": it.Direction,
				"host":      it.Host,
				"method":    it.Method,
				"url":       urlStr,
				"raw":       rawStr,
			})
		}
		return toolResult{
			Content: []map[string]string{{"type": "text", "text": b.String()}},
			StructuredContent: map[string]any{
				"intercept_requests":  reqOn,
				"intercept_responses": respOn,
				"pending":             maskedItems,
			},
		}
	case "forward", "drop":
		if !s.canEdit() {
			return errorResult("intercept_control %s requires read-and-test access in VEXAR's AI settings", action)
		}
		if s.deps.InterceptResolve == nil {
			return errorResult("Proxy Intercept resolution is unavailable in this session")
		}
		if a.ID <= 0 {
			return errorResult("held item id is required for %s", action)
		}
		var edited []byte
		if action == "forward" {
			if strings.TrimSpace(a.RawBase64) != "" {
				dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.RawBase64))
				if err != nil {
					return errorResult("invalid raw_base64: %v", err)
				}
				if strings.Contains(string(dec), "[[VEXAR_SECRET_") {
					edited = []byte(s.secrets.unmask(string(dec)))
				} else {
					edited = dec
				}
			} else if strings.TrimSpace(a.Raw) != "" {
				edited = normalizeRawWithOptions(s.secrets.unmask(a.Raw), a.PreserveCL)
			}
		}
		if !s.deps.InterceptResolve(a.ID, action, edited) {
			return errorResult("held item #%d was not found in intercept queue", a.ID)
		}
		if action == "drop" {
			return textResult("Dropped intercepted item #%d.", a.ID)
		}
		if len(edited) > 0 {
			return textResult("Forwarded edited intercepted item #%d (%d bytes).", a.ID, len(edited))
		}
		return textResult("Forwarded intercepted item #%d unmodified.", a.ID)
	case "forward_all":
		if !s.canEdit() {
			return errorResult("intercept_control forward_all requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.InterceptForwardAll == nil {
			return errorResult("Proxy Intercept forward_all is unavailable in this session")
		}
		s.deps.InterceptForwardAll()
		return textResult("Forwarded all pending intercepted items.")
	case "set_enabled":
		if !s.canEdit() {
			return errorResult("intercept_control set_enabled requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.InterceptSetEnabled == nil {
			return errorResult("Proxy Intercept toggle is unavailable in this session")
		}
		if err := s.deps.InterceptSetEnabled(a.InterceptRequests, a.InterceptResponses); err != nil {
			return errorResult("failed to toggle intercept: %s", err.Error())
		}
		return textResult("Updated intercept flags.")

	case "arm":
		if !s.canEdit() {
			return errorResult("intercept_control arm requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.ArmInterceptForFlow == nil {
			return errorResult("Intercept arming is unavailable in this session")
		}
		if a.FlowID <= 0 {
			return errorResult("flow_id is required for arm")
		}
		if err := s.deps.ArmInterceptForFlow(a.FlowID); err != nil {
			return errorResult("arm failed: %s", err.Error())
		}
		return textResult("Armed Intercept for the request shape of flow #%d.", a.FlowID)

	case "armed_list":
		if s.deps.GetArmedIntercepts == nil {
			return errorResult("Intercept arming is unavailable in this session")
		}
		items := s.deps.GetArmedIntercepts()
		return textResult("Armed intercepts: %d\n%s", len(items), mustJSON(items))

	case "cancel_armed":
		if !s.canEdit() {
			return errorResult("intercept_control cancel_armed requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.CancelArmedIntercept == nil {
			return errorResult("Intercept arming is unavailable in this session")
		}
		if strings.TrimSpace(a.Host) == "" || strings.TrimSpace(a.Path) == "" {
			return errorResult("host and path are required for cancel_armed")
		}
		s.deps.CancelArmedIntercept(strings.TrimSpace(a.Host), strings.TrimSpace(a.Path))
		return textResult("Cancelled armed intercept for %s%s.", a.Host, a.Path)

	case "rules_get":
		if s.deps.GetInterceptRules == nil {
			return errorResult("Intercept rules are unavailable in this session")
		}
		return textResult("Conditional intercept rules:\n%s", mustJSONIndent(s.deps.GetInterceptRules()))

	case "rules_set":
		if !s.canEdit() {
			return errorResult("intercept_control rules_set requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.SetInterceptRules == nil {
			return errorResult("Intercept rules are unavailable in this session")
		}
		if len(a.Rules) == 0 {
			return errorResult("rules array is required")
		}
		if err := s.deps.SetInterceptRules(a.Rules); err != nil {
			return errorResult("rules rejected: %s", err.Error())
		}
		return textResult("Updated conditional intercept rules.")

	case "responses_get":
		if s.deps.GetInterceptResponses == nil {
			return errorResult("response interception state is unavailable in this session")
		}
		return textResult("Response interception enabled=%v.", s.deps.GetInterceptResponses())

	case "responses_set":
		if !s.canEdit() {
			return errorResult("intercept_control responses_set requires read-and-test access in VEXAR's AI settings")
		}
		if s.deps.SetInterceptResponses == nil {
			return errorResult("response interception state is unavailable in this session")
		}
		if a.InterceptResponses == nil {
			return errorResult("intercept_responses is required for responses_set")
		}
		s.deps.SetInterceptResponses(*a.InterceptResponses)
		return textResult("Response interception enabled=%v.", *a.InterceptResponses)

	default:
		return errorResult("unsupported intercept_control action %q", action)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func mustJSONIndent(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return string(raw)
	}
	return string(b)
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
		for i := range sessRules {
			for j := range sessRules[i].Macro.Steps {
				sessRules[i].Macro.Steps[j].Raw = s.secrets.maskMessage(sessRules[i].Macro.Steps[j].Raw)
			}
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
		Enabled *bool                  `json:"enabled"`
		Cookies []session.StoredCookie `json:"cookies"`
		Clear   bool                   `json:"clear"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.Enabled == nil && a.Cookies == nil && !a.Clear {
		return errorResult("provide enabled, cookies, or clear")
	}
	if a.Enabled != nil {
		s.deps.SetCookieJarEnabled(*a.Enabled)
	}
	if a.Clear {
		if s.deps.SetCookieJar == nil {
			return errorResult("Cookie Jar write access is unavailable in this session")
		}
		s.deps.SetCookieJar(nil)
		return textResult("Cookie Jar cleared.")
	}
	if a.Cookies != nil {
		if s.deps.GetCookieJar == nil || s.deps.SetCookieJar == nil {
			return errorResult("Cookie Jar write access is unavailable in this session")
		}
		merged := mergeCookies(s.deps.GetCookieJar(), a.Cookies)
		s.deps.SetCookieJar(merged)
		s.deps.SetCookieJarEnabled(true)
		return textResult("Cookie Jar updated: %d cookie(s) stored, enabled.", len(merged))
	}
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
	if msg, ok := s.allowedURL(func() string {
		if u, err := url.Parse(targetURL); err == nil && u.Scheme != "" {
			return strings.Replace(strings.ToLower(u.Scheme), "ws", "http", 1)
		}
		return "https"
	}(), targetHost, func() string {
		if u, err := url.Parse(targetURL); err == nil && u.RequestURI() != "" {
			return u.RequestURI()
		}
		return "/"
	}()); !ok {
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
			SourceFlowID    int64             `json:"source_flow_id"`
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

	if s.deps.Store == nil {
		return errorResult("history store is unavailable")
	}
	roles := make([]authcompare.RoleSpec, len(a.Roles))
	for i, r := range a.Roles {
		if r.SourceFlowID > 0 {
			srcFlow, ok := s.deps.Store.Get(r.SourceFlowID)
			if !ok || srcFlow == nil {
				return errorResult("source_flow_id #%d not found", r.SourceFlowID)
			}
			roles[i] = authcompare.ExtractRoleFromFlow(srcFlow, r.Name)
			roles[i].StripHeaders = r.StripHeaders
			roles[i].Unauthenticated = r.Unauthenticated
			continue
		}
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
	o := s.opts()
	if !o.AllowDelete {
		for _, id := range a.FlowIDs {
			if fl, ok := s.deps.Store.Get(id); ok && fl != nil && strings.EqualFold(fl.Method, "DELETE") {
				return errorResult("flow #%d uses DELETE, which is disabled in MCP settings", id)
			}
		}
	}
	rows, err := authcompare.Run(ctx, authcompare.Options{
		Sender:     sender,
		LookupFlow: s.deps.Store.Get,
		CheckTarget: func(host string) error {
			for _, id := range a.FlowIDs {
				if fl, ok := s.deps.Store.Get(id); ok && fl != nil && hostMatches(hostOnly(fl.Host), hostOnly(host)) {
					if msg, ok := s.allowedURL(fl.Scheme, fl.Host, fl.Path); !ok {
						return fmt.Errorf("%s", msg)
					}
					return nil
				}
			}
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
			if msg, ok := s.allowedURL(seed.Scheme, seed.Host, requestPath([]byte(seed.Raw))); !ok {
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
	o := s.opts()
	for i := range a.Macro.Steps {
		step := &a.Macro.Steps[i]
		step.Raw = s.secrets.unmask(step.Raw)
		if strings.TrimSpace(step.Host) == "" {
			return errorResult("macro step #%d missing host", i+1)
		}
		method := rawRequestMethod([]byte(step.Raw))
		if method == "DELETE" && !o.AllowDelete {
			return errorResult("macro step #%d: DELETE requests are disabled in MCP settings", i+1)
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

func (s *Server) configureAuthWatchTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("configure_auth_watch requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.ConfigureAuthWatch == nil {
		return errorResult("live AuthZ Watch is unavailable in this session")
	}
	var a struct {
		Enabled     bool  `json:"enabled"`
		InScopeOnly *bool `json:"in_scope_only"`
		SkipStatic  *bool `json:"skip_static"`
		Roles       []struct {
			Name            string            `json:"name"`
			SourceFlowID    int64             `json:"source_flow_id"`
			Cookie          string            `json:"cookie"`
			Authorization   string            `json:"authorization"`
			Headers         map[string]string `json:"headers"`
			StripHeaders    []string          `json:"strip_headers"`
			Unauthenticated bool              `json:"unauthenticated"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	inScopeOnly := true
	if a.InScopeOnly != nil {
		inScopeOnly = *a.InScopeOnly
	}
	skipStatic := true
	if a.SkipStatic != nil {
		skipStatic = *a.SkipStatic
	}
	roles := make([]authcompare.RoleSpec, len(a.Roles))
	for i, r := range a.Roles {
		if r.SourceFlowID > 0 {
			if s.deps.Store == nil {
				return errorResult("history store is unavailable")
			}
			srcFlow, ok := s.deps.Store.Get(r.SourceFlowID)
			if !ok || srcFlow == nil {
				return errorResult("source_flow_id #%d not found", r.SourceFlowID)
			}
			roles[i] = authcompare.ExtractRoleFromFlow(srcFlow, r.Name)
			roles[i].StripHeaders = r.StripHeaders
			roles[i].Unauthenticated = r.Unauthenticated
			continue
		}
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
	st, err := s.deps.ConfigureAuthWatch(authcompare.WatchConfig{
		Enabled:     a.Enabled,
		InScopeOnly: inScopeOnly,
		SkipStatic:  skipStatic,
		Roles:       roles,
	})
	if err != nil {
		return errorResult("configure_auth_watch: %s", err.Error())
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Live AuthZ Watch enabled=%v (roles=%d, in_scope_only=%v).", st.Enabled, st.RoleCount, st.InScopeOnly)}},
		StructuredContent: map[string]any{"status": st},
	}
}

func (s *Server) getAuthWatchResultsTool(args json.RawMessage) toolResult {
	if s.deps.GetAuthWatchResults == nil {
		return errorResult("live AuthZ Watch is unavailable in this session")
	}
	var a struct {
		OnlyBypass bool `json:"only_bypass"`
		Limit      int  `json:"limit"`
	}
	if len(args) > 0 {
		_ = json.Unmarshal(args, &a)
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	st, rows := s.deps.GetAuthWatchResults()
	filtered := make([]authcompare.Row, 0, len(rows))
	for _, r := range rows {
		if a.OnlyBypass {
			hasBypass := false
			for _, o := range r.Outcomes {
				if o.Verdict == "SAME_ACCESS" {
					hasBypass = true
					break
				}
			}
			if !hasBypass {
				continue
			}
		}
		r.URL = s.maskTarget(r.URL)
		if s.maskingEnabled() {
			r.BaselinePreview = s.secrets.maskPayload(r.BaselinePreview)
			for i := range r.Outcomes {
				r.Outcomes[i].ResponsePreview = s.secrets.maskPayload(r.Outcomes[i].ResponsePreview)
			}
		}
		filtered = append(filtered, r)
		if len(filtered) >= a.Limit {
			break
		}
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": fmt.Sprintf("Live AuthZ Watch: enabled=%v, total=%d, bypass_leads=%d (returning %d row(s)).", st.Enabled, st.TotalRows, st.SameAccess, len(filtered))}},
		StructuredContent: map[string]any{"status": st, "rows": filtered},
	}
}
