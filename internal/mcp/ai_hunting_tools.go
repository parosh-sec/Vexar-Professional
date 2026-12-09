package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// getEngagementSummaryTool gives an AI operator a compact, single-call overview
// of scope, captured traffic, findings, active background tasks, OAST, and
// authentication/session health.
func (s *Server) getEngagementSummaryTool(args json.RawMessage) toolResult {
	_ = args
	summary := map[string]any{}

	// Scope
	if s.deps.GetScopeConfig != nil {
		sc := s.deps.GetScopeConfig()
		summary["scope"] = map[string]any{
			"enabled":       sc.Enabled,
			"hosts":         sc.Hosts,
			"include_count": len(sc.Include),
			"exclude_count": len(sc.Exclude),
		}
	}

	// Traffic & Session Health
	if s.deps.Store != nil {
		flows := s.deps.Store.List(history.Filter{})
		hostSet := map[string]struct{}{}
		for _, f := range flows {
			if f.Host != "" {
				hostSet[f.Host] = struct{}{}
			}
		}
		hosts := make([]string, 0, len(hostSet))
		for h := range hostSet {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		if len(hosts) > 30 {
			hosts = hosts[:30]
		}
		summary["traffic"] = map[string]any{
			"total_flows":  len(flows),
			"unique_hosts": len(hostSet),
			"sample_hosts": hosts,
		}

		// Inspect the most recent 50 flows for auth/session expiry patterns.
		start := 0
		if len(flows) > 50 {
			start = len(flows) - 50
		}
		var ok2xx, auth401403, redirects3xx int
		for _, f := range flows[start:] {
			switch {
			case f.StatusCode >= 200 && f.StatusCode < 300:
				ok2xx++
			case f.StatusCode == 401 || f.StatusCode == 403:
				auth401403++
			case f.StatusCode >= 300 && f.StatusCode < 400:
				redirects3xx++
			}
		}
		health := "healthy"
		if auth401403 > ok2xx && auth401403 >= 5 {
			health = "expired_suspected"
		} else if auth401403 >= 5 || (redirects3xx >= 10 && ok2xx == 0) {
			health = "warning"
		}
		sess := map[string]any{
			"status":         health,
			"recent_2xx":     ok2xx,
			"recent_401_403": auth401403,
			"recent_3xx":     redirects3xx,
		}
		if s.deps.GetSessionState != nil {
			jarOn, cookies, rules := s.deps.GetSessionState()
			sess["cookie_jar_enabled"] = jarOn
			sess["cookie_count"] = len(cookies)
			sess["session_rules"] = len(rules)
		}
		summary["session_health"] = sess
	}

	// Findings
	if s.deps.Scanner != nil {
		findings := s.deps.Scanner.Findings()
		bySev := map[string]int{
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		}
		unreviewed := 0
		for _, f := range findings {
			sev := strings.ToLower(string(f.Severity))
			bySev[sev]++
			if f.Status == "" || f.Status == scanner.StatusNew {
				unreviewed++
			}
		}
		summary["findings"] = map[string]any{
			"total":       len(findings),
			"unreviewed":  unreviewed,
			"by_severity": bySev,
		}
	}

	// Active tasks
	tasks := map[string]any{}
	if s.deps.GetActiveScanJobs != nil {
		jobs := s.deps.GetActiveScanJobs()
		running := 0
		for _, j := range jobs {
			if j.Status == "running" {
				running++
			}
		}
		tasks["active_scans_running"] = running
		tasks["active_scans_total"] = len(jobs)
	}
	if s.deps.GetSiteScanJob != nil {
		if job := s.deps.GetSiteScanJob(); job != nil {
			tasks["site_scan"] = job
		}
	}
	if s.deps.GetCrawlAuditState != nil {
		tasks["crawl_audit"] = s.deps.GetCrawlAuditState()
	}
	if s.deps.ListIntruderRuns != nil {
		runs := s.deps.ListIntruderRuns()
		running := 0
		for _, r := range runs {
			if r.Status == "running" || r.Status == "paused" {
				running++
			}
		}
		tasks["intruder_runs_active"] = running
		tasks["intruder_runs_total"] = len(runs)
	}
	summary["active_tasks"] = tasks

	// OAST
	oastInfo := map[string]any{}
	if s.deps.OASTGetStatus != nil {
		oastInfo["status"] = s.deps.OASTGetStatus()
	}
	if s.deps.OASTGetInteractions != nil {
		hits := s.deps.OASTGetInteractions("")
		oastInfo["interactions_count"] = len(hits)
	}
	if len(oastInfo) > 0 {
		summary["oast"] = oastInfo
	}

	return jsonResult(summary)
}

// replayWithRoleTool replays a captured flow with swapped or stripped
// authentication headers and returns a compact structural diff against baseline.
func (s *Server) replayWithRoleTool(ctx context.Context, args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("replay_with_role requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.Store == nil {
		return errorResult("history store is unavailable")
	}
	var a struct {
		FlowID        int64             `json:"flow_id"`
		RoleName      string            `json:"role_name"`
		Cookie        string            `json:"cookie"`
		Authorization string            `json:"authorization"`
		Headers       map[string]string `json:"headers"`
		StripAuth     bool              `json:"strip_auth"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.FlowID <= 0 {
		return errorResult("flow_id is required")
	}
	base, ok := s.deps.Store.Get(a.FlowID)
	if !ok || base == nil {
		return errorResult("flow %d not found", a.FlowID)
	}
	if reason, ok := s.allowedURL(base.Scheme, base.Host, base.Path); !ok {
		return errorResult("%s", reason)
	}

	rawReq := string(base.Request.Raw)
	if a.StripAuth {
		rawReq = stripHTTPHeader(rawReq, "Cookie")
		rawReq = stripHTTPHeader(rawReq, "Authorization")
	}
	if a.Cookie != "" {
		rawReq = setHTTPHeader(rawReq, "Cookie", a.Cookie)
	}
	if a.Authorization != "" {
		rawReq = setHTTPHeader(rawReq, "Authorization", a.Authorization)
	}
	for k, v := range a.Headers {
		if strings.TrimSpace(k) != "" {
			rawReq = setHTTPHeader(rawReq, k, v)
		}
	}

	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}
	replayed := s.dispatchSend(ctx, []byte(rawReq), base.Scheme, base.Host, proxy.SendOptions{})
	if replayed == nil {
		s.refundBudget(1)
		return errorResult("replay request failed")
	}

	baseBody := splitRawBody(base.Response.Raw)
	repBody := splitRawBody(replayed.Response.Raw)
	addedKeys, removedKeys := diffJSONTopKeys(baseBody, repBody)

	likelyBypass := false
	if replayed.StatusCode >= 200 && replayed.StatusCode < 300 && base.StatusCode >= 200 && base.StatusCode < 300 {
		if len(baseBody) > 0 && len(repBody) > 0 && len(addedKeys) == 0 && len(removedKeys) == 0 {
			diffBytes := len(repBody) - len(baseBody)
			if diffBytes < 0 {
				diffBytes = -diffBytes
			}
			if diffBytes*5 <= len(baseBody) { // within 20% size
				likelyBypass = true
			}
		}
	}

	role := strings.TrimSpace(a.RoleName)
	if role == "" {
		if a.StripAuth {
			role = "unauthenticated"
		} else {
			role = "alternate"
		}
	}

	return jsonResult(map[string]any{
		"role_name":                   role,
		"baseline_flow_id":            base.ID,
		"replay_flow_id":              replayed.ID,
		"baseline_status":             base.StatusCode,
		"replay_status":               replayed.StatusCode,
		"baseline_bytes":              len(baseBody),
		"replay_bytes":                len(repBody),
		"length_delta":                len(repBody) - len(baseBody),
		"same_status":                 base.StatusCode == replayed.StatusCode,
		"json_keys_added":             addedKeys,
		"json_keys_removed":           removedKeys,
		"likely_access_control_issue": likelyBypass,
	})
}

// fuzzParameterTool locates a parameter in a captured flow, places §...§
// markers around its value, selects matching catalog lists + context encoder,
// and starts an Intruder attack.
func (s *Server) fuzzParameterTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("fuzz_parameter requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.Store == nil {
		return errorResult("history store is unavailable")
	}
	var a struct {
		FlowID      int64         `json:"flow_id"`
		Location    string        `json:"location"`
		ParamName   string        `json:"param_name"`
		VulnClasses []string      `json:"vuln_classes"`
		PayloadRefs []PayloadRef  `json:"payload_refs"`
		SafetyMax   string        `json:"safety_max"`
		Vars        *IntruderVars `json:"vars"`
		AutoEncode  *bool         `json:"auto_encode"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.FlowID <= 0 || strings.TrimSpace(a.ParamName) == "" {
		return errorResult("flow_id and param_name are required")
	}
	loc := strings.ToLower(strings.TrimSpace(a.Location))
	if loc == "" {
		loc = "query"
	}

	flow, ok := s.deps.Store.Get(a.FlowID)
	if !ok || flow == nil {
		return errorResult("flow %d not found", a.FlowID)
	}

	tmpl, err := markParamInRawRequest(string(flow.Request.Raw), loc, a.ParamName)
	if err != nil {
		return errorResult("%v", err)
	}

	refs := a.PayloadRefs
	if len(refs) == 0 {
		safety := intruder.SafetyIntrusive
		if parsed, ok := parseSafetyLimit(a.SafetyMax, false, false); ok && a.SafetyMax != "" {
			safety = parsed
		}
		pctx := intruder.PayloadContext(loc)
		candidates := intruder.ListsForContext(pctx, safety)
		wantClass := map[string]bool{}
		for _, vc := range a.VulnClasses {
			wantClass[strings.ToLower(strings.TrimSpace(vc))] = true
		}
		for _, m := range candidates {
			if len(wantClass) > 0 && !wantClass[strings.ToLower(m.VulnClass)] && !wantClass[strings.ToLower(m.Subcategory)] {
				continue
			}
			refs = append(refs, PayloadRef{ID: m.ID, Limit: 40})
			if len(refs) >= 4 {
				break
			}
		}
		if len(refs) == 0 {
			return errorResult("no catalog payload lists matched location=%q vuln_classes=%v", loc, a.VulnClasses)
		}
	}

	enc := intruder.EncoderAuto
	if a.AutoEncode != nil && !*a.AutoEncode {
		enc = intruder.EncoderNone
	}
	attackReq := IntruderAttackRequest{
		Type:        "sniper",
		Scheme:      flow.Scheme,
		Host:        flow.Host,
		Template:    tmpl,
		PayloadRefs: refs,
		Vars:        a.Vars,
		SafetyMax:   a.SafetyMax,
		Encoder:     enc,
	}
	rawAttack, _ := json.Marshal(attackReq)
	return s.startIntruderAttack(rawAttack)
}

func splitRawBody(raw []byte) []byte {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[idx+4:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[idx+2:]
	}
	return nil
}

func diffJSONTopKeys(baseBody, repBody []byte) (added, removed []string) {
	var bMap, rMap map[string]any
	if json.Unmarshal(baseBody, &bMap) != nil || json.Unmarshal(repBody, &rMap) != nil {
		return nil, nil
	}
	for k := range rMap {
		if _, ok := bMap[k]; !ok {
			added = append(added, k)
		}
	}
	for k := range bMap {
		if _, ok := rMap[k]; !ok {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func stripHTTPHeader(rawReq, name string) string {
	sep := "\r\n"
	if !strings.Contains(rawReq, "\r\n") {
		sep = "\n"
	}
	parts := strings.SplitN(rawReq, sep+sep, 2)
	lines := strings.Split(parts[0], sep)
	kept := make([]string, 0, len(lines))
	for i, ln := range lines {
		if i > 0 {
			if colon := strings.IndexByte(ln, ':'); colon > 0 && strings.EqualFold(strings.TrimSpace(ln[:colon]), name) {
				continue
			}
		}
		kept = append(kept, ln)
	}
	if len(parts) == 2 {
		return strings.Join(kept, sep) + sep + sep + parts[1]
	}
	return strings.Join(kept, sep)
}

func setHTTPHeader(rawReq, name, value string) string {
	stripped := stripHTTPHeader(rawReq, name)
	sep := "\r\n"
	if !strings.Contains(stripped, "\r\n") {
		sep = "\n"
	}
	parts := strings.SplitN(stripped, sep+sep, 2)
	head := parts[0] + sep + name + ": " + value
	if len(parts) == 2 {
		return head + sep + sep + parts[1]
	}
	return head + sep + sep
}

func markParamInRawRequest(rawReq, location, param string) (string, error) {
	sep := "\r\n"
	if !strings.Contains(rawReq, "\r\n") {
		sep = "\n"
	}
	parts := strings.SplitN(rawReq, sep+sep, 2)
	head := parts[0]
	body := ""
	if len(parts) == 2 {
		body = parts[1]
	}
	lines := strings.Split(head, sep)
	if len(lines) == 0 {
		return "", fmt.Errorf("empty request")
	}

	switch location {
	case "query":
		reqParts := strings.SplitN(lines[0], " ", 3)
		if len(reqParts) < 2 {
			return "", fmt.Errorf("malformed request line")
		}
		target := reqParts[1]
		qIdx := strings.IndexByte(target, '?')
		if qIdx < 0 {
			return "", fmt.Errorf("no query string in request target")
		}
		qs := target[qIdx+1:]
		pairs := strings.Split(qs, "&")
		found := false
		for i, p := range pairs {
			k, v, hasEq := strings.Cut(p, "=")
			decK, _ := url.QueryUnescape(k)
			if k == param || decK == param {
				if hasEq {
					pairs[i] = k + "=§" + v + "§"
				} else {
					pairs[i] = k + "=§1§"
				}
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("query parameter %q not found", param)
		}
		reqParts[1] = target[:qIdx+1] + strings.Join(pairs, "&")
		lines[0] = strings.Join(reqParts, " ")

	case "form":
		pairs := strings.Split(body, "&")
		found := false
		for i, p := range pairs {
			k, v, hasEq := strings.Cut(p, "=")
			decK, _ := url.QueryUnescape(k)
			if k == param || decK == param {
				if hasEq {
					pairs[i] = k + "=§" + v + "§"
				} else {
					pairs[i] = k + "=§1§"
				}
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("form parameter %q not found in body", param)
		}
		body = strings.Join(pairs, "&")

	case "json":
		re := regexp.MustCompile(`("` + regexp.QuoteMeta(param) + `"\s*:\s*)("([^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false|null)`)
		loc := re.FindStringIndex(body)
		if loc == nil {
			return "", fmt.Errorf("JSON field %q not found in body", param)
		}
		m := re.FindStringSubmatch(body[loc[0]:loc[1]])
		val := m[2]
		var rep string
		if strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) && len(val) >= 2 {
			rep = m[1] + `"§` + val[1:len(val)-1] + `§"`
		} else {
			rep = m[1] + `§` + val + `§`
		}
		body = body[:loc[0]] + rep + body[loc[1]:]

	case "header":
		found := false
		for i := 1; i < len(lines); i++ {
			k, v, ok := strings.Cut(lines[i], ":")
			if ok && strings.EqualFold(strings.TrimSpace(k), param) {
				lines[i] = k + ": §" + strings.TrimSpace(v) + "§"
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("header %q not found", param)
		}

	case "cookie":
		found := false
		for i := 1; i < len(lines); i++ {
			k, v, ok := strings.Cut(lines[i], ":")
			if ok && strings.EqualFold(strings.TrimSpace(k), "Cookie") {
				crumbs := strings.Split(v, ";")
				for j, c := range crumbs {
					ck, cv, cok := strings.Cut(strings.TrimSpace(c), "=")
					if cok && ck == param {
						crumbs[j] = " " + ck + "=§" + cv + "§"
						found = true
						break
					}
				}
				if found {
					lines[i] = k + ":" + strings.Join(crumbs, ";")
					break
				}
			}
		}
		if !found {
			return "", fmt.Errorf("cookie %q not found", param)
		}

	default:
		return "", fmt.Errorf("unsupported location %q (use query, form, json, header, or cookie)", location)
	}

	if len(parts) == 2 {
		return strings.Join(lines, sep) + sep + sep + body, nil
	}
	return strings.Join(lines, sep) + sep + sep, nil
}
