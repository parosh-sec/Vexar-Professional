package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/surface"
)

func (s *Server) applyScopeToHistoryFilter(f *history.Filter, inScopeOnly bool) {
	if !inScopeOnly {
		return
	}
	if s.deps.GetScopeConfig != nil {
		cfg := scope.NormalizeConfig(s.deps.GetScopeConfig())
		if um := scope.URLMatcher(cfg.Include, cfg.Exclude); um != nil {
			f.URLScope = um
		} else {
			f.Scope = scope.Matcher(cfg.Hosts)
		}
	} else if s.deps.URLScope != nil {
		f.URLScope = s.deps.URLScope
	} else if s.deps.Scope != nil {
		f.Scope = s.deps.Scope()
	}
}

func (s *Server) selectFlows(flowIDs []int64, host string, inScopeOnly bool, limit int) []*proxy.Flow {
	if len(flowIDs) > 0 {
		flows := make([]*proxy.Flow, 0, len(flowIDs))
		for _, id := range flowIDs {
			if f, ok := s.deps.Store.Get(id); ok {
				flows = append(flows, f)
			}
		}
		return flows
	}
	var flt history.Filter
	s.applyScopeToHistoryFilter(&flt, inScopeOnly)
	entries := s.deps.Store.List(flt)
	flows := make([]*proxy.Flow, 0, min(limit, len(entries)))
	for _, e := range entries {
		if host != "" && !hostMatches(hostOnly(e.Host), host) {
			continue
		}
		if f, ok := s.deps.Store.Get(e.ID); ok {
			flows = append(flows, f)
			if len(flows) >= limit {
				break
			}
		}
	}
	return flows
}

func (s *Server) grepFlowsTool(args json.RawMessage) toolResult {
	var a struct {
		Pattern       string  `json:"pattern"`
		Regex         *bool   `json:"regex"`
		CaseSensitive bool    `json:"case_sensitive"`
		Part          string  `json:"part"`
		Host          string  `json:"host"`
		InScopeOnly   bool    `json:"in_scope_only"`
		FlowIDs       []int64 `json:"flow_ids"`
		Limit         int     `json:"limit"`
		MaxMatches    int     `json:"max_matches"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Pattern) == "" {
		return errorResult("non-empty pattern is required")
	}
	useRegex := true
	if a.Regex != nil {
		useRegex = *a.Regex
	}
	expr := a.Pattern
	if !useRegex {
		expr = regexp.QuoteMeta(expr)
	}
	if !a.CaseSensitive && !strings.HasPrefix(expr, "(?i)") && !strings.HasPrefix(expr, "(?-i)") {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return errorResult("invalid pattern regex: %v", err)
	}
	if a.Limit <= 0 || a.Limit > 500 {
		a.Limit = 100
	}
	if a.MaxMatches <= 0 || a.MaxMatches > 200 {
		a.MaxMatches = 50
	}

	flows := s.selectFlows(a.FlowIDs, a.Host, a.InScopeOnly, a.Limit)
	var hits []surface.GrepHit
	for _, f := range flows {
		if len(hits) >= a.MaxMatches {
			break
		}
		rem := a.MaxMatches - len(hits)
		for _, h := range surface.GrepFlow(f, re, a.Part, rem) {
			if s.maskingEnabled() {
				h.URL = s.maskTarget(h.URL)
				if h.Part == "req_headers" || h.Part == "resp_headers" {
					if hk, hv, ok := strings.Cut(h.Snippet, ":"); ok {
						h.Snippet = hk + ": " + s.secrets.maskHeader(strings.TrimSpace(hk), strings.TrimSpace(hv))
					} else {
						h.Snippet = s.secrets.maskPayload(h.Snippet)
					}
				} else {
					h.Snippet = s.secrets.maskPayload(h.Snippet)
				}
			}
			hits = append(hits, h)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Scanned %d flow(s); found %d match(es).\n", len(flows), len(hits))
	if len(hits) > 0 {
		var lines strings.Builder
		for _, h := range hits {
			fmt.Fprintf(&lines, "[Flow #%d | %s | line %d] %s %s -> %s\n", h.FlowID, h.Part, h.Line, h.Method, h.URL, h.Snippet)
		}
		b.WriteByte('\n')
		b.WriteString(wrapUntrustedBlock("FLOW_GREP_HITS", lines.String()))
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"scanned_flows": len(flows), "total_matches": len(hits), "hits": hits},
	}
}

func (s *Server) extractAttackSurfaceTool(args json.RawMessage) toolResult {
	var a struct {
		FlowID      int64   `json:"flow_id"`
		FlowIDs     []int64 `json:"flow_ids"`
		Host        string  `json:"host"`
		InScopeOnly bool    `json:"in_scope_only"`
		Limit       int     `json:"limit"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return errorResult("invalid arguments: %v", err)
		}
	}
	ids := append([]int64(nil), a.FlowIDs...)
	if a.FlowID > 0 {
		ids = append(ids, a.FlowID)
	}
	if a.Limit <= 0 || a.Limit > 50 {
		a.Limit = 20
	}
	flows := s.selectFlows(ids, a.Host, a.InScopeOnly, a.Limit)
	if len(flows) == 0 {
		return textResult("No matching captured flows found to analyze.")
	}

	rep := surface.ExtractMany(flows)
	if s.maskingEnabled() {
		for i := range rep.Forms {
			rep.Forms[i].PageURL = s.maskTarget(rep.Forms[i].PageURL)
			rep.Forms[i].Action = s.maskTarget(rep.Forms[i].Action)
			for j := range rep.Forms[i].Inputs {
				if sensitiveName(rep.Forms[i].Inputs[j].Name) || rep.Forms[i].Inputs[j].IsCSRF || strings.EqualFold(rep.Forms[i].Inputs[j].Type, "password") {
					rep.Forms[i].Inputs[j].Value = s.secrets.mask(rep.Forms[i].Inputs[j].Value)
				} else {
					rep.Forms[i].Inputs[j].Value = s.secrets.maskPayload(rep.Forms[i].Inputs[j].Value)
				}
			}
		}
		for i := range rep.Params {
			for j := range rep.Params[i].ExampleValues {
				rep.Params[i].ExampleValues[j] = s.secrets.maskPayload(rep.Params[i].ExampleValues[j])
			}
		}
		for i := range rep.Endpoints {
			rep.Endpoints[i].Target = s.maskTarget(rep.Endpoints[i].Target)
		}
		for i := range rep.Leaks {
			rep.Leaks[i].Preview = s.secrets.maskPayload(rep.Leaks[i].Preview)
		}
	}

	var rawOut strings.Builder
	fmt.Fprintf(&rawOut, "Analyzed %d flow(s): %d form(s), %d parameter(s), %d endpoint(s), %d secret indicator(s).\n\n",
		rep.FlowsAnalyzed, len(rep.Forms), len(rep.Params), len(rep.Endpoints), len(rep.Leaks))
	if len(rep.Forms) > 0 {
		rawOut.WriteString("HTML Forms:\n")
		for _, fm := range rep.Forms {
			var names []string
			for _, inp := range fm.Inputs {
				names = append(names, inp.Name+"("+inp.Type+")")
			}
			fmt.Fprintf(&rawOut, "- [Flow #%d] %s %s (has_csrf=%v) inputs=[%s]\n", fm.FlowID, fm.Method, fm.Action, fm.HasCSRF, strings.Join(names, ", "))
		}
		rawOut.WriteByte('\n')
	}
	if len(rep.Params) > 0 {
		rawOut.WriteString("Parameters:\n")
		for _, p := range rep.Params {
			fmt.Fprintf(&rawOut, "- [%s] %s examples=%v flows=%v\n", p.Location, p.Name, p.ExampleValues, p.FlowIDs)
		}
		rawOut.WriteByte('\n')
	}
	if len(rep.Endpoints) > 0 {
		rawOut.WriteString("Discovered Endpoints / Routes:\n")
		for _, ep := range rep.Endpoints {
			m := ep.MethodHint
			if m == "" {
				m = "*"
			}
			fmt.Fprintf(&rawOut, "- [Flow #%d | %s] %s %s\n", ep.FlowID, ep.Source, m, ep.Target)
		}
		rawOut.WriteByte('\n')
	}
	if len(rep.Leaks) > 0 {
		rawOut.WriteString("Potential Secret / Token Indicators:\n")
		for _, lk := range rep.Leaks {
			fmt.Fprintf(&rawOut, "- [Flow #%d | line %d | %s] %s\n", lk.FlowID, lk.Line, lk.Kind, lk.Preview)
		}
	}

	return toolResult{
		Content: []map[string]string{{"type": "text", "text": wrapUntrustedBlock("ATTACK_SURFACE", rawOut.String())}},
		StructuredContent: map[string]any{
			"flows_analyzed": rep.FlowsAnalyzed,
			"forms":          rep.Forms,
			"params":         rep.Params,
			"endpoints":      rep.Endpoints,
			"leaks":          rep.Leaks,
		},
	}
}

func (s *Server) browserVerifyTool(ctx context.Context, args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("browser_verify requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.VerifyBrowser == nil {
		return errorResult("headless browser verification is unavailable in this session")
	}
	var a struct {
		URL        string                 `json:"url"`
		FromFlowID int64                  `json:"from_flow_id"`
		Method     string                 `json:"method"`
		FormFields map[string]string      `json:"form_fields"`
		Cookies    []crawler.VerifyCookie `json:"cookies"`
		WaitMs     int                    `json:"wait_ms"`
		CaptureDOM bool                   `json:"capture_dom"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}

	targetURL := strings.TrimSpace(s.secrets.unmask(a.URL))
	var baseFlow *proxy.Flow
	if a.FromFlowID > 0 {
		fl, ok := s.deps.Store.Get(a.FromFlowID)
		if !ok {
			return errorResult("flow #%d not found", a.FromFlowID)
		}
		baseFlow = fl
		if targetURL == "" {
			if fl.URL != "" {
				targetURL = fl.URL
			} else if fl.Host != "" {
				scheme := fl.Scheme
				if scheme == "" {
					scheme = "https"
				}
				targetURL = scheme + "://" + fl.Host + fl.Path
			}
		}
	}
	if targetURL == "" {
		return errorResult("url or from_flow_id is required")
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Hostname() == "" {
		return errorResult("invalid target URL %q", a.URL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errorResult("browser_verify only permits http:// and https:// URLs (got %q)", u.Scheme)
	}
	hostPort := u.Host
	if !strings.Contains(hostPort, ":") || strings.HasSuffix(hostPort, "]") {
		port := "443"
		if scheme == "http" {
			port = "80"
		}
		hostPort = net.JoinHostPort(strings.Trim(u.Hostname(), "[]"), port)
	}
	if msg, ok := s.allowedURL(scheme, hostPort, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}

	cookies := make([]crawler.VerifyCookie, 0, len(a.Cookies))
	for _, c := range a.Cookies {
		c.Value = s.secrets.unmask(c.Value)
		cookies = append(cookies, c)
	}
	if len(cookies) == 0 && baseFlow != nil {
		cookieHdr := ""
		if baseFlow.Request.Headers != nil {
			cookieHdr = baseFlow.Request.Headers.Get("Cookie")
		}
		if cookieHdr == "" {
			rawHead, _, _ := splitMessage(string(baseFlow.Request.Raw))
			cookieHdr = headerValue(rawHead, "Cookie")
		}
		if cookieHdr != "" {
			cookieHdr = s.secrets.unmask(cookieHdr)
			for _, part := range strings.Split(cookieHdr, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if ok && strings.TrimSpace(k) != "" {
					cookies = append(cookies, crawler.VerifyCookie{
						Name:  strings.TrimSpace(k),
						Value: strings.TrimSpace(v),
						URL:   targetURL,
					})
				}
			}
		}
	}

	formFields := make(map[string]string, len(a.FormFields))
	for k, v := range a.FormFields {
		formFields[k] = s.secrets.unmask(v)
	}

	method := strings.ToUpper(strings.TrimSpace(a.Method))
	if method != "" && method != "GET" && method != "POST" {
		return errorResult("method must be GET or POST")
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}

	res, err := s.deps.VerifyBrowser(ctx, crawler.VerifyRequest{
		URL:        targetURL,
		Method:     method,
		FormFields: formFields,
		Cookies:    cookies,
		WaitMs:     a.WaitMs,
		CaptureDOM: a.CaptureDOM,
	})
	if err != nil {
		s.refundBudget(1)
		return errorResult("browser verification failed: %s", err.Error())
	}

	if s.maskingEnabled() {
		res.InitialURL = s.maskTarget(res.InitialURL)
		res.FinalURL = s.maskTarget(res.FinalURL)
		res.Title = s.secrets.maskPayload(res.Title)
		res.DOMSnippet = s.secrets.maskPayload(res.DOMSnippet)
		for i := range res.Dialogs {
			res.Dialogs[i].Message = s.secrets.maskPayload(res.Dialogs[i].Message)
			res.Dialogs[i].URL = s.maskTarget(res.Dialogs[i].URL)
		}
		for i := range res.Console {
			res.Console[i].Text = s.secrets.maskPayload(res.Console[i].Text)
			res.Console[i].Source = s.maskTarget(res.Console[i].Source)
		}
		for i := range res.DOMFindings {
			res.DOMFindings[i].URL = s.maskTarget(res.DOMFindings[i].URL)
			res.DOMFindings[i].Evidence = s.secrets.maskPayload(res.DOMFindings[i].Evidence)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Verified in Chromium -> Final URL: %s | Title: %q | Dialogs: %d | Console/CSP entries: %d | DOM taint findings: %d\n",
		res.FinalURL, res.Title, len(res.Dialogs), len(res.Console), len(res.DOMFindings))
	if len(res.Dialogs) > 0 {
		b.WriteString("\nDialogs (XSS execution indicator):\n")
		for _, d := range res.Dialogs {
			fmt.Fprintf(&b, "- [%s] %q (url=%s)\n", d.Type, d.Message, d.URL)
		}
	}
	if len(res.DOMFindings) > 0 {
		b.WriteString("\nRuntime DOM Findings:\n")
		for _, df := range res.DOMFindings {
			fmt.Fprintf(&b, "- [%s/%s] %s (%s -> %s): %s\n", df.Severity, df.Kind, df.Title, df.Source, df.Sink, df.Evidence)
		}
	}
	if len(res.Console) > 0 {
		b.WriteString("\nConsole / CSP / Exceptions:\n")
		for _, cm := range res.Console {
			fmt.Fprintf(&b, "- [%s/%s] %s\n", cm.Level, cm.Source, clip(cm.Text, 300))
		}
	}
	if res.DOMSnippet != "" {
		fmt.Fprintf(&b, "\nDOM Body Snippet:\n%s", res.DOMSnippet)
	}

	return toolResult{
		Content: []map[string]string{{"type": "text", "text": wrapUntrustedBlock("BROWSER_VERIFY", b.String())}},
		StructuredContent: map[string]any{
			"final_url":    res.FinalURL,
			"title":        res.Title,
			"dialogs":      res.Dialogs,
			"console":      res.Console,
			"dom_findings": res.DOMFindings,
		},
	}
}
