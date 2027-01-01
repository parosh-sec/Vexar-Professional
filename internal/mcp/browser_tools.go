package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/session"
)

func (s *Server) browserDeltaResult(prefix string, d *crawler.BrowserDelta) toolResult {
	if d == nil {
		return toolResult{Content: []map[string]string{{"type": "text", "text": prefix}}}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nURL: %s\nTitle: %s", prefix, d.URL, d.Title)
	if d.ActionNote != "" {
		fmt.Fprintf(&b, " (%s)", d.ActionNote)
	}
	if len(d.FlowIDs) > 0 {
		fmt.Fprintf(&b, "\nNew flow IDs: %v", d.FlowIDs)
	}
	if len(d.Dialogs) > 0 {
		fmt.Fprintf(&b, "\nDialogs (%d): %+v", len(d.Dialogs), d.Dialogs)
	}
	if len(d.TaintFindings) > 0 {
		fmt.Fprintf(&b, "\nDOM taint findings (%d): %+v", len(d.TaintFindings), d.TaintFindings)
	}
	if len(d.Console) > 0 {
		fmt.Fprintf(&b, "\nConsole/CSP (%d):", len(d.Console))
		for i, c := range d.Console {
			if i >= 10 {
				fmt.Fprintf(&b, "\n  ... (%d more)", len(d.Console)-10)
				break
			}
			fmt.Fprintf(&b, "\n  [%s] %s", c.Level, c.Text)
		}
	}
	if len(d.NewRequests) > 0 {
		for _, nr := range d.NewRequests {
			if nr.Location != "" {
				fmt.Fprintf(&b, "\nRedirect: %s %s -> %d Location: %s", nr.Method, nr.URL, nr.Status, nr.Location)
			}
		}
	}
	if d.Snapshot != "" {
		fmt.Fprintf(&b, "\n\nAX Snapshot (%d interactive refs):\n%s", d.RefCount, d.Snapshot)
		if d.Truncated {
			b.WriteString("\n... (truncated)")
		}
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"delta": d},
	}
}

func (s *Server) browserNavigateTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("browser_navigate requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.BrowserNavigate == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	var req struct {
		URL     string `json:"url"`
		Visible bool   `json:"visible"`
	}
	if err := json.Unmarshal(args, &req); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	req.URL = strings.TrimSpace(req.URL)
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errorResult("browser_navigate requires an http:// or https:// url")
	}
	if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}
	delta, err := s.deps.BrowserNavigate(ctx, req.URL, req.Visible)
	if err != nil {
		return errorResult("browser_navigate: %v", err)
	}
	return s.browserDeltaResult("Navigated.", delta)
}

func (s *Server) browserSnapshotTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.BrowserSnapshot == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	delta, err := s.deps.BrowserSnapshot(ctx)
	if err != nil {
		return errorResult("browser_snapshot: %v", err)
	}
	return s.browserDeltaResult("Snapshot captured.", delta)
}

func (s *Server) browserInteractTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("browser_interact requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.BrowserInteract == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	var req crawler.InteractRequest
	if err := json.Unmarshal(args, &req); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(req.Action) == "" {
		return errorResult("browser_interact requires action (click|type|select|hover|press_key)")
	}
	delta, err := s.deps.BrowserInteract(ctx, req)
	if err != nil {
		return errorResult("browser_interact: %v", err)
	}
	return s.browserDeltaResult("Interaction complete.", delta)
}

func (s *Server) browserWaitTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.BrowserWait == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	var req crawler.WaitRequest
	if err := json.Unmarshal(args, &req); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	delta, err := s.deps.BrowserWait(ctx, req)
	if err != nil {
		return errorResult("browser_wait: %v", err)
	}
	return s.browserDeltaResult("Wait finished.", delta)
}

func (s *Server) browserEvalTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.opts().Level != LevelReadWrite {
		return errorResult("browser_eval requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.BrowserEval == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	var req struct {
		Expression string `json:"expression"`
	}
	if err := json.Unmarshal(args, &req); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(req.Expression) == "" {
		return errorResult("browser_eval requires expression")
	}
	val, delta, err := s.deps.BrowserEval(ctx, req.Expression)
	if err != nil {
		if delta != nil {
			res := s.browserDeltaResult("eval error: "+err.Error(), delta)
			res.IsError = true
			return res
		}
		return errorResult("browser_eval: %v", err)
	}
	valJSON, _ := json.Marshal(val)
	summary := fmt.Sprintf("eval result: %s", string(valJSON))
	res := s.browserDeltaResult(summary, delta)
	res.StructuredContent["value"] = val
	return res
}

func (s *Server) browserStateTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.BrowserState == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	var req crawler.BrowserStateRequest
	if err := json.Unmarshal(args, &req); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "" && action != "get" && action != "list_tabs" {
		if s.opts().Level != LevelReadWrite {
			return errorResult("browser_state action %q requires read-and-test access in VEXAR's AI settings", action)
		}
	}
	if action == "new_tab" && strings.TrimSpace(req.URL) != "" {
		if u, err := url.Parse(req.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
				return errorResult("%s", msg)
			}
		}
	}
	if action == "sync_to_jar" {
		if s.deps.GetCookieJar == nil || s.deps.SetCookieJar == nil {
			return errorResult("cookie jar is not available in this session")
		}
		getReq := crawler.BrowserStateRequest{Action: "get", Domain: req.Domain, AllDomains: req.AllDomains}
		st, err := s.deps.BrowserState(ctx, getReq)
		if err != nil {
			return errorResult("browser_state sync_to_jar: %v", err)
		}
		incoming := make([]session.StoredCookie, 0, len(st.Cookies))
		for _, c := range st.Cookies {
			name, _ := c["name"].(string)
			val, _ := c["value"].(string)
			dom, _ := c["domain"].(string)
			path, _ := c["path"].(string)
			if name == "" || dom == "" {
				continue
			}
			if path == "" {
				path = "/"
			}
			sec, _ := c["secure"].(bool)
			httpOnly, _ := c["httpOnly"].(bool)
			incoming = append(incoming, session.StoredCookie{
				Name: name, Value: val, Domain: dom, Path: path, Secure: sec, HttpOnly: httpOnly,
			})
		}
		merged := mergeCookies(s.deps.GetCookieJar(), incoming)
		s.deps.SetCookieJar(merged)
		if s.deps.SetCookieJarEnabled != nil {
			s.deps.SetCookieJarEnabled(true)
		}
		note := fmt.Sprintf("Synced %d browser cookie(s) into VEXAR Cookie Jar (total %d; jar enabled).", len(incoming), len(merged))
		return toolResult{
			Content:           []map[string]string{{"type": "text", "text": note}},
			StructuredContent: map[string]any{"synced": len(incoming), "jar_total": len(merged), "jar_enabled": true},
		}
	}
	st, err := s.deps.BrowserState(ctx, req)
	if err != nil {
		return errorResult("browser_state: %v", err)
	}
	if !s.opts().FullRaw && len(st.Cookies) > 0 {
		masked := make([]map[string]any, len(st.Cookies))
		for i, c := range st.Cookies {
			cp := make(map[string]any, len(c))
			for k, v := range c {
				cp[k] = v
			}
			if val, ok := cp["value"].(string); ok && val != "" {
				cp["value"] = s.secrets.mask(val)
			}
			masked[i] = cp
		}
		st.Cookies = masked
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": string(raw)}},
		StructuredContent: map[string]any{"state": st},
	}
}

func (s *Server) browserScreenshotTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.BrowserScreenshot == nil {
		return errorResult("persistent browser control is not available in this session")
	}
	var req struct {
		FullPage bool `json:"full_page"`
	}
	if len(args) > 0 {
		_ = json.Unmarshal(args, &req)
	}
	shot, err := s.deps.BrowserScreenshot(ctx, req.FullPage)
	if err != nil {
		return errorResult("browser_screenshot: %v", err)
	}
	return toolResult{
		Content: []map[string]string{
			{"type": "text", "text": fmt.Sprintf("Screenshot captured for %s (%d bytes PNG).", shot.URL, shot.Bytes)},
		},
		StructuredContent: map[string]any{
			"url":         shot.URL,
			"title":       shot.Title,
			"mime_type":   shot.MimeType,
			"bytes":       shot.Bytes,
			"data_base64": shot.DataBase64,
		},
	}
}
