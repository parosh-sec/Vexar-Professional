package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/proxy"
)

// verifyIntruderResultTool replays one Intruder result in the headless browser
// so a reflected payload can be confirmed as executing JavaScript rather than
// merely appearing in the response body.
func (s *Server) verifyIntruderResultTool(ctx context.Context, args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("verify_intruder_result requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.VerifyBrowser == nil {
		return errorResult("headless browser verification is unavailable in this session")
	}
	if s.deps.GetIntruderFlow == nil {
		return errorResult("Intruder flow inspection is unavailable in this session")
	}
	var a struct {
		RunID      string `json:"run_id"`
		Index      int    `json:"index"`
		WaitMs     int    `json:"wait_ms"`
		CaptureDOM bool   `json:"capture_dom"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	flow, err := s.deps.GetIntruderFlow(strings.TrimSpace(a.RunID), a.Index)
	if err != nil {
		return errorResult("result #%d not found: %v", a.Index, err)
	}
	req, err := verifyRequestFromFlow(flow, a.WaitMs, a.CaptureDOM)
	if err != nil {
		return errorResult("cannot replay result #%d: %v", a.Index, err)
	}
	res, err := s.deps.VerifyBrowser(ctx, req)
	if err != nil {
		return errorResult("browser verification failed: %v", err)
	}
	executed := len(res.Dialogs) > 0 || len(res.DOMFindings) > 0
	confirmed := executed
	confidence := "low"
	if executed {
		confidence = "confirmed"
	} else if len(res.Console) > 0 {
		confidence = "medium"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Verified result #%d at %s\n", a.Index, req.URL)
	fmt.Fprintf(&b, "final_url=%s title=%q executed=%v confidence=%s\n", res.FinalURL, res.Title, executed, confidence)
	for _, d := range res.Dialogs {
		fmt.Fprintf(&b, "- dialog %s: %s\n", d.Type, d.Message)
	}
	for _, f := range res.DOMFindings {
		fmt.Fprintf(&b, "- dom finding: %s\n", f.Detail)
	}
	for _, c := range res.Console {
		fmt.Fprintf(&b, "- console %s: %s\n", c.Level, clipText(c.Text, 200))
	}
	if !executed {
		b.WriteString("No dialog or DOM execution observed. Reflection alone is not proof of XSS.\n")
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{
			"run_id":     strings.TrimSpace(a.RunID),
			"index":      a.Index,
			"executed":   executed,
			"confidence": confidence,
			"confirmed":  confirmed,
			"result":     res,
		},
	}
}

// verifyRequestFromFlow converts a captured request into the browser verifier's
// request shape.
func verifyRequestFromFlow(flow *proxy.Flow, waitMs int, captureDOM bool) (crawler.VerifyRequest, error) {
	if flow == nil {
		return crawler.VerifyRequest{}, fmt.Errorf("nil flow")
	}
	raw := flow.Request.Raw
	if len(raw) == 0 {
		return crawler.VerifyRequest{}, fmt.Errorf("request body is not available")
	}
	method, target, headers, body := splitRawRequest(raw)
	if target == "" {
		return crawler.VerifyRequest{}, fmt.Errorf("request line is not parseable")
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		// absolute-form request target
	} else {
		scheme := flow.Scheme
		if scheme == "" {
			scheme = "https"
		}
		host := flow.Host
		if host == "" {
			host = headers.Get("Host")
		}
		if host == "" {
			return crawler.VerifyRequest{}, fmt.Errorf("host is unknown")
		}
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		target = scheme + "://" + host + target
	}

	cookies := make([]crawler.VerifyCookie, 0, 4)
	for _, line := range headers.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || strings.TrimSpace(name) == "" {
				continue
			}
			cookies = append(cookies, crawler.VerifyCookie{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
		}
	}

	req := crawler.VerifyRequest{
		URL:        target,
		Method:     strings.ToUpper(method),
		Cookies:    cookies,
		WaitMs:     waitMs,
		CaptureDOM: captureDOM,
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	if req.Method == "POST" {
		if strings.Contains(strings.ToLower(headers.Get("Content-Type")), "application/x-www-form-urlencoded") {
			if vals, err := url.ParseQuery(string(body)); err == nil {
				fields := make(map[string]string, len(vals))
				for k, v := range vals {
					if len(v) > 0 {
						fields[k] = v[0]
					}
				}
				req.FormFields = fields
			}
		}
	}
	return req, nil
}

// splitRawRequest parses a raw HTTP request without allocating a full message.
func splitRawRequest(raw []byte) (method, target string, headers mapHeader, body []byte) {
	headerEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	head := raw
	if headerEnd >= 0 {
		head = raw[:headerEnd]
		body = raw[headerEnd+4:]
	}
	lines := bytes.Split(head, []byte("\r\n"))
	if len(lines) == 0 {
		return "", "", headers, nil
	}
	parts := bytes.SplitN(lines[0], []byte(" "), 3)
	if len(parts) >= 2 {
		method = string(parts[0])
		target = string(parts[1])
	}
	headers = make(mapHeader, len(lines))
	for _, line := range lines[1:] {
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		headers[string(bytes.TrimSpace(k))] = string(bytes.TrimSpace(v))
	}
	return method, target, headers, body
}

// mapHeader is a minimal case-insensitive header map used only here.
type mapHeader map[string]string

func (h mapHeader) Get(name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func (h mapHeader) Values(name string) []string {
	out := make([]string, 0, 1)
	for k, v := range h {
		if strings.EqualFold(k, name) {
			out = append(out, v)
		}
	}
	return out
}

func clipText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
