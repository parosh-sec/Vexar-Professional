package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"mime"
	"mime/multipart"
	"net/url"
	"sort"
	"strings"
)

// generateCSRFPoCTool builds a self-contained HTML proof of concept that
// re-issues a captured request from a cross-site context. It is an analysis
// aid: it never sends traffic.
func (s *Server) generateCSRFPoCTool(args json.RawMessage) toolResult {
	if s.deps.Store == nil {
		return errorResult("flow storage is unavailable in this session")
	}
	var a struct {
		FlowID     int64 `json:"flow_id"`
		AutoSubmit bool  `json:"auto_submit"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	flow, ok := s.deps.Store.Get(a.FlowID)
	if !ok {
		return errorResult("flow #%d not found", a.FlowID)
	}
	raw := flow.Request.Raw
	if len(raw) == 0 {
		return errorResult("flow #%d has no stored raw request", a.FlowID)
	}
	target := flow.URL
	if target == "" {
		target = flow.Scheme + "://" + flow.Host + flow.Path
	}
	poc := buildCSRFPoC(raw, target, a.AutoSubmit)
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": poc}},
		StructuredContent: map[string]any{"flow_id": a.FlowID, "html": poc, "target": target},
	}
}

// buildCSRFPoC renders an HTML page that reproduces the captured request.
// Form-encodable requests use a real <form> (the classic PoC); JSON bodies use
// fetch with a text/plain content type, which avoids a CORS preflight.
func buildCSRFPoC(raw []byte, target string, autoSubmit bool) string {
	method, _, headers, body := splitRawRequest(raw)
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)
	contentType := headers.Get("Content-Type")
	mediaType, params, _ := mime.ParseMediaType(contentType)

	action, query := splitTarget(target)

	header := "<!doctype html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>CSRF PoC</title>\n</head>\n<body>\n"
	footer := "</body>\n</html>\n"

	if strings.Contains(mediaType, "json") && len(body) > 0 {
		var b strings.Builder
		b.WriteString(header)
		b.WriteString("<p>JSON body: sent with a text/plain content type to avoid a CORS preflight.</p>\n")
		fmt.Fprintf(&b, "<script>\nfunction csrf() {\n  return fetch(%q, {\n    method: %q,\n    mode: \"no-cors\",\n    credentials: \"include\",\n    headers: {\"Content-Type\": \"text/plain\"},\n    body: %s\n  });\n}\n</script>\n",
			action, method, jsString(string(body)))
		b.WriteString("<button onclick=\"csrf()\">Submit</button>\n")
		if autoSubmit {
			b.WriteString("<script>csrf();</script>\n")
		}
		b.WriteString(footer)
		return b.String()
	}

	var fields [][2]string
	enctype := ""
	switch {
	case method == "GET" || method == "HEAD":
		fields = parseQueryPairs(query)
	case strings.HasPrefix(mediaType, "application/x-www-form-urlencoded"):
		fields = parseQueryPairs(string(body))
	case strings.HasPrefix(mediaType, "multipart/form-data"):
		fields = parseMultipart(body, params["boundary"])
		enctype = ` enctype="multipart/form-data"`
	default:
		if len(body) > 0 {
			fields = [][2]string{{"body", string(body)}}
		}
	}

	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "<form id=\"poc\" action=\"%s\" method=\"%s\"%s>\n", html.EscapeString(action), method, enctype)
	for _, f := range fields {
		fmt.Fprintf(&b, "  <input type=\"hidden\" name=\"%s\" value=\"%s\">\n", html.EscapeString(f[0]), html.EscapeString(f[1]))
	}
	b.WriteString("  <input type=\"submit\" value=\"Submit\">\n</form>\n")
	if autoSubmit {
		b.WriteString("<script>document.getElementById(\"poc\").submit();</script>\n")
	}
	b.WriteString(footer)
	return b.String()
}

// jsString renders s as a safe JavaScript string literal.
func jsString(s string) string {
	raw, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(raw)
}

func splitTarget(target string) (action, query string) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		if i := strings.IndexByte(target, '?'); i >= 0 {
			return target[:i], target[i+1:]
		}
		return target, ""
	}
	query = u.RawQuery
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), query
}

func parseQueryPairs(s string) [][2]string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	vals, err := url.ParseQuery(s)
	if err != nil {
		return [][2]string{{"raw", s}}
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][2]string, 0, len(vals))
	for _, k := range keys {
		for _, v := range vals[k] {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

func parseMultipart(body []byte, boundary string) [][2]string {
	if boundary == "" {
		return [][2]string{{"body", string(body)}}
	}
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	var out [][2]string
	for {
		part, err := r.NextPart()
		if err != nil {
			break
		}
		if part.FileName() == "" {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(part)
			out = append(out, [2]string{part.FormName(), buf.String()})
		}
		_ = part.Close()
	}
	return out
}
