package activescan

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const maxCSRFRefreshesPerSeed = 200

// extractTokenValue searches an HTML/JSON response body and Set-Cookie headers
// for a named anti-CSRF token.
func extractTokenValue(body []byte, hdr http.Header, tokenName string) (string, bool) {
	if tokenName == "" {
		return "", false
	}
	if len(hdr) > 0 {
		resp := &http.Response{Header: hdr}
		for _, c := range resp.Cookies() {
			if strings.EqualFold(c.Name, tokenName) && c.Value != "" {
				return c.Value, true
			}
		}
	}
	if len(body) == 0 {
		return "", false
	}
	text := string(body)
	quoted := regexp.QuoteMeta(tokenName)

	// 1. HTML <input ... name="X" ... value="Y"> and reversed attribute order.
	inputNameFirst := regexp.MustCompile(`(?is)<input\b[^>]*\bname\s*=\s*["']` + quoted + `["'][^>]*\bvalue\s*=\s*["']([^"']+)["']`)
	if m := inputNameFirst.FindStringSubmatch(text); len(m) > 1 && m[1] != "" {
		return m[1], true
	}
	inputValFirst := regexp.MustCompile(`(?is)<input\b[^>]*\bvalue\s*=\s*["']([^"']+)["'][^>]*\bname\s*=\s*["']` + quoted + `["']`)
	if m := inputValFirst.FindStringSubmatch(text); len(m) > 1 && m[1] != "" {
		return m[1], true
	}

	// 2. HTML <meta name="X" content="Y"> and reversed.
	metaNameFirst := regexp.MustCompile(`(?is)<meta\b[^>]*\bname\s*=\s*["']` + quoted + `["'][^>]*\bcontent\s*=\s*["']([^"']+)["']`)
	if m := metaNameFirst.FindStringSubmatch(text); len(m) > 1 && m[1] != "" {
		return m[1], true
	}
	metaValFirst := regexp.MustCompile(`(?is)<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bname\s*=\s*["']` + quoted + `["']`)
	if m := metaValFirst.FindStringSubmatch(text); len(m) > 1 && m[1] != "" {
		return m[1], true
	}

	// 3. JSON "X": "Y".
	jsonRE := regexp.MustCompile(`(?is)"` + quoted + `"\s*:\s*"([^"]+)"`)
	if m := jsonRE.FindStringSubmatch(text); len(m) > 1 && m[1] != "" {
		return m[1], true
	}
	return "", false
}

// replacePointValue updates a named anti-CSRF parameter/header/cookie inside
// raw HTTP bytes and recalculates Content-Length if the body size changed.
func replacePointValue(raw []byte, loc, name, newVal string) ([]byte, bool) {
	if len(raw) == 0 || name == "" || newVal == "" {
		return raw, false
	}
	pts := DiscoverPoints(raw)
	for _, pt := range pts {
		if pt.Location != loc || !strings.EqualFold(pt.Name, name) {
			continue
		}
		encoded := newVal
		switch pt.Encoding {
		case "url":
			encoded = url.QueryEscape(newVal)
		case "json":
			encoded = `"` + strings.ReplaceAll(strings.ReplaceAll(newVal, `\`, `\\`), `"`, `\"`) + `"`
		}
		updated := RenderPoint(raw, pt, encoded)
		return fixContentLength(updated), true
	}
	return raw, false
}

// fixContentLength updates an existing Content-Length header when the body
// length differs from the recorded value.
func fixContentLength(raw []byte) []byte {
	sep := []byte("\r\n\r\n")
	sepLen := 4
	idx := bytes.Index(raw, sep)
	if idx < 0 {
		sep = []byte("\n\n")
		sepLen = 2
		idx = bytes.Index(raw, sep)
	}
	if idx < 0 {
		return raw
	}
	head := string(raw[:idx])
	body := raw[idx+sepLen:]
	eol := "\r\n"
	if sepLen == 2 {
		eol = "\n"
	}
	lines := strings.Split(head, eol)
	changed := false
	for i, line := range lines {
		if i == 0 {
			continue
		}
		ci := strings.IndexByte(line, ':')
		if ci <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:ci]), "content-length") {
			newLine := line[:ci] + ": " + strconv.Itoa(len(body))
			if newLine != line {
				lines[i] = newLine
				changed = true
			}
			break
		}
	}
	if !changed {
		return raw
	}
	var buf bytes.Buffer
	buf.WriteString(strings.Join(lines, eol))
	buf.Write(sep)
	buf.Write(body)
	return buf.Bytes()
}

type csrfSeedState struct {
	mu           sync.Mutex
	tokenName    string
	tokenLoc     string
	sourceURL    string
	sourceHost   string
	sourceScheme string
	cookieHeader string
	refreshCount int
	exhausted    bool
}

func detectCSRFTokenPoint(raw []byte) (name, loc string, ok bool) {
	for _, pt := range DiscoverPoints(raw) {
		if pt.Location == "cookie" {
			// Skip session cookies; only double-submit CSRF cookies are refreshed here.
			low := strings.ToLower(pt.Name)
			if !strings.Contains(low, "csrf") && !strings.Contains(low, "xsrf") {
				continue
			}
		}
		if isAntiCSRFOrSessionParamValue(pt.Location, pt.Name, pt.BaseValue) {
			return pt.Name, pt.Location, true
		}
	}
	return "", "", false
}

func buildCSRFStateForSeed(seed SeedRequest) *csrfSeedState {
	name, loc, ok := detectCSRFTokenPoint(seed.Raw)
	if !ok {
		return nil
	}
	s := string(seed.Raw)
	headEnd := strings.Index(s, "\r\n\r\n")
	if headEnd < 0 {
		headEnd = strings.Index(s, "\n\n")
	}
	head := s
	if headEnd >= 0 {
		head = s[:headEnd]
	}
	sourceURL := seed.URL
	sourceScheme := seed.Scheme
	sourceHost := seed.Host
	// Prefer same-origin Referer header as the form page source URL.
	if ref := strings.TrimSpace(headerValue(head, "referer")); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Host != "" && strings.EqualFold(u.Host, seed.Host) {
			sourceURL = ref
			if u.Scheme != "" {
				sourceScheme = u.Scheme
			}
		}
	}
	cookieHdr := headerValueRawCase(head, "cookie")
	return &csrfSeedState{
		tokenName:    name,
		tokenLoc:     loc,
		sourceURL:    sourceURL,
		sourceHost:   sourceHost,
		sourceScheme: sourceScheme,
		cookieHeader: cookieHdr,
	}
}

func headerValueRawCase(head, key string) string {
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")[1:] {
		if ci := strings.IndexByte(line, ':'); ci > 0 {
			if strings.EqualFold(strings.TrimSpace(line[:ci]), key) {
				return strings.TrimSpace(line[ci+1:])
			}
		}
	}
	return ""
}

func (st *csrfSeedState) buildFetchRequest() []byte {
	path := "/"
	if u, err := url.Parse(st.sourceURL); err == nil && u.RequestURI() != "" {
		path = u.RequestURI()
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&buf, "Host: %s\r\n", st.sourceHost)
	if st.cookieHeader != "" {
		fmt.Fprintf(&buf, "Cookie: %s\r\n", st.cookieHeader)
	}
	buf.WriteString("Connection: close\r\n\r\n")
	return buf.Bytes()
}

func (r *Runner) tryRefreshCSRF(ctx context.Context, seed SeedRequest, raw []byte) ([]byte, string, bool) {
	if r.Sender == nil {
		return nil, "", false
	}
	r.csrfMu.Lock()
	if r.csrfStates == nil {
		r.csrfStates = map[string]*csrfSeedState{}
	}
	key := seed.URL
	st, ok := r.csrfStates[key]
	if !ok {
		st = buildCSRFStateForSeed(seed)
		r.csrfStates[key] = st
	}
	r.csrfMu.Unlock()
	if st == nil {
		return nil, "", false
	}
	if r.ScopeCheck != nil && st.sourceURL != "" && !r.ScopeCheck(st.sourceURL) {
		return nil, "", false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.exhausted || st.refreshCount >= maxCSRFRefreshesPerSeed {
		st.exhausted = true
		return nil, "", false
	}
	st.refreshCount++
	fetchReq := st.buildFetchRequest()
	flow := r.Sender.Send(ctx, fetchReq, st.sourceScheme, st.sourceHost)
	if flow == nil || flow.Error != "" {
		return nil, "", false
	}
	body := flow.Response.DecodedBody()
	if len(body) == 0 {
		body = flow.Response.Body
	}
	tok, found := extractTokenValue(body, flow.Response.Headers, st.tokenName)
	if !found {
		return nil, "", false
	}
	patched, replaced := replacePointValue(raw, st.tokenLoc, st.tokenName, tok)
	if !replaced {
		return nil, "", false
	}
	return patched, st.tokenName, true
}
