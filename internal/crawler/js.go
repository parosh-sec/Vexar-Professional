package crawler

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// jsQuotedEndpointRe matches string literals that look like absolute or rooted
// endpoints, including fetch/axios arguments.
var jsQuotedEndpointRe = regexp.MustCompile(`(?:["'\x60])((?:https?://|/)[^"'\x60\s<>]{2,160})(?:["'\x60])`)

// jsVerbCallRe matches the first argument of the common XHR/fetch helpers even
// when it is a relative path (no leading slash). XHR's open() is handled
// separately because its first argument is the HTTP method, not the URL.
var jsVerbCallRe = regexp.MustCompile(`(?:fetch|axios\.(?:get|post|put|patch|delete|head|options)|WebSocket|EventSource|\.ajax)\s*\(\s*["'\x60]([^"'\x60\s<>]{2,160})["'\x60]`)

// jsXHROpenRe matches xhr.open('GET', '/api/legacy'): the second argument is the
// URL. Matching the first would enqueue the method name as a path.
var jsXHROpenRe = regexp.MustCompile(`\.open\s*\(\s*["'\x60][A-Za-z]+["'\x60]\s*,\s*["'\x60]([^"'\x60\s<>]{2,160})["'\x60]`)

// jsRouteRe matches router path definitions such as path: "/admin/users" and
// React Router route objects.
var jsRouteRe = regexp.MustCompile(`(?:path|pathname|route|to)\s*[:=]\s*["'\x60](/[A-Za-z0-9_\-./:{}*]{1,160})["'\x60]`)

var sourceMapRe = regexp.MustCompile(`(?m)(?://[#@]\s*sourceMappingURL=|sourceMappingURL=)([^\s"']+)`)

// extractScriptSrcs returns same-document <script src> URLs.
func extractScriptSrcs(body string) []string {
	var out []string
	tok := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := tok.Next()
		if tt == html.ErrorToken {
			return out
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		t := tok.Token()
		if !strings.EqualFold(t.Data, "script") {
			continue
		}
		for _, a := range t.Attr {
			if strings.EqualFold(a.Key, "src") {
				if v := strings.TrimSpace(a.Val); v != "" {
					out = append(out, v)
				}
			}
		}
	}
}

// extractJSLinks pulls candidate endpoints out of JavaScript (inline or a
// fetched bundle). It covers quoted URL literals, fetch/axios/XHR calls,
// router path definitions, and source-map references so SPA backends surface
// during a crawl.
func extractJSLinks(body string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		raw = strings.ReplaceAll(raw, `\/`, "/")
		if raw == "" || seen[raw] || strings.HasPrefix(raw, "#") {
			return
		}
		// Preserve static API prefix from template literals like `/api/v1/orders/${id}`.
		if idx := strings.Index(raw, "${"); idx >= 0 {
			prefix := strings.TrimRight(raw[:idx], "/")
			if prefix != "" && (strings.HasPrefix(prefix, "/") || strings.HasPrefix(prefix, "http://") || strings.HasPrefix(prefix, "https://")) {
				raw = prefix
			} else {
				return
			}
		}
		switch strings.ToLower(raw) {
		case "http://", "https://", "/":
			return
		}
		seen[raw] = true
		out = append(out, raw)
	}

	for _, m := range jsQuotedEndpointRe.FindAllStringSubmatch(body, 400) {
		add(m[1])
	}
	for _, m := range jsVerbCallRe.FindAllStringSubmatch(body, 200) {
		add(m[1])
	}
	for _, m := range jsXHROpenRe.FindAllStringSubmatch(body, 200) {
		add(m[1])
	}
	for _, m := range jsRouteRe.FindAllStringSubmatch(body, 200) {
		add(m[1])
	}
	for _, m := range sourceMapRe.FindAllStringSubmatch(body, 10) {
		add(m[1])
	}
	sort.Strings(out)
	return out
}

// resolveScriptURL resolves a script src against the page URL and enforces the
// same crawl scope rules as any other link.
func resolveScriptURL(base *url.URL, raw string) string {
	resolved := resolveCandidateURL(base, raw)
	if resolved == "" {
		return ""
	}
	return resolved
}

// looksLikeJSPath reports whether a discovered endpoint should be fetched as a
// script bundle rather than treated as an HTML route.
func looksLikeJSPath(u string) bool {
	lower := strings.ToLower(u)
	if i := strings.IndexAny(lower, "?#"); i >= 0 {
		lower = lower[:i]
	}
	return strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs")
}
