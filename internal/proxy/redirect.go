package proxy

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const (
	RedirectPolicyNever    = "never"
	RedirectPolicySameSite = "same-site"
	RedirectPolicyInScope  = "in-scope"
	RedirectPolicyAlways   = "always"
	DefaultMaxRedirects    = 10
	maxCapRedirects        = 25
	maxHopRespRawBytes     = 64 << 10
)

// NormalizeRedirectPolicy returns one of never, same-site, in-scope, or always.
func NormalizeRedirectPolicy(policy string, legacyFollow bool) string {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "", "default":
		if legacyFollow {
			return RedirectPolicyAlways
		}
		return RedirectPolicyNever
	case "never", "manual", "none", "off", "false":
		return RedirectPolicyNever
	case "same-site", "same_site", "samesite":
		return RedirectPolicySameSite
	case "in-scope", "in_scope", "inscope", "scope":
		return RedirectPolicyInScope
	case "always", "all", "auto", "true":
		return RedirectPolicyAlways
	default:
		if legacyFollow {
			return RedirectPolicyAlways
		}
		return RedirectPolicyNever
	}
}

// EffectiveMaxRedirects clamps the configured redirect ceiling to a safe range.
func EffectiveMaxRedirects(n int) int {
	if n <= 0 {
		return DefaultMaxRedirects
	}
	if n > maxCapRedirects {
		return maxCapRedirects
	}
	return n
}

// IsRedirectStatus reports whether statusCode is an HTTP redirect handled by HTTP semantics.
func IsRedirectStatus(statusCode int) bool {
	switch statusCode {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// RedirectTarget describes the next concrete HTTP hop produced from a 3xx response.
type RedirectTarget struct {
	Method      string
	Scheme      string
	Host        string
	Path        string
	URL         string
	Raw         []byte
	CrossOrigin bool
}

// canonicalAuthority normalizes host[:port] with explicit default ports stripped
// for origin comparison.
func canonicalAuthority(scheme, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	hostname, port, err := net.SplitHostPort(h)
	if err != nil {
		return strings.TrimSuffix(h, ".")
	}
	hostname = strings.TrimSuffix(hostname, ".")
	if (strings.EqualFold(scheme, "http") && port == "80") ||
		(strings.EqualFold(scheme, "https") && port == "443") ||
		port == "" {
		return hostname
	}
	return net.JoinHostPort(hostname, port)
}

// SameOrigin reports whether two scheme/host pairs share exact origin.
func SameOrigin(schemeA, hostA, schemeB, hostB string) bool {
	if !strings.EqualFold(schemeA, schemeB) {
		return false
	}
	return canonicalAuthority(schemeA, hostA) == canonicalAuthority(schemeB, hostB)
}

// IsSameSite reports whether two authorities share the same registrable site (eTLD+1)
// or exact host when IP/localhost.
func IsSameSite(hostA, hostB string) bool {
	a := strings.ToLower(strings.TrimSuffix(hostOnly(hostA), "."))
	b := strings.ToLower(strings.TrimSuffix(hostOnly(hostB), "."))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	siteA, errA := publicsuffix.EffectiveTLDPlusOne(a)
	siteB, errB := publicsuffix.EffectiveTLDPlusOne(b)
	if errA != nil || errB != nil || siteA == "" || siteB == "" {
		return false
	}
	return strings.EqualFold(siteA, siteB)
}

// RedirectAllowed checks whether policy permits transitioning from origin to next hop.
func RedirectAllowed(policy, origScheme, origHost, nextScheme, nextHost, nextPath string, scopeCheck func(scheme, host, path string) bool) (bool, string) {
	switch NormalizeRedirectPolicy(policy, false) {
	case RedirectPolicyNever:
		return false, ""
	case RedirectPolicyAlways:
		if isRedirectLoopbackOrMetadata(nextHost) && !strings.EqualFold(hostOnly(origHost), hostOnly(nextHost)) {
			if scopeCheck == nil || !scopeCheck(nextScheme, nextHost, nextPath) {
				return false, fmt.Sprintf("blocked SSRF redirect to %s://%s%s", nextScheme, nextHost, nextPath)
			}
		}
		return true, ""
	case RedirectPolicySameSite:
		if !IsSameSite(origHost, nextHost) {
			return false, fmt.Sprintf("blocked cross-site redirect from %s to %s (policy: same-site)", hostOnly(origHost), hostOnly(nextHost))
		}
		return true, ""
	case RedirectPolicyInScope:
		if scopeCheck == nil || !scopeCheck(nextScheme, nextHost, nextPath) {
			return false, fmt.Sprintf("blocked out-of-scope redirect to %s://%s%s (policy: in-scope)", nextScheme, nextHost, nextPath)
		}
		return true, ""
	default:
		return false, ""
	}
}

// RedirectMethodForStatus computes the method and whether to preserve the
// request body per RFC 9110 redirect semantics.
func RedirectMethodForStatus(statusCode int, currentMethod string) (nextMethod string, keepBody bool) {
	m := strings.ToUpper(strings.TrimSpace(currentMethod))
	if m == "" {
		m = http.MethodGet
	}
	switch statusCode {
	case http.StatusMovedPermanently, http.StatusFound:
		if m == http.MethodPost {
			return http.MethodGet, false
		}
		return m, m != http.MethodGet && m != http.MethodHead
	case http.StatusSeeOther:
		if m == http.MethodHead {
			return http.MethodHead, false
		}
		return http.MethodGet, false
	case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return m, true
	default:
		return http.MethodGet, false
	}
}

// BuildRedirectTarget constructs the next raw request for a 3xx Location hop,
// enforcing 301/302/303/307/308 method semantics and stripping sensitive headers
// (Cookie, Cookie2, Authorization, Proxy-Authorization) across origins.
func BuildRedirectTarget(rawReq []byte, curScheme, curHost string, statusCode int, location string) (*RedirectTarget, error) {
	location = strings.TrimSpace(location)
	if location == "" {
		return nil, fmt.Errorf("missing Location header")
	}

	req, err := ParseRawRequest(rawReq, curScheme, curHost)
	var curMethod string
	var curPath string
	var curQuery string
	var curBody []byte
	var hdrLines [][2]string
	var proto = "HTTP/1.1"
	if err == nil && req != nil {
		curMethod = req.Method
		curPath = req.URL.Path
		curQuery = req.URL.RawQuery
		curBody, _ = captureBody(&req.Body)
		if req.Proto != "" {
			proto = req.Proto
		}
		for k, vals := range req.Header {
			for _, v := range vals {
				hdrLines = append(hdrLines, [2]string{k, v})
			}
		}
	} else {
		curMethod, curPath, curQuery, proto, hdrLines, curBody = parseRawHeadFallback(rawReq)
	}

	if curPath == "" {
		curPath = "/"
	}
	baseURL := &url.URL{
		Scheme:   strings.ToLower(strings.TrimSpace(curScheme)),
		Host:     strings.TrimSpace(curHost),
		Path:     curPath,
		RawQuery: curQuery,
	}
	if baseURL.Scheme == "" {
		baseURL.Scheme = "https"
	}
	targetRef, perr := url.Parse(location)
	if perr != nil {
		return nil, fmt.Errorf("invalid redirect Location %q: %w", location, perr)
	}
	resolved := baseURL.ResolveReference(targetRef)
	nextScheme := strings.ToLower(resolved.Scheme)
	if nextScheme != "http" && nextScheme != "https" {
		return nil, fmt.Errorf("unsupported redirect URL scheme %q", nextScheme)
	}
	nextHost := strings.TrimSpace(resolved.Host)
	if nextHost == "" {
		nextHost = curHost
	}
	nextMethod, keepBody := RedirectMethodForStatus(statusCode, curMethod)
	if !keepBody {
		curBody = nil
	}
	crossOrigin := !SameOrigin(curScheme, curHost, nextScheme, nextHost)

	reqTarget := resolved.EscapedPath()
	if reqTarget == "" {
		reqTarget = "/"
	}
	if resolved.RawQuery != "" {
		reqTarget += "?" + resolved.RawQuery
	}

	var buf bytes.Buffer
	buf.WriteString(nextMethod)
	buf.WriteByte(' ')
	buf.WriteString(reqTarget)
	buf.WriteByte(' ')
	buf.WriteString(proto)
	buf.WriteString("\r\n")

	buf.WriteString("Host: ")
	buf.WriteString(nextHost)
	buf.WriteString("\r\n")

	for _, kv := range hdrLines {
		low := strings.ToLower(kv[0])
		if low == "host" {
			continue
		}
		if crossOrigin && (low == "cookie" || low == "cookie2" || low == "authorization" || low == "proxy-authorization") {
			continue
		}
		if !keepBody && (low == "content-length" || low == "content-type" || low == "transfer-encoding") {
			continue
		}
		if keepBody && low == "content-length" {
			continue
		}
		buf.WriteString(kv[0])
		buf.WriteString(": ")
		buf.WriteString(kv[1])
		buf.WriteString("\r\n")
	}
	if keepBody && len(curBody) > 0 {
		buf.WriteString("Content-Length: ")
		buf.WriteString(strconv.Itoa(len(curBody)))
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	if keepBody && len(curBody) > 0 {
		buf.Write(curBody)
	}

	resolvedClean := *resolved
	resolvedClean.Fragment = ""
	return &RedirectTarget{
		Method:      nextMethod,
		Scheme:      nextScheme,
		Host:        nextHost,
		Path:        reqTarget,
		URL:         resolvedClean.String(),
		Raw:         buf.Bytes(),
		CrossOrigin: crossOrigin,
	}, nil
}

func parseRawHeadFallback(raw []byte) (method, path, query, proto string, headers [][2]string, body []byte) {
	method = http.MethodGet
	proto = "HTTP/1.1"
	head := raw
	if before, after, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
		head = before
		body = after
	} else if before, after, ok := bytes.Cut(raw, []byte("\n\n")); ok {
		head = before
		body = after
	}
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		parts := strings.Fields(lines[0])
		if len(parts) >= 1 && parts[0] != "" {
			method = strings.ToUpper(parts[0])
		}
		if len(parts) >= 2 && parts[1] != "" {
			if u, err := url.Parse(parts[1]); err == nil {
				path = u.Path
				query = u.RawQuery
			} else {
				path = parts[1]
			}
		}
		if len(parts) >= 3 && parts[2] != "" {
			proto = parts[2]
		}
	}
	for _, line := range lines[1:] {
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.TrimSpace(k)
			if k != "" {
				headers = append(headers, [2]string{k, strings.TrimSpace(v)})
			}
		}
	}
	return method, path, query, proto, headers, body
}

func clipHopRaw(raw []byte) string {
	if len(raw) <= maxHopRespRawBytes {
		return string(raw)
	}
	return string(raw[:maxHopRespRawBytes])
}

func isRedirectLoopbackOrMetadata(authority string) bool {
	h := strings.ToLower(strings.TrimSpace(hostOnly(authority)))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "localtest.me" || strings.HasSuffix(h, ".localtest.me") ||
		h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
