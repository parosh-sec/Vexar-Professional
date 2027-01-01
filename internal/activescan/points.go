package activescan

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
)

// DiscoverPoints finds fuzzable spans in a raw HTTP request: URL query
// values, path segments, form fields, and JSON leaf values. Spans are byte
// offsets into raw; BaseValue is the raw (still-encoded) span text.
func DiscoverPoints(raw []byte) []InsertionPoint {
	s := string(raw)
	lineEnd := strings.IndexByte(s, '\n')
	if lineEnd < 0 {
		return nil
	}
	firstLine := strings.TrimRight(s[:lineEnd], "\r")
	parts := strings.Fields(firstLine)
	target := ""
	if len(parts) >= 2 {
		target = parts[1]
	}
	targetStart := strings.Index(firstLine, target)

	var points []InsertionPoint
	add := func(loc, name string, start, end int) {
		if start < 0 || end < start || end > len(s) || len(points) >= 64 {
			return
		}
		sel := true
		mut := true
		skipReason := ""
		if loc == "header" && isTransportNoiseHeader(name) {
			sel = false
			mut = false
			skipReason = "transport header"
		}
		points = append(points, InsertionPoint{
			ID:         fmt.Sprintf("pt-%d", len(points)),
			Name:       name,
			Location:   loc,
			Start:      start,
			End:        end,
			BaseValue:  s[start:end],
			Context:    intruder.RequestContext(raw, start),
			Selected:   sel,
			Mutable:    mut,
			SkipReason: skipReason,
			Encoding:   encodingForLocation(loc),
		})
	}

	// Header value spans (Authorization for JWT, Host for host-header
	// injection, any header for CRLF). Most checks exclude the header
	// context, so extra points cost no traffic unless a check claims them.
	{
		pos := 0
		first := true
		for pos < len(s) {
			nl := strings.IndexByte(s[pos:], '\n')
			lineEnd := len(s)
			if nl >= 0 {
				lineEnd = pos + nl
			}
			line := strings.TrimRight(s[pos:lineEnd], "\r")
			if line == "" {
				break
			}
			if first {
				first = false
				pos = lineEnd + 1
				continue
			}
			if ci := strings.IndexByte(line, ':'); ci > 0 {
				name := strings.TrimSpace(line[:ci])
				vStart := pos + ci + 1
				for vStart < pos+len(line) && s[vStart] == ' ' {
					vStart++
				}
				vEnd := pos + len(line)
				for vEnd > vStart && s[vEnd-1] == ' ' {
					vEnd--
				}
				if name != "" && !strings.ContainsAny(name, " \t") && vEnd > vStart {
					if strings.EqualFold(name, "cookie") {
						scanCookiePairs(s, vStart, vEnd, add)
					} else {
						add("header", name, vStart, vEnd)
					}
				}
			}
			if nl < 0 {
				break
			}
			pos = lineEnd + 1
		}
	}

	// Query values and path segments live in the request target.
	if q := strings.Index(target, "?"); q >= 0 {
		scanPairs(s, targetStart+q+1, targetStart+len(target), "query", add)
		pathPart := target[:q]
		scanPath(s, targetStart, pathPart, add)
	} else {
		scanPath(s, targetStart, target, add)
	}

	headEnd := strings.Index(s, "\r\n\r\n")
	bodyStart := len(s)
	if headEnd >= 0 {
		bodyStart = headEnd + 4
	} else if i := strings.Index(s, "\n\n"); i >= 0 {
		bodyStart = i + 2
	}
	addRaw := func(loc, name string, start, end int) {
		if start < 0 || end < start || end > len(s) || len(points) >= 64 {
			return
		}
		points = append(points, InsertionPoint{
			ID:        fmt.Sprintf("pt-%d", len(points)),
			Name:      name,
			Location:  loc,
			Start:     start,
			End:       end,
			BaseValue: s[start:end],
			Context:   intruder.RequestContext(raw, start),
			Selected:  true,
			Mutable:   true,
			Encoding:  "json",
			RawObject: true,
		})
	}
	if bodyStart < len(s) {
		body := s[bodyStart:]
		ct := headerValue(s[:bodyStart], "content-type")
		trimmed := strings.TrimSpace(body)
		switch {
		case strings.Contains(ct, "json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')):
			scanJSON(s, bodyStart, add, addRaw)
		case strings.Contains(ct, "multipart/form-data"):
			scanMultipart(s, bodyStart, add)
		case strings.Contains(ct, "xml") || (len(trimmed) > 0 && trimmed[0] == '<'):
			scanXML(s, bodyStart, add)
		case strings.Contains(ct, "form-urlencoded") || looksLikeForm(body):
			scanPairs(s, bodyStart, len(s), "form", add)
		}
	}
	return points
}

var (
	xmlTextRE  = regexp.MustCompile(`>([^<>]*)<`)
	xmlAttrRE  = regexp.MustCompile(`\s([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	partNameRE = regexp.MustCompile(`name="([^"]*)"`)
	partFileRE = regexp.MustCompile(`filename="([^"]*)"`)
)

func isAntiCSRFOrSessionParam(loc, name string) bool {
	return isAntiCSRFOrSessionParamValue(loc, name, "")
}

func isAntiCSRFOrSessionParamValue(loc, name, val string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch loc {
	case "form", "query", "json", "json-raw", "multipart", "xml", "header":
		switch low {
		case "csrf", "csrf_token", "csrftoken", "_csrf", "xsrf", "xsrf_token", "xsrftoken",
			"_token", "authenticity_token", "requestverificationtoken", "__requestverificationtoken",
			"anti_csrf", "anticsrf", "x-csrf-token", "x-xsrf-token", "x-csrftoken":
			return true
		}
		if looksLikeOpaqueToken(val) && hasStateTokenKeyword(low) {
			return true
		}
	case "cookie":
		switch low {
		case "session", "sessionid", "phpsessid", "jsessionid", "connect.sid",
			"asp.net_sessionid", "aspsessionid", "xsrf-token", "csrftoken", "_csrf":
			return true
		}
		if looksLikeOpaqueToken(val) && hasSessionCookieKeyword(low) {
			return true
		}
	}
	return false
}

func hasStateTokenKeyword(low string) bool {
	for _, kw := range []string{
		"csrf", "xsrf", "nonce", "anti_forgery", "antiforgery",
		"state_token", "request_token", "authenticity",
		"verification_token", "viewstate", "eventvalidation",
		"form_key", "form_build_id", "req_sig",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func hasSessionCookieKeyword(low string) bool {
	for _, kw := range []string{"sess", "csrf", "xsrf", "auth_token", "authtoken", "sid"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// looksLikeOpaqueToken checks whether a value resembles a cryptographic/random
// token (hex, base64url, UUID, etc.) rather than normal user input.
func looksLikeOpaqueToken(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 12 {
		return false
	}
	// Strip surrounding quotes if present (e.g. JSON string spans).
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if len(v) < 12 {
		return false
	}
	var hasDigit, hasLower, hasUpper, hasOther bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c == '-' || c == '_' || c == '.' || c == '=' || c == '+' || c == '/':
			// allowed token alphabet
		default:
			hasOther = true
		}
	}
	if hasOther {
		return false
	}
	classes := 0
	if hasDigit {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	return classes >= 2 || (len(v) >= 24 && hasDigit)
}

func isTransportNoiseHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "host", "connection", "content-length", "transfer-encoding", "te",
		"accept", "accept-encoding", "accept-language",
		"upgrade-insecure-requests", "cache-control", "pragma":
		return true
	}
	low := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(low, "sec-fetch-") || strings.HasPrefix(low, "sec-ch-ua")
}

func encodingForLocation(loc string) string {
	switch loc {
	case "query", "form", "path":
		return "url"
	case "json", "json-raw":
		return "json"
	case "xml", "body":
		return "xml"
	default:
		return "raw"
	}
}

func scanCookiePairs(s string, start, end int, add func(loc, name string, start, end int)) {
	pos := start
	for pos < end {
		semi := strings.IndexByte(s[pos:end], ';')
		spanEnd := end
		if semi >= 0 {
			spanEnd = pos + semi
		}
		seg := s[pos:spanEnd]
		trimmed := strings.TrimSpace(seg)
		if eq := strings.IndexByte(trimmed, '='); eq > 0 {
			name := strings.TrimSpace(trimmed[:eq])
			relEq := strings.IndexByte(seg, '=')
			vStart := pos + relEq + 1
			vEnd := spanEnd
			for vStart < vEnd && s[vStart] == ' ' {
				vStart++
			}
			for vEnd > vStart && s[vEnd-1] == ' ' {
				vEnd--
			}
			if name != "" {
				add("cookie", name, vStart, vEnd)
			}
		}
		if semi < 0 {
			break
		}
		pos = spanEnd + 1
	}
}

// scanMultipart registers filename spans (name "<field>:filename") and
// plain field value spans from a multipart/form-data body.
func scanMultipart(s string, bodyStart int, add func(loc, name string, start, end int)) {
	pos := bodyStart
	fieldName := ""
	isFile := false
	for pos < len(s) {
		lineEnd := strings.IndexByte(s[pos:], '\n')
		lineStop := len(s)
		if lineEnd >= 0 {
			lineStop = pos + lineEnd
		}
		line := strings.TrimRight(s[pos:lineStop], "\r")
		if strings.HasPrefix(line, "Content-Disposition:") {
			fieldName = ""
			isFile = false
			if m := partNameRE.FindStringSubmatchIndex(line); m != nil {
				fieldName = line[m[2]:m[3]]
			}
			if m := partFileRE.FindStringSubmatchIndex(line); m != nil {
				isFile = true
				name := fieldName
				if name == "" {
					name = "file"
				}
				add("multipart", name+":filename", pos+m[2], pos+m[3])
			}
		} else if line == "" && fieldName != "" {
			// Value starts on the next line; ends at the next boundary.
			valStart := pos + 1
			valEnd := len(s)
			if i := strings.Index(s[valStart:], "\r\n--"); i >= 0 {
				valEnd = valStart + i
			}
			if !isFile && valEnd > valStart {
				add("multipart", fieldName, valStart, valEnd)
			}
			fieldName = ""
			isFile = false
			if i := strings.Index(s[valStart:], "\r\n--"); i >= 0 {
				pos = valStart + i + 1
				continue
			}
			break
		}
		if lineEnd < 0 {
			break
		}
		pos = lineStop + 1
	}
}

// scanXML registers a whole-body point (for XXE whole-document probes) plus
// individual text-node and attribute points.
func scanXML(s string, bodyStart int, add func(loc, name string, start, end int)) {
	add("body", "body", bodyStart, len(s))
	body := s[bodyStart:]
	n := 0
	for _, m := range xmlTextRE.FindAllStringSubmatchIndex(body, -1) {
		if strings.TrimSpace(body[m[2]:m[3]]) == "" {
			continue
		}
		add("xml", fmt.Sprintf("text[%d]", n), bodyStart+m[2], bodyStart+m[3])
		n++
	}
	for _, m := range xmlAttrRE.FindAllStringSubmatchIndex(body, -1) {
		attrName := body[m[2]:m[3]]
		vStart, vEnd := m[4], m[5]
		if vStart < 0 {
			vStart, vEnd = m[6], m[7]
		}
		if vStart >= 0 && vEnd >= vStart {
			add("xml", "@"+attrName, bodyStart+vStart, bodyStart+vEnd)
		}
	}
}

func scanPairs(s string, start, end int, loc string, add func(loc, name string, start, end int)) {
	if start >= end {
		return
	}
	pos := start
	for pos < end {
		pairEnd := strings.IndexByte(s[pos:end], '&')
		var spanEnd int
		if pairEnd < 0 {
			spanEnd = end
		} else {
			spanEnd = pos + pairEnd
		}
		pair := s[pos:spanEnd]
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			name, _ := url.QueryUnescape(pair[:eq])
			if name == "" {
				name = pair[:eq]
			}
			add(loc, name, pos+eq+1, spanEnd)
		} else if pair != "" {
			name, _ := url.QueryUnescape(pair)
			add(loc, name, spanEnd, spanEnd)
		}
		if pairEnd < 0 {
			break
		}
		pos = spanEnd + 1
	}
}

func scanPath(s string, base int, path string, add func(loc, name string, start, end int)) {
	segStart := 0
	for i := 0; i <= len(path); i++ {
		if i == len(path) || path[i] == '/' {
			if i > segStart {
				add("path", fmt.Sprintf("path[%d]", countSegs(path[:segStart])), base+segStart, base+i)
			}
			segStart = i + 1
		}
	}
}

func countSegs(p string) int {
	n := 0
	for _, seg := range strings.Split(p, "/") {
		if seg != "" {
			n++
		}
	}
	return n
}

func looksLikeForm(body string) bool {
	if !strings.Contains(body, "=") {
		return false
	}
	for _, r := range body {
		if r == '<' || r == '{' || r == '[' {
			return false
		}
		if r == '\n' || r == '\r' {
			return false
		}
	}
	return true
}

var jsonLeafRE = regexp.MustCompile(`"((?:\\.|[^"\\])*)"\s*:\s*("(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)`)

// scanJSON finds `"key": value` leaves. String values use the inner span
// (quotes excluded) so payloads land inside the JSON string, plus a parallel
// raw-object span (quotes included) for operator/object injection payloads.
func scanJSON(s string, bodyStart int, add, addRaw func(loc, name string, start, end int)) {
	body := s[bodyStart:]
	seen := map[string]int{}
	for _, m := range jsonLeafRE.FindAllStringSubmatchIndex(body, -1) {
		// m: [full, key, value]
		key := body[m[2]:m[3]]
		if unq, err := url.PathUnescape(key); err == nil {
			key = unq
		}
		valStart, valEnd := bodyStart+m[4], bodyStart+m[5]
		name := key
		if n := seen[key]; n > 0 {
			name = fmt.Sprintf("%s[%d]", key, n)
		}
		seen[key]++
		if s[valStart] == '"' {
			add("json", name, valStart+1, valEnd-1)
			addRaw("json-raw", name, valStart, valEnd)
		} else {
			add("json", name, valStart, valEnd)
		}
	}
}

func headerValue(head, name string) string {
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

// DiscoverPointsWithForced returns only the manually pointed substrings
// (first occurrence of each) when forced is non-empty; otherwise it falls
// back to automatic discovery. Missing substrings are skipped here —
// launchers validate presence up-front and fail fast.
func DiscoverPointsWithForced(raw []byte, forced []string) []InsertionPoint {
	if len(forced) == 0 {
		return DiscoverPoints(raw)
	}
	s := string(raw)
	var out []InsertionPoint
	seenSpan := map[[2]int]bool{}
	for i, sub := range forced {
		if sub == "" {
			continue
		}
		idx := strings.Index(s, sub)
		if idx < 0 {
			continue
		}
		span := [2]int{idx, idx + len(sub)}
		if seenSpan[span] {
			continue
		}
		seenSpan[span] = true
		name := fmt.Sprintf("forced[%d]", i)
		start, end, base := span[0], span[1], sub
		// name=value substrings point at the value only: replacing the
		// whole pair would delete the parameter name from the request.
		if eq := strings.IndexByte(sub, '='); eq > 0 && eq < 40 && !strings.ContainsAny(sub[:eq], " \t\r\n") {
			name = sub[:eq]
			start = span[0] + eq + 1
			base = sub[eq+1:]
		}
		out = append(out, InsertionPoint{
			ID:        fmt.Sprintf("forced-%d", i),
			Name:      name,
			Location:  "forced",
			Start:     start,
			End:       end,
			BaseValue: base,
			Context:   intruder.RequestContext(raw, start),
			Selected:  true,
			Mutable:   true,
			Encoding:  "auto",
		})
	}
	return out
}

// DiscoverPointsForConfig resolves exact user-selected spans, forced substrings,
// or filtered auto-discovered points for a scan configuration.
func DiscoverPointsForConfig(raw []byte, cfg Config) []InsertionPoint {
	return DiscoverPointsForSeed(raw, 0, cfg)
}

// DiscoverPointsForSeed behaves like DiscoverPointsForConfig, scoping any
// SelectedPoints carrying a FlowID to that matching seed flow so manual byte
// offsets from one message never corrupt or blank out other flows in a batch.
func DiscoverPointsForSeed(raw []byte, flowID int64, cfg Config) []InsertionPoint {
	if len(cfg.SelectedPoints) > 0 {
		out := make([]InsertionPoint, 0, len(cfg.SelectedPoints))
		hasFlowScoped := false
		for i, sp := range cfg.SelectedPoints {
			if sp.FlowID > 0 {
				hasFlowScoped = true
				if flowID <= 0 || sp.FlowID != flowID {
					continue
				}
			}
			if sp.Start < 0 || sp.End < sp.Start || sp.End > len(raw) {
				continue
			}
			loc := sp.Location
			if loc == "" {
				loc = "forced"
			}
			name := sp.Name
			if name == "" {
				name = fmt.Sprintf("selected[%d]", i)
			}
			out = append(out, InsertionPoint{
				ID:        fmt.Sprintf("sel-%d", i),
				Name:      name,
				Location:  loc,
				Start:     sp.Start,
				End:       sp.End,
				BaseValue: string(raw[sp.Start:sp.End]),
				Context:   intruder.RequestContext(raw, sp.Start),
				Selected:  true,
				Mutable:   true,
				Encoding:  encodingForLocation(loc),
			})
		}
		if len(out) > 0 || !hasFlowScoped {
			return out
		}
	}
	pts := DiscoverPointsWithForced(raw, cfg.ForcedPoints)
	if len(cfg.ForcedPoints) > 0 {
		return pts
	}
	includeSet := map[string]bool{}
	for _, t := range cfg.IncludePointTypes {
		if k := strings.ToLower(strings.TrimSpace(t)); k != "" {
			includeSet[k] = true
		}
	}
	excludeSet := map[string]bool{}
	for _, p := range cfg.ExcludeParams {
		if k := strings.ToLower(strings.TrimSpace(p)); k != "" {
			excludeSet[k] = true
		}
	}
	out := make([]InsertionPoint, 0, len(pts))
	for _, pt := range pts {
		if len(includeSet) > 0 {
			if !includeSet[strings.ToLower(pt.Location)] {
				pt.Selected = false
				if pt.SkipReason == "" {
					pt.SkipReason = "point type filter"
				}
			} else {
				pt.Selected = true
				pt.SkipReason = ""
			}
		}
		if excludeSet[strings.ToLower(pt.Name)] {
			pt.Selected = false
			pt.SkipReason = "excluded by parameter rule"
		}
		if !cfg.IncludeStateTokens && isAntiCSRFOrSessionParamValue(pt.Location, pt.Name, pt.BaseValue) {
			pt.Selected = false
			pt.Mutable = false
			pt.SkipReason = "anti-csrf/session token"
		}
		out = append(out, pt)
	}
	return out
}

// RenderPoint returns raw with the point's span replaced by value.
func RenderPoint(raw []byte, pt InsertionPoint, value string) []byte {
	if pt.Start < 0 || pt.End < pt.Start || pt.End > len(raw) {
		return raw
	}
	var buf bytes.Buffer
	buf.Write(raw[:pt.Start])
	buf.WriteString(value)
	buf.Write(raw[pt.End:])
	return buf.Bytes()
}
