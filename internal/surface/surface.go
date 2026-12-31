// Package surface deterministically extracts attack surface metadata (HTML forms,
// CSRF fields, query/JSON/form parameters, JavaScript API routes, and regex
// grep snippets / secret indicators) from captured HTTP flows.
package surface

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"golang.org/x/net/html"
)

// GrepHit records a single regex/literal match inside a captured HTTP flow.
type GrepHit struct {
	FlowID  int64  `json:"flow_id"`
	Method  string `json:"method"`
	URL     string `json:"url"`
	Part    string `json:"part"` // "req_headers", "req_body", "resp_headers", "resp_body"
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// FormInput represents one field inside an HTML form.
type FormInput struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Value  string `json:"value,omitempty"`
	IsCSRF bool   `json:"is_csrf,omitempty"`
}

// FormInfo describes an extracted HTML <form>.
type FormInfo struct {
	FlowID  int64       `json:"flow_id"`
	PageURL string      `json:"page_url,omitempty"`
	Action  string      `json:"action"`
	Method  string      `json:"method"`
	Enctype string      `json:"enctype,omitempty"`
	HasCSRF bool        `json:"has_csrf"`
	Inputs  []FormInput `json:"inputs"`
}

// ParamInfo aggregates a discovered parameter across requests/responses.
type ParamInfo struct {
	Name          string   `json:"name"`
	Location      string   `json:"location"` // "query", "form", "json", "multipart", "link_query"
	ExampleValues []string `json:"example_values,omitempty"`
	FlowIDs       []int64  `json:"flow_ids,omitempty"`
}

// EndpointInfo describes an endpoint/route mined from HTML/JS responses.
type EndpointInfo struct {
	Target     string `json:"target"`
	MethodHint string `json:"method_hint,omitempty"`
	Source     string `json:"source"` // "js_fetch", "js_axios", "js_xhr", "js_path", "script_src", "html_link"
	FlowID     int64  `json:"flow_id"`
}

// SecretLeak describes a potential hardcoded token/key spotted in traffic.
type SecretLeak struct {
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	FlowID  int64  `json:"flow_id"`
	Line    int    `json:"line"`
}

// HotspotInfo highlights a high-value bug-bounty target endpoint ranked by risk signals.
type HotspotInfo struct {
	Target   string   `json:"target"`
	Method   string   `json:"method,omitempty"`
	Category string   `json:"category"` // "graphql", "auth", "upload", "redirect_ssrf", "object_id", "state_change", "admin"
	Score    int      `json:"score"`
	Reasons  []string `json:"reasons"`
	FlowID   int64    `json:"flow_id,omitempty"`
}

// Report aggregates extracted surface across one or more flows.
type Report struct {
	FlowsAnalyzed int            `json:"flows_analyzed"`
	Forms         []FormInfo     `json:"forms"`
	Params        []ParamInfo    `json:"params"`
	Endpoints     []EndpointInfo `json:"endpoints"`
	Leaks         []SecretLeak   `json:"leaks"`
	Hotspots      []HotspotInfo  `json:"hotspots,omitempty"`
}

func splitHead(raw []byte) string {
	s := string(raw)
	if h, _, ok := strings.Cut(s, "\r\n\r\n"); ok {
		return h
	}
	if h, _, ok := strings.Cut(s, "\n\n"); ok {
		return h
	}
	return s
}

func decodedBody(m proxy.Message) []byte {
	if len(m.Body) > 0 {
		body, _ := proxy.DecodeBody(m.Headers, m.Body)
		return body
	}
	raw := string(m.Raw)
	if _, b, ok := strings.Cut(raw, "\r\n\r\n"); ok {
		return []byte(b)
	}
	if _, b, ok := strings.Cut(raw, "\n\n"); ok {
		return []byte(b)
	}
	return nil
}

// GrepFlow searches headers and decoded bodies of one flow with re.
func GrepFlow(f *proxy.Flow, re *regexp.Regexp, part string, maxMatches int) []GrepHit {
	if f == nil || re == nil {
		return nil
	}
	if maxMatches <= 0 {
		maxMatches = 20
	}
	part = strings.ToLower(strings.TrimSpace(part))
	var hits []GrepHit

	scanText := func(label, text string) {
		if len(hits) >= maxMatches || text == "" {
			return
		}
		lines := strings.Split(text, "\n")
		for idx, ln := range lines {
			if len(hits) >= maxMatches {
				return
			}
			lnTrim := strings.TrimRight(ln, "\r")
			loc := re.FindStringIndex(lnTrim)
			if loc == nil {
				continue
			}
			hits = append(hits, GrepHit{
				FlowID:  f.ID,
				Method:  f.Method,
				URL:     f.URL,
				Part:    label,
				Line:    idx + 1,
				Snippet: centeredWindow(lnTrim, loc[0], loc[1], 240),
			})
		}
	}

	wantReq := part == "" || part == "both" || part == "request"
	wantResp := part == "" || part == "both" || part == "response"
	wantHdrs := part == "" || part == "both" || part == "request" || part == "response" || part == "headers"
	wantBody := part == "" || part == "both" || part == "request" || part == "response" || part == "body"

	if (wantReq || part == "headers") && wantHdrs {
		scanText("req_headers", splitHead(f.Request.Raw))
	}
	if (wantReq || part == "body") && wantBody {
		scanText("req_body", string(decodedBody(f.Request)))
	}
	if (wantResp || part == "headers") && wantHdrs {
		scanText("resp_headers", splitHead(f.Response.Raw))
	}
	if (wantResp || part == "body") && wantBody {
		scanText("resp_body", string(decodedBody(f.Response)))
	}
	return hits
}

func centeredWindow(line string, start, end, maxLen int) string {
	if len(line) <= maxLen {
		return line
	}
	mid := (start + end) / 2
	left := max(mid-maxLen/2, 0)
	right := min(left+maxLen, len(line))
	if right == len(line) {
		left = max(right-maxLen, 0)
	}
	prefix, suffix := "", ""
	if left > 0 {
		prefix = "…"
	}
	if right < len(line) {
		suffix = "…"
	}
	return prefix + line[left:right] + suffix
}

var (
	reFetch        = regexp.MustCompile(`(?i)\bfetch\s*\(\s*['"` + "`" + `]([^'"` + "`" + `\s]+)['"` + "`" + `]`)
	reAxios        = regexp.MustCompile(`(?i)\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*['"` + "`" + `]([^'"` + "`" + `\s]+)['"` + "`" + `]`)
	reXHROpen      = regexp.MustCompile(`(?i)\.open\s*\(\s*['"](GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)['"]\s*,\s*['"` + "`" + `]([^'"` + "`" + `\s]+)['"` + "`" + `]`)
	reQuotedAPI    = regexp.MustCompile(`['"` + "`" + `](/(?:api|v[0-9]+|graphql|rest|admin|internal|oauth|auth|users?|accounts?|webhooks?|uploads?|tokens?|sessions?)[^'"` + "`" + `\s<>]{0,140})['"` + "`" + `]`)
	reMultipart    = regexp.MustCompile(`(?i)Content-Disposition:[^;\r\n]*;\s*name="([^"]+)"`)
	reAWSKey       = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	rePrivKey      = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----`)
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b`)
	reSecretAssign = regexp.MustCompile(`(?i)\b(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*['"]([^'"\r\n]{8,120})['"]`)
)

// ExtractMany mines attack surface details across all given flows.
func ExtractMany(flows []*proxy.Flow) Report {
	var rep Report
	type paramKey struct{ loc, name string }
	paramMap := make(map[paramKey]*ParamInfo)
	epSeen := make(map[string]bool)
	leakSeen := make(map[string]bool)

	addParam := func(loc, name, val string, flowID int64) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		k := paramKey{loc: loc, name: name}
		p, ok := paramMap[k]
		if !ok {
			p = &ParamInfo{Name: name, Location: loc}
			paramMap[k] = p
		}
		if len(p.FlowIDs) < 8 && (len(p.FlowIDs) == 0 || p.FlowIDs[len(p.FlowIDs)-1] != flowID) {
			p.FlowIDs = append(p.FlowIDs, flowID)
		}
		if val != "" && len(p.ExampleValues) < 3 {
			clipped := val
			if len(clipped) > 80 {
				clipped = clipped[:80] + "…"
			}
			dup := false
			for _, ex := range p.ExampleValues {
				if ex == clipped {
					dup = true
					break
				}
			}
			if !dup {
				p.ExampleValues = append(p.ExampleValues, clipped)
			}
		}
	}

	addEndpoint := func(target, method, source string, flowID int64) {
		target = strings.TrimSpace(target)
		if target == "" || strings.HasPrefix(target, "data:") || strings.HasPrefix(target, "javascript:") {
			return
		}
		key := source + "|" + method + "|" + target
		if epSeen[key] || len(rep.Endpoints) >= 300 {
			return
		}
		epSeen[key] = true
		rep.Endpoints = append(rep.Endpoints, EndpointInfo{
			Target:     target,
			MethodHint: strings.ToUpper(method),
			Source:     source,
			FlowID:     flowID,
		})
	}

	addLeak := func(kind, rawVal string, flowID int64, line int) {
		if len(rep.Leaks) >= 100 {
			return
		}
		preview := rawVal
		if len(preview) > 48 {
			preview = preview[:20] + "…" + preview[len(preview)-10:]
		}
		key := kind + "|" + rawVal
		if leakSeen[key] {
			return
		}
		leakSeen[key] = true
		rep.Leaks = append(rep.Leaks, SecretLeak{
			Kind:    kind,
			Preview: preview,
			FlowID:  flowID,
			Line:    line,
		})
	}

	for _, f := range flows {
		if f == nil {
			continue
		}
		rep.FlowsAnalyzed++

		// 1. URL query parameters from request URL.
		if f.URL != "" {
			if u, err := url.Parse(f.URL); err == nil {
				for qk, qvals := range u.Query() {
					v := ""
					if len(qvals) > 0 {
						v = qvals[0]
					}
					addParam("query", qk, v, f.ID)
				}
			}
		}

		// 2. Request body parameters (form, JSON, multipart).
		reqBody := decodedBody(f.Request)
		if len(reqBody) > 0 {
			reqCT := strings.ToLower(f.Request.Headers.Get("Content-Type"))
			trimmedReq := bytes.TrimSpace(reqBody)
			switch {
			case strings.Contains(reqCT, "application/json") || (len(trimmedReq) > 0 && (trimmedReq[0] == '{' || trimmedReq[0] == '[')):
				var parsed any
				if json.Unmarshal(trimmedReq, &parsed) == nil {
					collectJSONParams("", parsed, 0, f.ID, addParam)
				}
			case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
				if vals, err := url.ParseQuery(string(reqBody)); err == nil {
					for fk, fvals := range vals {
						v := ""
						if len(fvals) > 0 {
							v = fvals[0]
						}
						addParam("form", fk, v, f.ID)
					}
				}
			case strings.Contains(reqCT, "multipart/form-data"):
				for _, m := range reMultipart.FindAllStringSubmatch(string(reqBody), 50) {
					addParam("multipart", m[1], "", f.ID)
				}
			}
		}

		// 3. Response HTML forms, links, scripts, JS routes, and leaks.
		respBody := decodedBody(f.Response)
		if len(respBody) == 0 {
			continue
		}
		respCT := strings.ToLower(f.Response.Headers.Get("Content-Type"))
		looksHTML := strings.Contains(respCT, "html") || bytes.Contains(bytes.ToLower(respBody[:min(len(respBody), 512)]), []byte("<html")) || bytes.Contains(bytes.ToLower(respBody[:min(len(respBody), 512)]), []byte("<form"))
		if looksHTML {
			forms, links, scripts := extractHTMLSurface(f.ID, f.URL, respBody)
			for _, fm := range forms {
				rep.Forms = append(rep.Forms, fm)
				for _, inp := range fm.Inputs {
					addParam("form", inp.Name, inp.Value, f.ID)
				}
			}
			for _, lnk := range links {
				addEndpoint(lnk, "", "html_link", f.ID)
				if u, err := url.Parse(lnk); err == nil {
					for qk, qvals := range u.Query() {
						v := ""
						if len(qvals) > 0 {
							v = qvals[0]
						}
						addParam("link_query", qk, v, f.ID)
					}
				}
			}
			for _, sc := range scripts {
				addEndpoint(sc, "GET", "script_src", f.ID)
			}
		}

		// Scan text responses for JS API endpoints & secrets.
		if isLikelyTextResponse(respCT, respBody) {
			respStr := string(respBody)
			for _, m := range reFetch.FindAllStringSubmatch(respStr, 60) {
				addEndpoint(m[1], "", "js_fetch", f.ID)
			}
			for _, m := range reAxios.FindAllStringSubmatch(respStr, 60) {
				addEndpoint(m[2], m[1], "js_axios", f.ID)
			}
			for _, m := range reXHROpen.FindAllStringSubmatch(respStr, 60) {
				addEndpoint(m[2], m[1], "js_xhr", f.ID)
			}
			for _, m := range reQuotedAPI.FindAllStringSubmatch(respStr, 80) {
				addEndpoint(m[1], "", "js_path", f.ID)
			}
			scanSecretsInText(respStr, f.ID, addLeak)
		}
	}

	params := make([]ParamInfo, 0, len(paramMap))
	for _, p := range paramMap {
		params = append(params, *p)
	}
	sort.Slice(params, func(i, j int) bool {
		if params[i].Location != params[j].Location {
			return params[i].Location < params[j].Location
		}
		return params[i].Name < params[j].Name
	})
	rep.Params = params
	rep.Hotspots = rankPriorityHotspots(flows, rep.Endpoints)
	return rep
}

var (
	reHotspotUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHotspotNum  = regexp.MustCompile(`^\d+$`)
)

func rankPriorityHotspots(flows []*proxy.Flow, endpoints []EndpointInfo) []HotspotInfo {
	byKey := map[string]*HotspotInfo{}
	seenReason := map[string]map[string]bool{}

	add := func(method, target, category string, weight int, reason string, flowID int64) {
		target = strings.TrimSpace(target)
		if target == "" {
			return
		}
		normMethod := strings.ToUpper(strings.TrimSpace(method))
		normTarget := normalizeHotspotTarget(target)
		key := normMethod + " " + normTarget
		h, ok := byKey[key]
		if !ok {
			h = &HotspotInfo{Target: normTarget, Method: normMethod, Category: category, FlowID: flowID}
			byKey[key] = h
			seenReason[key] = map[string]bool{}
		}
		if h.FlowID == 0 && flowID > 0 {
			h.FlowID = flowID
		}
		if seenReason[key][reason] {
			return
		}
		seenReason[key][reason] = true
		h.Score += weight
		h.Reasons = append(h.Reasons, reason)
		// Promote primary category to the highest-impact label matched.
		if hotspotCategoryRank(category) > hotspotCategoryRank(h.Category) {
			h.Category = category
		}
	}

	classifyTarget := func(method, rawURL, contentType string, reqBody []byte, flowID int64) {
		p := rawURL
		var q url.Values
		if u, err := url.Parse(rawURL); err == nil {
			if u.Path != "" {
				p = u.Path
			}
			q = u.Query()
		}
		lowPath := strings.ToLower(p)
		lowCT := strings.ToLower(contentType)
		upperMethod := strings.ToUpper(strings.TrimSpace(method))

		if strings.Contains(lowPath, "graphql") || (upperMethod == "POST" && bytes.Contains(bytes.ToLower(reqBody[:min(len(reqBody), 256)]), []byte(`"query"`))) {
			add(upperMethod, rawURL, "graphql", 55, "GraphQL endpoint/operation", flowID)
		}
		for _, tok := range []string{"/login", "/signin", "/signup", "/register", "/oauth", "/token", "/reset", "/forgot", "/verify", "/2fa", "/mfa", "/sso", "/session", "/password"} {
			if strings.Contains(lowPath, tok) {
				add(upperMethod, rawURL, "auth", 50, "auth/session route ("+tok+")", flowID)
				break
			}
		}
		if strings.Contains(lowCT, "multipart/form-data") {
			add(upperMethod, rawURL, "upload", 45, "multipart file upload", flowID)
		} else {
			for _, tok := range []string{"/upload", "/avatar", "/import", "/export", "/attachment", "/file"} {
				if strings.Contains(lowPath, tok) {
					add(upperMethod, rawURL, "upload", 40, "file handling route ("+tok+")", flowID)
					break
				}
			}
		}
		for _, tok := range []string{"/admin", "/internal", "/debug", "/actuator", "/metrics", "/swagger", "/openapi"} {
			if strings.Contains(lowPath, tok) {
				add(upperMethod, rawURL, "admin", 45, "privileged/internal route ("+tok+")", flowID)
				break
			}
		}
		for qk := range q {
			lk := strings.ToLower(qk)
			switch lk {
			case "url", "uri", "redirect", "redirect_uri", "redirect_url", "next", "return", "return_to", "callback", "dest", "target", "webhook", "fetch", "proxy", "image_url", "avatar_url":
				add(upperMethod, rawURL, "redirect_ssrf", 40, "redirect/fetch param ("+qk+")", flowID)
			case "id", "user_id", "userid", "account_id", "accountid", "org_id", "tenant_id", "invoice_id", "order_id", "doc_id":
				add(upperMethod, rawURL, "object_id", 35, "object identifier param ("+qk+")", flowID)
			}
		}
		for _, seg := range strings.Split(p, "/") {
			if reHotspotUUID.MatchString(seg) || (reHotspotNum.MatchString(seg) && len(seg) >= 1) {
				add(upperMethod, rawURL, "object_id", 35, "object ID path segment", flowID)
				break
			}
		}
		if upperMethod == "POST" || upperMethod == "PUT" || upperMethod == "PATCH" || upperMethod == "DELETE" {
			add(upperMethod, rawURL, "state_change", 20, "state-changing "+upperMethod+" endpoint", flowID)
		}
	}

	for _, f := range flows {
		if f == nil || f.URL == "" {
			continue
		}
		classifyTarget(f.Method, f.URL, f.Request.Headers.Get("Content-Type"), decodedBody(f.Request), f.ID)
	}
	for _, ep := range endpoints {
		classifyTarget(ep.MethodHint, ep.Target, "", nil, ep.FlowID)
	}

	out := make([]HotspotInfo, 0, len(byKey))
	for _, h := range byKey {
		sort.Strings(h.Reasons)
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Target < out[j].Target
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func normalizeHotspotTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		switch {
		case reHotspotUUID.MatchString(s):
			segs[i] = "{uuid}"
		case reHotspotNum.MatchString(s) && len(s) >= 1:
			segs[i] = "{id}"
		}
	}
	u.Path = strings.Join(segs, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.NewReplacer("%7Buuid%7D", "{uuid}", "%7Bid%7D", "{id}").Replace(u.String())
}

func hotspotCategoryRank(cat string) int {
	switch cat {
	case "graphql":
		return 7
	case "auth":
		return 6
	case "admin":
		return 5
	case "upload":
		return 4
	case "redirect_ssrf":
		return 3
	case "object_id":
		return 2
	default:
		return 1
	}
}

func isLikelyTextResponse(ct string, body []byte) bool {
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "json") || strings.Contains(ct, "html") || strings.Contains(ct, "text/") || strings.Contains(ct, "xml") {
		return true
	}
	sample := body[:min(len(body), 512)]
	return bytes.IndexByte(sample, 0) < 0
}

func collectJSONParams(prefix string, v any, depth int, flowID int64, add func(loc, name, val string, flowID int64)) {
	if depth > 6 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			switch child := val.(type) {
			case map[string]any, []any:
				collectJSONParams(path, child, depth+1, flowID, add)
			case nil:
				add("json", path, "", flowID)
			default:
				add("json", path, fmt.Sprint(child), flowID)
			}
		}
	case []any:
		if len(x) > 0 {
			arrPrefix := prefix + "[]"
			if prefix == "" {
				arrPrefix = "[]"
			}
			collectJSONParams(arrPrefix, x[0], depth+1, flowID, add)
		}
	}
}

func isCSRFName(name string) bool {
	l := strings.ToLower(name)
	for _, marker := range []string{"csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken", "nonce", "anti_forgery"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

func extractHTMLSurface(flowID int64, pageURL string, body []byte) (forms []FormInfo, links []string, scripts []string) {
	base, _ := url.Parse(pageURL)
	resolve := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" || base == nil {
			return raw
		}
		if ref, err := url.Parse(raw); err == nil {
			return base.ResolveReference(ref).String()
		}
		return raw
	}

	z := html.NewTokenizer(bytes.NewReader(body))
	var currentForm *FormInfo
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			attrMap := make(map[string]string, len(tok.Attr))
			for _, a := range tok.Attr {
				attrMap[strings.ToLower(a.Key)] = a.Val
			}
			switch tag {
			case "form":
				if tt == html.StartTagToken {
					if currentForm != nil {
						forms = append(forms, *currentForm)
					}
					method := strings.ToUpper(strings.TrimSpace(attrMap["method"]))
					if method == "" {
						method = "GET"
					}
					action := attrMap["action"]
					if action != "" {
						action = resolve(action)
					} else if pageURL != "" {
						action = pageURL
					}
					fm := FormInfo{
						FlowID:  flowID,
						PageURL: pageURL,
						Action:  action,
						Method:  method,
						Enctype: attrMap["enctype"],
					}
					currentForm = &fm
				}
			case "input", "select", "textarea", "button":
				if currentForm != nil && strings.TrimSpace(attrMap["name"]) != "" {
					typ := strings.ToLower(strings.TrimSpace(attrMap["type"]))
					if typ == "" {
						typ = tag
					}
					csrf := isCSRFName(attrMap["name"])
					if csrf {
						currentForm.HasCSRF = true
					}
					currentForm.Inputs = append(currentForm.Inputs, FormInput{
						Name:   attrMap["name"],
						Type:   typ,
						Value:  attrMap["value"],
						IsCSRF: csrf,
					})
				}
			case "a":
				if href := attrMap["href"]; href != "" && !strings.HasPrefix(href, "#") {
					links = append(links, resolve(href))
				}
			case "script":
				if src := attrMap["src"]; src != "" {
					scripts = append(scripts, resolve(src))
				}
			case "iframe":
				if src := attrMap["src"]; src != "" {
					links = append(links, resolve(src))
				}
			}
		case html.EndTagToken:
			tok := z.Token()
			if strings.EqualFold(tok.Data, "form") && currentForm != nil {
				forms = append(forms, *currentForm)
				currentForm = nil
			}
		}
	}
	if currentForm != nil {
		forms = append(forms, *currentForm)
	}
	return forms, links, scripts
}

func scanSecretsInText(text string, flowID int64, add func(kind, raw string, flowID int64, line int)) {
	lines := strings.Split(text, "\n")
	for idx, ln := range lines {
		lnNo := idx + 1
		for _, m := range reAWSKey.FindAllString(ln, 5) {
			add("aws_access_key", m, flowID, lnNo)
		}
		if rePrivKey.MatchString(ln) {
			add("private_key", "-----BEGIN ... PRIVATE KEY-----", flowID, lnNo)
		}
		for _, m := range reJWT.FindAllString(ln, 5) {
			add("jwt", m, flowID, lnNo)
		}
		for _, m := range reSecretAssign.FindAllStringSubmatch(ln, 5) {
			add("secret_assignment", m[0], flowID, lnNo)
		}
	}
}
