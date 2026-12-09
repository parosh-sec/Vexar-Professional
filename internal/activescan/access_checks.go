package activescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// checkBypass403 tries the common access-control bypasses when the baseline
// response is denied (401/403). A variant only counts when the status becomes
// successful AND the body actually changes - a cached error page with a 200
// status is not a bypass.
func (r *runner) checkBypass403() {
	if r.base == nil || (r.base.StatusCode != http.StatusForbidden && r.base.StatusCode != http.StatusUnauthorized) {
		return
	}
	baselineBody := r.base.Response.DecodedBodyString()
	baselineStatus := r.base.StatusCode
	path := r.req.URL.Path
	if path == "" {
		path = "/"
	}

	type variant struct {
		name string
		edit func(c *http.Request)
	}
	// Techniques collected from current 401/403 bypass practice (HackTricks,
	// nomore403, PortSwigger-style path confusion): header overrides, the
	// IP-trust header family, dot-segment/semicolon path normalization and
	// method mutations. The list is ordered cheapest-first and capped so a
	// denied endpoint never turns into a request storm.
	ipHeaders := []string{
		"X-Forwarded-For", "X-Real-IP", "X-Remote-Addr", "X-ProxyUser-Ip",
		"Client-IP", "True-Client-IP", "Cluster-Client-IP",
	}
	variants := []variant{
		{"X-Original-URL header", func(c *http.Request) { c.Header.Set("X-Original-URL", path) }},
		{"X-Rewrite-URL header", func(c *http.Request) { c.Header.Set("X-Rewrite-URL", path) }},
		{"X-Original-URL with benign path", func(c *http.Request) {
			c.Header.Set("X-Original-URL", path)
			c.URL.Path = "/"
		}},
		{"X-Rewrite-URL with benign path", func(c *http.Request) {
			c.Header.Set("X-Rewrite-URL", path)
			c.URL.Path = "/"
		}},
		{"X-Forwarded-Host localhost", func(c *http.Request) { c.Header.Set("X-Forwarded-Host", "localhost") }},
		{"X-Custom-IP-Authorization", func(c *http.Request) { c.Header.Set("X-Custom-IP-Authorization", "127.0.0.1") }},
		{"path leading /./", func(c *http.Request) { c.URL.Path = "/./" + strings.TrimPrefix(path, "/") }},
		{"path leading //", func(c *http.Request) { c.URL.Path = "//" + strings.TrimPrefix(path, "/") }},
		{"path leading /./ (double)", func(c *http.Request) { c.URL.Path = "/.//" + strings.TrimPrefix(path, "/") }},
		{"path trailing /.", func(c *http.Request) { c.URL.Path = path + "/." }},
		{"path trailing /; (Tomcat)", func(c *http.Request) { c.URL.Path = path + ";/" }},
		{"path ..;/ (Tomcat)", func(c *http.Request) {
			c.URL.Path = strings.TrimSuffix(path, "/") + "/..;/"
		}},
		{"path trailing /", func(c *http.Request) { c.URL.Path = path + "/" }},
		{"path /%2e/", func(c *http.Request) {
			c.URL.Path = strings.Replace(path, "/", "/%2e/", 1)
			c.URL.RawPath = c.URL.Path
		}},
		{"path uppercase", func(c *http.Request) { c.URL.Path = strings.ToUpper(path) }},
		{"method POST override", func(c *http.Request) { c.Method = http.MethodPost }},
		{"method TRACE", func(c *http.Request) { c.Method = http.MethodTrace }},
	}
	for _, h := range ipHeaders {
		h := h
		variants = append(variants, variant{h + ": 127.0.0.1", func(c *http.Request) { c.Header.Set(h, "127.0.0.1") }})
	}
	for _, v := range variants {
		c := r.req.Clone(context.Background())
		v.edit(c)
		f := r.dispatch(proxy.SerializeRequest(c, r.reqBody), false)
		if f == nil || f.Error != "" || f.StatusCode < 200 || f.StatusCode >= 400 {
			continue
		}
		if f.StatusCode == http.StatusForbidden || f.StatusCode == http.StatusUnauthorized {
			continue
		}
		body := f.Response.DecodedBodyString()
		if body == "" || body == baselineBody {
			continue
		}
		r.add(scanner.High,
			fmt.Sprintf("Access-control bypass via %s (HTTP %d)", v.name, f.StatusCode),
			fmt.Sprintf("The protected resource returned HTTP %d (baseline %d) and a different body when %s was applied. Compare the responses to confirm the protected content is now readable.", f.StatusCode, baselineStatus, v.name))
		if f.StatusCode == http.StatusOK {
			r.confirm(fmt.Sprintf("Bypassed access control with %s: HTTP 200 with a different body.", v.name))
		}
		return
	}
}

// massAssignProbes are field names that commonly control privileges.
var massAssignProbes = [][2]string{
	{"isAdmin", "true"},
	{"admin", "true"},
	{"is_admin", "true"},
	{"role", "admin"},
	{"verified", "true"},
	{"email_verified", "true"},
	{"superuser", "true"},
	{"permissions", "admin"},
}

func jsonProbeValue(v string) any {
	switch v {
	case "true":
		return true
	case "false":
		return false
	}
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	return v
}

// looksLikeRejection reports bodies that are clearly refusing the extra field.
func looksLikeRejection(body string) bool {
	low := strings.ToLower(body)
	for _, marker := range []string{"invalid", "unexpected", "unknown field", "not allowed", "forbidden", "denied", "bad request", "error"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// checkMassAssignment adds privilege-bearing fields to a JSON or form body and
// looks for a response that accepts them. It reports a lead when the response
// shape changes and confirms only when the field and its value are echoed back.
func (r *runner) checkMassAssignment() {
	ct := strings.ToLower(r.req.Header.Get("Content-Type"))
	isJSON := strings.Contains(ct, "json")
	isForm := strings.HasPrefix(ct, "application/x-www-form-urlencoded")
	if (!isJSON && !isForm) || len(r.reqBody) == 0 || r.base == nil {
		return
	}
	baselineStatus := r.base.StatusCode
	baselineLen := len(r.base.Response.DecodedBody())

	for _, probe := range massAssignProbes {
		field, value := probe[0], probe[1]
		var newBody []byte
		if isJSON {
			var root map[string]any
			if err := json.Unmarshal(r.reqBody, &root); err != nil {
				return
			}
			root[field] = jsonProbeValue(value)
			newBody, _ = json.Marshal(root)
		} else {
			vals, err := url.ParseQuery(string(r.reqBody))
			if err != nil {
				return
			}
			vals.Set(field, value)
			newBody = []byte(vals.Encode())
		}
		f := r.dispatch(proxy.SerializeRequest(r.req.Clone(context.Background()), newBody), false)
		if f == nil || f.Error != "" {
			continue
		}
		body := f.Response.DecodedBodyString()
		if looksLikeRejection(body) {
			continue
		}
		echoed := strings.Contains(strings.ToLower(body), strings.ToLower(field)) &&
			strings.Contains(body, value) &&
			!(strings.Contains(r.baseLower, strings.ToLower(field)) && strings.Contains(r.baseBody, value))
		upgraded := f.StatusCode < 400 && baselineStatus >= 400
		lengthDelta := len(body) - baselineLen
		if lengthDelta < 0 {
			lengthDelta = -lengthDelta
		}
		if !echoed && !upgraded {
			continue
		}
		if !echoed && lengthDelta < baselineLen/20 {
			continue
		}
		r.add(scanner.Medium,
			"Possible mass assignment: "+field+" accepted",
			fmt.Sprintf("Adding %s=%s to the request changed the response (HTTP %d -> %d, %d -> %d bytes) without a rejection message. Verify that the account actually gained the privilege.", field, value, baselineStatus, f.StatusCode, baselineLen, len(body)))
		if echoed {
			r.confirm(fmt.Sprintf("Response echoed the injected %s=%s field.", field, value))
		}
		return
	}
}
