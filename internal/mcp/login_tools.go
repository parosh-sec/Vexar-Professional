package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/session"
)

// loginField is one <input> found on a login form.
type loginField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

// loginForm is a parsed HTML form.
type loginForm struct {
	Action string       `json:"action"`
	Method string       `json:"method"`
	Fields []loginField `json:"fields"`
}

var (
	formTagRe  = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	attrRe     = regexp.MustCompile(`(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	inputTagRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
)

func attrs(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		val := m[2]
		if val == "" {
			val = m[3]
		}
		if val == "" {
			val = m[4]
		}
		out[strings.ToLower(m[1])] = val
	}
	return out
}

// parseLoginForm returns the first form on the page and its inputs.
func parseLoginForm(page string) (loginForm, bool) {
	loc := formTagRe.FindStringIndex(page)
	if loc == nil {
		return loginForm{}, false
	}
	f := loginForm{Action: "", Method: "post"}
	if a := attrs(page[loc[0]:loc[1]]); a["action"] != "" || a["method"] != "" {
		f.Action = a["action"]
		if strings.EqualFold(a["method"], "get") {
			f.Method = "get"
		}
	}
	rest := page[loc[1]:]
	if end := strings.Index(strings.ToLower(rest), "</form>"); end >= 0 {
		rest = rest[:end]
	}
	hasPassword := false
	for _, tag := range inputTagRe.FindAllString(rest, -1) {
		a := attrs(tag)
		name := a["name"]
		if name == "" {
			continue
		}
		typ := strings.ToLower(a["type"])
		if typ == "" {
			typ = "text"
		}
		f.Fields = append(f.Fields, loginField{Name: name, Value: a["value"], Type: typ})
		if typ == "password" {
			hasPassword = true
		}
	}
	return f, hasPassword
}

// fillLogin fills a form's fields with credentials. Explicit field names win;
// otherwise the password input and the first user/email/login-ish input are
// used. Hidden fields (CSRF tokens) keep their original values.
func fillLogin(f loginForm, username, password, userField, passField string, extra map[string]string) (url.Values, string, string) {
	vals := url.Values{}
	for _, fld := range f.Fields {
		vals.Set(fld.Name, fld.Value)
	}
	uField, pField := userField, passField
	for _, fld := range f.Fields {
		lname := strings.ToLower(fld.Name)
		if pField == "" && fld.Type == "password" {
			pField = fld.Name
		}
		if uField == "" && fld.Type != "password" && fld.Type != "hidden" && (strings.Contains(lname, "user") || strings.Contains(lname, "email") || strings.Contains(lname, "login") || strings.Contains(lname, "name")) {
			uField = fld.Name
		}
	}
	if uField == "" {
		uField = "username"
	}
	if pField == "" {
		pField = "password"
	}
	vals.Set(uField, username)
	vals.Set(pField, password)
	for k, v := range extra {
		vals.Set(k, v)
	}
	return vals, uField, pField
}

// cookiesFromFlow converts a response's Set-Cookie headers into jar entries.
func cookiesFromFlow(fl *proxy.Flow) []session.StoredCookie {
	if fl == nil {
		return nil
	}
	resp := &http.Response{Header: fl.Response.Headers}
	host := fl.Host
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	var out []session.StoredCookie
	for _, c := range resp.Cookies() {
		sc := session.StoredCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
			Expires:  c.Expires,
		}
		if sc.Domain == "" {
			sc.Domain = host
			sc.HostOnly = true
		}
		if sc.Path == "" {
			sc.Path = "/"
		}
		out = append(out, sc)
	}
	return out
}

func mergeCookies(existing, added []session.StoredCookie) []session.StoredCookie {
	out := append([]session.StoredCookie(nil), existing...)
	for _, c := range added {
		replaced := false
		for i := range out {
			if out[i].Name == c.Name && out[i].Domain == c.Domain && out[i].Path == c.Path {
				out[i] = c
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, c)
		}
	}
	return out
}

// recordLoginTool performs a form login and stores the resulting cookies in
// the Cookie Jar, so every later tool (crawler, scanner, Intruder, Repeater)
// runs authenticated.
func (s *Server) recordLoginTool(ctx context.Context, args json.RawMessage) toolResult {
	if s.deps.SendWithOptionsCtx == nil {
		return errorResult("sending requests is unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("record_login requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		URL           string            `json:"url"`
		Username      string            `json:"username"`
		Password      string            `json:"password"`
		UsernameField string            `json:"username_field"`
		PasswordField string            `json:"password_field"`
		ExtraFields   map[string]string `json:"extra_fields"`
		StoreInJar    *bool             `json:"store_in_jar"`
		FollowLogin   *bool             `json:"follow_login"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	u, err := url.Parse(strings.TrimSpace(a.URL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errorResult("url must be an absolute http(s) login page URL")
	}
	if msg, ok := s.allowedURL(u.Scheme, u.Host, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}
	if msg, ok := s.reserveBudget(3); !ok {
		return errorResult("%s", msg)
	}

	do := func(raw []byte, host string) *proxy.Flow {
		return s.deps.SendWithOptionsCtx(ctx, raw, u.Scheme, host, proxy.SendOptions{Protocol: "auto"})
	}

	// 1. Fetch the login page.
	getRaw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Login\r\nAccept: text/html\r\nConnection: close\r\n\r\n", u.RequestURI(), u.Host)
	page := do([]byte(getRaw), u.Host)
	if page == nil {
		return errorResult("login page request failed")
	}
	form, ok := parseLoginForm(string(page.Response.DecodedBody()))
	if !ok {
		return errorResult("no login form with a password field found at %s (status %d)", a.URL, page.StatusCode)
	}

	action := u
	if form.Action != "" {
		ref, rerr := url.Parse(form.Action)
		if rerr != nil {
			return errorResult("invalid form action %q", form.Action)
		}
		action = u.ResolveReference(ref)
	}
	if action.Scheme != "http" && action.Scheme != "https" {
		return errorResult("form action %q uses unsupported scheme", action.String())
	}
	if msg, ok := s.allowedURL(action.Scheme, action.Host, action.RequestURI()); !ok {
		return errorResult("form action blocked by scope: %s", msg)
	}
	vals, userField, passField := fillLogin(form, a.Username, a.Password, a.UsernameField, a.PasswordField, a.ExtraFields)
	body := vals.Encode()

	var loginFlow *proxy.Flow
	if form.Method == "get" {
		target := *action
		target.RawQuery = body
		loginRaw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Login\r\nAccept: text/html\r\nConnection: close\r\n\r\n", target.RequestURI(), target.Host)
		loginFlow = do([]byte(loginRaw), target.Host)
	} else {
		postRaw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Login\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nAccept: text/html\r\nConnection: close\r\n\r\n%s", action.RequestURI(), action.Host, len(body), body)
		loginFlow = do([]byte(postRaw), action.Host)
	}
	if loginFlow == nil {
		return errorResult("login submission failed")
	}

	jar := cookiesFromFlow(loginFlow)
	location := loginFlow.Response.Headers.Get("Location")
	finalStatus := loginFlow.StatusCode
	finalBody := string(loginFlow.Response.DecodedBody())

	// 2. Follow the post-login redirect once, with the new cookies, to gather
	// any rotated cookies and judge whether the session is authenticated.
	follow := a.FollowLogin == nil || *a.FollowLogin
	if follow && location != "" && loginFlow.StatusCode >= 300 && loginFlow.StatusCode < 400 {
		next, nerr := action.Parse(location)
		if nerr == nil {
			if msg, ok := s.allowedURL(next.Scheme, next.Host, next.RequestURI()); !ok {
				next = nil
				_ = msg
			}
		}
		if nerr == nil && next != nil {
			cookieHdr := ""
			for i, c := range jar {
				if i > 0 {
					cookieHdr += "; "
				}
				cookieHdr += c.Name + "=" + c.Value
			}
			nextRaw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Login\r\nAccept: text/html\r\n", next.RequestURI(), next.Host)
			if cookieHdr != "" {
				nextRaw += "Cookie: " + cookieHdr + "\r\n"
			}
			nextRaw += "Connection: close\r\n\r\n"
			if nf := do([]byte(nextRaw), next.Host); nf != nil {
				jar = mergeCookies(jar, cookiesFromFlow(nf))
				finalStatus = nf.StatusCode
				finalBody = string(nf.Response.DecodedBody())
			}
		}
	}

	authenticated := finalStatus == 200 && !strings.Contains(strings.ToLower(finalBody), `type="password"`) &&
		(strings.Contains(strings.ToLower(finalBody), "logout") || strings.Contains(strings.ToLower(finalBody), "my account") || strings.Contains(strings.ToLower(finalBody), "my-account"))

	storeInJar := a.StoreInJar == nil || *a.StoreInJar
	if storeInJar && len(jar) > 0 {
		if s.deps.GetCookieJar == nil || s.deps.SetCookieJar == nil {
			return errorResult("Cookie Jar write access is unavailable in this session")
		}
		merged := mergeCookies(s.deps.GetCookieJar(), jar)
		s.deps.SetCookieJar(merged)
		if s.deps.SetCookieJarEnabled != nil {
			s.deps.SetCookieJarEnabled(true)
		}
	}

	names := make([]string, 0, len(jar))
	for _, c := range jar {
		names = append(names, c.Name)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Login %s: POST %s -> %d", map[bool]string{true: "looks successful", false: "uncertain"}[authenticated], action.String(), loginFlow.StatusCode)
	if location != "" {
		fmt.Fprintf(&b, " (redirect %s)", location)
	}
	fmt.Fprintf(&b, "\nFields: username=%q password=%q\nCookies captured: %d (%s)\n", userField, passField, len(jar), strings.Join(names, ", "))
	if storeInJar && len(jar) > 0 {
		b.WriteString("Stored in the Cookie Jar and enabled: later crawler/scanner/Intruder/Repeater requests are authenticated.\n")
	}
	if !authenticated {
		b.WriteString("The final page does not look authenticated; verify with get_session_state or send a request to a protected page.\n")
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{
			"authenticated": authenticated,
			"status":        loginFlow.StatusCode,
			"final_status":  finalStatus,
			"redirect":      location,
			"fields":        map[string]string{"username": userField, "password": passField},
			"cookie_names":  names,
			"cookie_count":  len(jar),
			"stored_in_jar": storeInJar && len(jar) > 0,
		},
	}
}
