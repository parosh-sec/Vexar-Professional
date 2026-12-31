// Package session implements a shared Cookie Jar and Session Handling / Macro
// engine used across Repeater, Intruder, and ActiveScan outbound traffic.
package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scope"
	"golang.org/x/net/publicsuffix"
)

// StoredCookie represents a single cookie held in VEXAR's shared Cookie Jar.
type StoredCookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain"`
	HostOnly bool      `json:"hostOnly,omitempty"`
	Path     string    `json:"path"`
	Secure   bool      `json:"secure,omitempty"`
	HttpOnly bool      `json:"httpOnly,omitempty"`
	Expires  time.Time `json:"expires,omitzero"`
}

// Jar is a thread-safe host/path-scoped cookie store.
type Jar struct {
	mu      sync.RWMutex
	enabled bool
	cookies map[string]StoredCookie // key: domain|path|name
}

// NewJar builds a Cookie Jar (disabled by default until enabled by operator).
func NewJar() *Jar {
	return &Jar{cookies: make(map[string]StoredCookie)}
}

func cookieKey(domain, path, name string) string {
	return strings.ToLower(domain) + "|" + path + "|" + name
}

// SetEnabled toggles automatic cookie capture & injection.
func (j *Jar) SetEnabled(enabled bool) {
	j.mu.Lock()
	j.enabled = enabled
	j.mu.Unlock()
}

// Enabled reports whether automatic cookie jar injection is active.
func (j *Jar) Enabled() bool {
	j.mu.RLock()
	enabled := j.enabled
	j.mu.RUnlock()
	return enabled
}

// Cookies returns a sorted snapshot of all non-expired cookies in the jar.
func (j *Jar) Cookies() []StoredCookie {
	j.mu.RLock()
	defer j.mu.RUnlock()
	now := time.Now()
	out := make([]StoredCookie, 0, len(j.cookies))
	for _, c := range j.cookies {
		if !c.Expires.IsZero() && c.Expires.Before(now) {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, k int) bool {
		if out[i].Domain != out[k].Domain {
			return out[i].Domain < out[k].Domain
		}
		if out[i].Path != out[k].Path {
			return out[i].Path < out[k].Path
		}
		return out[i].Name < out[k].Name
	})
	return out
}

// SetCookies replaces the stored cookie list.
func (j *Jar) SetCookies(list []StoredCookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cookies = make(map[string]StoredCookie, len(list))
	for _, c := range list {
		if c.Name == "" || c.Domain == "" {
			continue
		}
		if c.Path == "" {
			c.Path = "/"
		}
		j.cookies[cookieKey(c.Domain, c.Path, c.Name)] = c
	}
}

// Clear empties the cookie jar.
func (j *Jar) Clear() {
	j.mu.Lock()
	j.cookies = make(map[string]StoredCookie)
	j.mu.Unlock()
}

// CaptureFromResponse parses Set-Cookie headers from an HTTP response into the jar.
func (j *Jar) CaptureFromResponse(scheme, host string, hdr http.Header) {
	if !j.Enabled() || len(hdr) == 0 {
		return
	}
	reqHost := hostWithoutPort(host)
	if reqHost == "" {
		return
	}
	resp := &http.Response{Header: hdr}
	parsed := resp.Cookies()
	if len(parsed) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, c := range parsed {
		rawDom := strings.TrimSpace(c.Domain)
		hostOnly := rawDom == ""
		dom := strings.ToLower(strings.TrimPrefix(rawDom, "."))
		if dom == "" {
			dom = reqHost
		} else {
			if net.ParseIP(reqHost) != nil || net.ParseIP(dom) != nil {
				if reqHost != dom {
					continue
				}
			} else if strings.Contains(dom, ".") || reqHost != dom {
				// Reject public suffixes / supercookies (e.g. "com", "co.uk") per RFC 6265 §5.3.
				if etld1, err := publicsuffix.EffectiveTLDPlusOne(dom); err != nil || etld1 == "" {
					continue
				}
				if reqHost != dom && !strings.HasSuffix(reqHost, "."+dom) {
					continue
				}
			}
		}
		p := c.Path
		if p == "" {
			p = "/"
		}
		key := cookieKey(dom, p, c.Name)
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			delete(j.cookies, key)
			continue
		}
		j.cookies[key] = StoredCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   dom,
			HostOnly: hostOnly,
			Path:     p,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
			Expires:  c.Expires,
		}
	}
}

// InjectIntoRaw merges matching jar cookies into a raw HTTP request.
func (j *Jar) InjectIntoRaw(scheme, host, reqPath string, raw []byte) []byte {
	if !j.Enabled() || len(raw) == 0 {
		return raw
	}
	reqHost := hostWithoutPort(host)
	if reqHost == "" {
		return raw
	}
	if reqPath == "" {
		reqPath = "/"
	}
	now := time.Now()
	j.mu.RLock()
	var matched []StoredCookie
	for _, c := range j.cookies {
		if !c.Expires.IsZero() && c.Expires.Before(now) {
			continue
		}
		if c.Secure && !strings.EqualFold(scheme, "https") {
			continue
		}
		if !domainMatches(reqHost, c) {
			continue
		}
		if !pathMatches(reqPath, c.Path) {
			continue
		}
		matched = append(matched, c)
	}
	j.mu.RUnlock()
	if len(matched) == 0 {
		return raw
	}
	sort.Slice(matched, func(i, k int) bool {
		if len(matched[i].Path) != len(matched[k].Path) {
			return len(matched[i].Path) > len(matched[k].Path)
		}
		return matched[i].Name < matched[k].Name
	})

	pairs := make(map[string]string)
	var order []string
	// Preserve existing Cookie header values while letting jar values refresh matching keys.
	lines, sep, body, ok := splitRawHeadBody(raw)
	if !ok {
		return raw
	}
	var nextLines []string
	cookieLineIdx := -1
	for i, ln := range lines {
		if i > 0 && strings.HasPrefix(strings.ToLower(ln), "cookie:") {
			val := strings.TrimSpace(ln[len("cookie:"):])
			for part := range strings.SplitSeq(val, ";") {
				part = strings.TrimSpace(part)
				if k, v, hasEq := strings.Cut(part, "="); hasEq {
					k = strings.TrimSpace(k)
					if _, exists := pairs[k]; !exists {
						order = append(order, k)
					}
					pairs[k] = strings.TrimSpace(v)
				}
			}
			if cookieLineIdx < 0 {
				cookieLineIdx = len(nextLines)
				nextLines = append(nextLines, ln)
			}
			continue
		}
		nextLines = append(nextLines, ln)
	}
	jarApplied := make(map[string]bool, len(matched))
	for _, c := range matched {
		// matched is sorted longest-path first; never overwrite a more-specific
		// path match (e.g. /api) with a broader one (e.g. /).
		if jarApplied[c.Name] {
			continue
		}
		jarApplied[c.Name] = true
		if _, exists := pairs[c.Name]; !exists {
			order = append(order, c.Name)
		}
		pairs[c.Name] = c.Value
	}
	var assembled []string
	for _, k := range order {
		assembled = append(assembled, k+"="+pairs[k])
	}
	cookieHeader := "Cookie: " + strings.Join(assembled, "; ")
	if cookieLineIdx >= 0 {
		nextLines[cookieLineIdx] = cookieHeader
	} else {
		nextLines = append(nextLines, cookieHeader)
	}
	return joinRawHeadBody(nextLines, sep, body)
}

func hostWithoutPort(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.Trim(h, "[]")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	if h, p, ok := strings.Cut(host, ":"); ok && !strings.Contains(p, ":") {
		return h
	}
	return host
}

func domainMatches(reqHost string, c StoredCookie) bool {
	if reqHost == c.Domain {
		return true
	}
	if c.HostOnly {
		return false
	}
	return strings.HasSuffix(reqHost, "."+c.Domain)
}

func pathMatches(reqPath, cookiePath string) bool {
	if q := strings.IndexByte(reqPath, '?'); q >= 0 {
		reqPath = reqPath[:q]
	}
	if cookiePath == "" || cookiePath == "/" {
		return true
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasSuffix(cookiePath, "/") {
		return strings.HasPrefix(reqPath, cookiePath)
	}
	return strings.HasPrefix(reqPath, cookiePath+"/")
}

// MacroStep defines one request in a session handling macro plus optional extraction & injection.
type MacroStep struct {
	Name        string `json:"name"`
	Scheme      string `json:"scheme"`
	Host        string `json:"host"`
	Raw         string `json:"raw"`
	ExtractType string `json:"extractType,omitempty"` // "regex", "json", "header", "cookie", ""
	ExtractExpr string `json:"extractExpr,omitempty"`
	TargetType  string `json:"targetType,omitempty"` // "header", "cookie", "query", "body"
	TargetKey   string `json:"targetKey,omitempty"`
}

// Macro groups ordered MacroSteps.
type Macro struct {
	Steps []MacroStep `json:"steps"`
}

// Rule configures when a session macro executes and which tools it serves.
type Rule struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Enabled       bool     `json:"enabled"`
	Tools         []string `json:"tools,omitempty"`         // "repeater", "intruder", "scanner" (empty = all)
	ScopeHost     string   `json:"scopeHost,omitempty"`     // optional host pattern
	Trigger       string   `json:"trigger"`                 // "before_send" or "on_status"
	MatchStatuses []int    `json:"matchStatuses,omitempty"` // e.g. [401, 403]
	MatchRegex    string   `json:"matchRegex,omitempty"`    // matches response raw/body
	Macro         Macro    `json:"macro"`
	re            *regexp.Regexp
}

type appliedTarget struct {
	targetType string
	targetKey  string
	val        string
}

type ruleRefreshState struct {
	mu          sync.Mutex
	lastTargets []appliedTarget
	refreshedAt time.Time
}

// Engine coordinates Cookie Jar storage and Session Handling Macros across tools.
type Engine struct {
	mu        sync.RWMutex
	jar       *Jar
	rules     []Rule
	sender    *proxy.Sender // standalone sender without middleware to avoid recursion
	refreshMu sync.Mutex
	refreshSt map[string]*ruleRefreshState
}

// NewEngine creates a session engine with a non-recursive macro sender.
func NewEngine(insecure bool, upstream string) *Engine {
	return &Engine{
		jar:       NewJar(),
		refreshSt: make(map[string]*ruleRefreshState),
		sender: proxy.NewSender(proxy.SenderConfig{
			InsecureUpstream: insecure,
			UpstreamProxy:    upstream,
			FollowRedirects:  false,
			Timeout:          15 * time.Second,
		}),
	}
}

// UpdateNetwork refreshes TLS/upstream settings on the internal macro sender.
func (e *Engine) UpdateNetwork(insecure bool, upstream string) {
	e.mu.Lock()
	e.sender = proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: insecure,
		UpstreamProxy:    upstream,
		FollowRedirects:  false,
		Timeout:          15 * time.Second,
	})
	e.mu.Unlock()
}

// Jar returns the underlying Cookie Jar.
func (e *Engine) Jar() *Jar { return e.jar }

// Rules returns a deep-copied slice of installed session handling rules so
// callers (such as redaction/serialization) never mutate live rule slices.
func (e *Engine) Rules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Rule, len(e.rules))
	for i, r := range e.rules {
		cp := r
		if len(r.Tools) > 0 {
			cp.Tools = append([]string(nil), r.Tools...)
		}
		if len(r.MatchStatuses) > 0 {
			cp.MatchStatuses = append([]int(nil), r.MatchStatuses...)
		}
		if len(r.Macro.Steps) > 0 {
			cp.Macro.Steps = append([]MacroStep(nil), r.Macro.Steps...)
		}
		out[i] = cp
	}
	return out
}

// SetRules validates and installs session handling rules.
func (e *Engine) SetRules(in []Rule) error {
	next := make([]Rule, len(in))
	for i, r := range in {
		if strings.TrimSpace(r.Name) == "" {
			return errors.New("session: rule name is required")
		}
		if r.ID == "" {
			r.ID = fmt.Sprintf("sess-%d", i+1)
		}
		if r.Trigger == "" {
			r.Trigger = "before_send"
		}
		if r.MatchRegex != "" {
			re, err := regexp.Compile(r.MatchRegex)
			if err != nil {
				return fmt.Errorf("session rule %q regex: %w", r.Name, err)
			}
			r.re = re
		}
		next[i] = r
	}
	e.mu.Lock()
	e.rules = next
	e.mu.Unlock()
	e.refreshMu.Lock()
	e.refreshSt = make(map[string]*ruleRefreshState)
	e.refreshMu.Unlock()
	return nil
}

// PrepareRequest applies matching before_send macros and injects Cookie Jar entries.
func (e *Engine) PrepareRequest(tool, scheme, host string, raw []byte) []byte {
	return e.PrepareRequestCtx(context.Background(), tool, scheme, host, raw)
}

// PrepareRequestCtx applies matching before_send macros and injects Cookie Jar entries using ctx.
func (e *Engine) PrepareRequestCtx(ctx context.Context, tool, scheme, host string, raw []byte) []byte {
	if ctx == nil {
		ctx = context.Background()
	}
	cur := append([]byte(nil), raw...)
	rules := e.matchingRules(tool, host, "before_send")
	for _, r := range rules {
		if ctx.Err() != nil {
			break
		}
		updated, err := e.executeMacro(ctx, r.Macro, cur)
		if err == nil && len(updated) > 0 {
			cur = updated
		}
	}
	reqPath := extractPath(cur)
	return e.jar.InjectIntoRaw(scheme, host, reqPath, cur)
}

// ProcessResponse captures Set-Cookie headers and runs on_status recovery macros (at most once).
func (e *Engine) ProcessResponse(tool, scheme, host string, reqRaw []byte, f *proxy.Flow, retryFn func([]byte) *proxy.Flow) *proxy.Flow {
	return e.ProcessResponseCtx(context.Background(), tool, scheme, host, reqRaw, f, retryFn)
}

func (e *Engine) getRefreshState(ruleID string) *ruleRefreshState {
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	if e.refreshSt == nil {
		e.refreshSt = make(map[string]*ruleRefreshState)
	}
	st, ok := e.refreshSt[ruleID]
	if !ok {
		st = &ruleRefreshState{}
		e.refreshSt[ruleID] = st
	}
	return st
}

// canReuseTargets returns true when a concurrent request failed using stale credentials
// and can apply the already-refreshed target values without triggering a second refresh.
func canReuseTargets(reqRaw []byte, st *ruleRefreshState) bool {
	if st.refreshedAt.IsZero() {
		return false
	}
	if len(st.lastTargets) == 0 {
		// Cookie-only macro: coalesce rapid bursts within 1s.
		return time.Since(st.refreshedAt) < time.Second
	}
	for _, t := range st.lastTargets {
		if t.val != "" && !bytes.Contains(reqRaw, []byte(t.val)) {
			return true
		}
	}
	return false
}

// ProcessResponseCtx captures Set-Cookie headers and runs on_status recovery macros using ctx.
func (e *Engine) ProcessResponseCtx(ctx context.Context, tool, scheme, host string, reqRaw []byte, f *proxy.Flow, retryFn func([]byte) *proxy.Flow) *proxy.Flow {
	if f == nil {
		return f
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(f.Response.Headers) > 0 {
		e.jar.CaptureFromResponse(scheme, host, f.Response.Headers)
	}
	if retryFn == nil || ctx.Err() != nil {
		return f
	}
	rules := e.matchingRules(tool, host, "on_status")
	for _, r := range rules {
		if ctx.Err() != nil {
			break
		}
		if !ruleMatchesResponse(r, f) {
			continue
		}
		st := e.getRefreshState(r.ID)
		st.mu.Lock()
		var updated []byte
		if canReuseTargets(reqRaw, st) {
			updated = append([]byte(nil), reqRaw...)
			for _, t := range st.lastTargets {
				updated = applyExtractedTarget(updated, t.targetType, t.targetKey, t.val)
			}
			st.mu.Unlock()
		} else {
			u, _, targets, err := e.runMacroWithTargets(ctx, r.Macro, reqRaw)
			if err != nil || len(u) == 0 {
				st.mu.Unlock()
				continue
			}
			st.lastTargets = targets
			st.refreshedAt = time.Now()
			st.mu.Unlock()
			updated = u
		}
		reqPath := extractPath(updated)
		updated = e.jar.InjectIntoRaw(scheme, host, reqPath, updated)
		retried := retryFn(updated)
		if retried != nil && len(retried.Response.Headers) > 0 {
			e.jar.CaptureFromResponse(scheme, host, retried.Response.Headers)
		}
		return retried
	}
	return f
}

// RunMacro executes a Macro manually and returns extracted variables + step logs.
func (e *Engine) RunMacro(ctx context.Context, m Macro, targetRaw []byte) ([]byte, map[string]string, error) {
	updated, vars, _, err := e.runMacroWithTargets(ctx, m, targetRaw)
	return updated, vars, err
}

func (e *Engine) runMacroWithTargets(ctx context.Context, m Macro, targetRaw []byte) ([]byte, map[string]string, []appliedTarget, error) {
	vars := make(map[string]string)
	var targets []appliedTarget
	cur := append([]byte(nil), targetRaw...)
	for i, step := range m.Steps {
		if strings.TrimSpace(step.Host) == "" || strings.TrimSpace(step.Raw) == "" {
			continue
		}
		scheme := step.Scheme
		if scheme == "" {
			scheme = "https"
		}
		e.mu.RLock()
		sender := e.sender
		e.mu.RUnlock()
		renderedHost := substituteMacroVars(step.Host, vars)
		renderedRaw := []byte(substituteMacroVars(step.Raw, vars))
		stepRaw := e.jar.InjectIntoRaw(scheme, renderedHost, extractPath(renderedRaw), renderedRaw)
		flow := sender.SendWithOptions(ctx, stepRaw, scheme, renderedHost, proxy.SendOptions{SkipMiddleware: true})
		if flow.Error != "" {
			return cur, vars, targets, fmt.Errorf("macro step %d (%s): %s", i+1, step.Name, flow.Error)
		}
		e.jar.CaptureFromResponse(scheme, renderedHost, flow.Response.Headers)
		val := extractValueFromFlow(step, flow)
		if val != "" {
			key := step.TargetKey
			if key == "" {
				key = fmt.Sprintf("step%d", i+1)
			}
			vars[key] = val
			cur = applyExtractedTarget(cur, step.TargetType, step.TargetKey, val)
			if step.TargetType != "" && step.TargetKey != "" {
				targets = append(targets, appliedTarget{targetType: step.TargetType, targetKey: step.TargetKey, val: val})
			}
		}
	}
	return cur, vars, targets, nil
}

func substituteMacroVars(src string, vars map[string]string) string {
	if len(vars) == 0 || src == "" {
		return src
	}
	out := src
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
		out = strings.ReplaceAll(out, "${"+k+"}", v)
	}
	return out
}

func (e *Engine) executeMacro(ctx context.Context, m Macro, targetRaw []byte) ([]byte, error) {
	updated, _, err := e.RunMacro(ctx, m, targetRaw)
	return updated, err
}

func (e *Engine) matchingRules(tool, host, trigger string) []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []Rule
	for _, r := range e.rules {
		if !r.Enabled || !strings.EqualFold(r.Trigger, trigger) {
			continue
		}
		if len(r.Tools) > 0 && tool != "" && !containsFold(r.Tools, tool) {
			continue
		}
		if r.ScopeHost != "" && !scope.Matches(hostWithoutPort(host), strings.ToLower(strings.TrimSpace(r.ScopeHost))) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

func ruleMatchesResponse(r Rule, f *proxy.Flow) bool {
	if len(r.MatchStatuses) > 0 {
		matched := slices.Contains(r.MatchStatuses, f.StatusCode)
		if !matched {
			return false
		}
	}
	if r.re != nil {
		decoded := f.Response.DecodedBody()
		if !r.re.Match(f.Response.Raw) && !r.re.Match(f.Response.Body) && !r.re.Match(decoded) {
			return false
		}
	}
	return len(r.MatchStatuses) > 0 || r.re != nil
}

func extractValueFromFlow(step MacroStep, f *proxy.Flow) string {
	switch strings.ToLower(strings.TrimSpace(step.ExtractType)) {
	case "regex":
		re, err := regexp.Compile(step.ExtractExpr)
		if err != nil {
			return ""
		}
		m := re.FindSubmatch(f.Response.Raw)
		if len(m) == 0 {
			if decoded := f.Response.DecodedBody(); len(decoded) > 0 {
				m = re.FindSubmatch(decoded)
			}
		}
		if len(m) >= 2 {
			return string(m[1])
		}
		if len(m) == 1 {
			return string(m[0])
		}
	case "header":
		return f.Response.Headers.Get(step.ExtractExpr)
	case "cookie":
		resp := &http.Response{Header: f.Response.Headers}
		for _, c := range resp.Cookies() {
			if c.Name == step.ExtractExpr {
				return c.Value
			}
		}
	case "json":
		var doc any
		if err := json.Unmarshal(f.Response.DecodedBody(), &doc); err != nil {
			return ""
		}
		cur := doc
		for seg := range strings.SplitSeq(strings.TrimSpace(step.ExtractExpr), ".") {
			if seg == "" {
				continue
			}
			m, ok := cur.(map[string]any)
			if !ok {
				return ""
			}
			cur, ok = m[seg]
			if !ok {
				return ""
			}
		}
		switch v := cur.(type) {
		case string:
			return v
		case nil:
			return ""
		default:
			return fmt.Sprint(v)
		}
	}
	return ""
}

func applyExtractedTarget(raw []byte, targetType, targetKey, val string) []byte {
	if targetKey == "" || val == "" {
		return raw
	}
	lines, sep, body, ok := splitRawHeadBody(raw)
	if !ok || len(lines) == 0 {
		return raw
	}
	switch strings.ToLower(strings.TrimSpace(targetType)) {
	case "header":
		safeKey := stripCRLF(targetKey)
		safeVal := stripCRLF(val)
		replaced := false
		for i := 1; i < len(lines); i++ {
			if k, _, ok := strings.Cut(lines[i], ":"); ok && strings.EqualFold(strings.TrimSpace(k), safeKey) {
				lines[i] = safeKey + ": " + safeVal
				replaced = true
				break
			}
		}
		if !replaced {
			lines = append(lines, safeKey+": "+safeVal)
		}
	case "cookie":
		safeKey := stripCRLF(targetKey)
		safeVal := stripCRLF(val)
		var nextLines []string
		cookieLineIdx := -1
		var order []string
		pairs := make(map[string]string)
		for i, ln := range lines {
			if i > 0 {
				if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "cookie") {
					for part := range strings.SplitSeq(strings.TrimSpace(v), ";") {
						part = strings.TrimSpace(part)
						if ck, cv, hasEq := strings.Cut(part, "="); hasEq {
							ck = strings.TrimSpace(ck)
							if _, exists := pairs[ck]; !exists {
								order = append(order, ck)
							}
							pairs[ck] = strings.TrimSpace(cv)
						}
					}
					if cookieLineIdx < 0 {
						cookieLineIdx = len(nextLines)
						nextLines = append(nextLines, ln)
					}
					continue
				}
			}
			nextLines = append(nextLines, ln)
		}
		if _, exists := pairs[safeKey]; !exists {
			order = append(order, safeKey)
		}
		pairs[safeKey] = safeVal
		parts := make([]string, 0, len(order))
		for _, ck := range order {
			parts = append(parts, ck+"="+pairs[ck])
		}
		merged := "Cookie: " + strings.Join(parts, "; ")
		if cookieLineIdx >= 0 {
			nextLines[cookieLineIdx] = merged
		} else {
			nextLines = append(nextLines, merged)
		}
		lines = nextLines
	case "query":
		reqParts := strings.SplitN(lines[0], " ", 3)
		if len(reqParts) >= 2 {
			u, err := url.Parse(reqParts[1])
			if err == nil {
				q := u.Query()
				q.Set(targetKey, val)
				u.RawQuery = q.Encode()
				reqParts[1] = u.RequestURI()
				lines[0] = strings.Join(reqParts, " ")
			}
		}
	case "body", "json":
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var doc map[string]any
			if err := json.Unmarshal(trimmed, &doc); err == nil && doc != nil {
				setNestedJSONKey(doc, targetKey, val)
				if nextJSON, merr := json.Marshal(doc); merr == nil {
					body = nextJSON
					return proxy.SyncRawContentLength(joinRawHeadBody(lines, sep, body))
				}
			}
		}
		form, err := url.ParseQuery(string(body))
		if err == nil {
			form.Set(targetKey, val)
			body = []byte(form.Encode())
		}
	}
	return proxy.SyncRawContentLength(joinRawHeadBody(lines, sep, body))
}

func stripCRLF(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

func setNestedJSONKey(doc map[string]any, dottedKey, val string) {
	parts := strings.Split(strings.TrimSpace(dottedKey), ".")
	cur := doc
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" {
			continue
		}
		sub, ok := cur[seg].(map[string]any)
		if !ok {
			sub = make(map[string]any)
			cur[seg] = sub
		}
		cur = sub
	}
	if last := parts[len(parts)-1]; last != "" {
		cur[last] = val
	}
}

func splitRawHeadBody(raw []byte) (lines []string, sep string, body []byte, ok bool) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return strings.Split(string(raw[:idx]), "\r\n"), "\r\n", raw[idx+4:], true
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return strings.Split(string(raw[:idx]), "\n"), "\n", raw[idx+2:], true
	}
	return nil, "", nil, false
}

func joinRawHeadBody(lines []string, sep string, body []byte) []byte {
	return append([]byte(strings.Join(lines, sep)+sep+sep), body...)
}

func extractPath(raw []byte) string {
	lineEnd := bytes.IndexAny(raw, "\r\n")
	if lineEnd <= 0 {
		return "/"
	}
	parts := strings.SplitN(string(raw[:lineEnd]), " ", 3)
	if len(parts) < 2 || parts[1] == "" {
		return "/"
	}
	return parts[1]
}
