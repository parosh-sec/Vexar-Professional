package proxy

import (
	"bytes"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Direction identifies which half of a transaction an intercepted item holds.
type Direction string

const (
	DirectionRequest  Direction = "request"
	DirectionResponse Direction = "response"
)

// Decision is the resolution the user (or a rule) applies to a held item.
type Decision int

const (
	// DecisionForward sends the item on, using EditedRaw when non-nil.
	DecisionForward Decision = iota
	// DecisionDrop abandons the transaction; the client receives a reset.
	DecisionDrop
)

// Held is a transaction paused by the interceptor awaiting a Decision. The
// resolve channel is buffered with capacity 1 so Resolve never blocks.
type Held struct {
	ID        int64     `json:"id"`
	Direction Direction `json:"direction"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Raw       []byte    `json:"raw"`

	resolve chan resolution
}

type resolution struct {
	decision  Decision
	editedRaw []byte
}

// Resolution carries the user's choice back to the paused round trip.
type Resolution struct {
	Decision  Decision
	EditedRaw []byte // when non-nil, replaces the on-the-wire bytes
	Held      bool   // true when the transaction was paused in the intercept queue
}

type ArmedRequest struct {
	Host  string `json:"host"`
	Path  string `json:"path"`
	Count int    `json:"count"`
}

// InterceptRule defines a conditional interception match or pass rule.
type InterceptRule struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Enabled   bool   `json:"enabled"`
	Direction string `json:"direction"` // "request", "response", "both"
	Field     string `json:"field"`     // "host", "path", "method", "url", "ext", "header", "body", "status", "mime"
	Operator  string `json:"operator"`  // "contains", "not_contains", "equals", "regex", "static_assets"
	Value     string `json:"value"`
	Action    string `json:"action"` // "intercept", "pass"
	compiled  *regexp.Regexp
}

// DefaultInterceptRules returns an enabled noise-suppression rule skipping common static assets.
func DefaultInterceptRules() []InterceptRule {
	return []InterceptRule{
		{
			ID:        "skip-static-assets",
			Name:      "Bypass static asset extensions (images, fonts, CSS)",
			Enabled:   true,
			Direction: "request",
			Field:     "ext",
			Operator:  "static_assets",
			Value:     "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map",
			Action:    "pass",
		},
	}
}

// ResponseHoldPolicy guards the response intercept queue from stalling on oversized
// or binary media downloads. MaxBytes == 0 disables the size cap.
type ResponseHoldPolicy struct {
	MaxBytes         int      `json:"maxBytes"`
	SkipMIMEPrefixes []string `json:"skipMimePrefixes"`
}

// DefaultResponseHoldPolicy skips responses larger than 2 MiB and common binary media types.
func DefaultResponseHoldPolicy() ResponseHoldPolicy {
	return ResponseHoldPolicy{
		MaxBytes: 2 * 1024 * 1024,
		SkipMIMEPrefixes: []string{
			"image/",
			"video/",
			"audio/",
			"font/",
			"application/octet-stream",
		},
	}
}

// Interceptor holds transactions when enabled and releases them once a
// Decision arrives. When disabled it passes everything through untouched.
//
// The zero value is not usable; construct with newInterceptor.
type Interceptor struct {
	mu                 sync.RWMutex
	enabled            bool
	interceptResponses bool
	responseOnce       map[int64]bool
	nextRequests       map[string]int
	rules              []InterceptRule
	respHoldPolicy     ResponseHoldPolicy

	pending map[int64]*Held
	// onHold is invoked (without locks held) whenever an item is queued, so
	// the UI layer can surface it. May be nil.
	onHold func(*Held)
}

func newInterceptor() *Interceptor {
	return &Interceptor{
		pending:        make(map[int64]*Held),
		responseOnce:   make(map[int64]bool),
		nextRequests:   make(map[string]int),
		rules:          DefaultInterceptRules(),
		respHoldPolicy: DefaultResponseHoldPolicy(),
	}
}

// SetResponseHoldPolicy updates automatic skip guards for held responses.
func (ic *Interceptor) SetResponseHoldPolicy(p ResponseHoldPolicy) {
	if p.MaxBytes < 0 {
		p.MaxBytes = 0
	}
	clean := make([]string, 0, len(p.SkipMIMEPrefixes))
	for _, pref := range p.SkipMIMEPrefixes {
		if t := strings.ToLower(strings.TrimSpace(pref)); t != "" {
			clean = append(clean, t)
		}
	}
	ic.mu.Lock()
	ic.respHoldPolicy = ResponseHoldPolicy{MaxBytes: p.MaxBytes, SkipMIMEPrefixes: clean}
	ic.mu.Unlock()
}

// ResponseHoldPolicy returns a copy of the active response hold policy.
func (ic *Interceptor) ResponseHoldPolicy() ResponseHoldPolicy {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	return ResponseHoldPolicy{
		MaxBytes:         ic.respHoldPolicy.MaxBytes,
		SkipMIMEPrefixes: append([]string(nil), ic.respHoldPolicy.SkipMIMEPrefixes...),
	}
}

func (ic *Interceptor) shouldSkipResponseHoldLocked(raw []byte) bool {
	p := ic.respHoldPolicy
	if p.MaxBytes > 0 && len(raw) > p.MaxBytes {
		return true
	}
	if len(p.SkipMIMEPrefixes) == 0 {
		return false
	}
	hdr := raw
	if before, _, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
		hdr = before
	} else if before, _, ok := bytes.Cut(raw, []byte("\n\n")); ok {
		hdr = before
	}
	for ln := range strings.SplitSeq(string(hdr), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.HasPrefix(strings.ToLower(ln), "content-type:") {
			ct := strings.ToLower(strings.TrimSpace(ln[len("content-type:"):]))
			if base, _, ok := strings.Cut(ct, ";"); ok {
				ct = strings.TrimSpace(base)
			}
			for _, pref := range p.SkipMIMEPrefixes {
				if strings.HasPrefix(ct, pref) {
					return true
				}
			}
			break
		}
	}
	return false
}

// SetRules replaces conditional intercept rules, compiling any regex patterns.
func (ic *Interceptor) SetRules(rules []InterceptRule) error {
	compiled := make([]InterceptRule, 0, len(rules))
	for _, r := range rules {
		if strings.EqualFold(r.Operator, "regex") && r.Value != "" {
			re, err := regexp.Compile("(?i)" + r.Value)
			if err != nil {
				return err
			}
			r.compiled = re
		}
		compiled = append(compiled, r)
	}
	ic.mu.Lock()
	ic.rules = compiled
	ic.mu.Unlock()
	return nil
}

// Rules returns a snapshot of the configured conditional intercept rules.
func (ic *Interceptor) Rules() []InterceptRule {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	out := make([]InterceptRule, len(ic.rules))
	copy(out, ic.rules)
	return out
}

func (ic *Interceptor) shouldHoldByRules(dir Direction, host, method, rawURL string, raw []byte) bool {
	var hasDirInterceptRule bool
	var matchedIntercept bool
	for _, r := range ic.rules {
		if !r.Enabled {
			continue
		}
		if r.Direction != "" && r.Direction != "both" && !strings.EqualFold(r.Direction, string(dir)) {
			continue
		}
		isPass := strings.EqualFold(r.Action, "pass")
		if !isPass {
			hasDirInterceptRule = true
		}
		if ruleMatches(r, dir, host, method, rawURL, raw) {
			if isPass {
				return false
			}
			matchedIntercept = true
		}
	}
	if hasDirInterceptRule {
		return matchedIntercept
	}
	return true
}

func ruleMatches(r InterceptRule, dir Direction, host, method, rawURL string, raw []byte) bool {
	if strings.EqualFold(r.Operator, "static_assets") || strings.EqualFold(r.Field, "ext") {
		path := rawURL
		if u, err := url.Parse(rawURL); err == nil {
			path = u.Path
		} else if q := strings.IndexByte(path, '?'); q >= 0 {
			path = path[:q]
		}
		dot := strings.LastIndexByte(path, '.')
		ext := ""
		if dot >= 0 {
			ext = strings.ToLower(path[dot+1:])
		}
		if strings.EqualFold(r.Operator, "static_assets") {
			if ext == "" {
				return false
			}
			list := r.Value
			if list == "" {
				list = "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map"
			}
			for candidate := range strings.SplitSeq(list, ",") {
				if strings.TrimSpace(strings.ToLower(candidate)) == ext {
					return true
				}
			}
			return false
		}
		return matchRuleOperator(r, "."+ext) || matchRuleOperator(r, ext)
	}

	var target string
	switch strings.ToLower(r.Field) {
	case "host":
		target = host
	case "method":
		target = method
	case "url":
		target = rawURL
	case "path":
		if u, err := url.Parse(rawURL); err == nil {
			target = u.RequestURI()
		} else {
			target = rawURL
		}
	case "header":
		if before, _, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
			target = string(before)
		} else {
			target = string(raw)
		}
	case "body":
		if _, after, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
			target = string(after)
		}
	case "status":
		if dir == DirectionResponse {
			first, _, _ := strings.Cut(string(raw), "\r\n")
			fields := strings.Fields(first)
			if len(fields) >= 2 {
				if _, err := strconv.Atoi(fields[1]); err == nil {
					target = fields[1]
				}
			}
		}
	case "mime":
		if before, _, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
			for ln := range strings.SplitSeq(string(before), "\r\n") {
				if strings.HasPrefix(strings.ToLower(ln), "content-type:") {
					target = strings.TrimSpace(ln[len("content-type:"):])
					break
				}
			}
		}
	default:
		target = rawURL
	}
	return matchRuleOperator(r, target)
}

func matchRuleOperator(r InterceptRule, target string) bool {
	val := r.Value
	switch strings.ToLower(r.Operator) {
	case "equals":
		return strings.EqualFold(target, val)
	case "not_contains":
		return !strings.Contains(strings.ToLower(target), strings.ToLower(val))
	case "regex":
		if r.compiled != nil {
			return r.compiled.MatchString(target)
		}
		re, err := regexp.Compile("(?i)" + val)
		return err == nil && re.MatchString(target)
	default: // contains
		return strings.Contains(strings.ToLower(target), strings.ToLower(val))
	}
}

func requestKey(host, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.ToLower(host) + " " + rawURL
	}
	return strings.ToLower(host) + " " + u.RequestURI()
}

// ArmNextRequest holds one future request to this exact authority and path/query.
func (ic *Interceptor) ArmNextRequest(host, path string) {
	ic.mu.Lock()
	ic.nextRequests[requestKey(host, path)]++
	ic.mu.Unlock()
}

func (ic *Interceptor) ArmedRequests() []ArmedRequest {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	out := make([]ArmedRequest, 0, len(ic.nextRequests))
	for key, count := range ic.nextRequests {
		host, path, _ := strings.Cut(key, " ")
		out = append(out, ArmedRequest{Host: host, Path: path, Count: count})
	}
	return out
}

func (ic *Interceptor) CancelArmedRequest(host, path string) {
	ic.mu.Lock()
	delete(ic.nextRequests, requestKey(host, path))
	ic.mu.Unlock()
}

// ResolveWithResponseIntercept forwards a held request and pauses only its response.
func (ic *Interceptor) ResolveWithResponseIntercept(id int64, editedRaw []byte) {
	ic.mu.Lock()
	h, ok := ic.pending[id]
	if !ok || h.Direction != DirectionRequest {
		ic.mu.Unlock()
		return
	}
	select {
	case h.resolve <- resolution{decision: DecisionForward, editedRaw: editedRaw}:
		ic.responseOnce[id] = true
	default:
	}
	ic.mu.Unlock()
}

func (ic *Interceptor) clearResponseIntercept(id int64) {
	ic.mu.Lock()
	delete(ic.responseOnce, id)
	ic.mu.Unlock()
}

// SetEnabled toggles request interception. Disabling it does not auto-forward
// already-held items; call ForwardAll for that.
func (ic *Interceptor) SetEnabled(v bool) {
	ic.mu.Lock()
	ic.enabled = v
	ic.mu.Unlock()
}

// SetInterceptResponses toggles whether responses are also held.
func (ic *Interceptor) SetInterceptResponses(v bool) {
	ic.mu.Lock()
	ic.interceptResponses = v
	ic.mu.Unlock()
}

func (ic *Interceptor) clearOneShot() {
	ic.mu.Lock()
	ic.responseOnce = make(map[int64]bool)
	ic.nextRequests = make(map[string]int)
	ic.mu.Unlock()
}

func (ic *Interceptor) ResponsesEnabled() bool {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	return ic.interceptResponses
}

// Enabled reports whether request interception is active.
func (ic *Interceptor) Enabled() bool {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	return ic.enabled
}

func (ic *Interceptor) setOnHold(fn func(*Held)) {
	ic.mu.Lock()
	ic.onHold = fn
	ic.mu.Unlock()
}

// hold blocks the calling round trip until a Decision is supplied for the
// given direction. When interception for that direction is off it returns a
// forward-through resolution immediately.
func (ic *Interceptor) hold(id int64, dir Direction, host, method, url string, raw []byte) Resolution {
	ic.mu.Lock()
	active := false
	oneShot := false
	if dir == DirectionRequest {
		key := requestKey(host, url)
		if ic.nextRequests[key] > 0 {
			ic.nextRequests[key]--
			if ic.nextRequests[key] == 0 {
				delete(ic.nextRequests, key)
			}
			active = true
			oneShot = true
		}
		active = active || ic.enabled
	} else {
		if ic.responseOnce[id] {
			active = true
			oneShot = true
		}
		active = active || ic.interceptResponses
		delete(ic.responseOnce, id)
	}
	if active && !oneShot && dir == DirectionResponse && ic.shouldSkipResponseHoldLocked(raw) {
		active = false
	}
	if active && !oneShot && !ic.shouldHoldByRules(dir, host, method, url, raw) {
		active = false
	}
	if !active {
		ic.mu.Unlock()
		return Resolution{Decision: DecisionForward}
	}
	h := &Held{
		ID:        id,
		Direction: dir,
		Host:      host,
		Method:    method,
		URL:       url,
		Raw:       raw,
		resolve:   make(chan resolution, 1),
	}
	ic.pending[id] = h
	onHold := ic.onHold
	ic.mu.Unlock()

	if onHold != nil {
		onHold(h)
	}

	r := <-h.resolve

	ic.mu.Lock()
	delete(ic.pending, id)
	ic.mu.Unlock()

	return Resolution{Decision: r.decision, EditedRaw: r.editedRaw, Held: true}
}

// Resolve applies a Decision to a held item. editedRaw may be nil to forward
// the original bytes. It is a no-op if the id is unknown or already resolved.
func (ic *Interceptor) Resolve(id int64, decision Decision, editedRaw []byte) {
	ic.mu.RLock()
	h, ok := ic.pending[id]
	ic.mu.RUnlock()
	if !ok {
		return
	}
	select {
	case h.resolve <- resolution{decision: decision, editedRaw: editedRaw}:
		if decision == DecisionDrop {
			ic.mu.Lock()
			delete(ic.responseOnce, id)
			ic.mu.Unlock()
		}
	default:
		// Already resolved; ignore the duplicate.
	}
}

// ForwardAll releases every held item with a plain forward decision.
func (ic *Interceptor) ForwardAll() {
	ic.mu.RLock()
	ids := make([]int64, 0, len(ic.pending))
	for id := range ic.pending {
		ids = append(ids, id)
	}
	ic.mu.RUnlock()
	for _, id := range ids {
		ic.Resolve(id, DecisionForward, nil)
	}
}

// Pending returns a snapshot of currently held items.
func (ic *Interceptor) Pending() []*Held {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	out := make([]*Held, 0, len(ic.pending))
	for _, h := range ic.pending {
		out = append(out, h)
	}
	return out
}
