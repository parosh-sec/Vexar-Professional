// Package scanner runs lightweight passive checks over captured flows and
// surfaces security-relevant findings (missing hardening headers, insecure
// cookies, version disclosure, permissive CORS). Passive means it only
// inspects traffic the operator already generated — it never sends requests of
// its own.
package scanner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// Severity ranks a finding.
type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Finding is one detected issue.
type Finding struct {
	ID               int64    `json:"id"`
	RuleID           string   `json:"ruleId,omitempty"`
	Confidence       string   `json:"confidence,omitempty"`
	Severity         Severity `json:"severity"`
	Title            string   `json:"title"`
	Detail           string   `json:"detail"`
	Host             string   `json:"host"`
	URL              string   `json:"url"`
	FlowID           int64    `json:"flowId"`
	ScanTrafficID    int64    `json:"scanTrafficId,omitempty"`
	ScanTaskID       string   `json:"scanTaskId,omitempty"`
	EvidenceIDs      []int64  `json:"evidenceIds,omitempty"`
	ConfidenceReason string   `json:"confidenceReason,omitempty"`
	// Kind separates passive observations and unverified leads from tested issues.
	Kind        string `json:"kind,omitempty"`
	Occurrences int    `json:"occurrences,omitempty"`
	// Source is "ai" for findings an AI assistant recorded through the MCP
	// endpoint; empty for VEXAR's own scanners.
	Source string `json:"source,omitempty"`
	// Status is the operator's triage state. Empty means "new".
	Status Status `json:"status,omitempty"`
}

// Status is a finding's triage state in the findings workflow.
type Status string

const (
	StatusNew       Status = "new"
	StatusConfirmed Status = "confirmed"
	StatusResolved  Status = "resolved"
	StatusFalsePos  Status = "false-positive"
)

type trackedCanary struct {
	sourceURL string
	param     string
}

// Scanner accumulates de-duplicated findings across inspected flows.
type Scanner struct {
	mu          sync.Mutex
	seq         int64
	seen        map[string]*Finding
	findings    []*Finding
	onFind      func(Finding)
	canaries    map[string]trackedCanary
	canaryOrder []string
	customRules []CustomRule
	// variants tracks prior responses per host+path for cross-flow
	// comparison checks (Referer/UA/XFF-dependent responses).
	variants     map[string][]variantObs
	variantOrder []string
	// passwords tracks submitted password values (hash -> plaintext, bounded)
	// so a later response leaking one can be flagged.
	passwords    map[string]string
	passwordKeys []string
	// httpsHosts records hosts ever seen over HTTPS (downgrade check).
	httpsHosts map[string]bool
}

type variantObs struct {
	referer string
	ua      string
	xff     string
	status  int
	bodyLen int
}

const maxTrackedCanaries = 4096

// TrackCanary records a unique benign canary token sent in an active probe so
// passive inspection can detect second-order / stored reflection in other flows.
func (s *Scanner) TrackCanary(token, sourceURL, param string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canaries == nil {
		s.canaries = make(map[string]trackedCanary)
	}
	if _, exists := s.canaries[token]; !exists {
		if len(s.canaryOrder) >= maxTrackedCanaries {
			evict := s.canaryOrder[0]
			s.canaryOrder = s.canaryOrder[1:]
			delete(s.canaries, evict)
		}
		s.canaryOrder = append(s.canaryOrder, token)
	}
	s.canaries[token] = trackedCanary{sourceURL: sourceURL, param: param}
}

// New returns an empty scanner.
func New() *Scanner {
	return &Scanner{seen: make(map[string]*Finding)}
}

// OnFinding registers a callback fired once per newly recorded finding.
func (s *Scanner) OnFinding(fn func(Finding)) {
	s.mu.Lock()
	s.onFind = fn
	s.mu.Unlock()
}

// candidate is a potential finding before host/dedup context is attached.
type candidate struct {
	sev    Severity
	title  string
	detail string
}

// Inspect runs the passive checks against a completed flow and records any new
// findings. Passive observations are consolidated per host; their first flow
// stays as the example and Occurrences counts how often the rule was seen.
func (s *Scanner) Inspect(f *proxy.Flow) {
	// Empty cache-validation and no-content responses are not standalone pages;
	// treating each missing header as a new observation creates noise.
	if f == nil || f.Error != "" || f.StatusCode == 0 || f.StatusCode == http.StatusNoContent || f.StatusCode == http.StatusNotModified {
		return
	}
	cands := runChecks(f)
	s.mu.Lock()
	hasCanaries := len(s.canaries) > 0
	var custom []CustomRule
	if len(s.customRules) > 0 {
		custom = append([]CustomRule(nil), s.customRules...)
	}
	s.mu.Unlock()
	if len(custom) > 0 {
		cands = append(cands, evaluateCustomRules(f, custom)...)
	}
	if hasCanaries && f.Response.Body != nil {
		ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
		if strings.Contains(ct, "html") || strings.Contains(ct, "javascript") || strings.Contains(ct, "xml") {
			bodyStr := f.Response.DecodedBodyString()
			s.mu.Lock()
			for tok, info := range s.canaries {
				if info.sourceURL != f.URL && strings.Contains(bodyStr, tok) {
					cands = append(cands, candidate{
						High,
						"Potential stored XSS (canary reflected across flow)",
						"Canary token " + tok + " injected via parameter '" + info.param + "' at " + info.sourceURL + " appeared on " + f.URL + ".",
					})
				}
			}
			s.mu.Unlock()
		}
	}
	cands = append(cands, s.variantCandidates(f)...)
	cands = append(cands, s.statefulCandidates(f)...)

	if len(cands) == 0 {
		return
	}
	host := hostOnly(f.Host)

	s.mu.Lock()
	var fresh []Finding
	for _, c := range cands {
		key := passiveKey(c.title, host, c.detail, f.URL)
		if previous := s.seen[key]; previous != nil {
			previous.Occurrences++
			continue
		}
		s.seq++
		fnd := &Finding{
			ID: s.seq, Severity: c.sev, Title: c.title, Detail: c.detail,
			Host: f.Host, URL: f.URL, FlowID: f.ID, Kind: passiveKind(c.title), Occurrences: 1,
			RuleID: stableRuleID("passive", c.title), Confidence: passiveConfidence(c.title),
		}
		s.seen[key] = fnd
		s.findings = append(s.findings, fnd)
		fresh = append(fresh, *fnd)
	}
	cb := s.onFind
	s.mu.Unlock()

	if cb != nil {
		for _, fnd := range fresh {
			cb(fnd)
		}
	}
}

// Add records an externally-produced finding (e.g. from the active scanner)
// through the same dedup pipeline as passive checks, so it appears in the same
// list and fires OnFinding. The finding's ID is assigned here. It returns
// false when a matching finding (same severity, title, host and URL) already exists.
func (s *Scanner) Add(f Finding) bool {
	_, inserted, _ := s.AddDetailed(f)
	return inserted
}

// AddDetailed is Add plus the outcome callers need for honest counters: the
// stored finding and whether it was newly inserted or promoted an existing
// record (confidence/kind upgraded). A plain duplicate reports neither, so a
// scan job never counts findings that are not represented in the store.
func (s *Scanner) AddDetailed(f Finding) (stored Finding, inserted bool, promoted bool) {
	host := hostOnly(f.Host)
	key := dedupKey(f.Severity, f.Title, host, f.URL)

	s.mu.Lock()
	if previous := s.seen[key]; previous != nil {
		previous.Occurrences++
		promoted = confidenceRank(f.Confidence) > confidenceRank(previous.Confidence)
		if promoted {
			previous.Confidence, previous.ConfidenceReason, previous.Kind = f.Confidence, f.ConfidenceReason, f.Kind
			previous.Detail, previous.ScanTrafficID, previous.ScanTaskID = f.Detail, f.ScanTrafficID, f.ScanTaskID
			previous.EvidenceIDs = append([]int64(nil), f.EvidenceIDs...)
		}
		updated, cb := *previous, s.onFind
		s.mu.Unlock()
		if promoted && cb != nil {
			cb(updated)
		}
		return updated, false, promoted
	}
	s.seq++
	f.ID = s.seq
	if f.Occurrences == 0 {
		f.Occurrences = 1
	}
	if f.RuleID == "" && f.Source != "ai" {
		f.RuleID = stableRuleID("active", f.Title)
	}
	stored = f
	s.seen[key] = &stored
	s.findings = append(s.findings, &stored)
	cb := s.onFind
	s.mu.Unlock()

	if cb != nil {
		cb(stored)
	}
	return stored, true, false
}

func confidenceRank(value string) int {
	switch value {
	case "observed":
		return 1
	case "tentative":
		return 2
	case "firm":
		return 3
	case "certain":
		return 4
	default:
		return 0
	}
}

// Findings returns a copy of all recorded findings.
func (s *Scanner) Findings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, len(s.findings))
	for i, f := range s.findings {
		out[i] = *f
	}
	return out
}

// SetStatus moves a finding through the triage workflow. Empty status means
// "new". It returns false for unknown IDs or invalid statuses.
func (s *Scanner) SetStatus(id int64, st Status) bool {
	switch st {
	case "", StatusNew, StatusConfirmed, StatusResolved, StatusFalsePos:
	default:
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.findings {
		if f.ID == id {
			f.Status = st
			return true
		}
	}
	return false
}

// dedupKey identifies "the same issue": severity + title + host + URL, so the
// same missing header on two different paths records two findings instead of
// collapsing into one.
func dedupKey(sev Severity, title, host, url string) string {
	return "issue|" + string(sev) + "|" + title + "|" + host + "|" + url
}

func passiveKind(title string) string {
	if strings.HasPrefix(title, "Potential DOM-based XSS") {
		return "lead"
	}
	return "observation"
}

func passiveConfidence(title string) string {
	if strings.HasPrefix(title, "Potential DOM-based XSS") {
		return "tentative"
	}
	return "observed"
}

func stableRuleID(prefix, title string) string {
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteByte('.')
	separator := false
	for _, r := range strings.ToLower(title) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if separator && b.Len() > len(prefix)+1 {
				b.WriteByte('-')
			}
			separator = false
			b.WriteRune(r)
		} else {
			separator = true
		}
	}
	return b.String()
}

func isPassiveTitle(title string) bool {
	for _, prefix := range []string{"Missing ", "Cookie without ", "Permissive CORS", "Version disclosure", "Potential DOM-based XSS"} {
		if strings.HasPrefix(title, prefix) {
			return true
		}
	}
	return false
}

func passiveKey(title, host, detail, url string) string {
	key := "passive|" + title + "|" + host
	if strings.HasPrefix(title, "Cookie without") || strings.HasPrefix(title, "Version disclosure") {
		return key + "|" + detail
	}
	if strings.HasPrefix(title, "Potential DOM-based XSS") {
		return key + "|" + url
	}
	return key
}

// Clear discards all findings and dedup state.
func (s *Scanner) Clear() {
	s.mu.Lock()
	s.findings = nil
	s.seen = make(map[string]*Finding)
	s.seq = 0
	s.mu.Unlock()
}

// Restore replaces saved findings without changing their IDs or triage state.
func (s *Scanner) Restore(saved []Finding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = nil
	s.seen = make(map[string]*Finding, len(saved))
	s.seq = 0
	for _, f := range saved {
		if f.ID <= 0 {
			continue
		}
		if f.ID > s.seq {
			s.seq = f.ID
		}
		if f.Kind == "" && f.Source != "ai" && isPassiveTitle(f.Title) {
			f.Kind = passiveKind(f.Title)
		}
		if f.RuleID == "" && f.Source != "ai" {
			prefix := "active"
			if f.Kind == "observation" || f.Kind == "lead" {
				prefix = "passive"
			}
			f.RuleID = stableRuleID(prefix, f.Title)
		}
		if f.Confidence == "" && (f.Kind == "observation" || f.Kind == "lead") {
			f.Confidence = passiveConfidence(f.Title)
		}
		key := dedupKey(f.Severity, f.Title, hostOnly(f.Host), f.URL)
		if f.Kind == "observation" || f.Kind == "lead" {
			key = passiveKey(f.Title, hostOnly(f.Host), f.Detail, f.URL)
		}
		if previous := s.seen[key]; previous != nil {
			previous.Occurrences += max(1, f.Occurrences)
			continue
		}
		copyFinding := f
		if copyFinding.Occurrences == 0 {
			copyFinding.Occurrences = 1
		}
		s.seen[key] = &copyFinding
		s.findings = append(s.findings, &copyFinding)
	}
}

var (
	versionRe  = regexp.MustCompile(`\d+(\.\d+)+`)
	urlTokenRe = regexp.MustCompile(`(?i)(?:^|[?&])(?:jwt|token|access_token|id_token|refresh_token|api_key|apikey|secret|session_id)=([^&#\s]+)`)
)

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var ent float64
	n := float64(len(s))
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// runChecks is the passive rule set. Each returns zero or more candidates.
func runChecks(f *proxy.Flow) []candidate {
	h := f.Response.Headers
	var out []candidate
	isHTML := strings.Contains(strings.ToLower(h.Get("Content-Type")), "text/html")
	isHTTPS := f.Scheme == "https"

	if h.Get("X-Content-Type-Options") == "" {
		out = append(out, candidate{Low, "Missing X-Content-Type-Options",
			"Response has no 'X-Content-Type-Options: nosniff'; browsers may MIME-sniff the body."})
	}
	if isHTML && h.Get("Content-Security-Policy") == "" {
		out = append(out, candidate{Medium, "Missing Content-Security-Policy",
			"HTML response has no Content-Security-Policy header, weakening XSS mitigation."})
	}
	if isHTML && h.Get("X-Frame-Options") == "" &&
		!strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors") {
		out = append(out, candidate{Low, "Missing clickjacking protection",
			"No X-Frame-Options and no CSP frame-ancestors directive; page may be framed."})
	}
	if isHTTPS && h.Get("Strict-Transport-Security") == "" {
		out = append(out, candidate{Medium, "Missing HSTS",
			"HTTPS response has no Strict-Transport-Security header."})
	}
	// Upstream TLS certificate observations (captured at handshake time).
	if isHTTPS && f.TLS != nil {
		t := f.TLS
		now := f.Started
		if now.IsZero() {
			now = time.Now()
		}
		switch {
		case !t.NotAfter.IsZero() && now.After(t.NotAfter):
			out = append(out, candidate{High, "TLS certificate expired",
				"Upstream certificate expired at " + t.NotAfter.Format(time.RFC3339) + " (subject " + t.Subject + ", serial " + t.Serial + ")."})
		case !t.NotBefore.IsZero() && now.Before(t.NotBefore):
			out = append(out, candidate{Medium, "TLS certificate is not yet valid",
				"Upstream certificate is not valid before " + t.NotBefore.Format(time.RFC3339) + " (subject " + t.Subject + ")."})
		case !t.NotAfter.IsZero() && t.NotAfter.Sub(now) < 14*24*time.Hour:
			out = append(out, candidate{Low, "TLS certificate expires soon",
				"Upstream certificate expires at " + t.NotAfter.Format(time.RFC3339) + " (subject " + t.Subject + ")."})
		}
		if t.Subject != "" && t.Subject == t.Issuer {
			out = append(out, candidate{Medium, "TLS certificate is self-signed",
				"Upstream certificate for " + t.Subject + " is self-signed (issuer equals subject)."})
		}
		if host := hostOnly(f.Host); host != "" && !certMatchesHost(t, host) {
			out = append(out, candidate{Medium, "TLS certificate does not match host",
				"Upstream certificate SANs do not cover " + host + " (subject " + t.Subject + ")."})
		}
		if t.Version == "TLS 1.0" || t.Version == "TLS 1.1" || t.Version == "SSL 3.0" {
			out = append(out, candidate{Low, "Obsolete TLS protocol version",
				"Upstream negotiated obsolete protocol " + t.Version + "."})
		}
	}
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if !c.HttpOnly {
			out = append(out, candidate{Low, "Cookie without HttpOnly",
				"A Set-Cookie is missing the HttpOnly flag: " + c.Name})
		}
		if isHTTPS && !c.Secure {
			out = append(out, candidate{Low, "Cookie without Secure",
				"A Set-Cookie over HTTPS is missing the Secure flag: " + c.Name})
		}
		if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			out = append(out, candidate{Medium, "Cookie with SameSite=None without Secure",
				"Set-Cookie sets SameSite=None without the Secure flag: " + c.Name})
		} else if (c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode) && isSessionCookieName(c.Name) {
			out = append(out, candidate{Low, "Cookie without explicit SameSite",
				"Session-like Set-Cookie lacks SameSite attribute: " + c.Name})
		}
		if isSessionCookieName(c.Name) && c.Value != "" && (len(c.Value) < 12 || shannonEntropy(c.Value) < 2.6) {
			out = append(out, candidate{Medium, "Weak or low-entropy session cookie value",
				fmt.Sprintf("Session-like cookie %s has short length (%d) or low entropy (%.2f bits/char); check PRNG/signing strength.", c.Name, len(c.Value), shannonEntropy(c.Value))})
		}
	}
	if m := urlTokenRe.FindStringSubmatch(f.Path); len(m) > 1 && len(m[1]) >= 8 {
		out = append(out, candidate{High, "Sensitive credential or token in URL query string",
			"A token/credential parameter appears in the request URL query string, which may leak via browser history, server logs, and Referer headers."})
	}
	if f.StatusCode == http.StatusSwitchingProtocols &&
		strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket") &&
		f.Request.Headers.Get("Cookie") != "" && f.Request.Headers.Get("Origin") != "" {
		out = append(out, candidate{Low, "WebSocket handshake uses cookie authentication",
			"WebSocket upgrade authenticated via cookies; verify server enforces Origin allowlisting to prevent CSWSH."})
	}
	if acao := h.Get("Access-Control-Allow-Origin"); acao == "*" {
		out = append(out, candidate{Info, "Permissive CORS",
			"Access-Control-Allow-Origin is '*', allowing any origin to read responses."})
	}
	for _, hdr := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if v := h.Get(hdr); v != "" && versionRe.MatchString(v) {
			out = append(out, candidate{Info, "Version disclosure via " + hdr,
				hdr + " header reveals software version: " + v})
		}
	}
	// --- Extended passive checks ---
	bodyStr := ""
	bodyLoaded := false
	responseBody := func() string {
		if !bodyLoaded {
			bodyStr = f.Response.DecodedBodyString()
			bodyLoaded = true
		}
		return bodyStr
	}
	pathOnly := f.Path
	if i := strings.IndexByte(pathOnly, '?'); i >= 0 {
		pathOnly = pathOnly[:i]
	}
	lowerPath := strings.ToLower(pathOnly)

	// CORS: reflected arbitrary origin (ACAO echoes the request Origin of a
	// different host). Wildcard ACAO is handled above.
	if origin := f.Request.Headers.Get("Origin"); origin != "" {
		if acao := h.Get("Access-Control-Allow-Origin"); acao == origin && !strings.Contains(origin, hostOnly(f.Host)) {
			sev := Medium
			if strings.EqualFold(strings.TrimSpace(h.Get("Access-Control-Allow-Credentials")), "true") {
				sev = High
			}
			out = append(out, candidate{sev, "Cross-origin resource sharing: arbitrary origin trusted",
				"Response reflects arbitrary Origin " + origin + " in Access-Control-Allow-Origin" + map[bool]string{true: " with credentials allowed", false: ""}[sev == High] + "."})
		}
	}
	// Dangerous methods observed in captured traffic.
	if strings.EqualFold(f.Method, "TRACE") {
		out = append(out, candidate{Info, "HTTP TRACE method is enabled (observed)", "TRACE requests were observed; TRACE can enable XST against HttpOnly cookies."})
	}
	if strings.EqualFold(f.Method, "PUT") {
		out = append(out, candidate{Medium, "HTTP PUT method is enabled (observed)", "PUT requests were observed for this host/path; verify write access is intended."})
	}
	// ASP.NET tracing endpoint served successfully.
	if strings.Contains(lowerPath, "trace.axd") && f.StatusCode == http.StatusOK {
		out = append(out, candidate{High, "ASP.NET tracing enabled", "trace.axd returned 200; ASP.NET tracing may disclose request/response details."})
	}
	// ASP.NET debug error pages and Web.config disclosure.
	if aspNetDebugRE.MatchString(responseBody()) {
		out = append(out, candidate{Medium, "ASP.NET debugging enabled",
			"Response is an ASP.NET error page revealing framework/stack details; verify <compilation debug> is disabled in production."})
	}
	if strings.HasSuffix(lowerPath, "web.config") && f.StatusCode == http.StatusOK {
		out = append(out, candidate{Medium, "Web.config file disclosed",
			"Web.config served successfully; configuration may disclose credentials and debug settings."})
	}
	// Cleartext password submission over HTTP.
	if f.Scheme == "http" && f.Request.Body != nil {
		reqBody := string(f.Request.Body)
		if cleartextPasswordRE.MatchString(reqBody) {
			out = append(out, candidate{High, "Cleartext submission of password", "Password submitted over unencrypted HTTP; credentials are exposed on the wire."})
		}
	}
	// Password value in URL query string + SQL statements in parameters.
	if u, err := url.Parse(f.Path); err == nil {
		q := u.Query()
		for name, vals := range q {
			lname := strings.ToLower(name)
			if (lname == "password" || lname == "passwd" || lname == "pwd") && len(vals) > 0 && vals[0] != "" {
				out = append(out, candidate{Low, "Password value in URL query string", "Password parameter '" + name + "' appears in the URL query string."})
			}
			for _, v := range vals {
				if sqlStatementRE.MatchString(v) {
					out = append(out, candidate{Medium, "SQL statement in request parameter", "Request parameter '" + name + "' contains what appears to be a SQL statement."})
					break
				}
			}
		}
	}
	// Duplicate cookies, parent-domain scoping, password cookies.
	{
		seenNames := map[string]int{}
		host := hostOnly(f.Host)
		for _, c := range (&http.Response{Header: h}).Cookies() {
			seenNames[strings.ToLower(c.Name)]++
			if c.Domain != "" && strings.HasSuffix(host, "."+c.Domain) && host != c.Domain {
				out = append(out, candidate{Low, "Cookie scoped to parent domain",
					"Set-Cookie '" + c.Name + "' is scoped to parent domain " + c.Domain + "."})
			}
			if c.Value != "" && strings.Contains(strings.ToLower(c.Name), "pass") {
				out = append(out, candidate{Medium, "Password value set in cookie", "Cookie '" + c.Name + "' appears to store a password value."})
			}
		}
		for name, n := range seenNames {
			if n > 1 {
				out = append(out, candidate{Info, "Duplicate cookies set", "Cookie '" + name + "' was set " + fmt.Sprint(n) + " times in one response."})
			}
		}
	}
	// Body-based observations (only computed when a rule needs them).
	if strings.Contains(responseBody(), "Index of /") {
		out = append(out, candidate{Low, "Directory listing", "Response appears to be a directory listing."})
	}
	if isHTTPS {
		if strings.Contains(strings.ToLower(h.Get("Cache-Control")), "public") {
			out = append(out, candidate{Info, "Cacheable HTTPS response", "HTTPS response carries Cache-Control: public; verify it does not vary by user."})
		}
		if isHTML && mixedContentRE.MatchString(responseBody()) {
			out = append(out, candidate{Info, "Mixed content", "HTTPS page references insecure http:// subresources."})
		}
	}
	if isHTML && !strings.Contains(strings.ToLower(h.Get("Content-Type")), "charset=") {
		body := responseBody()
		if len(body) > 2048 {
			body = body[:2048]
		}
		// Only flag when non-ASCII bytes make interpretation charset-
		// dependent; pure-ASCII pages render identically either way and
		// flagging them is noise (existing hardened-response behaviour).
		hasNonASCII := false
		for i := 0; i < len(body); i++ {
			if body[i] >= 0x80 {
				hasNonASCII = true
				break
			}
		}
		if hasNonASCII && !charsetMetaRE.MatchString(body) {
			out = append(out, candidate{Info, "HTML does not specify charset", "HTML response with non-ASCII content declares no charset; sniffing/encoding attacks may be possible."})
		}
	}
	// GraphQL / OpenAPI discovery (passive observations).
	if f.StatusCode == http.StatusOK {
		if strings.Contains(lowerPath, "graphql") {
			out = append(out, candidate{Info, "GraphQL endpoint found", "GraphQL endpoint responded successfully at " + pathOnly + "."})
			if f.Request.Body != nil && strings.Contains(string(f.Request.Body), "__schema") {
				out = append(out, candidate{Low, "GraphQL introspection enabled", "GraphQL introspection query observed in request body."})
			}
		}
		if strings.Contains(lowerPath, "jwks") && strings.Contains(lowerPath, ".json") {
			out = append(out, candidate{Info, "Json Web Key Set disclosed", "JWKS document served at " + pathOnly + "; public keys are intended to be public, but verify no private material is exposed."})
		}
		if strings.Contains(lowerPath, "private") && (strings.HasSuffix(lowerPath, ".pem") || strings.HasSuffix(lowerPath, ".key")) {
			out = append(out, candidate{High, "JWT private key disclosed", "Private key material appears fetchable at " + pathOnly + "."})
		}
		for _, p := range []string{"/v2/api-docs", "/v3/api-docs", "/swagger.json", "/openapi.json", "/swagger-ui"} {
			if strings.Contains(lowerPath, p) {
				out = append(out, candidate{Info, "OpenAPI definition found (passive scan check)", "OpenAPI/Swagger definition served at " + pathOnly + "."})
				break
			}
		}
	}
	// JWT with alg=none observed in captured traffic.
	if auth := f.Request.Headers.Get("Authorization"); auth != "" {
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		token = strings.TrimSpace(strings.TrimPrefix(token, "bearer "))
		if parts := strings.Split(token, "."); len(parts) == 3 {
			if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
				var hdr map[string]any
				if json.Unmarshal(raw, &hdr) == nil {
					if alg, _ := hdr["alg"].(string); strings.EqualFold(alg, "none") || strings.EqualFold(alg, "null") {
						out = append(out, candidate{High, "JWT none algorithm supported", "Captured JWT uses alg=" + alg + "; verify the server rejects unsigned tokens."})
					}
				}
			}
		}
	}

	// --- Passive long tail (single-flow observations) ---
	if loc := h.Get("Location"); len(loc) > 1000 {
		out = append(out, candidate{Info, "Long redirection response",
			"Location header is unusually long (" + fmt.Sprint(len(loc)) + " bytes); verify it does not embed sensitive data."})
	}
	if len(h.Values("Content-Type")) > 1 {
		out = append(out, candidate{Info, "Multiple content types specified",
			"Response carries multiple Content-Type headers, which may confuse downstream parsers."})
	}
	if ct := h.Get("Content-Type"); strings.Contains(strings.ToLower(ct), "json") {
		body := strings.TrimSpace(responseBody())
		if body != "" && !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") {
			out = append(out, candidate{Low, "Content type incorrectly stated",
				"Content-Type claims JSON but the body does not look like JSON."})
		}
	}
	if isHTML {
		if m := charsetParamRE.FindStringSubmatch(h.Get("Content-Type")); m != nil {
			if !knownCharsets[strings.ToLower(m[1])] {
				out = append(out, candidate{Info, "HTML uses unrecognized charset",
					"Content-Type declares unrecognized charset '" + m[1] + "'."})
			}
		}
	}
	if lowerPath == "/robots.txt" && f.StatusCode == http.StatusOK {
		out = append(out, candidate{Info, "Robots.txt file", "robots.txt is served; review Disallow entries for sensitive paths."})
	}
	if u, err := url.Parse(f.Path); err == nil {
		for name, vals := range u.Query() {
			for _, v := range vals {
				if looksBase64Text(v) {
					out = append(out, candidate{Info, "Base64-encoded data in parameter",
						"Parameter '" + name + "' contains Base64-encoded printable data; verify it does not carry sensitive values."})
					break
				}
			}
		}
	}
	if isHTML && f.Scheme == "https" {
		for _, m := range crossDomainScriptRE.FindAllStringSubmatch(responseBody(), -1) {
			if !strings.Contains(strings.ToLower(m[1]), hostOnly(f.Host)) {
				out = append(out, candidate{Info, "Cross-domain script include",
					"Page includes script from another origin: " + m[1] + "."})
				break
			}
		}
	}
	if strings.EqualFold(f.Method, "POST") {
		if origin := f.Request.Headers.Get("Origin"); origin != "" && !strings.Contains(origin, hostOnly(f.Host)) {
			out = append(out, candidate{Info, "Cross-domain POST",
				"POST received with cross-origin Origin " + origin + "; verify CSRF protections."})
		}
	}
	// Referer leakage: token-bearing URL redirecting cross-domain.
	if f.StatusCode >= 300 && f.StatusCode < 400 {
		if loc := h.Get("Location"); loc != "" && urlTokenRe.MatchString(f.Path) {
			if lh := redirectHost(loc); lh != "" && !strings.EqualFold(lh, hostOnly(f.Host)) {
				out = append(out, candidate{Low, "Cross-domain Referer leakage",
					"Token-bearing URL redirects cross-domain to " + lh + "; the Referer header will leak the token URL."})
			}
		}
	}

	out = append(out, domXSS(f)...)
	out = append(out, domPassiveExtras(f)...)
	out = append(out, checkCSRF(f)...)
	out = append(out, phaseECandidates(f)...)
	return out
}

var (
	charsetParamRE      = regexp.MustCompile(`(?i)charset=([^\s;]+)`)
	crossDomainScriptRE = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']https?://([^"/'\s]+)`)
	base64TextRE        = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{20,}$`)
	jsonPasswordValueRE = regexp.MustCompile(`(?i)"(?:password|passwd|pwd)"\s*:\s*"([^"]{3,})"`)
	formPasswordValueRE = regexp.MustCompile(`(?i)(?:password|passwd|pwd)=([^&\s]{3,})`)
)

var knownCharsets = map[string]bool{
	"utf-8": true, "utf8": true, "utf-16": true, "utf-16le": true, "utf-16be": true,
	"iso-8859-1": true, "iso-8859-2": true, "windows-1252": true, "us-ascii": true,
	"ascii": true, "shift_jis": true, "euc-jp": true, "gb2312": true, "gbk": true,
	"iso-2022-jp": true, "koi8-r": true, "x-user-defined": true,
}

// looksBase64Text reports whether v decodes (std or raw-url base64) to
// printable ASCII text of reasonable length.
func looksBase64Text(v string) bool {
	if !base64TextRE.MatchString(v) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "="))
		if err != nil {
			return false
		}
	}
	if len(raw) < 8 {
		return false
	}
	for _, b := range raw {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func redirectHost(loc string) string {
	if u, err := url.Parse(loc); err == nil {
		return u.Hostname()
	}
	return ""
}

// extractPasswordValues pulls password-ish values from form or JSON bodies.
func extractPasswordValues(body []byte) []string {
	s := string(body)
	var out []string
	for _, m := range jsonPasswordValueRE.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	for _, m := range formPasswordValueRE.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

const maxTrackedPasswords = 128

// statefulCandidates implements cross-flow passive checks: password values
// returned in later responses, and HTTP use for a host previously seen
// over HTTPS.
func (s *Scanner) statefulCandidates(f *proxy.Flow) []candidate {
	if f == nil || f.Error != "" || f.StatusCode == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.passwords == nil {
		s.passwords = map[string]string{}
		s.httpsHosts = map[string]bool{}
	}
	host := hostOnly(f.Host)
	var out []candidate

	if f.Scheme == "https" {
		s.httpsHosts[host] = true
	} else if s.httpsHosts[host] {
		out = append(out, candidate{Info, "Unencrypted communications",
			"Host " + host + " was previously seen over HTTPS but this request used cleartext HTTP."})
	}

	// Password returned in a later response (not the submitting flow).
	respBody := f.Response.DecodedBodyString()
	leaked := false
	for _, val := range s.passwords {
		if val != "" && strings.Contains(respBody, val) {
			leaked = true
			break
		}
	}
	if leaked {
		out = append(out, candidate{Medium, "Password returned in later response",
			"A previously submitted password value appears in this response body."})
	}
	// Track passwords submitted by this flow for later leak checks.
	for _, val := range extractPasswordValues(f.Request.Body) {
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(val)))
		if _, exists := s.passwords[key]; !exists {
			if len(s.passwordKeys) >= maxTrackedPasswords {
				oldest := s.passwordKeys[0]
				s.passwordKeys = s.passwordKeys[1:]
				delete(s.passwords, oldest)
			}
			s.passwordKeys = append(s.passwordKeys, key)
		}
		s.passwords[key] = val
	}
	return out
}

// variantCandidates compares this GET/HEAD response against prior captures
// of the same host+path. Large structural differences correlated with a
// changed Referer/User-Agent/X-Forwarded-For header indicate dependent
// responses and spoofable-client-IP behaviour.
// Dynamic-content noise (timestamps, ads) is limited by requiring a status
// change or a >20% body-length change, GET/HEAD only.
func (s *Scanner) variantCandidates(f *proxy.Flow) []candidate {
	if f == nil || f.Error != "" || f.StatusCode == 0 || f.StatusCode == http.StatusSwitchingProtocols {
		return nil
	}
	method := strings.ToUpper(f.Method)
	if method != "GET" && method != "HEAD" {
		return nil
	}
	pathOnly := f.Path
	if i := strings.IndexByte(pathOnly, '?'); i >= 0 {
		pathOnly = pathOnly[:i]
	}
	if pathOnly == "" {
		pathOnly = "/"
	}
	obs := variantObs{
		referer: strings.TrimSpace(f.Request.Headers.Get("Referer")),
		ua:      strings.TrimSpace(f.Request.Headers.Get("User-Agent")),
		xff:     strings.TrimSpace(f.Request.Headers.Get("X-Forwarded-For")),
		status:  f.StatusCode,
		bodyLen: len(f.Response.DecodedBody()),
	}
	key := hostOnly(f.Host) + "|" + pathOnly

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.variants == nil {
		s.variants = map[string][]variantObs{}
	}
	prev := s.variants[key]
	var out []candidate
	differs := func(o variantObs) bool {
		if obs.status != o.status {
			return true
		}
		diff := obs.bodyLen - o.bodyLen
		if diff < 0 {
			diff = -diff
		}
		bigger := obs.bodyLen
		if o.bodyLen > bigger {
			bigger = o.bodyLen
		}
		return bigger >= 64 && diff > bigger/5
	}
	seenKinds := map[string]bool{}
	for _, o := range prev {
		if !differs(o) {
			continue
		}
		if obs.referer != o.referer && !seenKinds["referer"] {
			seenKinds["referer"] = true
			out = append(out, candidate{Info, "Referer-dependent response",
				"Responses for the same URL vary with the Referer header; verify this is intended (may affect caching and access decisions)."})
		}
		if obs.ua != o.ua && !seenKinds["ua"] {
			seenKinds["ua"] = true
			out = append(out, candidate{Info, "User agent-dependent response",
				"Responses for the same URL vary with the User-Agent header; verify this is intended."})
		}
		if obs.xff != o.xff && !seenKinds["xff"] {
			seenKinds["xff"] = true
			out = append(out, candidate{Info, "Spoofable client IP address",
				"Responses for the same URL vary with X-Forwarded-For; if access decisions trust this header, clients can spoof their IP."})
		}
	}
	// Record this observation (bounded per key and globally).
	if _, exists := s.variants[key]; !exists {
		if len(s.variantOrder) >= maxVariantKeys {
			evict := s.variantOrder[0]
			s.variantOrder = s.variantOrder[1:]
			delete(s.variants, evict)
		}
		s.variantOrder = append(s.variantOrder, key)
	}
	prev = append(prev, obs)
	if len(prev) > 4 {
		prev = prev[len(prev)-4:]
	}
	s.variants[key] = prev
	return out
}

const maxVariantKeys = 4096

var (
	aspNetDebugRE       = regexp.MustCompile(`Server Error in '/' Application|An unhandled exception occurred.{0,80}Microsoft \.NET Framework`)
	cleartextPasswordRE = regexp.MustCompile(`(?i)(password|passwd|pwd)["']?\s*[:=]\s*["']?[^"'\s&]{3,}`)
	sqlStatementRE      = regexp.MustCompile(`(?i)\b(select\s+.+\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from)\b`)
	mixedContentRE      = regexp.MustCompile(`(?i)(src|href)\s*=\s*["']http://`)
	charsetMetaRE       = regexp.MustCompile(`(?i)<meta[^>]+charset\s*=`)
)

// certMatchesHost reports whether the certificate SANs cover host
// (exact DNS/IP match or single-label wildcard).
func certMatchesHost(t *proxy.TLSInfo, host string) bool {
	host = strings.ToLower(host)
	for _, ip := range t.IPAddresses {
		if strings.EqualFold(ip, host) {
			return true
		}
	}
	for _, name := range t.DNSNames {
		name = strings.ToLower(name)
		if name == host {
			return true
		}
		if strings.HasPrefix(name, "*.") {
			suffix := name[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) {
				label := strings.TrimSuffix(host, suffix)
				if label != "" && !strings.Contains(label, ".") {
					return true
				}
			}
		}
	}
	return false
}

func hostOnly(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}

func isSessionCookieName(name string) bool {
	l := strings.ToLower(name)
	for _, k := range []string{"sess", "sid", "token", "auth", "jwt", "jsessionid", "phpsessid"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}
