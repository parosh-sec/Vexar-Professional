// Package scanner runs lightweight passive checks over captured flows and
// surfaces security-relevant findings (missing hardening headers, insecure
// cookies, version disclosure, permissive CORS). Passive means it only
// inspects traffic the operator already generated — it never sends requests of
// its own.
package scanner

import (
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/proxy"
)

// Severity ranks a finding.
type Severity string

const (
	Info   Severity = "info"
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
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

// Scanner accumulates de-duplicated findings across inspected flows.
type Scanner struct {
	mu       sync.Mutex
	seq      int64
	seen     map[string]*Finding
	findings []*Finding
	onFind   func(Finding)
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
	host := hostOnly(f.Host)
	key := dedupKey(f.Severity, f.Title, host, f.URL)

	s.mu.Lock()
	if previous := s.seen[key]; previous != nil {
		previous.Occurrences++
		promoted := confidenceRank(f.Confidence) > confidenceRank(previous.Confidence)
		if promoted {
			previous.Confidence, previous.ConfidenceReason, previous.Kind = f.Confidence, f.ConfidenceReason, f.Kind
			previous.Detail, previous.ScanTrafficID = f.Detail, f.ScanTrafficID
			previous.EvidenceIDs = append([]int64(nil), f.EvidenceIDs...)
		}
		updated, cb := *previous, s.onFind
		s.mu.Unlock()
		if promoted && cb != nil {
			cb(updated)
		}
		return false
	}
	s.seq++
	f.ID = s.seq
	if f.Occurrences == 0 {
		f.Occurrences = 1
	}
	if f.RuleID == "" && f.Source != "ai" {
		f.RuleID = stableRuleID("active", f.Title)
	}
	stored := f
	s.seen[key] = &stored
	s.findings = append(s.findings, &stored)
	cb := s.onFind
	s.mu.Unlock()

	if cb != nil {
		cb(stored)
	}
	return true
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

var versionRe = regexp.MustCompile(`\d+(\.\d+)+`)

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
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if !c.HttpOnly {
			out = append(out, candidate{Low, "Cookie without HttpOnly",
				"A Set-Cookie is missing the HttpOnly flag: " + c.Name})
		}
		if isHTTPS && !c.Secure {
			out = append(out, candidate{Low, "Cookie without Secure",
				"A Set-Cookie over HTTPS is missing the Secure flag: " + c.Name})
		}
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
	out = append(out, domXSS(f)...)
	out = append(out, checkCSRF(f)...)
	out = append(out, evaluateCustomRules(f)...)
	return out
}

func hostOnly(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}
