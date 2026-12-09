// Package scope matches hosts and URLs against target-scope rules.
package scope

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Rule defines a target scope criterion supporting both basic host/prefix
// matching and advanced regular-expression matching across protocol, host, port, and file path.
type Rule struct {
	ID       string `json:"id"`
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol,omitempty"` // "", "any", "http", "https"
	Host     string `json:"host"`               // domain, *.sub, IP/CIDR, or regex when Regex=true
	Port     string `json:"port,omitempty"`     // optional port or regex
	File     string `json:"file,omitempty"`     // optional URL path prefix or regex
	Regex    bool   `json:"regex,omitempty"`    // false = basic domain/prefix, true = regexp
}

// Config is the persistent scope configuration shared by proxy, history, scanner, and UI.
type Config struct {
	Enabled  bool     `json:"enabled"`
	Advanced bool     `json:"advanced,omitempty"`
	Hosts    []string `json:"hosts"`
	Include  []Rule   `json:"include,omitempty"`
	Exclude  []Rule   `json:"exclude,omitempty"`
}

// TestResult reports whether a sample URL falls in scope and which rule matched.
type TestResult struct {
	InScope bool   `json:"inScope"`
	Reason  string `json:"reason"`
	RuleID  string `json:"ruleId,omitempty"`
}

// Normalize turns entries into lower-case host patterns, accepting what people
// paste (a URL, host:port), and drops empty and repeated ones.
func Normalize(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, h := range in {
		h = normalizeHost(h)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if _, _, err := net.ParseCIDR(h); err == nil {
		return h
	}
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if _, _, err := net.ParseCIDR(h); err == nil {
		return h
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if strings.HasPrefix(h, "[") {
		if j := strings.IndexByte(h, ']'); j > 0 {
			h = h[1:j]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	return strings.TrimSpace(h)
}

// sanitizeTargetInput trims whitespace/wrappers and extracts the target URL when a
// user pastes an HTTP request line (e.g. "GET https://example.com/api HTTP/1.1").
func sanitizeTargetInput(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'<>`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	if len(fields) >= 2 {
		switch strings.ToUpper(fields[0]) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT":
			cand := strings.Trim(fields[1], `"'<>`)
			if cand != "" {
				s = cand
			}
		}
	}
	if strings.Contains(s, "://") {
		s = strings.ReplaceAll(s, " ", "%20")
	}
	return s
}

// ParseInput converts user-supplied text (bare domain, wildcard, host:port, or full URL)
// into a basic scope Rule preserving explicit protocol, port, and file path when supplied.
func ParseInput(raw string) Rule {
	s := sanitizeTargetInput(raw)
	if s == "" {
		return Rule{}
	}
	r := Rule{Enabled: true, Protocol: "any"}

	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			if sc := strings.ToLower(u.Scheme); sc == "http" || sc == "https" {
				r.Protocol = sc
			}
			host, port := splitAuthority(u.Host)
			r.Host = strings.ToLower(host)
			r.Port = port
			if u.Path != "" && u.Path != "/" {
				r.File = u.Path
			}
			return r
		}
	}

	// Handle host:port/path or *.example.com without scheme.
	trimmed := s
	if i := strings.LastIndexByte(trimmed, '@'); i >= 0 {
		trimmed = trimmed[i+1:]
	}
	if i := strings.IndexAny(trimmed, "/?#"); i >= 0 {
		pathPart := trimmed[i:]
		trimmed = trimmed[:i]
		if q := strings.IndexAny(pathPart, "?#"); q >= 0 {
			pathPart = pathPart[:q]
		}
		if pathPart != "" && pathPart != "/" {
			r.File = pathPart
		}
	}
	host, port := splitAuthority(trimmed)
	r.Host = strings.ToLower(host)
	r.Port = port
	return r
}

// ParseInputAdvanced parses user-supplied text honoring the default regex preference.
// Full URLs and plain hosts are anchored into clean regular expressions when regex=true,
// while existing regex patterns (e.g. ^.*\.example\.com$ or ^/api/.*) are preserved verbatim.
func ParseInputAdvanced(raw string, regex bool) Rule {
	if !regex {
		return ParseInput(raw)
	}
	s := sanitizeTargetInput(raw)
	if s == "" {
		return Rule{}
	}
	if strings.HasPrefix(s, "^") || (!strings.Contains(s, "://") && strings.ContainsAny(s, `\[](){}+|`)) {
		if strings.HasPrefix(s, "^/") || strings.HasPrefix(s, "/") {
			return Rule{Enabled: true, Protocol: "any", File: s, Regex: true}
		}
		return Rule{Enabled: true, Protocol: "any", Host: s, Regex: true}
	}
	parsed := ParseInput(s)
	if parsed.Host == "" && parsed.File == "" {
		return Rule{}
	}
	r := Rule{Enabled: true, Protocol: parsed.Protocol, Regex: true}
	if parsed.Host != "" {
		if strings.HasPrefix(parsed.Host, "*.") {
			r.Host = `^.*\.` + regexp.QuoteMeta(parsed.Host[2:]) + `$`
		} else {
			r.Host = `^` + regexp.QuoteMeta(parsed.Host) + `$`
		}
	}
	if parsed.Port != "" {
		r.Port = regexp.QuoteMeta(parsed.Port)
	}
	if parsed.File != "" {
		r.File = `^` + regexp.QuoteMeta(parsed.File)
	}
	return r
}

func splitAuthority(auth string) (host, port string) {
	auth = strings.TrimSpace(auth)
	if strings.HasPrefix(auth, "[") {
		if j := strings.IndexByte(auth, ']'); j > 0 {
			host = auth[1:j]
			rest := auth[j+1:]
			if strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
			return host, port
		}
	}
	if strings.Count(auth, ":") == 1 {
		idx := strings.IndexByte(auth, ':')
		return auth[:idx], auth[idx+1:]
	}
	return auth, ""
}

// Matches reports whether host matches pat: exactly, as a parent domain
// ("example.com" covers "api.example.com"), via "*.example.com" for subdomains,
// or by IP CIDR ("10.0.0.0/8"). Both are expected lower-case.
func Matches(host, pat string) bool {
	if pat == "" {
		return false
	}
	if strings.Contains(pat, "/") {
		if _, network, err := net.ParseCIDR(pat); err == nil {
			ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
			return ip != nil && network.Contains(ip)
		}
	}
	if strings.HasPrefix(pat, "*.") {
		return strings.HasSuffix(host, pat[1:])
	}
	return host == pat || strings.HasSuffix(host, "."+pat)
}

// Matcher returns a predicate over hosts for the given entries, or nil when
// there are none.
func Matcher(hosts []string) func(host string) bool {
	hosts = Normalize(hosts)
	if len(hosts) == 0 {
		return nil
	}
	return func(host string) bool {
		host = strings.ToLower(host)
		for _, pat := range hosts {
			if Matches(host, pat) {
				return true
			}
		}
		return false
	}
}

// NormalizeConfig reconciles legacy Hosts and Include/Exclude scope rules cleanly.
func NormalizeConfig(cfg Config) Config {
	out := Config{
		Enabled:  cfg.Enabled,
		Advanced: cfg.Advanced,
	}

	// If caller only provided legacy Hosts (e.g., CLI, older project files, or legacy API callers),
	// synthesize basic Include rules from those Hosts.
	if len(cfg.Include) == 0 && len(cfg.Hosts) > 0 {
		normHosts := Normalize(cfg.Hosts)
		out.Hosts = normHosts
		out.Include = make([]Rule, 0, len(normHosts))
		for i, h := range normHosts {
			out.Include = append(out.Include, Rule{
				ID:       fmt.Sprintf("inc-%d", i+1),
				Enabled:  true,
				Protocol: "any",
				Host:     h,
			})
		}
	} else {
		out.Include = normalizeRules(cfg.Include, "inc")
		out.Hosts = deriveHosts(out.Include)
	}

	out.Exclude = normalizeRules(cfg.Exclude, "exc")
	return out
}

func normalizeRules(rules []Rule, prefix string) []Rule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]Rule, 0, len(rules))
	for i, r := range rules {
		host := strings.TrimSpace(r.Host)
		if !r.Regex {
			host = normalizeHost(host)
		}
		file := strings.TrimSpace(r.File)
		if host == "" && file == "" {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto != "http" && proto != "https" {
			proto = "any"
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = fmt.Sprintf("%s-%d", prefix, i+1)
		}
		out = append(out, Rule{
			ID:       id,
			Enabled:  r.Enabled,
			Protocol: proto,
			Host:     host,
			Port:     strings.TrimSpace(r.Port),
			File:     file,
			Regex:    r.Regex,
		})
	}
	return out
}

func deriveHosts(rules []Rule) []string {
	raw := make([]string, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled || r.Regex || r.Host == "" {
			continue
		}
		raw = append(raw, r.Host)
	}
	return Normalize(raw)
}

// ValidateRule checks whether an enabled scope Rule compiles cleanly.
func ValidateRule(r Rule) error {
	if !r.Enabled {
		return nil
	}
	if r.Regex {
		if r.Host != "" {
			if _, err := regexp.Compile("(?i)" + r.Host); err != nil {
				return fmt.Errorf("invalid host regex %q: %w", r.Host, err)
			}
		}
		if r.Port != "" {
			if _, err := regexp.Compile("^(" + r.Port + ")$"); err != nil {
				return fmt.Errorf("invalid port regex %q: %w", r.Port, err)
			}
		}
		if r.File != "" {
			if _, err := regexp.Compile(r.File); err != nil {
				return fmt.Errorf("invalid file/path regex %q: %w", r.File, err)
			}
		}
	} else if strings.Contains(r.Host, "/") {
		if _, _, err := net.ParseCIDR(r.Host); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", r.Host, err)
		}
	}
	return nil
}

// ValidateConfig validates all enabled Include and Exclude rules in cfg.
func ValidateConfig(cfg Config) error {
	for _, r := range cfg.Include {
		if err := ValidateRule(r); err != nil {
			return fmt.Errorf("include rule %q: %w", r.Host, err)
		}
	}
	for _, r := range cfg.Exclude {
		if err := ValidateRule(r); err != nil {
			return fmt.Errorf("exclude rule %q: %w", r.Host, err)
		}
	}
	return nil
}

type compiledRule struct {
	rule              Rule
	hostRe            *regexp.Regexp
	portRe            *regexp.Regexp
	fileRe            *regexp.Regexp
	cidr              *net.IPNet
	valid             bool
	invalidFailClosed bool
}

func compileRulesWithMode(rules []Rule, failClosed bool) []compiledRule {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{rule: r, valid: true}
		if r.Regex {
			if r.Host != "" {
				re, err := regexp.Compile("(?i)" + r.Host)
				if err != nil {
					cr.valid = false
				} else {
					cr.hostRe = re
				}
			}
			if r.Port != "" {
				re, err := regexp.Compile("^(" + r.Port + ")$")
				if err != nil {
					cr.valid = false
				} else {
					cr.portRe = re
				}
			}
			if r.File != "" {
				re, err := regexp.Compile(r.File)
				if err != nil {
					cr.valid = false
				} else {
					cr.fileRe = re
				}
			}
		} else if strings.Contains(r.Host, "/") {
			if _, network, err := net.ParseCIDR(r.Host); err == nil {
				cr.cidr = network
			} else {
				cr.valid = false
			}
		}
		if cr.valid {
			out = append(out, cr)
		} else if failClosed {
			// Invalid Exclude regex/CIDR rules must fail closed so excluded endpoints
			// cannot silently leak into scope or active scanning.
			cr.invalidFailClosed = true
			out = append(out, cr)
		}
	}
	return out
}

func (cr compiledRule) matches(scheme, host, port, path string) bool {
	if cr.invalidFailClosed {
		return true
	}
	if p := cr.rule.Protocol; p != "" && p != "any" && !strings.EqualFold(p, scheme) {
		return false
	}
	if cr.rule.Regex {
		if cr.hostRe != nil && !cr.hostRe.MatchString(host) {
			return false
		}
		if cr.portRe != nil && !cr.portRe.MatchString(port) {
			return false
		}
		if cr.fileRe != nil && !cr.fileRe.MatchString(path) {
			return false
		}
		return cr.hostRe != nil || cr.fileRe != nil || cr.portRe != nil
	}

	if cr.rule.Host != "" {
		if cr.cidr != nil {
			ip := net.ParseIP(host)
			if ip == nil || !cr.cidr.Contains(ip) {
				return false
			}
		} else if !Matches(strings.ToLower(host), strings.ToLower(cr.rule.Host)) {
			return false
		}
	}
	if cr.rule.Port != "" && port != cr.rule.Port {
		return false
	}
	if cr.rule.File != "" && cr.rule.File != "/" {
		pathOnly := path
		if q := strings.IndexAny(pathOnly, "?#"); q >= 0 {
			pathOnly = pathOnly[:q]
		}
		prefix := cr.rule.File
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		if len(prefix) > 1 {
			prefix = strings.TrimRight(prefix, "/")
		}
		if !strings.HasPrefix(pathOnly, prefix) {
			return false
		}
	}
	return cr.rule.Host != "" || cr.rule.File != ""
}

func effectivePort(scheme, rawPort string) string {
	if rawPort != "" {
		return rawPort
	}
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	if strings.EqualFold(scheme, "http") {
		return "80"
	}
	return ""
}

// URLMatcher returns a predicate over (scheme, authority, path) evaluating Include then Exclude
// rules, or nil when no enabled Include rules exist.
func URLMatcher(include, exclude []Rule) func(scheme, authority, path string) bool {
	inc := compileRulesWithMode(include, false)
	if len(inc) == 0 {
		return nil
	}
	exc := compileRulesWithMode(exclude, true)
	return func(scheme, authority, path string) bool {
		if scheme == "" {
			scheme = "https"
		}
		host, rawPort := splitAuthority(authority)
		host = strings.ToLower(host)
		port := effectivePort(scheme, rawPort)
		if path == "" {
			path = "/"
		}
		included := false
		for _, cr := range inc {
			if cr.matches(scheme, host, port, path) {
				included = true
				break
			}
		}
		if !included {
			return false
		}
		for _, cr := range exc {
			if cr.matches(scheme, host, port, path) {
				return false
			}
		}
		return true
	}
}

// MatchDetail evaluates a full URL or host against Config and explains why it is in or out of scope.
func MatchDetail(cfg Config, raw string) TestResult {
	norm := NormalizeConfig(cfg)
	trimmed := sanitizeTargetInput(raw)
	if trimmed == "" {
		return TestResult{InScope: false, Reason: "Enter a URL or host to evaluate."}
	}
	if strings.HasPrefix(trimmed, "/") {
		return TestResult{InScope: false, Reason: "Include a host with the path (e.g. https://example.com" + trimmed + ")."}
	}

	scheme := "https"
	authority := trimmed
	path := "/"
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return TestResult{InScope: false, Reason: "Invalid URL format (expected scheme://host/path or domain)."}
		}
		scheme = strings.ToLower(u.Scheme)
		authority = u.Host
		path = u.RequestURI()
	} else {
		if i := strings.IndexAny(trimmed, "/?#"); i >= 0 {
			authority = trimmed[:i]
			path = trimmed[i:]
		}
	}

	host, rawPort := splitAuthority(authority)
	host = strings.ToLower(host)
	port := effectivePort(scheme, rawPort)
	if _, err := strconv.Atoi(port); port != "" && err != nil {
		return TestResult{InScope: false, Reason: "Invalid port in target."}
	}

	inc := compileRulesWithMode(norm.Include, false)
	if len(inc) == 0 {
		return TestResult{InScope: false, Reason: "No enabled Include rules configured."}
	}
	var matchedInc *Rule
	for i := range inc {
		if inc[i].matches(scheme, host, port, path) {
			matchedInc = &inc[i].rule
			break
		}
	}
	if matchedInc == nil {
		return TestResult{InScope: false, Reason: fmt.Sprintf("%s%s did not match any enabled Include rule.", authority, path)}
	}

	exc := compileRulesWithMode(norm.Exclude, true)
	for i := range exc {
		if exc[i].matches(scheme, host, port, path) {
			return TestResult{
				InScope: false,
				RuleID:  exc[i].rule.ID,
				Reason:  fmt.Sprintf("Matched Include (%s), but blocked by Exclude rule %s.", describeRule(*matchedInc), describeRule(exc[i].rule)),
			}
		}
	}

	return TestResult{
		InScope: true,
		RuleID:  matchedInc.ID,
		Reason:  fmt.Sprintf("Matched Include rule %s.", describeRule(*matchedInc)),
	}
}

func describeRule(r Rule) string {
	parts := make([]string, 0, 4)
	if r.Protocol != "" && r.Protocol != "any" {
		parts = append(parts, r.Protocol+"://")
	}
	if r.Host != "" {
		parts = append(parts, r.Host)
	}
	if r.Port != "" {
		parts = append(parts, ":"+r.Port)
	}
	if r.File != "" {
		parts = append(parts, r.File)
	}
	if len(parts) == 0 {
		return r.ID
	}
	return strings.Join(parts, "")
}
