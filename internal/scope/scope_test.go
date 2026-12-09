package scope

import (
	"strings"
	"testing"
)

func TestMatches(t *testing.T) {
	cases := []struct {
		host, pat string
		want      bool
	}{
		{"example.com", "example.com", true},
		{"api.example.com", "example.com", true},       // parent domain covers subdomain
		{"example.com.evil.com", "example.com", false}, // not a real subdomain
		{"evilexample.com", "example.com", false},
		{"api.example.com", "*.example.com", true},
		{"example.com", "*.example.com", false}, // wildcard is subdomains only
		{"10.0.0.5", "10.0.0.5", true},
		{"other.com", "example.com", false},
	}
	for _, c := range cases {
		if got := Matches(c.host, c.pat); got != c.want {
			t.Errorf("Matches(%q,%q)=%v want %v", c.host, c.pat, got, c.want)
		}
	}
}

func TestMatcher(t *testing.T) {
	if Matcher([]string{" ", ""}) != nil {
		t.Fatal("no entries should give a nil matcher")
	}
	m := Matcher([]string{" Example.COM "})
	if !m("API.example.com") || m("other.org") {
		t.Fatal("matcher should normalise entries and hosts")
	}
}

func TestNormalizeAcceptsPastedURLs(t *testing.T) {
	got := Normalize([]string{"https://Vexar.Pro/projects?x=1", "vexar.pro:443", " *.Example.com ", "[::1]:8080", "user@host.test", "", "10.0.0.5"})
	want := []string{"vexar.pro", "*.example.com", "::1", "host.test", "10.0.0.5"}
	if len(got) != len(want) {
		t.Fatalf("Normalize = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Normalize = %q, want %q", got, want)
		}
	}
}

func TestParseInputPreservesComponents(t *testing.T) {
	r := ParseInput("https://API.Example.com:8443/v1/users?active=1")
	if r.Protocol != "https" || r.Host != "api.example.com" || r.Port != "8443" || r.File != "/v1/users" || !r.Enabled {
		t.Fatalf("unexpected ParseInput result: %+v", r)
	}
	r2 := ParseInput("*.target.local")
	if r2.Protocol != "any" || r2.Host != "*.target.local" || r2.Port != "" || r2.File != "" {
		t.Fatalf("unexpected wildcard ParseInput result: %+v", r2)
	}
}

func TestURLMatcherIncludeExcludeAndRegex(t *testing.T) {
	inc := []Rule{
		{ID: "i1", Enabled: true, Protocol: "https", Host: "example.com", File: "/api"},
		{ID: "i2", Enabled: false, Protocol: "any", Host: "disabled.test"},
		{ID: "i3", Enabled: true, Host: `^sub-\d+\.corp\.local$`, Port: "8080|8443", File: `^/admin/.*`, Regex: true},
	}
	exc := []Rule{
		{ID: "e1", Enabled: true, Protocol: "any", Host: "example.com", File: "/api/logout"},
		{ID: "e2", Enabled: true, Host: ".*", File: `\.png$`, Regex: true},
		{ID: "e3", Enabled: false, Host: "example.com", File: "/api/users"},
	}

	m := URLMatcher(inc, exc)
	if m == nil {
		t.Fatal("URLMatcher returned nil")
	}

	cases := []struct {
		scheme, auth, path string
		want               bool
	}{
		{"https", "api.example.com:443", "/api/users", true},
		{"http", "api.example.com", "/api/users", false},          // protocol mismatch
		{"https", "api.example.com", "/static/app.js", false},     // path outside /api
		{"https", "api.example.com", "/api/logout", false},        // excluded prefix
		{"https", "api.example.com", "/api/avatar.png", false},    // excluded regex
		{"https", "disabled.test", "/", false},                    // disabled include rule
		{"http", "sub-12.corp.local:8080", "/admin/panel", true},  // regex host/port/path match
		{"http", "sub-12.corp.local:9000", "/admin/panel", false}, // regex port mismatch
		{"https", "sub-x.corp.local:8443", "/admin/panel", false}, // regex host mismatch
	}
	for _, tc := range cases {
		if got := m(tc.scheme, tc.auth, tc.path); got != tc.want {
			t.Errorf("URLMatcher(%q, %q, %q) = %v, want %v", tc.scheme, tc.auth, tc.path, got, tc.want)
		}
	}
}

func TestMatchDetailExplainsDecision(t *testing.T) {
	cfg := Config{
		Include: []Rule{{ID: "inc-1", Enabled: true, Protocol: "any", Host: "example.com"}},
		Exclude: []Rule{{ID: "exc-1", Enabled: true, Protocol: "any", Host: "example.com", File: "/logout"}},
	}
	resIn := MatchDetail(cfg, "https://app.example.com/dashboard")
	if !resIn.InScope || resIn.RuleID != "inc-1" {
		t.Fatalf("expected in-scope match, got %+v", resIn)
	}
	resOut := MatchDetail(cfg, "https://app.example.com/logout")
	if resOut.InScope || resOut.RuleID != "exc-1" {
		t.Fatalf("expected exclude match, got %+v", resOut)
	}

	// Sanitize pasted HTTP request lines / quoted URLs / trailing slash prefixes
	resReq := MatchDetail(cfg, "GET https://app.example.com/dashboard?id=1 HTTP/1.1")
	if !resReq.InScope || resReq.RuleID != "inc-1" {
		t.Fatalf("expected pasted GET request URL to match scope, got %+v", resReq)
	}
	resPath := MatchDetail(cfg, "/dashboard")
	if resPath.InScope || !strings.Contains(resPath.Reason, "Include a host") {
		t.Fatalf("expected clear guidance for bare path input, got %+v", resPath)
	}
}

func TestParseInputAdvancedAndTrailingSlash(t *testing.T) {
	r := ParseInput("GET https://example.com/api/v1/ HTTP/1.1")
	if r.Host != "example.com" || r.File != "/api/v1/" || r.Protocol != "https" {
		t.Fatalf("unexpected sanitized ParseInput result: %+v", r)
	}
	cfg := Config{Include: []Rule{r}}
	if res := MatchDetail(cfg, "https://example.com/api/v1"); !res.InScope {
		t.Fatalf("expected trailing-slash rule to match exact path, got %+v", res)
	}
	adv := ParseInputAdvanced("https://app.example.com:8443/v2", true)
	if !adv.Regex || adv.Host != `^app\.example\.com$` || adv.File != `^/v2` || adv.Port != "8443" {
		t.Fatalf("unexpected ParseInputAdvanced regex rule: %+v", adv)
	}
}

func TestCIDRPreservationAndExcludeInvalidFailClosed(t *testing.T) {
	cfg := NormalizeConfig(Config{
		Enabled: true,
		Include: []Rule{{ID: "inc-cidr", Enabled: true, Host: "10.0.0.0/8"}},
		Exclude: []Rule{{ID: "exc-bad", Enabled: true, Host: "[invalid-regex", Regex: true}},
	})
	if len(cfg.Include) != 1 || cfg.Include[0].Host != "10.0.0.0/8" {
		t.Fatalf("NormalizeConfig stripped CIDR suffix: %+v", cfg.Include)
	}
	if !Matches("10.20.30.40", "10.0.0.0/8") || Matches("192.168.1.1", "10.0.0.0/8") {
		t.Fatal("Matches failed CIDR containment check")
	}
	// Invalid Exclude regex must fail closed (never expose target to active scanning).
	um := URLMatcher(cfg.Include, cfg.Exclude)
	if um == nil || um("https", "10.1.2.3", "/secret") {
		t.Fatal("expected invalid Exclude regex to fail closed instead of allowing target")
	}
	// Valid Include without invalid Exclude matches cleanly.
	okUm := URLMatcher(cfg.Include, nil)
	if okUm == nil || !okUm("https", "10.1.2.3", "/ok") || okUm("https", "192.168.1.1", "/no") {
		t.Fatal("expected valid CIDR URLMatcher to match 10.0.0.0/8 cleanly")
	}
	if err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected ValidateConfig to reject malformed Exclude regex")
	}
}
