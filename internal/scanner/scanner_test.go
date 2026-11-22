package scanner

import (
	"net/http"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func flow(id int64, scheme, host string, h http.Header) *proxy.Flow {
	return &proxy.Flow{
		ID: id, Scheme: scheme, Host: host, URL: scheme + "://" + host + "/",
		StatusCode: 200, Response: proxy.Message{Headers: h},
	}
}

func titles(fs []Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.Title] = true
	}
	return m
}

func TestFindsMissingHeaders(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	// HTTPS HTML page with no hardening headers at all.
	s.Inspect(flow(1, "https", "example.com", h))

	got := titles(s.Findings())
	for _, want := range []string{
		"Missing X-Content-Type-Options",
		"Missing Content-Security-Policy",
		"Missing clickjacking protection",
		"Missing HSTS",
	} {
		if !got[want] {
			t.Errorf("expected finding %q; got %v", want, got)
		}
	}
}

func TestPassiveFindingHasRuleAndConfidence(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	s.Inspect(flow(7, "https", "example.com", h))
	findings := s.Findings()
	if len(findings) == 0 {
		t.Fatal("expected passive findings")
	}
	for _, finding := range findings {
		if finding.RuleID == "" || finding.Confidence == "" || finding.FlowID == 0 {
			t.Fatalf("missing triage metadata: %+v", finding)
		}
	}
}

func TestNoHardeningNoiseForNoContentOrNotModified(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		s := New()
		f := flow(1, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
		f.StatusCode = status
		s.Inspect(f)
		if got := s.Findings(); len(got) != 0 {
			t.Fatalf("status %d yielded %+v", status, got)
		}
	}
}

func TestNoFalsePositivesWhenHardened(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("Strict-Transport-Security", "max-age=63072000")
	s.Inspect(flow(1, "https", "secure.example.com", h))

	if fs := s.Findings(); len(fs) != 0 {
		t.Fatalf("expected no findings on hardened response, got %+v", fs)
	}
}

func TestInsecureCookieAndDedup(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Add("Set-Cookie", "sid=abc; Path=/")
	s.Inspect(flow(1, "https", "api.example.com", h))
	// Same host + same issue on another flow must not duplicate.
	s.Inspect(flow(2, "https", "api.example.com", h))

	got := titles(s.Findings())
	if !got["Cookie without HttpOnly"] || !got["Cookie without Secure"] {
		t.Fatalf("expected cookie findings, got %v", got)
	}
	// Dedup: exactly one HttpOnly finding despite two flows.
	count := 0
	for _, f := range s.Findings() {
		if f.Title == "Cookie without HttpOnly" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected dedup to 1 HttpOnly finding, got %d", count)
	}
}

func TestVersionDisclosureAndCallback(t *testing.T) {
	s := New()
	var fired int
	s.OnFinding(func(Finding) { fired++ })
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Server", "nginx/1.25.3")
	h.Set("Access-Control-Allow-Origin", "*")
	s.Inspect(flow(1, "http", "x.test", h))

	got := titles(s.Findings())
	if !got["Version disclosure via Server"] || !got["Permissive CORS"] {
		t.Fatalf("expected version + CORS findings, got %v", got)
	}
	if fired == 0 {
		t.Fatal("OnFinding callback never fired")
	}
}

func TestSameIssueDifferentPathsConsolidated(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Add("Set-Cookie", "sid=abc; Path=/")
	a := flow(1, "https", "api.example.com", h)
	a.URL = "https://api.example.com/login"
	b := flow(2, "https", "api.example.com", h)
	b.URL = "https://api.example.com/profile"
	s.Inspect(a)
	s.Inspect(b)

	count := 0
	for _, f := range s.Findings() {
		if f.Title == "Cookie without HttpOnly" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected one host-level HttpOnly observation, got %d (%+v)", count, s.Findings())
	}
	for _, finding := range s.Findings() {
		if finding.Title == "Cookie without HttpOnly" && finding.Occurrences != 2 {
			t.Fatalf("occurrences = %d, want 2", finding.Occurrences)
		}
	}
}

func TestCookieAttributesParsedRatherThanSubstringMatched(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Add("Set-Cookie", "sid=abc; Path=/secure; Domain=httponly.example.com")
	s.Inspect(flow(1, "https", "httponly.example.com", h))
	got := titles(s.Findings())
	if !got["Cookie without Secure"] || !got["Cookie without HttpOnly"] {
		t.Fatalf("cookie attributes hidden by path/domain text: %v", got)
	}
}

func TestRestoreConsolidatesLegacyPassiveFindingsWithoutReusingIDs(t *testing.T) {
	s := New()
	s.Restore([]Finding{
		{ID: 1, Severity: Medium, Title: "Missing HSTS", Host: "example.com", URL: "https://example.com/a"},
		{ID: 8, Severity: Medium, Title: "Missing HSTS", Host: "example.com", URL: "https://example.com/b"},
	})
	got := s.Findings()
	if len(got) != 1 || got[0].Kind != "observation" || got[0].Occurrences != 2 {
		t.Fatalf("legacy passive findings not consolidated: %+v", got)
	}
	if !s.Add(Finding{Severity: High, Title: "Verified issue", Host: "example.com", URL: "https://example.com/c"}) {
		t.Fatal("new issue was rejected")
	}
	if last := s.Findings()[1]; last.ID != 9 {
		t.Fatalf("new finding ID = %d, want 9", last.ID)
	}
}

func TestSetStatusWorkflow(t *testing.T) {
	s := New()
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	s.Inspect(flow(1, "https", "example.com", h))
	fs := s.Findings()
	if len(fs) == 0 {
		t.Fatal("no findings to triage")
	}
	id := fs[0].ID
	if !s.SetStatus(id, StatusConfirmed) {
		t.Fatal("SetStatus(confirmed) failed")
	}
	if got := s.Findings()[0].Status; got != StatusConfirmed {
		t.Fatalf("status = %q, want confirmed", got)
	}
	if s.SetStatus(id, "bogus") {
		t.Fatal("SetStatus accepted an invalid status")
	}
	if s.SetStatus(999999, StatusResolved) {
		t.Fatal("SetStatus accepted an unknown ID")
	}
}

func TestActiveLeadPromotesWithConfirmedEvidence(t *testing.T) {
	s := New()
	lead := Finding{Severity: High, Title: "Possible SQL injection in id", Host: "example.test", URL: "https://example.test/?id=1", Confidence: "tentative", Kind: "lead", ScanTrafficID: 2}
	if !s.Add(lead) {
		t.Fatal("lead not added")
	}
	confirmed := lead
	confirmed.Confidence, confirmed.Kind, confirmed.ScanTrafficID = "firm", "issue", 5
	confirmed.EvidenceIDs = []int64{1, 2, 3, 5}
	confirmed.ConfidenceReason = "Reproduced with a benign control"
	if s.Add(confirmed) {
		t.Fatal("duplicate confirmation created a new finding")
	}
	found := s.Findings()
	if len(found) != 1 || found[0].Kind != "issue" || found[0].ScanTrafficID != 5 || len(found[0].EvidenceIDs) != 4 {
		t.Fatalf("lead not promoted: %+v", found)
	}
}
