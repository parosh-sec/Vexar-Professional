package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestExtractDiscoveryCustomRulesAndReportExport(t *testing.T) {
	flow := &proxy.Flow{
		ID:     42,
		Scheme: "https",
		Host:   "app.example.com",
		Path:   "/static/bundle.js",
		URL:    "https://app.example.com/static/bundle.js",
		Response: proxy.Message{
			Headers: http.Header{"Content-Type": []string{"application/javascript"}},
			Body:    []byte(`const ep = "/api/v2/admin/users"; const k = "AKIAIOSFODNN7EXAMPLE";`),
		},
	}
	items := ExtractDiscovery([]*proxy.Flow{flow})
	if len(items) < 2 {
		t.Fatalf("expected endpoint and secret, got %+v", items)
	}

	s := New()
	if err := s.SetCustomRules([]CustomRule{{
		ID:        "debug-flag",
		Name:      "Debug Token Exposed",
		Enabled:   true,
		Severity:  High,
		BodyRegex: `AKIA[0-9A-Z]{16}`,
	}}); err != nil {
		t.Fatalf("SetCustomRules: %v", err)
	}
	defer func() { _ = s.SetCustomRules(nil) }()

	flow.StatusCode = 200
	s.Inspect(flow)
	findings := s.Findings()
	foundCustom := false
	for _, f := range findings {
		if f.Title == "Debug Token Exposed" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected custom rule finding, got %+v", findings)
	}

	for _, fmtName := range []string{"markdown", "html", "sarif"} {
		out, err := ExportReport(findings, fmtName)
		if err != nil || !strings.Contains(out, "Debug Token Exposed") {
			t.Fatalf("ExportReport(%s) failed: err=%v", fmtName, err)
		}
	}
}

func TestCustomRulesAreScopedPerScannerInstance(t *testing.T) {
	s1 := New()
	s2 := New()

	if err := s1.SetCustomRules([]CustomRule{{
		ID:        "s1-only",
		Name:      "Project S1 Marker",
		Enabled:   true,
		Severity:  Medium,
		BodyRegex: `SECRET_S1_MARKER`,
	}}); err != nil {
		t.Fatalf("SetCustomRules: %v", err)
	}
	if got := s2.CustomRules(); len(got) != 0 {
		t.Fatalf("expected s2 CustomRules empty, leaked from s1: %+v", got)
	}

	flow := &proxy.Flow{
		ID:         9,
		Scheme:     "https",
		Host:       "example.test",
		Path:       "/cfg",
		URL:        "https://example.test/cfg",
		StatusCode: 200,
		Response: proxy.Message{
			Headers: http.Header{"Content-Type": []string{"text/plain"}},
			Body:    []byte("token=SECRET_S1_MARKER"),
		},
	}
	s2.Inspect(flow)
	for _, f := range s2.Findings() {
		if f.Title == "Project S1 Marker" {
			t.Fatalf("s1 custom rule leaked into s2.Inspect: %+v", f)
		}
	}
}
