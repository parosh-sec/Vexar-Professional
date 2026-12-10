package scanner

import (
	"strings"
	"testing"
)

func TestPromoteOASTCallbackFinding(t *testing.T) {
	sc := New()
	promoted := PromoteOASTCallback(sc, "app.example.com", "https://app.example.com/import?url=test", OASTCallback{
		FlowID:        42,
		RuleID:        "xxe",
		Protocol:      "http",
		RemoteAddr:    "203.0.113.10:44321",
		CorrelationID: "corr-xyz",
		RawQuery:      "/?hit=1",
	})
	if !promoted {
		t.Fatal("expected OAST callback to promote to finding")
	}
	findings := sc.Findings()
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Severity != High || f.Confidence != "certain" || f.Kind != "issue" || !strings.Contains(f.Title, "XXE") {
		t.Fatalf("unexpected promoted finding: %+v", f)
	}
	if !strings.Contains(f.Title, "Observed OAST") || !strings.Contains(f.Detail, "inferred cause") {
		t.Fatalf("expected OAST wording to separate observed signal from inferred cause, got title=%q detail=%q", f.Title, f.Detail)
	}

	if f.RuleID != "oast-xxe" || f.FlowID != 42 {
		t.Fatalf("unexpected evidence metadata: %+v", f)
	}
}
