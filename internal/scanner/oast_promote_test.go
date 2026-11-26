package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPromoteOASTCallbackAndSARIFEnrichment(t *testing.T) {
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

	out, err := ExportReport(findings, "sarif")
	if err != nil {
		t.Fatalf("ExportReport sarif: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	runs := doc["runs"].([]any)
	run0 := runs[0].(map[string]any)
	driver := run0["tool"].(map[string]any)["driver"].(map[string]any)
	if rules, ok := driver["rules"].([]any); !ok || len(rules) == 0 {
		t.Fatalf("expected SARIF driver.rules populated, got %#v", driver["rules"])
	}
	res0 := run0["results"].([]any)[0].(map[string]any)
	props := res0["properties"].(map[string]any)
	if props["cwe"] != "CWE-611" || props["confidence"] != "certain" {
		t.Fatalf("expected CWE-611 and confidence in SARIF properties, got %#v", props)
	}
}
