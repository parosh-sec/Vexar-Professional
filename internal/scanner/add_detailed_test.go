package scanner

import "testing"

func TestAddDetailedInsertPromoteDuplicate(t *testing.T) {
	s := New()
	base := Finding{Severity: Low, Title: "Missing CSP", Host: "example.com", URL: "https://example.com/", Confidence: "observed", Kind: "observation"}

	stored, inserted, promoted := s.AddDetailed(base)
	if !inserted || promoted || stored.ID == 0 {
		t.Fatalf("insert = %+v inserted=%v promoted=%v", stored, inserted, promoted)
	}

	// Same dedup key with higher confidence promotes the existing record.
	stronger := base
	stronger.Confidence = "tentative"
	stronger.Kind = "lead"
	stored, inserted, promoted = s.AddDetailed(stronger)
	if inserted || !promoted || stored.ID != 1 || stored.Kind != "lead" {
		t.Fatalf("promote = %+v inserted=%v promoted=%v", stored, inserted, promoted)
	}
	if len(s.Findings()) != 1 {
		t.Fatalf("findings = %d, want 1", len(s.Findings()))
	}

	// A plain duplicate is neither inserted nor promoted.
	_, inserted, promoted = s.AddDetailed(stronger)
	if inserted || promoted {
		t.Fatalf("duplicate inserted=%v promoted=%v", inserted, promoted)
	}
	if got := s.Findings(); len(got) != 1 || got[0].Occurrences != 3 {
		t.Fatalf("store = %+v", got)
	}
}
