package intruder

import (
	"strings"
	"testing"
)

// TestQuickTestTiers guards the derived quick-test pools: sizes grow with the
// tier, each tier contains the previous one, and no pool ships an unresolved
// {{PLACEHOLDER}} (a quick run must never send a literal token).
func TestQuickTestTiers(t *testing.T) {
	quick := GetPresetWordlist(QuickTestQuick)
	standard := GetPresetWordlist(QuickTestStandard)
	full := GetPresetWordlist(QuickTestFull)

	if len(quick) == 0 || len(standard) == 0 || len(full) == 0 {
		t.Fatalf("empty quick-test tier: %d/%d/%d", len(quick), len(standard), len(full))
	}
	if !(len(quick) < len(standard) && len(standard) < len(full)) {
		t.Errorf("tier sizes must grow: quick=%d standard=%d full=%d", len(quick), len(standard), len(full))
	}
	if len(quick) > 200 {
		t.Errorf("quick tier must stay small, got %d", len(quick))
	}

	containsAll := func(pool, subset []string) {
		set := make(map[string]struct{}, len(pool))
		for _, p := range pool {
			set[p] = struct{}{}
		}
		for _, p := range subset {
			if _, ok := set[p]; !ok {
				t.Errorf("tier pool missing payload from smaller tier: %q", p)
				return
			}
		}
	}
	containsAll(standard, quick)
	containsAll(full, standard)

	for _, pool := range [][]string{quick, standard, full} {
		for _, p := range pool {
			if hasRuntimePlaceholder(p) {
				t.Errorf("quick-test pool contains unresolved placeholder: %q", p)
				break
			}
		}
	}

	// Pinpoint probes lead the quick pool, and the classic detection
	// payloads must be present in every tier.
	for _, want := range []string{
		`'`,
		`' OR 1=1-- -`,
		`<script>alert(1)</script>`,
		`{{7*7}}`,
		`../../../../etc/passwd`,
		`; id`,
		`{"$gt":""}`,
	} {
		found := false
		for _, p := range quick {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("quick tier missing pinpoint probe %q", want)
		}
	}
	if len(quick) == 0 || quick[0] != pinpointProbes[0] {
		t.Errorf("quick tier must lead with pinpoint probes, first=%q", quick[0])
	}
}

// TestBlindXSSList guards the blind-XSS list carries its OAST token and the
// catalog advertises it (the placeholder contract for OOB lists).
func TestBlindXSSList(t *testing.T) {
	list := GetPresetWordlist("blind_xss")
	if len(list) < 30 {
		t.Fatalf("blind_xss too small: %d", len(list))
	}
	joined := strings.Join(list, "\n")
	if !strings.Contains(joined, "{{OAST}}") {
		t.Errorf("blind_xss payloads must carry the {{OAST}} token")
	}
	meta, ok := GetWordlistMeta("blind_xss")
	if !ok {
		t.Fatalf("blind_xss missing from catalog")
	}
	if !meta.Has(FlagOOB) {
		t.Errorf("blind_xss meta must flag OOB")
	}
}
