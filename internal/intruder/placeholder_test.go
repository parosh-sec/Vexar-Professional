package intruder

import (
	"strings"
	"testing"
)

// TestNoRuntimePlaceholderDomains enforces that shipped payloads use runtime
// tokens, not hardcoded example domains that would be sent verbatim to a
// target. The OAST and attacker hosts must be supplied at attack time.
func TestNoRuntimePlaceholderDomains(t *testing.T) {
	banned := []string{
		"oast.example",
		"evil.example",
		"target.example",
		"victim@example.com",
	}
	for id, list := range GetPresetWordlists() {
		for _, p := range list {
			for _, bad := range banned {
				if strings.Contains(p, bad) {
					t.Errorf("%s: unresolved placeholder %q in %q", id, bad, p)
				}
			}
		}
	}
}

// TestCatalogOOBListsDeclareOAST guards the contract that out-of-band lists
// advertise the token they need.
func TestCatalogOOBListsDeclareOAST(t *testing.T) {
	for id, m := range wordlistCatalog {
		if !m.Has(FlagOOB) {
			continue
		}
		has := false
		for _, ph := range m.Placeholders {
			if strings.Contains(ph, "OAST") || strings.Contains(ph, "ATTACKER") {
				has = true
			}
		}
		if !has {
			t.Errorf("%s: OOB list declares no OAST/ATTACKER placeholder", id)
		}
	}
}
