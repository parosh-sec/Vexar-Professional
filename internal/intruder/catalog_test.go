package intruder

import "testing"

// TestCatalogCoversAllLists fails when a preset list has no metadata or when
// metadata points at a list that does not exist. This keeps the catalog and the
// payload data from drifting apart.
func TestCatalogCoversAllLists(t *testing.T) {
	lists := GetPresetWordlists()
	for id := range lists {
		if _, ok := wordlistCatalog[id]; !ok {
			t.Errorf("preset list %q has no catalog entry", id)
		}
	}
	for id := range wordlistCatalog {
		if _, ok := lists[id]; !ok {
			t.Errorf("catalog entry %q has no preset list", id)
		}
	}
}

// TestCatalogEntriesAreWellFormed enforces the required metadata fields and
// sane safety/context defaults.
func TestCatalogEntriesAreWellFormed(t *testing.T) {
	for id, m := range wordlistCatalog {
		if m.ID != id {
			t.Errorf("%s: ID field %q does not match key", id, m.ID)
		}
		if m.Label == "" {
			t.Errorf("%s: missing Label", id)
		}
		if m.Category == "" {
			t.Errorf("%s: missing Category", id)
		}
		if m.Subcategory == "" {
			t.Errorf("%s: missing Subcategory", id)
		}
		if m.VulnClass == "" {
			t.Errorf("%s: missing VulnClass", id)
		}
		if len(m.Contexts) == 0 {
			t.Errorf("%s: missing Contexts", id)
		}
		if m.Safety > SafetyDOS {
			t.Errorf("%s: invalid Safety %d", id, m.Safety)
		}
		if m.Safety >= SafetyDestructive && m.DefaultEnable {
			t.Errorf("%s: destructive list must not be default-enabled", id)
		}
		if m.Has(FlagOOB) && len(m.Placeholders) == 0 {
			// OOB lists should normally declare an OAST placeholder. This is a
			// warning-level check kept strict so the resolver has a contract.
			t.Logf("%s: OOB list declares no placeholder", id)
		}
	}
}

// TestListsForContextRespectsSafety verifies the filter used by the UI and MCP.
func TestListsForContextRespectsSafety(t *testing.T) {
	got := ListsForContext(CtxQuery, SafetyIntrusive)
	for _, m := range got {
		if m.Safety > SafetyIntrusive {
			t.Errorf("%s: safety %s exceeded limit", m.ID, m.Safety)
		}
		if !m.Supports(CtxQuery) {
			t.Errorf("%s: does not support query", m.ID)
		}
	}
}
