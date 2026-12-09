package intruder

import "sort"

// GetWordlistCatalog returns a copy of the full metadata catalog keyed by list id.
func GetWordlistCatalog() map[string]WordlistMeta {
	out := make(map[string]WordlistMeta, len(wordlistCatalog))
	for k, v := range wordlistCatalog {
		out[k] = v
	}
	return out
}

// GetWordlistMeta returns the metadata for one list id.
func GetWordlistMeta(id string) (WordlistMeta, bool) {
	m, ok := wordlistCatalog[id]
	return m, ok
}

// CatalogIDs returns every catalog id in sorted order.
func CatalogIDs() []string {
	ids := make([]string, 0, len(wordlistCatalog))
	for id := range wordlistCatalog {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ListsForContext returns the catalog entries that support the given context,
// optionally filtered by a maximum safety tier.
func ListsForContext(ctx PayloadContext, maxSafety SafetyClass) []WordlistMeta {
	out := make([]WordlistMeta, 0, len(wordlistCatalog))
	for _, m := range wordlistCatalog {
		if !m.Supports(ctx) {
			continue
		}
		if m.Safety > maxSafety {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
