package mcp

import "sort"

// ToolInfo is the exported, documentation-facing view of one registry entry.
type ToolInfo struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Access      string `json:"access"` // "read" or "write"
}

// Catalog returns every advertised tool, sorted by name. Docs and capability
// tools are generated from this so they cannot drift from the registry.
func Catalog() []ToolInfo {
	out := make([]ToolInfo, 0, len(registry))
	for _, e := range registry {
		if e.Def.Name == "" {
			continue
		}
		access := "write"
		if ro, ok := e.Def.Annotations["readOnlyHint"].(bool); ok && ro {
			access = "read"
		}
		out = append(out, ToolInfo{
			Name:        e.Def.Name,
			Title:       e.Def.Title,
			Description: e.Def.Description,
			Access:      access,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ToolCount returns the number of advertised tools.
func ToolCount() int { return len(Catalog()) }
