package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// getCapabilitiesTool describes the live server so an agent can discover what
// it can actually do without guessing. Every field is derived from the running
// registry and dependency set, never from a static list.
func (s *Server) getCapabilitiesTool(args json.RawMessage) toolResult {
	var a struct {
		IncludeTools bool `json:"include_tools"`
	}
	_ = json.Unmarshal(args, &a)

	caps := map[string]any{
		"version":      s.deps.Version,
		"access_level": s.opts().Level,
		"tool_count":   ToolCount(),
	}

	if s.deps.GetScopeConfig != nil {
		sc := s.deps.GetScopeConfig()
		caps["scope"] = map[string]any{
			"enabled":       sc.Enabled,
			"hosts":         sc.Hosts,
			"include_count": len(sc.Include),
			"exclude_count": len(sc.Exclude),
		}
	}

	if s.deps.GetSessionState != nil {
		jar, cookies, rules := s.deps.GetSessionState()
		caps["session"] = map[string]any{
			"cookie_jar_enabled": jar,
			"cookies":            len(cookies),
			"rules":              len(rules),
		}
	}

	if s.deps.OASTGetStatus != nil {
		caps["oast"] = s.deps.OASTGetStatus()
	}

	var b strings.Builder
	fmt.Fprintf(&b, "VEXAR %s — access %s — %d tools\n", s.deps.Version, s.opts().Level, ToolCount())
	if sc, ok := caps["scope"].(map[string]any); ok {
		fmt.Fprintf(&b, "Scope: enabled=%v hosts=%d include=%v exclude=%v\n",
			sc["enabled"], len(sc["hosts"].([]string)), sc["include_count"], sc["exclude_count"])
	}
	if a.IncludeTools {
		b.WriteString("\nTools:\n")
		for _, info := range Catalog() {
			fmt.Fprintf(&b, "- %s (%s): %s\n", info.Name, info.Access, info.Title)
		}
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"capabilities": caps},
	}
}
