package mcp

import (
	"context"
	"encoding/json"
	"testing"
)

// TestRegistryHasNoDrift is the contract that prevents the historical failure
// mode where a tool was documented but never routed, or routed but never
// advertised. Every advertised schema must have a handler and every handler
// must be advertised.
func TestRegistryHasNoDrift(t *testing.T) {
	defs := make(map[string]bool, len(toolDefs))
	for _, d := range toolDefs {
		if d.Name == "" {
			t.Fatal("toolDefs contains an empty tool name")
		}
		if defs[d.Name] {
			t.Fatalf("duplicate tool definition: %s", d.Name)
		}
		defs[d.Name] = true
	}

	for name, e := range registry {
		if e.Def.Name == "" {
			t.Fatalf("handler %q has no advertised schema", name)
		}
		if e.Def.Name != name {
			t.Fatalf("registry key %q != schema name %q", name, e.Def.Name)
		}
		if e.Handler == nil {
			t.Fatalf("advertised tool %q has no handler", name)
		}
		if e.Describe == nil {
			t.Fatalf("advertised tool %q has no describe function", name)
		}
	}

	for name := range handlerTable {
		if !defs[name] {
			t.Fatalf("handler %q is not advertised in toolDefs", name)
		}
	}

	for name := range defs {
		if _, ok := registry[name]; !ok {
			t.Fatalf("advertised tool %q is missing from the registry", name)
		}
	}
}

func TestListToolsMatchesRegistry(t *testing.T) {
	tools := listTools()
	if len(tools) != len(registry) {
		t.Fatalf("listTools = %d, registry = %d", len(tools), len(registry))
	}
	for i := 1; i < len(tools); i++ {
		if tools[i-1].Name >= tools[i].Name {
			t.Fatalf("tools are not sorted: %q >= %q", tools[i-1].Name, tools[i].Name)
		}
	}
}

// TestEveryAdvertisedToolIsRoutable proves dispatch reaches a handler for each
// advertised tool instead of returning "unknown tool". It checks the routing
// table directly rather than invoking handlers, which need a full dependency
// fixture and are covered by alltools_test.go.
func TestEveryAdvertisedToolIsRoutable(t *testing.T) {
	for _, tl := range listTools() {
		e, ok := registry[tl.Name]
		if !ok {
			t.Fatalf("%s was advertised but is missing from the registry", tl.Name)
		}
		if e.Handler == nil {
			t.Fatalf("%s was advertised but has no handler", tl.Name)
		}
	}
	s := NewServer(Deps{Version: "test"}, func() Options { return Options{Level: LevelRead} })
	if _, ok := s.dispatchTool(context.Background(), "definitely_not_a_tool", json.RawMessage(`{}`)); ok {
		t.Fatal("unknown tool should not be routable")
	}
}
