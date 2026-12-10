package mcp

import (
	"context"
	"encoding/json"
	"sort"
)

// Handler is the implementation of one MCP tool. It receives the server so the
// registry can be built without capturing a specific instance.
type Handler func(ctx context.Context, s *Server, args json.RawMessage) toolResult

// toolEntry couples an advertised schema with its handler and activity label.
// The registry is the single source of truth: a tool exists only if it is in
// both toolDefs and handlerTable, and the contract tests enforce that.
type toolEntry struct {
	Def      tool
	Handler  Handler
	Describe func(args json.RawMessage) string
	Group    string
}

// registry is built once at init from toolDefs + handlerTable.
var registry map[string]*toolEntry

func buildRegistry() {
	registry = make(map[string]*toolEntry, len(toolDefs))
	for _, d := range toolDefs {
		if d.Name == "" {
			continue
		}
		d := d
		regName := d.Name
		registry[d.Name] = &toolEntry{
			Def: d,
			Describe: func(args json.RawMessage) string {
				return describeCall(regName, args)
			},
		}
	}
	for name, h := range handlerTable {
		name, h := name, h
		e, ok := registry[name]
		if !ok {
			// A handler without a schema is a bug, not a hidden tool. Keep it
			// out of the advertised list; the contract test reports it.
			registry[name] = &toolEntry{Handler: h}
			continue
		}
		e.Handler = h
	}
}

func init() {
	toolDefs = append(toolDefs, controlToolDefs...)
	buildRegistry()
}

// listTools returns the advertised schemas (sorted by name) from the registry.
func listTools() []tool {
	out := make([]tool, 0, len(registry))
	for _, e := range registry {
		if e.Def.Name != "" {
			out = append(out, e.Def)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// dispatchTool routes a tool name through the registry.
func (s *Server) dispatchTool(ctx context.Context, name string, args json.RawMessage) (toolResult, bool) {
	e, ok := registry[name]
	if !ok || e.Handler == nil {
		return toolResult{}, false
	}
	return e.Handler(ctx, s, args), true
}
