package main

import (
	"testing"
)

// TestMCPServerWiresEveryDependency is the contract between the desktop app and
// the MCP server: every function field in mcp.Deps must be wired here. Without
// it a tool silently degrades to "unavailable in this session" in real use.
func TestMCPServerWiresEveryDependency(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	deps := app.buildMCPDeps()
	if missing := deps.Missing(); len(missing) > 0 {
		t.Fatalf("%d MCP dependencies are not wired by the desktop app: %v", len(missing), missing)
	}
	// Core non-function dependencies used by the majority of tools.
	if deps.Store == nil {
		t.Error("Deps.Store is nil")
	}
	if deps.Scanner == nil {
		t.Error("Deps.Scanner is nil")
	}
	if deps.Repeater == nil {
		t.Error("Deps.Repeater is nil")
	}
}
