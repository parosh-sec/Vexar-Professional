package main

import (
	"github.com/vexar/vexar/internal/proxy"
	"os"
	"path/filepath"
	"testing"

	"github.com/vexar/vexar/internal/rules"
)

func TestMain(m *testing.M) {
	if os.Getenv("VEXAR_DATA_DIR") == "" {
		if td, err := os.MkdirTemp("", "vexar-desktop-test-*"); err == nil {
			_ = os.Setenv("VEXAR_DATA_DIR", td)
			code := m.Run()
			_ = os.RemoveAll(td)
			os.Exit(code)
		}
	}
	os.Exit(m.Run())
}

func TestScopeAndRulesRequireProjectSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VEXAR_DATA_DIR", dir)
	// Old installations may still have global scope and rule files.
	if err := os.WriteFile(filepath.Join(dir, "target-scope.json"), []byte(`{"hosts":["legacy.example"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewApp()
	if err != nil {
		t.Fatal(err)
	}
	a.markProjectClean()
	assertDirty := func(app *App, want bool) {
		t.Helper()
		if dirty, err := app.HasUnsavedProjectChanges(nil); err != nil || dirty != want {
			t.Fatalf("dirty = %v, want %v (error %v)", dirty, want, err)
		}
	}
	if len(a.GetScope().Hosts) != 0 {
		t.Fatal("fresh app restored legacy global scope")
	}
	assertDirty(a, false)
	a.AddTarget("project.example")
	a.AddScopeRule(true, "excluded.example")
	if err := a.SetRules([]rules.Rule{{
		Name: "project-rule", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders,
		Match: "X-Test: (.*)", Replace: "X-Test: $1",
	}}); err != nil {
		t.Fatal(err)
	}
	assertDirty(a, true)
	path := filepath.Join(dir, "test.vexar.db")
	if err := a.saveProjectTo(path); err != nil {
		t.Fatal(err)
	}
	assertDirty(a, false)
	b, err := NewApp()
	if err != nil {
		t.Fatal(err)
	}
	if len(b.GetScope().Hosts) != 0 || len(b.GetRules()) != 0 {
		t.Fatal("fresh app restored project state")
	}
	if err := b.loadProjectFrom(path); err != nil {
		t.Fatal(err)
	}
	assertDirty(b, false)
	defer b.closeWorkspaceDB()
	if cfg := b.GetScope(); len(cfg.Hosts) != 1 || cfg.Hosts[0] != "project.example" || len(cfg.Exclude) != 1 {
		t.Fatalf("project scope not restored: %+v", cfg)
	}
	if got := b.GetRules(); len(got) != 1 || got[0].Name != "project-rule" {
		t.Fatalf("project rules not restored: %+v", got)
	}
	b.AddTarget("unsaved.example")
	b.store.Add(&proxy.Flow{Scheme: "https", Host: "unsaved.example", Method: "GET", Path: "/"})
	assertDirty(b, true)
	b.closeWorkspaceDB()
	if err := b.loadProjectFrom(path); err != nil {
		t.Fatal(err)
	}
	if b.store.Len() != 0 || len(b.GetScope().Hosts) != 1 {
		t.Fatal("unsaved edits leaked into the saved project")
	}
}
