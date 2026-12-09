package main

import (
	"os"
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

// TestRulesAndScopePersistAcrossRestarts proves that a restart no longer
// loses Match & Replace rules or Target Scope.
func TestRulesAndScopePersistAcrossRestarts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VEXAR_DATA_DIR", home)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	app1, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if err := app1.SetRules([]rules.Rule{{
		Name: "persist-me", Enabled: true,
		Phase: rules.PhaseRequest, Part: rules.PartHeaders,
		Match: "X-Test: (.*)", Replace: "X-Test: $1",
	}}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	app1.AddTarget("persist.example")
	app1.AddScopeRule(true, "excluded.example")

	// Simulate a restart: a brand new app in the same home directory.
	app2, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp (restart): %v", err)
	}
	gotRules := app2.GetRules()
	if len(gotRules) != 1 || gotRules[0].Name != "persist-me" {
		t.Fatalf("rules not restored: %+v", gotRules)
	}
	cfg := app2.GetScope()
	found := false
	for _, h := range cfg.Hosts {
		if h == "persist.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("scope host not restored: %+v", cfg.Hosts)
	}
	foundExclude := false
	for _, r := range cfg.Exclude {
		if r.Host == "excluded.example" {
			foundExclude = true
		}
	}
	if !foundExclude {
		t.Fatalf("exclude rule not restored: %+v", cfg.Exclude)
	}
}

func TestPersistedStateIgnoresCorruptFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	if _, err := NewApp(); err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if err := writeJSONFile(rulesStatePath(), "not a rule list"); err != nil {
		t.Fatalf("write corrupt rules: %v", err)
	}
	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp with corrupt rules should not fail: %v", err)
	}
	if len(app.GetRules()) != 0 {
		t.Fatalf("corrupt rules should be ignored, got %+v", app.GetRules())
	}
}
