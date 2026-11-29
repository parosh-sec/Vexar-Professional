package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/mcp"
)

func TestAddDesktopEntryKeepsOtherServersAndBacksUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Claude", "claude_desktop_config.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	original := `{"mcpServers":{"other":{"command":"x"}},"theme":"dark"}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	entry := map[string]any{"command": "/Applications/vexar.app/Contents/MacOS/vexar", "args": []string{"mcp-stdio"}}
	if err := addDesktopEntry(path, entry); err != nil {
		t.Fatalf("addDesktopEntry: %v", err)
	}

	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
		Theme string `json:"theme"`
	}
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("result isn't JSON: %v\n%s", err, data)
	}
	if cfg.MCPServers["other"].Command != "x" || cfg.Theme != "dark" {
		t.Fatalf("existing settings were lost:\n%s", data)
	}
	if k := cfg.MCPServers["vexar"]; k.Command != entry["command"] || len(k.Args) != 1 || k.Args[0] != "mcp-stdio" {
		t.Fatalf("vexar entry = %+v", k)
	}
	if bak, _ := os.ReadFile(path + ".bak"); string(bak) != original {
		t.Fatalf("backup = %q, want the original file", bak)
	}
}

func TestCodexCommandUsesLocalStdioBridge(t *testing.T) {
	command := codexCommand()
	if !strings.HasPrefix(command, "codex mcp add vexar -- ") || !strings.HasSuffix(command, " mcp-stdio") {
		t.Fatalf("unexpected Codex command: %q", command)
	}
}

func TestAddDesktopEntryCreatesMissingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Claude", "claude_desktop_config.json")
	if err := addDesktopEntry(path, map[string]any{"command": "vexar", "args": []string{"mcp-stdio"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !json.Valid(data) {
		t.Fatalf("config not created as JSON: %v %s", err, data)
	}
}

func TestAddDesktopEntryLeavesInvalidConfigUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "claude_desktop_config.json")
	broken := `{"mcpServers": {` // e.g. hand-edited and left broken
	_ = os.WriteFile(path, []byte(broken), 0o600)
	if err := addDesktopEntry(path, map[string]any{"command": "vexar"}); err == nil {
		t.Fatal("expected an error for invalid JSON")
	}
	if data, _ := os.ReadFile(path); string(data) != broken {
		t.Fatalf("invalid config was modified: %q", data)
	}
}

func TestNewAppInitializesMCPConfigBeforeStartup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VEXAR_DATA_DIR", dir)

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	st := app.GetMCPStatus()
	if st.Level != mcp.LevelRead {
		t.Fatalf("GetMCPStatus().Level before startup = %q, want %q", st.Level, mcp.LevelRead)
	}
	if st.URL == "" {
		t.Fatal("GetMCPStatus().URL before startup is empty")
	}

	// Empty level falls back cleanly to configured/default level while invalid levels fail.
	app.mcpMu.Lock()
	app.mcpCfg.Addr = "127.0.0.1:0"
	app.mcpMu.Unlock()
	if _, err := app.SetMCPSettings(true, "bogus", false, false); err == nil {
		t.Fatal("expected error for unknown access level \"bogus\"")
	}
	enabledSt, err := app.SetMCPSettings(true, "", false, false)
	if err != nil {
		t.Fatalf("SetMCPSettings with empty level failed: %v", err)
	}
	defer app.stopMCP()
	if !enabledSt.Running || !enabledSt.Enabled || enabledSt.Level != mcp.LevelRead {
		t.Fatalf("enabled MCP status = %+v", enabledSt)
	}
}

func TestSetMCPSettingsStartsUnstartedEnabledListener(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VEXAR_DATA_DIR", dir)
	if err := mcp.SaveConfig(dir, mcp.Config{
		Enabled: true,
		Level:   mcp.LevelReadWrite,
		Addr:    "127.0.0.1:0",
		Token:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}); err != nil {
		t.Fatal(err)
	}

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer app.stopMCP()

	// Even when Enabled was already true in persisted config but svc isn't running yet,
	// SetMCPSettings(true, ...) must start the listener instead of skipping on !toggled.
	st, err := app.SetMCPSettings(true, mcp.LevelReadWrite, false, true)
	if err != nil {
		t.Fatalf("SetMCPSettings: %v", err)
	}
	if !st.Running || st.Level != mcp.LevelReadWrite {
		t.Fatalf("expected running MCP server after SetMCPSettings, got %+v", st)
	}
}
