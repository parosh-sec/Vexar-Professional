package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/proxy"
)

// MCPStatus describes the AI assistant endpoint for the settings screen.
type MCPStatus struct {
	Enabled            bool   `json:"enabled"`
	Running            bool   `json:"running"`
	Level              string `json:"level"`
	Mask               bool   `json:"mask"`
	FullRaw            bool   `json:"fullRaw"`
	AllowDelete        bool   `json:"allowDelete"`
	AllowAllScope      bool   `json:"allowAllScope"`
	AllowScopeMutation bool   `json:"allowScopeMutation"`
	ToolProfile        string `json:"toolProfile"`
	UnlimitedBudget    bool   `json:"unlimitedBudget"`
	MaxBodyBytes       int    `json:"maxBodyBytes"`
	URL                string `json:"url"`
	Error              string `json:"error,omitempty"`
	Sent               int    `json:"sent"`
	Budget             int    `json:"budget"`
	// ClaudeCode is the command that registers VEXAR with Claude Code.
	ClaudeCode string `json:"claudeCode"`
	// CodexCLI registers the local stdio bridge without storing a token.
	CodexCLI string `json:"codexCLI"`
	// StdioCommand is for other local clients and private MCP tunnels.
	StdioCommand string `json:"stdioCommand"`
	// ClaudeDesktop is the config entry for Claude Desktop, which launches this
	// binary as a stdio bridge.
	ClaudeDesktop     string `json:"claudeDesktop"`
	ClaudeDesktopPath string `json:"claudeDesktopPath"`
	// OpencodeRemote is a ready-to-copy opencode.json snippet for the
	// remote/HTTP route (same endpoint Claude Code uses). The token is NOT
	// embedded: it references {env:VEXAR_MCP_TOKEN} so the secret never lands
	// in the config file.
	OpencodeRemote string `json:"opencodeRemote"`
	// OpencodeLocal is a ready-to-copy opencode.json snippet for the
	// local/stdio route (same bridge Claude Desktop uses: vexar mcp-stdio).
	// No secret is needed: the bridge reads ~/.vexar/mcp.json itself.
	OpencodeLocal string `json:"opencodeLocal"`
	// OpencodeExport fills VEXAR_MCP_TOKEN from the saved config without
	// printing the secret, for the remote route.
	OpencodeExport string `json:"opencodeExport"`
	// OpencodeExportWin is the same for Windows PowerShell (no jq/~ there).
	OpencodeExportWin string `json:"opencodeExportWin"`
}

// loadMCPConfig loads the persisted MCP config (or safe defaults) so GetMCPStatus
// is valid immediately from NewApp() before WebView bindings can run.
func (a *App) loadMCPConfig() (mcp.Config, error) {
	cfg, err := mcp.LoadConfig(configDir())
	if cfg.Level != mcp.LevelRead && cfg.Level != mcp.LevelReadWrite {
		cfg.Level = mcp.LevelRead
	}
	if cfg.Addr == "" {
		cfg.Addr = mcp.DefaultAddr
	}
	a.mcpMu.Lock()
	a.mcpCfg = cfg
	if err != nil {
		a.mcpErr = err.Error()
	} else {
		a.mcpErr = ""
	}
	a.mcpMu.Unlock()
	return cfg, err
}

// stopMCP cleanly shuts down the MCP HTTP endpoint if running.
func (a *App) stopMCP() {
	a.mcpMu.Lock()
	old := a.mcpSvc
	a.mcpSvc = nil
	a.mcpMu.Unlock()
	if old != nil {
		_ = old.Stop()
	}
}

// initMCP loads the saved settings, starts the endpoint if enabled, and notifies the UI.
func (a *App) initMCP() {
	cfg, err := a.loadMCPConfig()
	if err == nil && cfg.Enabled {
		a.restartMCP()
		return
	}
	a.emitMCPStatus()
}

func (a *App) emitMCPStatus() {
	a.emit("mcp:status", a.GetMCPStatus())
}

// restartMCP (re)starts the endpoint with a fresh session (request budget and
// secret placeholders), or stops it when disabled.
func (a *App) restartMCP() {
	a.mcpMu.Lock()
	cfg, old := a.mcpCfg, a.mcpSvc
	a.mcpSvc, a.mcpErr = nil, ""
	if cfg.Level != mcp.LevelRead && cfg.Level != mcp.LevelReadWrite {
		cfg.Level = mcp.LevelRead
		a.mcpCfg.Level = cfg.Level
	}
	if cfg.Addr == "" {
		cfg.Addr = mcp.DefaultAddr
		a.mcpCfg.Addr = cfg.Addr
	}
	a.mcpMu.Unlock()
	if old != nil {
		_ = old.Stop()
	}
	if !cfg.Enabled {
		a.emitMCPStatus()
		return
	}
	svc := &mcp.Service{Server: a.newMCPServer()}
	err := svc.Start(cfg.Addr, cfg.Token)
	a.mcpMu.Lock()
	if err != nil {
		a.mcpErr = err.Error()
	} else {
		a.mcpSvc = svc
	}
	a.mcpMu.Unlock()
	a.emitMCPStatus()
}

// GetMCPStatus reports the endpoint's settings and state.
func (a *App) GetMCPStatus() MCPStatus {
	a.mcpMu.Lock()
	cfg, svc, errText := a.mcpCfg, a.mcpSvc, a.mcpErr
	a.mcpMu.Unlock()
	if cfg.Level != mcp.LevelRead && cfg.Level != mcp.LevelReadWrite {
		cfg.Level = mcp.LevelRead
	}
	if cfg.Addr == "" {
		cfg.Addr = mcp.DefaultAddr
	}
	budget := cfg.Budget
	if budget <= 0 {
		budget = mcp.DefaultBudget
	}
	st := MCPStatus{
		Enabled: cfg.Enabled, Level: cfg.Level, Mask: cfg.Mask,
		FullRaw: cfg.FullRaw, UnlimitedBudget: cfg.UnlimitedBudget,
		MaxBodyBytes: cfg.MaxBodyBytes, AllowDelete: cfg.AllowDelete,
		AllowAllScope: cfg.AllowAllScope, AllowScopeMutation: cfg.AllowScopeMutation, ToolProfile: cfg.ToolProfile, URL: cfg.URL(),
		Error: errText, Budget: budget,
		ClaudeCode:        fmt.Sprintf(`claude mcp add --transport http vexar %s --header "Authorization: Bearer %s"`, cfg.URL(), cfg.Token),
		CodexCLI:          codexCommand(),
		StdioCommand:      stdioCommand(),
		ClaudeDesktopPath: claudeDesktopConfigPath(),
		OpencodeExport:    `export VEXAR_MCP_TOKEN="$(jq -r .token ~/.vexar/mcp.json)"`,
		OpencodeExportWin: `$env:VEXAR_MCP_TOKEN = (Get-Content $HOME/.vexar/mcp.json | ConvertFrom-Json).token`,
	}
	if svc != nil && svc.ServeErr() != nil {
		st.Error = svc.ServeErr().Error()
	}
	if svc != nil && svc.Addr() != "" && svc.ServeErr() == nil {
		st.Running = true
		st.Sent = svc.Server.Sent()
	}
	if entry, err := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"vexar": desktopEntry()}}, "", "  "); err == nil {
		st.ClaudeDesktop = string(entry)
	}
	st.OpencodeRemote = marshalSnippet(opencodeRemoteEntry(cfg.URL()))
	st.OpencodeLocal = marshalSnippet(opencodeLocalEntry())
	return st
}

func codexCommand() string {
	return "codex mcp add vexar -- " + stdioCommand()
}

func stdioCommand() string {
	exe, err := os.Executable()
	if err != nil {
		exe = "vexar"
	}
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(exe, "'", "''") + "' mcp-stdio"
	}
	return "'" + strings.ReplaceAll(exe, "'", "'\"'\"'") + "' mcp-stdio"
}

// marshalSnippet encodes a ready-to-copy config snippet. String maps cannot
// fail in practice, but a silent "" would confuse Copy downstream, so failures
// are logged instead of swallowed.
func marshalSnippet(v map[string]any) string {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "vexar: encoding MCP snippet: %v\n", err)
		return ""
	}
	return string(out)
}

// GetMCPActivity returns what the assistant did this session, oldest first.
func (a *App) GetMCPActivity() []mcp.Activity {
	a.mcpMu.Lock()
	svc := a.mcpSvc
	a.mcpMu.Unlock()
	if svc == nil {
		return []mcp.Activity{}
	}
	return svc.Server.Activity()
}

// SetMCPSettings turns AI access on or off and sets its level, masking and
// whether assistants may send DELETE. Settings apply immediately; toggling or
// recovering an unstarted listener restarts the endpoint.
func (a *App) SetMCPSettings(enabled bool, level string, mask, allowDelete bool) (MCPStatus, error) {
	level = strings.ToLower(strings.TrimSpace(level))
	a.mcpMu.Lock()
	cfg := a.mcpCfg
	if level == "" {
		if cfg.Level == mcp.LevelRead || cfg.Level == mcp.LevelReadWrite {
			level = cfg.Level
		} else {
			level = mcp.LevelRead
		}
	}
	if level != mcp.LevelRead && level != mcp.LevelReadWrite {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), fmt.Errorf("unknown access level %q", level)
	}
	if cfg.Addr == "" {
		cfg.Addr = mcp.DefaultAddr
	}
	if cfg.Token == "" {
		tok, err := mcp.NewToken()
		if err != nil {
			a.mcpMu.Unlock()
			return a.GetMCPStatus(), err
		}
		cfg.Token = tok
	}
	toggled := cfg.Enabled != enabled
	needsStart := enabled && (a.mcpSvc == nil || a.mcpSvc.Addr() == "" || a.mcpSvc.ServeErr() != nil)
	cfg.Enabled, cfg.Level, cfg.Mask, cfg.AllowDelete = enabled, level, mask, allowDelete
	if mask {
		cfg.FullRaw = false
	}
	if err := mcp.SaveConfig(configDir(), cfg); err != nil {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), err
	}
	a.mcpCfg = cfg
	a.mcpMu.Unlock()
	if toggled || needsStart {
		a.restartMCP()
	} else {
		a.emitMCPStatus()
	}
	return a.GetMCPStatus(), nil
}

// SetMCPAutomationSettings configures Full Raw unfiltered inspection, session request budget,
// response body truncation ceiling, and optional unrestricted target scope for automation.
func (a *App) SetMCPAutomationSettings(fullRaw bool, budget int, unlimitedBudget bool, maxBodyBytes int, allowAllScope bool) (MCPStatus, error) {
	if budget < 0 {
		budget = 0
	}
	if maxBodyBytes < 0 {
		maxBodyBytes = 0
	}
	if maxBodyBytes > 4<<20 {
		maxBodyBytes = 4 << 20
	}
	a.mcpMu.Lock()
	cfg := a.mcpCfg
	cfg.FullRaw = fullRaw
	if fullRaw {
		cfg.Mask = false
	}
	cfg.Budget = budget
	cfg.UnlimitedBudget = unlimitedBudget
	cfg.MaxBodyBytes = maxBodyBytes
	cfg.AllowAllScope = allowAllScope
	if err := mcp.SaveConfig(configDir(), cfg); err != nil {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), err
	}
	a.mcpCfg = cfg
	a.mcpMu.Unlock()
	a.emitMCPStatus()
	return a.GetMCPStatus(), nil
}

// SetMCPScopeMutation enables or disables AI scope rule modification via MCP.
func (a *App) SetMCPScopeMutation(allow bool) (MCPStatus, error) {
	a.mcpMu.Lock()
	cfg := a.mcpCfg
	cfg.AllowScopeMutation = allow
	if err := mcp.SaveConfig(configDir(), cfg); err != nil {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), err
	}
	a.mcpCfg = cfg
	a.mcpMu.Unlock()
	a.emitMCPStatus()
	return a.GetMCPStatus(), nil
}

// SetMCPToolProfile switches the advertised MCP tool surface between "full" and "focused".
func (a *App) SetMCPToolProfile(profile string) (MCPStatus, error) {
	if profile != "focused" && profile != "full" {
		return a.GetMCPStatus(), fmt.Errorf("unknown tool profile %q", profile)
	}
	a.mcpMu.Lock()
	cfg := a.mcpCfg
	cfg.ToolProfile = profile
	if err := mcp.SaveConfig(configDir(), cfg); err != nil {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), err
	}
	a.mcpCfg = cfg
	a.mcpMu.Unlock()
	a.emitMCPStatus()
	return a.GetMCPStatus(), nil
}

// RegenerateMCPToken replaces the token, disconnecting clients that use the
// old one; Claude Code must be registered again (Claude Desktop needs nothing).
// Opencode remote users must re-export VEXAR_MCP_TOKEN; Opencode local/stdio
// users need nothing.
func (a *App) RegenerateMCPToken() (MCPStatus, error) {
	tok, err := mcp.NewToken()
	if err != nil {
		return a.GetMCPStatus(), err
	}
	a.mcpMu.Lock()
	cfg := a.mcpCfg
	cfg.Token = tok
	if err := mcp.SaveConfig(configDir(), cfg); err != nil {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), err
	}
	a.mcpCfg = cfg
	a.mcpMu.Unlock()
	a.restartMCP()
	return a.GetMCPStatus(), nil
}

// AddToClaudeDesktop registers VEXAR in Claude Desktop's config, keeping every
// other entry and saving a backup first. Claude Desktop must be restarted.
func (a *App) AddToClaudeDesktop() (string, error) {
	path := claudeDesktopConfigPath()
	if path == "" {
		return "", errors.New("Claude Desktop isn't available on this platform; add the config shown here by hand")
	}
	return path, addDesktopEntry(path, desktopEntry())
}

func desktopEntry() map[string]any {
	exe, err := os.Executable()
	if err != nil {
		exe = "vexar"
	}
	return map[string]any{"command": exe, "args": []string{"mcp-stdio"}}
}

// opencodeRemoteEntry builds the opencode.json snippet for the remote/HTTP
// route. It mirrors `claude mcp add --transport http` but keeps the secret
// out of the file via {env:VEXAR_MCP_TOKEN}. oauth:false stops opencode from
// starting an OAuth flow when the bearer is missing/wrong (it should 401).
func opencodeRemoteEntry(url string) map[string]any {
	return map[string]any{
		"$schema": "https://opencode.ai/config.json",
		"mcp": map[string]any{
			"vexar": map[string]any{
				"type":    "remote",
				"url":     url,
				"headers": map[string]any{"Authorization": "Bearer {env:VEXAR_MCP_TOKEN}"},
				"oauth":   false,
				"enabled": true,
			},
		},
	}
}

// opencodeLocalEntry builds the opencode.json snippet for the local/stdio
// route. It mirrors the Claude Desktop bridge (vexar mcp-stdio): no secret
// is needed because the bridge reads ~/.vexar/mcp.json itself. opencode
// wants command as a single array (binary + args together).
func opencodeLocalEntry() map[string]any {
	exe, err := os.Executable()
	if err != nil {
		exe = "vexar"
	}
	return map[string]any{
		"$schema": "https://opencode.ai/config.json",
		"mcp": map[string]any{
			"vexar": map[string]any{
				"type":    "local",
				"command": []string{exe, "mcp-stdio"},
				"enabled": true,
			},
		},
	}
}

func addDesktopEntry(path string, entry map[string]any) error {
	cfg := map[string]any{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if len(data) > 0 {
			if err := json.Unmarshal(data, &cfg); err != nil {
				return fmt.Errorf("Claude Desktop's config at %s isn't valid JSON, so it was left untouched: %w", path, err)
			}
			if err := os.WriteFile(path+".bak", data, 0o600); err != nil {
				return fmt.Errorf("couldn't back up %s: %w", path, err)
			}
		}
	}
	servers, _ := cfg["mcpServers"].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
	}
	servers["vexar"] = entry
	cfg["mcpServers"] = servers
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o600)
}

func claudeDesktopConfigPath() string {
	switch runtime.GOOS {
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	case "windows":
		if dir := os.Getenv("APPDATA"); dir != "" {
			return filepath.Join(dir, "Claude", "claude_desktop_config.json")
		}
	}
	return "" // Claude Desktop isn't released for Linux
}

func mcpIntruderConfig(req mcp.IntruderAttackRequest) IntruderConfig {
	marker := req.Marker
	if marker == "" {
		marker = "§"
	}
	return IntruderConfig{
		Type:             req.Type,
		Scheme:           req.Scheme,
		Host:             req.Host,
		Template:         req.Template,
		Marker:           marker,
		Payloads:         req.Payloads,
		Specs:            req.Specs,
		PayloadFlags:     req.PayloadFlags,
		GrepMatch:        req.GrepMatch,
		ExtractGrep:      req.ExtractGrep,
		ExtractGreps:     req.ExtractGreps,
		ExtractRules:     req.ExtractRules,
		Chaining:         req.Chaining,
		FollowRedirects:  req.FollowRedirects,
		RedirectPolicy:   req.RedirectPolicy,
		MaxRedirects:     req.MaxRedirects,
		RetryOnRateLimit: req.RetryOnRateLimit,
		Protocol:         req.Protocol,
		IncludeBaseline:  req.IncludeBaseline,
		MaxRequests:      req.MaxRequests,
		Threads:          req.Threads,
		DelayMs:          req.DelayMs,
		PoolID:           req.PoolID,
		Encoder:          req.Encoder,
		InsertionContext: req.InsertionContext,
		PreserveCL:       req.PreserveCL,
		MatchReplace:     mcp.MatchReplaceToRules(req.MatchReplace),
		Name:             req.Name,
	}
}

func mapIntruderResults(in []intruder.Result) []mcp.IntruderResultSummary {
	out := make([]mcp.IntruderResultSummary, 0, len(in))
	for _, r := range in {
		out = append(out, mcp.IntruderResultSummary{
			Index:         r.Index,
			Payloads:      r.Payloads,
			StatusCode:    r.StatusCode,
			Length:        r.Length,
			DurationMs:    r.DurationMs,
			Matched:       r.Matched,
			Extracted:     r.Extracted,
			ExtractedVals: r.ExtractedValues,
			ExtractedMap:  r.ExtractedMap,
			LengthDelta:   r.LengthDelta,
			StatusChanged: r.StatusChanged,
			Error:         r.Error,
			Signals:       r.Signals,
			Confidence:    r.Confidence,
			Confirmed:     r.Confirmed,
			SentPayloads:  r.SentPayloads,
		})
	}
	return out
}

func flowFromFlowView(fv *FlowView) *proxy.Flow {
	if fv == nil {
		return nil
	}
	splitBody := func(raw string) []byte {
		if _, b, ok := strings.Cut(raw, "\r\n\r\n"); ok {
			return []byte(b)
		}
		if _, b, ok := strings.Cut(raw, "\n\n"); ok {
			return []byte(b)
		}
		return nil
	}
	return &proxy.Flow{
		ID:         fv.ID,
		Scheme:     fv.Scheme,
		Method:     fv.Method,
		Host:       fv.Host,
		Path:       fv.Path,
		URL:        fv.URL,
		StatusCode: fv.StatusCode,
		Duration:   fv.DurationMs,
		Error:      fv.Error,
		Request: proxy.Message{
			Raw:  []byte(fv.RequestRaw),
			Body: splitBody(fv.RequestRaw),
		},
		Response: proxy.Message{
			Raw:  []byte(fv.ResponseRaw),
			Body: splitBody(fv.ResponseRaw),
		},
	}
}
