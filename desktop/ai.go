package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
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

func (a *App) newMCPServer() *mcp.Server {
	return mcp.NewServer(mcp.Deps{
		Store:        a.store,
		SiteMapRoots: a.ensureSiteMap().Roots,
		Scanner:      a.scanner,
		Repeater:     a.rep,
		WebSockets: func() []mcp.WebSocketSession {
			captured := a.ws.List()
			out := make([]mcp.WebSocketSession, 0, len(captured))
			for _, session := range captured {
				item := mcp.WebSocketSession{ID: session.ID, Host: session.Host, URL: session.URL, Open: session.Open}
				for _, frame := range session.Frames {
					item.Frames = append(item.Frames, mcp.WebSocketFrame{Direction: frame.Direction, Opcode: frame.Opcode, Text: frame.Text, Length: frame.Length, DataBase64: frame.DataBase64, Truncated: frame.Truncated})
				}
				out = append(out, item)
			}
			return out
		},
		Scope: a.targetMatcher,
		ScanJobs: func() []mcp.ScanJob {
			jobs := a.GetActiveScanJobs()
			out := make([]mcp.ScanJob, 0, len(jobs))
			for _, job := range jobs {
				out = append(out, mcp.ScanJob{FlowID: job.FlowID, URL: job.URL, Status: job.Status, Step: job.Step, TotalSteps: job.TotalSteps, Requests: job.Requests, Found: job.Found, Current: job.Current, Error: job.Error})
			}
			return out
		},
		CancelScan: a.StopActiveScan,
		PauseScan:  a.PauseActiveScan,
		ScanActivity: func() []mcp.ScanActivity {
			entries := a.GetScanActivity()
			out := make([]mcp.ScanActivity, 0, len(entries))
			for _, e := range entries {
				out = append(out, mcp.ScanActivity{ID: e.ID, Time: e.Time, Source: e.Source, FlowID: e.FlowID, Message: e.Message})
			}
			return out
		},
		ScanExchanges: func() []mcp.ScanExchange {
			entries := a.GetScanTraffic()
			out := make([]mcp.ScanExchange, 0, len(entries))
			for _, e := range entries {
				out = append(out, mcp.ScanExchange{ID: e.ID, Time: e.Time, Source: e.Source, FlowID: e.FlowID, Check: e.Check, Method: e.Method, URL: e.URL, StatusCode: e.StatusCode, DurationMs: e.DurationMs, RequestBytes: e.RequestBytes, ResponseBytes: e.ResponseBytes, Error: e.Error})
			}
			return out
		},
		ScanExchange: func(id int64) (*mcp.ScanExchange, error) {
			e, err := a.GetScanTrafficEntry(id)
			if err != nil {
				return nil, err
			}
			return &mcp.ScanExchange{ID: e.ID, Time: e.Time, Source: e.Source, FlowID: e.FlowID, Check: e.Check, Method: e.Method, URL: e.URL, StatusCode: e.StatusCode, DurationMs: e.DurationMs, RequestBytes: e.RequestBytes, ResponseBytes: e.ResponseBytes, Error: e.Error, RequestRaw: e.RequestRaw, ResponseRaw: e.ResponseRaw, RequestTruncated: e.RequestTruncated, ResponseTruncated: e.ResponseTruncated}, nil
		},
		OASTGeneratePayload: func(flowID int64, ruleID string) (string, error) {
			if a.oastClient == nil {
				return "", errors.New("oast client not initialized")
			}
			return a.oastClient.GeneratePayload(flowID, ruleID), nil
		},
		OASTGetInteractions: func(correlationID string) []oast.Interaction {
			if a.oastClient == nil {
				return []oast.Interaction{}
			}
			all := a.oastClient.Store().List()
			if correlationID == "" {
				return all
			}
			out := make([]oast.Interaction, 0, len(all))
			for _, inter := range all {
				if inter.CorrelationID == correlationID || inter.RuleID == correlationID {
					out = append(out, inter)
				}
			}
			return out
		},
		OASTClear: func() {
			if a.oastClient != nil {
				a.oastClient.Store().Clear()
			}
		},
		SendRaceGroup: func(ctx context.Context, targets []race.Target, mode string) ([]*proxy.Flow, error) {
			if a.raceEngine == nil {
				return nil, errors.New("race engine not initialized")
			}
			return a.raceEngine.SendRace(ctx, targets, mode)
		},
		TamperGetScript: func() string {
			if a.tamperEngine == nil {
				return ""
			}
			src, _ := a.tamperEngine.GetScript()
			return src
		},
		TamperSetScript: func(code string) error {
			if a.tamperEngine == nil {
				return errors.New("tamper engine not initialized")
			}
			return a.tamperEngine.SetScript(code)
		},
		GetScopeConfig: func() scope.Config {
			cfg := a.GetScope()
			return scope.Config{
				Enabled:  cfg.Enabled,
				Advanced: cfg.Advanced,
				Hosts:    cfg.Hosts,
				Include:  cfg.Include,
				Exclude:  cfg.Exclude,
			}
		},
		AddScopeRule: func(exclude bool, pattern string) error {
			parsed := scope.ParseInput(pattern)
			if parsed.Host == "" && parsed.File == "" {
				return errors.New("invalid or empty scope pattern")
			}
			a.AddScopeRule(exclude, pattern)
			return nil
		},
		StartIntruder: func(attackType, scheme, host, template string, payloads [][]string, threads, delayMs int) (int, error) {
			cfg := IntruderConfig{
				Type:     attackType,
				Scheme:   scheme,
				Host:     host,
				Template: template,
				Marker:   "§",
				Payloads: payloads,
				Threads:  threads,
				DelayMs:  delayMs,
			}
			prev, err := a.PreviewIntruder(cfg)
			if err != nil {
				return 0, err
			}
			if err := a.StartIntruder(cfg); err != nil {
				return 0, err
			}
			return prev.Requests, nil
		},
		GetIntruderResults: func(offset, limit int) (string, int, []mcp.IntruderResultSummary) {
			sess := a.GetIntruderSession()
			page := a.GetIntruderResultsPage(offset, limit)
			out := make([]mcp.IntruderResultSummary, 0, len(page.Results))
			for _, r := range page.Results {
				out = append(out, mcp.IntruderResultSummary{
					Index:      r.Index,
					Payloads:   r.Payloads,
					StatusCode: r.StatusCode,
					Length:     r.Length,
					DurationMs: r.DurationMs,
					Matched:    r.Matched,
					Error:      r.Error,
				})
			}
			return sess.Status, page.Total, out
		},
		StartLocalOAST: func(httpAddr, dnsAddr string, statusCode int, body string) (string, error) {
			st, err := a.StartOASTLocal(oast.ResponderConfig{
				Enabled:    true,
				HTTPAddr:   httpAddr,
				DNSAddr:    dnsAddr,
				StatusCode: statusCode,
				Body:       body,
			})
			return st.HTTPAddr, err
		},
		ScopeHosts:       func() []string { return a.GetScope().Hosts },
		URLScope:         a.targetURLMatcher(),
		InsecureUpstream: func() bool { return a.GetNetworkSettings().InsecureUpstream },
		UpstreamProxy:    func() string { return a.GetNetworkSettings().UpstreamProxy },
		ProxyAddr: func() string {
			a.mu.Lock()
			p := a.proxy
			a.mu.Unlock()
			if p != nil {
				if addr := p.Addr(); addr != "" {
					return addr
				}
			}
			return a.GetNetworkSettings().ListenerAddr
		},
		CA:           a.ca,
		StopIntruder: a.StopIntruder,
		SetWSIntercept:   a.SetWSIntercept,
		GetWSIntercept:   a.GetWSIntercept,
		GetPendingWSFrames: func() []mcp.HeldWSFrame {
			raw := a.GetPendingWSFrames()
			out := make([]mcp.HeldWSFrame, 0, len(raw))
			for _, h := range raw {
				out = append(out, mcp.HeldWSFrame{
					ID: h.ID, SessionID: h.SessionID, Direction: h.Direction,
					Host: h.Host, URL: h.URL, Opcode: h.Opcode, Text: h.Text,
				})
			}
			return out
		},
		ResolveHeldWSFrame: func(id int64, forward bool, opcode, dataBase64 string) error {
			if !forward {
				a.DropHeldWSFrame(id)
				return nil
			}
			return a.ForwardHeldWSFrame(id, opcode, dataBase64)
		},
		Send: func(raw []byte, scheme, host string) *proxy.Flow {
			netCfg := a.GetNetworkSettings()
			sender := proxy.NewSender(proxy.SenderConfig{
				InsecureUpstream: netCfg.InsecureUpstream,
				UpstreamProxy:    netCfg.UpstreamProxy,
				Middleware:       a.outboundMiddleware(),
			})
			return sender.Send(context.Background(), raw, scheme, host)
		},
		SendCtx: func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow {
			netCfg := a.GetNetworkSettings()
			sender := proxy.NewSender(proxy.SenderConfig{
				InsecureUpstream: netCfg.InsecureUpstream,
				UpstreamProxy:    netCfg.UpstreamProxy,
				Middleware:       a.outboundMiddleware(),
			})
			return sender.Send(ctx, raw, scheme, host)
		},
		RecordScanExchange: a.recordScanTraffic,
		GetBChecks:         activescan.GetBChecks,
		SetBChecks:         activescan.SetBChecks,
		RunSessionMacro: func(ctx context.Context, m session.Macro, targetRaw string) (map[string]string, string, error) {
			updated, vars, err := a.ensureSession().RunMacro(ctx, m, []byte(targetRaw))
			return vars, string(updated), err
		},
		NotifyTamperChanged: func() { a.emit("tamper:changed", true) },
		SendWSFrame:         a.SendWSFrame,
		ListOrganizer:       a.OrganizerList,
		AddOrganizer: func(flowID int64, title, priority, notes string) (organizer.Item, error) {
			item, err := a.OrganizerAddFlow(flowID, title, priority)
			if err != nil {
				return item, err
			}
			if notes != "" {
				item.Notes = notes
				if updated, uerr := a.OrganizerUpdate(item); uerr == nil {
					item = updated
				}
			}
			a.emit("organizer:changed", item.ID)
			return item, nil
		},
		ListRules: a.GetRules,
		AddRule: func(rule rules.Rule) error {
			existing := a.GetRules()
			existing = append(existing, rule)
			if err := a.SetRules(existing); err != nil {
				return err
			}
			a.emit("rules:changed", true)
			return nil
		},
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			eng := a.ensureSession()
			return eng.Jar().Enabled(), eng.Jar().Cookies(), eng.Rules()
		},
		SetCookieJarEnabled: func(enabled bool) {
			a.SetCookieJarEnabled(enabled)
			a.emit("session:changed", enabled)
		},
		Version:           appVersion,
		OnActivity:        func(act mcp.Activity) { wruntime.EventsEmit(a.ctx, "mcp:activity", act) },
		OnFlowChanged:     func(id int64) { wruntime.EventsEmit(a.ctx, "history:changed", id) },
		OnFindingChanged:  func(id int64) { wruntime.EventsEmit(a.ctx, "scanner:changed", id) },
		OnRepeaterChanged: func(id int64) { wruntime.EventsEmit(a.ctx, "repeater:mcp-changed", id) },
	}, func() mcp.Options {
		a.mcpMu.Lock()
		defer a.mcpMu.Unlock()
		return mcp.Options{
			Level:              a.mcpCfg.Level,
			Mask:               a.mcpCfg.Mask,
			FullRaw:            a.mcpCfg.FullRaw,
			Budget:             a.mcpCfg.Budget,
			UnlimitedBudget:    a.mcpCfg.UnlimitedBudget,
			MaxBodyBytes:       a.mcpCfg.MaxBodyBytes,
			AllowDelete:        a.mcpCfg.AllowDelete,
			AllowAllScope:      a.mcpCfg.AllowAllScope,
			AllowScopeMutation: a.mcpCfg.AllowScopeMutation,
		}
	})
}

// initMCP loads the saved settings and starts the endpoint if it was on.
func (a *App) initMCP() {
	cfg, err := mcp.LoadConfig(configDir())
	a.mcpMu.Lock()
	a.mcpCfg = cfg
	if err != nil {
		a.mcpErr = err.Error()
	}
	a.mcpMu.Unlock()
	if err == nil && cfg.Enabled {
		a.restartMCP()
	}
}

// restartMCP (re)starts the endpoint with a fresh session (request budget and
// secret placeholders), or stops it when disabled.
func (a *App) restartMCP() {
	a.mcpMu.Lock()
	cfg, old := a.mcpCfg, a.mcpSvc
	a.mcpSvc, a.mcpErr = nil, ""
	a.mcpMu.Unlock()
	if old != nil {
		_ = old.Stop()
	}
	if !cfg.Enabled {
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
}

// GetMCPStatus reports the endpoint's settings and state.
func (a *App) GetMCPStatus() MCPStatus {
	a.mcpMu.Lock()
	cfg, svc, errText := a.mcpCfg, a.mcpSvc, a.mcpErr
	a.mcpMu.Unlock()
	budget := cfg.Budget
	if budget <= 0 {
		budget = mcp.DefaultBudget
	}
	st := MCPStatus{
		Enabled: cfg.Enabled, Level: cfg.Level, Mask: cfg.Mask,
		FullRaw: cfg.FullRaw, UnlimitedBudget: cfg.UnlimitedBudget,
		MaxBodyBytes: cfg.MaxBodyBytes, AllowDelete: cfg.AllowDelete,
		AllowAllScope: cfg.AllowAllScope, AllowScopeMutation: cfg.AllowScopeMutation, URL: cfg.URL(),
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
// whether assistants may send DELETE. Settings apply immediately; toggling
// restarts the endpoint.
func (a *App) SetMCPSettings(enabled bool, level string, mask, allowDelete bool) (MCPStatus, error) {
	if level != mcp.LevelRead && level != mcp.LevelReadWrite {
		return a.GetMCPStatus(), fmt.Errorf("unknown access level %q", level)
	}
	a.mcpMu.Lock()
	cfg := a.mcpCfg
	toggled := cfg.Enabled != enabled
	cfg.Enabled, cfg.Level, cfg.Mask, cfg.AllowDelete = enabled, level, mask, allowDelete
	if err := mcp.SaveConfig(configDir(), cfg); err != nil {
		a.mcpMu.Unlock()
		return a.GetMCPStatus(), err
	}
	a.mcpCfg = cfg
	a.mcpMu.Unlock()
	if toggled {
		a.restartMCP()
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
