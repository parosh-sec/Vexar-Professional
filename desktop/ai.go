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
	"sort"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
	"github.com/vexar/vexar/internal/intruder"

	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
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
		OASTGeneratePayload: func(flowID int64, ruleID string) (string, error) {
			client := a.getOASTClient()
			if client == nil {
				return "", errors.New("oast client not initialized")
			}
			_ = client.Start()
			payload := client.GeneratePayload(flowID, ruleID)
			a.mu.Lock()
			a.oastActivePayload = payload
			a.mu.Unlock()
			return payload, nil
		},
		OASTGetInteractions: func(correlationID string) []oast.Interaction {
			client := a.getOASTClient()
			if client == nil {
				return []oast.Interaction{}
			}
			all := client.Store().List()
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
			if client := a.getOASTClient(); client != nil {
				client.Store().Clear()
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
		TamperIsEnabled: func() bool {
			if a.tamperEngine == nil {
				return false
			}
			_, enabled := a.tamperEngine.GetScript()
			return enabled
		},
		TamperSetEnabled: func(enabled bool) {
			if a.tamperEngine != nil {
				a.tamperEngine.SetEnabled(enabled)
			}
		},
		TamperSetScript: func(code string) error {
			if a.tamperEngine == nil {
				return errors.New("tamper engine not initialized")
			}
			if err := a.tamperEngine.SetScript(code); err != nil {
				return err
			}
			a.tamperEngine.SetEnabled(strings.TrimSpace(code) != "")
			return nil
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
			parsed := scope.ParseInputAdvanced(pattern, a.GetScope().Advanced)
			if parsed.Host == "" && parsed.File == "" {
				return errors.New("invalid or empty scope pattern")
			}
			if err := scope.ValidateRule(parsed); err != nil {
				return err
			}
			a.AddScopeRule(exclude, pattern)
			return nil
		},
		ManageScope: func(action string, exclude bool, pattern string) error {
			switch action {
			case "add":
				parsed := scope.ParseInputAdvanced(pattern, a.GetScope().Advanced)
				if parsed.Host == "" && parsed.File == "" {
					return errors.New("invalid or empty scope pattern")
				}
				if err := scope.ValidateRule(parsed); err != nil {
					return err
				}
				a.AddScopeRule(exclude, pattern)
			case "remove":
				if !exclude {
					before := len(a.GetScope().Include)
					after := len(a.RemoveTarget(pattern).Include)
					if after == before {
						return fmt.Errorf("scope target %q not found", pattern)
					}
					return nil
				}
				cfg := a.GetScope()
				kept := make([]scope.Rule, 0, len(cfg.Exclude))
				norm := scope.Normalize([]string{pattern})
				target := strings.TrimSpace(pattern)
				if len(norm) > 0 {
					target = norm[0]
				}
				removed := false
				for _, r := range cfg.Exclude {
					if strings.EqualFold(r.ID, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, target) {
						removed = true
						continue
					}
					kept = append(kept, r)
				}
				if !removed {
					return fmt.Errorf("exclude rule %q not found", pattern)
				}
				cfg.Exclude = kept
				a.SetScope(cfg)
			case "clear":
				cfg := a.GetScope()
				if exclude {
					cfg.Exclude = nil
				} else {
					cfg.Include = nil
					cfg.Hosts = nil
				}
				a.SetScope(cfg)
			case "enable", "disable":
				cfg := a.GetScope()
				cfg.Enabled = (action == "enable")
				a.SetScope(cfg)
			default:
				return fmt.Errorf("unsupported scope action %q", action)
			}
			return nil
		},
		GetProxyConfig: func() mcp.ProxyConfigState {
			netCfg := a.GetNetworkSettings()
			st := mcp.ProxyConfigState{
				Running:          a.GetStatus().Running,
				ListenerAddr:     netCfg.ListenerAddr,
				UpstreamProxy:    netCfg.UpstreamProxy,
				InsecureUpstream: netCfg.InsecureUpstream,
			}
			a.withProxy(func(p *proxy.Proxy) {
				st.InterceptRequests = p.Interceptor().Enabled()
				st.InterceptResponses = p.Interceptor().ResponsesEnabled()
			})
			return st
		},
		ConfigureProxy: func(upd mcp.ProxyConfigUpdate) (mcp.ProxyConfigState, error) {
			if (upd.InterceptRequests != nil || upd.InterceptResponses != nil) && !a.GetStatus().Running {
				return mcp.ProxyConfigState{}, errors.New("proxy listener is not running; start Proxy before toggling intercept")
			}
			var prevReqIntercept, prevRespIntercept, prevWSIntercept bool
			a.withProxy(func(p *proxy.Proxy) {
				prevReqIntercept = p.Interceptor().Enabled()
				prevRespIntercept = p.Interceptor().ResponsesEnabled()
				prevWSIntercept = p.WSInterceptor().Enabled()
			})
			netCfg := a.GetNetworkSettings()
			needNetUpdate := (upd.UpstreamProxy != nil && *upd.UpstreamProxy != netCfg.UpstreamProxy) ||
				(upd.InsecureUpstream != nil && *upd.InsecureUpstream != netCfg.InsecureUpstream)
			if needNetUpdate {
				next := netCfg
				if upd.UpstreamProxy != nil {
					next.UpstreamProxy = *upd.UpstreamProxy
				}
				if upd.InsecureUpstream != nil {
					next.InsecureUpstream = *upd.InsecureUpstream
				}
				wasRunning := a.GetStatus().Running
				if wasRunning {
					_ = a.StopProxy()
				}
				if _, err := a.SetNetworkSettings(next); err != nil {
					if wasRunning {
						_, _ = a.StartProxy(netCfg.ListenerAddr)
					}
					return mcp.ProxyConfigState{}, err
				}
				if wasRunning {
					if _, err := a.StartProxy(next.ListenerAddr); err != nil {
						return mcp.ProxyConfigState{}, err
					}
					a.SetIntercept(prevReqIntercept)
					a.SetInterceptResponses(prevRespIntercept)
					a.SetWSIntercept(prevWSIntercept)
				}
			}
			if upd.InterceptRequests != nil {
				a.SetIntercept(*upd.InterceptRequests)
			}
			if upd.InterceptResponses != nil {
				a.SetInterceptResponses(*upd.InterceptResponses)
			}
			if upd.InterceptRequests != nil || upd.InterceptResponses != nil {
				a.emit("intercept:changed", true)
			}
			curNet := a.GetNetworkSettings()
			st := mcp.ProxyConfigState{
				Running:          a.GetStatus().Running,
				ListenerAddr:     curNet.ListenerAddr,
				UpstreamProxy:    curNet.UpstreamProxy,
				InsecureUpstream: curNet.InsecureUpstream,
			}
			a.withProxy(func(p *proxy.Proxy) {
				st.InterceptRequests = p.Interceptor().Enabled()
				st.InterceptResponses = p.Interceptor().ResponsesEnabled()
			})
			return st, nil
		},
		StartIntruder: func(req mcp.IntruderAttackRequest) (int, error) {
			cfg := mcpIntruderConfig(req)
			prev, err := a.PreviewIntruder(cfg)
			if err != nil {
				return 0, err
			}
			if err := a.StartIntruder(cfg); err != nil {
				return 0, err
			}
			a.emit("intruder:external-start", true)
			return prev.Requests, nil
		},
		StartIntruderRun: func(req mcp.IntruderAttackRequest) (string, int, error) {
			cfg := mcpIntruderConfig(req)
			meta, err := a.StartIntruderAttack(cfg)
			if err != nil {
				return "", 0, err
			}
			a.emit("intruder:external-start", true)
			return strconv.FormatInt(meta.ID, 10), meta.Planned, nil
		},
		ListIntruderRuns: func() []mcp.IntruderRunSummary {
			runs := a.ListIntruderRuns()
			out := make([]mcp.IntruderRunSummary, 0, len(runs))
			for _, r := range runs {
				out = append(out, mcp.IntruderRunSummary{
					ID:        strconv.FormatInt(r.ID, 10),
					Name:      r.Name,
					Status:    r.Status,
					Completed: r.Total,
					Planned:   r.Planned,
					StartedAt: r.StartedAt,
				})
			}
			return out
		},
		GetIntruderResults: func(offset, limit int) (string, int, []mcp.IntruderResultSummary) {
			sess := a.GetIntruderSession()
			page := a.GetIntruderResultsPage(offset, limit)
			return sess.Status, page.Total, mapIntruderResults(page.Results)
		},
		GetIntruderRunResult: func(runID string, offset, limit int) (string, int, []mcp.IntruderResultSummary) {
			var parsedID int64
			status := a.GetIntruderSession().Status
			if runID != "" {
				var err error
				parsedID, err = strconv.ParseInt(runID, 10, 64)
				if err != nil || parsedID <= 0 {
					return "not_found", 0, nil
				}
				found := false
				for _, r := range a.ListIntruderRuns() {
					if r.ID == parsedID {
						status = r.Status
						found = true
						break
					}
				}
				if !found {
					return "not_found", 0, nil
				}
			}
			page := a.GetIntruderRunResultsPage(parsedID, offset, limit)
			return status, page.Total, mapIntruderResults(page.Results)
		},
		GetIntruderFlow: func(runID string, index int) (*proxy.Flow, error) {
			var parsedID int64
			if runID != "" {
				var err error
				parsedID, err = strconv.ParseInt(runID, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("invalid run_id %q", runID)
				}
			}
			fv, err := a.GetIntruderRunFlow(parsedID, index)
			if err != nil {
				return nil, err
			}
			return flowFromFlowView(fv), nil
		},
		VerifyBrowser: func(ctx context.Context, req crawler.VerifyRequest) (*crawler.VerifyResult, error) {
			var proxyAddr string
			if st := a.GetStatus(); st.Running {
				proxyAddr = st.Addr
			}
			return crawler.VerifyInBrowser(ctx, a.ca, proxyAddr, req)
		},
		StopIntruder: a.StopIntruder,
		StopIntruderRun: func(runID string) {
			if runID == "" {
				a.StopIntruder()
				return
			}
			if parsedID, err := strconv.ParseInt(runID, 10, 64); err == nil {
				a.StopIntruderRun(parsedID)
			}
		},
		ScopeHosts: func() []string { return a.GetScope().Hosts },
		URLScope: func(scheme, authority, path string) bool {
			if um := a.targetURLMatcher(); um != nil {
				return um(scheme, authority, path)
			}
			return false
		},
		InsecureUpstream: func() bool { return a.GetNetworkSettings().InsecureUpstream },
		UpstreamProxy:    func() string { return a.GetNetworkSettings().UpstreamProxy },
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
		SendWithOptionsCtx: func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
			netCfg := a.GetNetworkSettings()
			sender := proxy.NewSender(proxy.SenderConfig{
				InsecureUpstream: netCfg.InsecureUpstream,
				UpstreamProxy:    netCfg.UpstreamProxy,
				Middleware:       a.outboundMiddleware(),
			})
			if opts.Tool == "" {
				opts.Tool = "mcp"
			}
			return sender.SendWithOptions(ctx, raw, scheme, host, opts)
		},
		RunSessionMacro: func(ctx context.Context, m session.Macro, targetRaw string) (map[string]string, string, error) {
			updated, vars, err := a.ensureSession().RunMacro(ctx, m, []byte(targetRaw))
			return vars, string(updated), err
		},
		NotifyTamperChanged: func() { a.emit("tamper:changed", true) },
		SendWSFrame: func(sessionID int64, opcode, dataBase64 string) error {
			a.mcpMu.Lock()
			allowAll := a.mcpCfg.AllowAllScope
			a.mcpMu.Unlock()
			return a.sendWSFrameInternal(sessionID, opcode, dataBase64, !allowAll)
		},
		ListOrganizer: a.OrganizerList,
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
		ReplaceRules: func(next []rules.Rule) error {
			if err := a.SetRules(next); err != nil {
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
		SetSessionRules: func(next []session.Rule) error {
			if err := a.SetSessionRules(next); err != nil {
				return err
			}
			a.emit("session:changed", true)
			return nil
		},
		InterceptList: func() ([]mcp.HeldInterceptItem, bool, bool) {
			var items []mcp.HeldInterceptItem
			var reqOn, respOn bool
			a.withProxy(func(p *proxy.Proxy) {
				reqOn = p.Interceptor().Enabled()
				respOn = p.Interceptor().ResponsesEnabled()
				for _, h := range p.Interceptor().Pending() {
					items = append(items, mcp.HeldInterceptItem{
						ID:        h.ID,
						Direction: string(h.Direction),
						Host:      h.Host,
						Method:    h.Method,
						URL:       h.URL,
						Raw:       append([]byte(nil), h.Raw...),
					})
				}
			})
			sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
			return items, reqOn, respOn
		},
		InterceptResolve: func(id int64, decision string, editedRaw []byte) bool {
			found := false
			a.withProxy(func(p *proxy.Proxy) {
				if found {
					return
				}
				for _, h := range p.Interceptor().Pending() {
					if h.ID == id {
						found = true
						dec := proxy.DecisionForward
						if decision == "drop" {
							dec = proxy.DecisionDrop
						}
						p.Interceptor().Resolve(id, dec, editedRaw)
						break
					}
				}
			})
			if found {
				a.emit("intercept:changed", id)
			}
			return found
		},
		InterceptForwardAll: func() {
			a.ForwardAll()
			a.emit("intercept:changed", true)
		},
		InterceptSetEnabled: func(reqEnabled, respEnabled *bool) error {
			running := false
			a.withProxy(func(p *proxy.Proxy) {
				running = true
				if reqEnabled != nil {
					p.Interceptor().SetEnabled(*reqEnabled)
				}
				if respEnabled != nil {
					p.Interceptor().SetInterceptResponses(*respEnabled)
				}
			})
			if !running {
				return errors.New("proxy listener is not running; start Proxy before toggling intercept")
			}
			a.emit("intercept:changed", true)
			return nil
		},
		Version:           appVersion,
		OnActivity:        func(act mcp.Activity) { a.emit("mcp:activity", act) },
		OnFlowChanged:     func(id int64) { a.emit("history:changed", id) },
		OnFindingChanged:  func(id int64) { a.emit("scanner:changed", id) },
		OnRepeaterChanged: func(id int64) { a.emit("repeater:mcp-changed", id) },

		StartCrawlTask:    a.StartCrawlTask,
		PauseCrawlTask:    a.PauseCrawlTask,
		StopCrawlTask:     a.StopCrawlTask,
		GetCrawlProgress:  a.GetCrawlTaskProgress,
		ClearCrawlTaskLog: a.ClearCrawlTaskLog,
		GetCrawlEntries: func(taskID string) []mcp.TaskFlowSummary {
			src := a.GetCrawlTaskEntries(taskID)
			out := make([]mcp.TaskFlowSummary, len(src))
			for i, item := range src {
				out[i] = mcp.TaskFlowSummary{
					ID: item.ID, Method: item.Method, URL: item.URL, Path: item.Path, Kind: item.Kind,
					StatusCode: item.StatusCode, Length: item.Length, DurationMs: item.DurationMs,
					ContentType: item.ContentType, LinksFound: item.LinksFound, FlowID: item.FlowID, Error: item.Error,
				}
			}
			return out
		},
		GetCrawlEntry: func(taskID string, id int64) (mcp.TaskFlowDetail, error) {
			d, err := a.GetCrawlTaskEntry(taskID, id)
			if err != nil || d == nil {
				return mcp.TaskFlowDetail{}, err
			}
			return mcp.TaskFlowDetail{
				TaskFlowSummary: mcp.TaskFlowSummary{
					ID: d.ID, Method: d.Method, URL: d.URL, Path: d.Path, Kind: d.Kind,
					StatusCode: d.StatusCode, Length: d.Length, DurationMs: d.DurationMs,
					ContentType: d.ContentType, LinksFound: d.LinksFound, FlowID: d.FlowID, Error: d.Error,
				},
				RequestRaw: d.RequestRaw, ResponseRaw: d.ResponseRaw,
			}, nil
		},
		RunDiscoveryTask: func(taskID string, cfg mcp.DiscoveryTaskRequest) ([]mcp.DiscoveryHitItem, error) {
			hits, err := a.RunContentDiscoveryTask(taskID, discovery.Config{
				BaseURL: cfg.BaseURL, Preset: cfg.Preset, WordlistPath: cfg.WordlistPath,
				CustomPaths: cfg.CustomPaths, Extensions: cfg.Extensions, HideStatuses: cfg.HideStatuses,
				FollowRedirects: cfg.FollowRedirects, Concurrency: cfg.Concurrency, RateLimitMs: cfg.RateLimitMs,
				AutoThrottle: cfg.AutoThrottle, MaxRequests: cfg.MaxRequests,
			})
			out := make([]mcp.DiscoveryHitItem, len(hits))
			for i, h := range hits {
				out[i] = mcp.DiscoveryHitItem{
					FlowID: h.FlowID, Path: h.Path, URL: h.URL, StatusCode: h.StatusCode,
					Length: h.Length, DurationMs: h.DurationMs, ContentType: h.ContentType,
				}
			}
			return out, err
		},
		PauseDiscoveryTask: func(taskID string, paused bool) mcp.DiscoveryTaskProgress {
			p := a.PauseContentDiscoveryTask(taskID, paused)
			return mcp.DiscoveryTaskProgress{Running: p.Running, Done: p.Done, Total: p.Total, Found: p.Found, RateLimited: p.RateLimited, Status: p.Status}
		},
		StopDiscoveryTask: a.StopContentDiscoveryTask,
		GetDiscoveryProgress: func(taskID string) mcp.DiscoveryTaskProgress {
			p := a.GetDiscoveryTaskProgress(taskID)
			return mcp.DiscoveryTaskProgress{Running: p.Running, Done: p.Done, Total: p.Total, Found: p.Found, RateLimited: p.RateLimited, Status: p.Status}
		},
		GetDiscoveryEntries: func(taskID string) []mcp.TaskFlowSummary {
			src := a.GetDiscoveryTaskEntries(taskID)
			out := make([]mcp.TaskFlowSummary, len(src))
			for i, item := range src {
				out[i] = mcp.TaskFlowSummary{
					ID: item.ID, Method: item.Method, URL: item.URL, Path: item.Path, Kind: item.Kind,
					StatusCode: item.StatusCode, Length: item.Length, DurationMs: item.DurationMs,
					ContentType: item.ContentType, LinksFound: item.LinksFound, FlowID: item.FlowID, Error: item.Error,
				}
			}
			return out
		},
		GetDiscoveryEntry: func(taskID string, id int64) (mcp.TaskFlowDetail, error) {
			d, err := a.GetDiscoveryTaskEntry(taskID, id)
			if err != nil || d == nil {
				return mcp.TaskFlowDetail{}, err
			}
			return mcp.TaskFlowDetail{
				TaskFlowSummary: mcp.TaskFlowSummary{
					ID: d.ID, Method: d.Method, URL: d.URL, Path: d.Path, Kind: d.Kind,
					StatusCode: d.StatusCode, Length: d.Length, DurationMs: d.DurationMs,
					ContentType: d.ContentType, LinksFound: d.LinksFound, FlowID: d.FlowID, Error: d.Error,
				},
				RequestRaw: d.RequestRaw, ResponseRaw: d.ResponseRaw,
			}, nil
		},
		ClearDiscoveryTaskLog: a.ClearDiscoveryTaskLog,
		GetDiscoveryPresets:   a.GetDiscoveryPresets,
		AllowedWordlistRoots:  a.AllowedWordlistRoots,
		SearchWordlists: func(root, category, query string) ([]mcp.WordlistEntry, int, int, error) {
			res, err := a.SearchWordlists(root, category, query, false)
			if err != nil {
				return nil, 0, 0, err
			}
			out := make([]mcp.WordlistEntry, len(res.Items))
			for i, it := range res.Items {
				out[i] = mcp.WordlistEntry{Path: it.Path, RelPath: it.RelPath, Category: it.Category, SizeBytes: it.SizeKB * 1024}
			}
			return out, res.TotalMatched, res.TotalIndexed, nil
		},
		StartActiveScan: func(flowID int64, opts mcp.ActiveScanRequest) error {
			return a.ActiveScanWithOptions(flowID, SingleScanOptions{
				Aggressive: opts.Aggressive, Plus: opts.Plus, SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody,
				SkipJSON: opts.SkipJSON, RateLimitMs: opts.RateLimitMs, MaxRequests: opts.MaxRequests, EnabledChecks: opts.EnabledChecks,
			})
		},
		PauseActiveScan: func(flowID int64, paused bool) error {
			a.PauseActiveScan(flowID, paused)
			return nil
		},
		StopActiveScan: func(flowID int64) error {
			a.StopActiveScan(flowID)
			return nil
		},
		GetActiveScanJobs: func() []mcp.ScanJobSummary {
			src := a.GetActiveScanJobs()
			out := make([]mcp.ScanJobSummary, len(src))
			for i, j := range src {
				out[i] = mcp.ScanJobSummary{
					FlowID: j.FlowID, URL: j.URL, Status: j.Status, Aggressive: j.Aggressive, Plus: j.Plus,
					Step: j.Step, TotalSteps: j.TotalSteps, Requests: j.Requests, Found: j.Found, Current: j.Current, Error: j.Error,
				}
			}
			return out
		},
		PlanSiteScan: func(host string, opts mcp.SiteScanRequest) (int, int, error) {
			p, err := a.PlanSiteScan(host, SiteScanOptions{
				IncludeUnsafe: opts.IncludeUnsafe, IncludeDelete: opts.IncludeDelete, Aggressive: opts.Aggressive,
				Plus: opts.Plus, SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
				RateLimitMs: opts.RateLimitMs, MaxRequests: opts.MaxRequests, ExcludePaths: opts.ExcludePaths, EnabledChecks: opts.EnabledChecks,
			})
			return p.Safe, p.Unsafe, err
		},
		StartSiteScan: func(host string, opts mcp.SiteScanRequest) error {
			return a.ScanSite(host, SiteScanOptions{
				IncludeUnsafe: opts.IncludeUnsafe, IncludeDelete: opts.IncludeDelete, Aggressive: opts.Aggressive,
				Plus: opts.Plus, SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
				RateLimitMs: opts.RateLimitMs, MaxRequests: opts.MaxRequests, ExcludePaths: opts.ExcludePaths, EnabledChecks: opts.EnabledChecks,
			})
		},
		PauseSiteScan: func(paused bool) error {
			a.PauseSiteScan(paused)
			return nil
		},
		StopSiteScan: func() error {
			a.StopSiteScan()
			return nil
		},
		GetSiteScanJob: func() *mcp.SiteScanJobSummary {
			j := a.GetSiteScanJob()
			if j == nil {
				return nil
			}
			return &mcp.SiteScanJobSummary{Host: j.Host, Status: j.Status, Done: j.Done, Total: j.Total, Found: j.Found, Requests: j.Requests, Errors: j.Errors, Current: j.Current}
		},
		GetScanTraffic: func(limit, offset int) []mcp.ScanTrafficSummaryItem {
			all := a.GetScanTraffic()
			if offset < len(all) {
				all = all[offset:]
			} else {
				all = nil
			}
			if limit > 0 && len(all) > limit {
				all = all[:limit]
			}
			out := make([]mcp.ScanTrafficSummaryItem, len(all))
			for i, item := range all {
				out[i] = mcp.ScanTrafficSummaryItem{
					ID: item.ID, Source: item.Source, FlowID: item.FlowID, Check: item.Check, Method: item.Method,
					URL: item.URL, StatusCode: item.StatusCode, DurationMs: item.DurationMs, ResponseBytes: item.ResponseBytes, Error: item.Error,
				}
			}
			return out
		},
		GetScanTrafficEntry: func(id int64) (mcp.ScanTrafficDetail, error) {
			d, err := a.GetScanTrafficEntry(id)
			if err != nil {
				return mcp.ScanTrafficDetail{}, err
			}
			return mcp.ScanTrafficDetail{
				ScanTrafficSummaryItem: mcp.ScanTrafficSummaryItem{
					ID: d.ID, Source: d.Source, FlowID: d.FlowID, Check: d.Check, Method: d.Method,
					URL: d.URL, StatusCode: d.StatusCode, DurationMs: d.DurationMs, ResponseBytes: d.ResponseBytes, Error: d.Error,
				},
				RequestRaw: d.RequestRaw, ResponseRaw: d.ResponseRaw,
			}, nil
		},
		RunPassiveAudit: func(seedOrHost string) (int, int, error) {
			res, err := a.RunPassiveAudit(seedOrHost)
			return res.FlowsInspected, res.NewFindings, err
		},
		GetBChecks: func() []mcp.BCheckRule {
			src := a.GetBChecks()
			out := make([]mcp.BCheckRule, len(src))
			for i, r := range src {
				out[i] = mcp.BCheckRule{ID: r.ID, Name: r.Name, Enabled: r.Enabled, Severity: string(r.Severity), Method: r.Method, PathSuffix: r.PathSuffix, MatchStatus: r.MatchStatus, MatchRegex: r.MatchRegex}
			}
			return out
		},
		SetBChecks: func(rules []mcp.BCheckRule) error {
			in := make([]activescan.BCheck, len(rules))
			for i, r := range rules {
				in[i] = activescan.BCheck{ID: r.ID, Name: r.Name, Enabled: r.Enabled, Severity: scanner.Severity(r.Severity), Method: r.Method, PathSuffix: r.PathSuffix, MatchStatus: r.MatchStatus, MatchRegex: r.MatchRegex}
			}
			return a.SetBChecks(in)
		},
		ParseBCheckYAML: func(yamlSource string) ([]mcp.BCheckRule, error) {
			parsed, err := a.ParseBCheckYAML(yamlSource)
			out := make([]mcp.BCheckRule, len(parsed))
			for i, r := range parsed {
				out[i] = mcp.BCheckRule{ID: r.ID, Name: r.Name, Enabled: r.Enabled, Severity: string(r.Severity), Method: r.Method, PathSuffix: r.PathSuffix, MatchStatus: r.MatchStatus, MatchRegex: r.MatchRegex}
			}
			return out, err
		},
		PauseIntruderRun: func(runID string, paused bool) error {
			if runID == "" {
				a.PauseIntruder(paused)
				return nil
			}
			parsedID, err := strconv.ParseInt(runID, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid run_id %q", runID)
			}
			a.PauseIntruderRun(parsedID, paused)
			return nil
		},
		CloseIntruderRun: func(runID string) error {
			parsedID, err := strconv.ParseInt(runID, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid run_id %q", runID)
			}
			a.CloseIntruderRun(parsedID)
			return nil
		},
		FilterIntruderRun: func(runID string, filter mcp.IntruderFilterRequest) ([]mcp.IntruderResultSummary, error) {
			var parsedID int64
			if runID != "" {
				var err error
				parsedID, err = strconv.ParseInt(runID, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("invalid run_id %q", runID)
				}
			}
			indices, err := a.FilterIntruderRun(parsedID, IntruderSearchFilter{
				Query: filter.Query, Regex: filter.Regex, Scope: filter.Scope,
				MatchOnly: filter.MatchOnly, HasExtract: filter.HasExtract, StatusExpr: filter.StatusExpr,
			})
			if err != nil {
				return nil, err
			}
			idxSet := make(map[int]bool, len(indices))
			for _, idx := range indices {
				idxSet[idx] = true
			}
			a.intruderResultMu.Lock()
			var src []intruder.Result
			if run, ok := a.intruderRuns[parsedID]; ok {
				src = run.results
			} else if parsedID == a.intruderRunID || parsedID == 0 {
				src = a.intruderResults
			}
			var matched []intruder.Result
			for _, r := range src {
				if idxSet[r.Index] {
					matched = append(matched, r)
				}
			}
			a.intruderResultMu.Unlock()
			return mapIntruderResults(matched), nil
		},
		OASTPoll: a.OASTPoll,
		OASTGetStatus: func() map[string]any {
			st := a.OASTGetStatus()
			return map[string]any{
				"running": st.Running, "server_url": st.ServerURL, "status_message": st.StatusMessage,
				"active_payload": st.ActivePayload, "count": st.Count,
			}
		},
		OASTGetPayloads:      a.OASTGetPayloads,
		ExtractTargetSecrets: a.ExtractTargetDiscovery,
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
		GrepMatch:        req.GrepMatch,
		ExtractGrep:      req.ExtractGrep,
		ExtractGreps:     req.ExtractGreps,
		FollowRedirects:  req.FollowRedirects,
		RedirectPolicy:   req.RedirectPolicy,
		MaxRedirects:     req.MaxRedirects,
		RetryOnRateLimit: req.RetryOnRateLimit,
		Protocol:         req.Protocol,
		IncludeBaseline:  req.IncludeBaseline,
		MaxRequests:      req.MaxRequests,
		Threads:          req.Threads,
		DelayMs:          req.DelayMs,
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
			LengthDelta:   r.LengthDelta,
			StatusChanged: r.StatusChanged,
			Error:         r.Error,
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
