package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
	"github.com/vexar/vexar/internal/har"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/sequencer"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

func (a *App) newMCPServer() *mcp.Server {
	return mcp.NewServer(a.buildMCPDeps(), a.mcpOptionsFunc())
}

func (a *App) buildMCPDeps() mcp.Deps {
	deps := mcp.Deps{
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
		UpdateOrganizer:  a.OrganizerUpdate,
		DeleteOrganizer:  a.OrganizerDelete,
		ClearOrganizer:   a.OrganizerClear,
		RepeaterCloseTab: a.RepeaterClose,
		RepeaterAbortTab: a.RepeaterAbort,
		RepeaterAbortAll: a.RepeaterAbortAll,
		RepeaterSendGroup: func(ids []int64, inParallel bool) (int, error) {
			views, err := a.RepeaterSendGroup(ids, inParallel)
			return len(views), err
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
					ID: j.ID, FlowID: j.FlowID, URL: j.URL, Status: j.Status, Aggressive: j.Aggressive, Plus: j.Plus,
					Step: j.Step, TotalSteps: j.TotalSteps, Requests: j.Requests, Found: j.Found,
					Responses: j.Responses, CompletedChecks: j.CompletedChecks,
					Timeouts: j.Timeouts, ConnectionErrors: j.ConnectionErrors, TLSErrors: j.TLSErrors, TransportErrors: j.TransportErrors,
					InconclusiveChecks: j.InconclusiveChecks, SkippedChecks: j.SkippedChecks, CircuitOpen: j.CircuitOpen,
					Current: j.Current, Error: j.Error,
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
			return &mcp.SiteScanJobSummary{ID: j.ID, Host: j.Host, Status: j.Status, Done: j.Done, Total: j.Total, Found: j.Found, Requests: j.Requests, Errors: j.Errors, Timeouts: j.Timeouts, InconclusiveChecks: j.InconclusiveChecks, Current: j.Current}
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
					ID: item.ID, Source: item.Source, JobID: item.JobID, Outcome: item.Outcome, FlowID: item.FlowID, Check: item.Check, Method: item.Method,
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
					ID: d.ID, Source: d.Source, JobID: d.JobID, Outcome: d.Outcome, FlowID: d.FlowID, Check: d.Check, Method: d.Method,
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
	}
	a.attachParityDeps(&deps)
	return deps
}

func (a *App) mcpOptionsFunc() func() mcp.Options {
	return func() mcp.Options {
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
	}
}

// attachParityDeps wires the desktop-parity MCP tools that were added after the
// core dependency set. Keeping them in one place makes the capability map in
// get_capabilities easy to verify.
func (a *App) attachParityDeps(d *mcp.Deps) {
	d.StartCrawlAudit = func(req mcp.CrawlAuditRequest) error {
		cfg := CrawlAuditConfig{
			TaskID:            req.TaskID,
			SeedURL:           req.SeedURL,
			MaxDepth:          req.MaxDepth,
			MaxPages:          req.MaxPages,
			Concurrency:       req.Concurrency,
			RateLimitMs:       req.RateLimitMs,
			UseBrowser:        req.UseBrowser,
			AutoBrowser:       req.AutoBrowser,
			ParseRobots:       req.ParseRobots,
			SkipStatic:        req.SkipStatic,
			ExcludePatterns:   req.ExcludePatterns,
			SubmitForms:       req.SubmitForms,
			SubmitUnsafeForms: req.SubmitUnsafeForms,
			SubmitFiles:       req.SubmitFiles,
			MaxForms:          req.MaxForms,
			FormMarker:        req.FormMarker,
			FetchScripts:      req.FetchScripts,
			MaxScripts:        req.MaxScripts,
			ResumeURLs:        req.ResumeURLs,
		}
		if len(req.SiteOptions) > 0 {
			_ = json.Unmarshal(req.SiteOptions, &cfg.SiteOpts)
		}
		return a.StartCrawlAudit(cfg)
	}
	d.PauseCrawlAudit = func(paused bool) mcp.CrawlAuditState {
		return toMCPCrawlAuditState(a.PauseCrawlAudit(paused))
	}
	d.StopCrawlAudit = a.StopCrawlAudit
	d.GetCrawlAuditState = func() mcp.CrawlAuditState {
		return toMCPCrawlAuditState(a.GetCrawlAuditState())
	}
	d.ProceedCrawlToAudit = a.ProceedCrawlToAudit

	d.RunIDORProbe = a.RunIDORProbe
	d.JWTCrackHMAC = func(token string, candidates []string) (mcp.JWTCrackResult, error) {
		res, err := a.JWTCrackHMAC(token, candidates)
		if err != nil {
			return mcp.JWTCrackResult{}, err
		}
		return mcp.JWTCrackResult{Found: res.Found, Secret: res.Secret}, nil
	}
	d.ParseJWKSToPEM = a.ParseJWKSToPEM

	d.SendWSBatch = a.SendWSBatch
	d.ConnectWebSocket = a.ConnectWebSocket
	d.DisconnectWebSocket = a.DisconnectWebSocket
	d.GetWSFrame = func(sessionID int64, index int) (mcp.WebSocketFrame, bool) {
		v, ok := a.ws.Frame(sessionID, index)
		if !ok {
			return mcp.WebSocketFrame{}, false
		}
		return mcp.WebSocketFrame{Direction: v.Direction, Opcode: v.Opcode, Text: v.Text, Length: v.Length, DataBase64: v.DataBase64, Truncated: v.Truncated, Compressed: v.Compressed}, true
	}
	d.GetPendingWSFrames = func() []mcp.HeldWSFrameView {
		held := a.GetPendingWSFrames()
		out := make([]mcp.HeldWSFrameView, 0, len(held))
		for _, h := range held {
			out = append(out, mcp.HeldWSFrameView{ID: h.ID, SessionID: h.SessionID, Direction: h.Direction, Host: h.Host, URL: h.URL, Opcode: h.Opcode, Text: h.Text, DataBase64: h.DataBase64})
		}
		return out
	}
	d.ForwardHeldWSFrame = a.ForwardHeldWSFrame
	d.DropHeldWSFrame = a.DropHeldWSFrame
	d.SendWSBatchFuzz = a.SendWSBatchFuzz

	d.SiteScanFromSchema = func(schemaJSON string, isGraphQL bool, endpointURL string, opts json.RawMessage) (int, error) {
		var o SiteScanOptions
		if len(opts) > 0 {
			if err := json.Unmarshal(opts, &o); err != nil {
				return 0, err
			}
		}
		return a.SiteScanFromSchema(schemaJSON, isGraphQL, endpointURL, o)
	}

	d.ExportHARToPath = func(path string) error {
		data, err := har.Marshal(a.store.Snapshot(), appVersion)
		if err != nil {
			return err
		}
		return os.WriteFile(path, data, 0o600)
	}
	d.ExportHARData = func() ([]byte, error) {
		return har.Marshal(a.store.Snapshot(), appVersion)
	}
	d.ImportHARFromPath = a.importHARFrom
	d.ImportHARData = a.importHARData
	d.SaveProjectToPath = a.saveProjectTo
	d.LoadProjectFromPath = a.loadProjectFrom

	d.GetCookieJar = a.GetCookieJar
	d.SetCookieJar = a.SetCookieJar

	// Intercept arming and conditional rules.
	d.ArmInterceptForFlow = a.ArmInterceptForFlow
	d.GetArmedIntercepts = func() []mcp.ArmedInterceptView {
		armed := a.GetArmedIntercepts()
		out := make([]mcp.ArmedInterceptView, 0, len(armed))
		for _, it := range armed {
			out = append(out, mcp.ArmedInterceptView{Host: it.Host, Path: it.Path, Count: it.Count})
		}
		return out
	}
	d.CancelArmedIntercept = a.CancelArmedIntercept
	d.GetInterceptRules = func() json.RawMessage {
		b, _ := json.Marshal(a.GetInterceptRules())
		return b
	}
	d.SetInterceptRules = func(raw json.RawMessage) error {
		var rules []proxy.InterceptRule
		if err := json.Unmarshal(raw, &rules); err != nil {
			return err
		}
		return a.SetInterceptRules(rules)
	}
	d.SetInterceptResponses = a.SetInterceptResponses
	d.GetInterceptResponses = a.GetInterceptResponses

	// Proxy appliance: CA, listeners, performance.
	d.GetCAInfo = func() mcp.CAInfo { return toMCPCAInfo(a.GetCAInfo()) }
	d.GetTrustStatus = func() mcp.TrustStatus { return toMCPTrustStatus(a.GetTrustStatus()) }
	d.InstallCA = func() (mcp.TrustStatus, error) {
		st, err := a.InstallCA()
		return toMCPTrustStatus(st), err
	}
	d.ExportRootCA = a.ExportRootCA
	d.RegenerateCA = func() (mcp.CAInfo, error) {
		info, err := a.RegenerateCA()
		return toMCPCAInfo(info), err
	}
	d.GetNetworkSettings = func() mcp.NetworkSettings {
		return toMCPNetworkSettings(a.GetNetworkSettings())
	}
	d.SetNetworkSettings = func(in mcp.NetworkSettings) (mcp.NetworkSettings, error) {
		out, err := a.SetNetworkSettings(fromMCPNetworkSettings(in))
		return toMCPNetworkSettings(out), err
	}
	d.GetExtraListeners = func() []mcp.ExtraListenerView {
		items := a.GetExtraListeners()
		out := make([]mcp.ExtraListenerView, 0, len(items))
		for _, it := range items {
			out = append(out, mcp.ExtraListenerView{Addr: it.Addr, InvisibleProxy: it.InvisibleProxy, EnableHTTP2: it.EnableHTTP2})
		}
		return out
	}
	d.StartExtraListener = a.StartExtraListener
	d.StopExtraListener = a.StopExtraListener
	d.GetPerformanceSettings = func() json.RawMessage {
		b, _ := json.Marshal(a.GetPerformanceSettings())
		return b
	}
	d.SetPerformanceSettings = func(raw json.RawMessage) (json.RawMessage, error) {
		var in PerformanceSettings
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		out, err := a.SetPerformanceSettings(in)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(out)
		return b, nil
	}
	d.ApplyPerformancePreset = func(preset string) (json.RawMessage, error) {
		out, err := a.ApplyPerformancePreset(preset)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(out)
		return b, nil
	}

	// Scan configuration.
	d.GetScanProfiles = func() json.RawMessage {
		b, _ := json.Marshal(a.GetScanProfiles())
		return b
	}
	d.SaveScanProfile = func(raw json.RawMessage) (json.RawMessage, error) {
		var p ScanProfile
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		out, err := a.SaveScanProfile(p)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(out)
		return b, nil
	}
	d.DeleteScanProfile = func(name string) json.RawMessage {
		b, _ := json.Marshal(a.DeleteScanProfile(name))
		return b
	}
	d.GetResourcePools = func() json.RawMessage {
		b, _ := json.Marshal(a.GetResourcePools())
		return b
	}
	d.SetResourcePools = func(raw json.RawMessage) error {
		var specs []pool.Spec
		if err := json.Unmarshal(raw, &specs); err != nil {
			return err
		}
		a.SetResourcePools(specs)
		return nil
	}
	d.GetCustomScanRules = func() json.RawMessage {
		b, _ := json.Marshal(a.GetCustomScanRules())
		return b
	}
	d.SetCustomScanRules = func(raw json.RawMessage) error {
		var rules []scanner.CustomRule
		if err := json.Unmarshal(raw, &rules); err != nil {
			return err
		}
		a.SetCustomScanRules(rules)
		return nil
	}
	d.GetScanDefaults = func() json.RawMessage {
		b, _ := json.Marshal(a.GetScanDefaults())
		return b
	}
	d.SetScanDefaults = func(raw json.RawMessage) (json.RawMessage, error) {
		var opts SingleScanOptions
		if err := json.Unmarshal(raw, &opts); err != nil {
			return nil, err
		}
		out := a.SetScanDefaults(opts)
		b, _ := json.Marshal(out)
		return b, nil
	}
	d.GetScanRetention = a.GetScanRetention
	d.SetScanRetention = a.SetScanRetention

	// Scripting.
	d.GetBambdaRules = func() json.RawMessage {
		b, _ := json.Marshal(a.GetBambdaRules())
		return b
	}
	d.SetBambdaRules = func(raw json.RawMessage) error {
		var rules []history.BambdaRule
		if err := json.Unmarshal(raw, &rules); err != nil {
			return err
		}
		return a.SetBambdaRules(rules)
	}
	d.ValidateBambda = a.ValidateBambda
	d.TamperGetState = func() json.RawMessage {
		b, _ := json.Marshal(a.TamperGetScript())
		return b
	}
	d.TamperGetLogs = func() json.RawMessage {
		b, _ := json.Marshal(a.TamperGetLogs())
		return b
	}
	d.TamperClearLogs = a.TamperClearLogs
	d.TamperTestRun = func() (json.RawMessage, error) {
		logs, err := a.TamperTestRun()
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(logs)
		return b, nil
	}
	d.TamperGetLibrary = func() json.RawMessage {
		b, _ := json.Marshal(a.TamperGetLibrary())
		return b
	}
	d.TamperSetLibrary = func(raw json.RawMessage) error {
		var items []tamper.ScriptItem
		if err := json.Unmarshal(raw, &items); err != nil {
			return err
		}
		return a.TamperSetLibrary(items)
	}

	// Local OAST.
	d.OASTLocalStatus = func() json.RawMessage {
		b, _ := json.Marshal(a.GetOASTLocalStatus())
		return b
	}
	d.OASTLocalStart = func(raw json.RawMessage) (json.RawMessage, error) {
		var cfg oast.ResponderConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, err
		}
		st, err := a.StartOASTLocal(cfg)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(st)
		return b, nil
	}
	d.OASTLocalStop = a.StopOASTLocal
	d.OASTResponderGet = func() json.RawMessage {
		b, _ := json.Marshal(a.GetOASTResponder())
		return b
	}
	d.OASTResponderSet = func(raw json.RawMessage) {
		var cfg oast.ResponderConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return
		}
		a.SetOASTResponder(cfg)
	}
	d.OASTConfigure = a.OASTConfigure

	// Wordlists.
	d.GetWordlistPresets = a.GetIntruderWordlistPresets
	d.LoadWordlistLines = a.LoadWordlistFileLines
	d.DetectWordlistFolders = a.DetectWordlistsFolders

	// Token sequencer.
	d.SeqStatus = func() json.RawMessage {
		b, _ := json.Marshal(a.SequencerStatus())
		return b
	}
	d.SeqStartLive = func(rawReq, protocol string, cfgJSON json.RawMessage, count, concurrency int) error {
		var cfg sequencer.ExtractConfig
		if len(cfgJSON) > 0 {
			if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
				return err
			}
		}
		return a.SequencerStartLive(rawReq, protocol, cfg, count, concurrency)
	}
	d.SeqStop = a.SequencerStop
	d.SeqClear = func() json.RawMessage {
		b, _ := json.Marshal(a.SequencerClear())
		return b
	}
	d.SeqAnalyze = func() json.RawMessage {
		b, _ := json.Marshal(a.SequencerAnalyze())
		return b
	}
	d.SeqImport = func(samplesText string, appendExisting bool) (json.RawMessage, error) {
		st, err := a.SequencerImportSamples(samplesText, appendExisting)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(st)
		return b, nil
	}
	d.SeqExtractForJob = func(flowIDs []int64, cfgJSON json.RawMessage, appendExisting bool) (json.RawMessage, error) {
		var cfg sequencer.ExtractConfig
		if len(cfgJSON) > 0 {
			if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
				return nil, err
			}
		}
		st, err := a.SequencerExtractFromHistory(flowIDs, cfg, appendExisting)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(st)
		return b, nil
	}
	d.SeqExport = a.SequencerExport

	// Live audit tasks.
	d.LiveAuditList = func() json.RawMessage {
		b, _ := json.Marshal(a.GetLiveAuditTasks())
		return b
	}
	d.LiveAuditCreate = func(raw json.RawMessage) (json.RawMessage, error) {
		var cfg LiveAuditConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, err
		}
		view, err := a.CreateLiveAuditTask(cfg)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(view)
		return b, nil
	}
	d.LiveAuditPause = func(id string, paused bool) error {
		a.PauseLiveAuditTask(id, paused)
		return nil
	}
	d.LiveAuditStop = func(id string) error {
		a.StopLiveAuditTask(id)
		return nil
	}
	d.LiveAuditDelete = func(id string) error {
		a.DeleteLiveAuditTask(id)
		return nil
	}
	d.LiveAuditItems = func(id string) json.RawMessage {
		b, _ := json.Marshal(a.GetLiveAuditItems(id))
		return b
	}
}

func toMCPCAInfo(in CAInfo) mcp.CAInfo {
	return mcp.CAInfo{
		Subject: in.Subject, CommonName: in.CommonName, Organization: in.Organization,
		Serial: in.Serial, Fingerprint: in.Fingerprint, NotBefore: in.NotBefore,
		NotAfter: in.NotAfter, KeyType: in.KeyType, SignatureAlgorithm: in.SignatureAlgorithm,
		Path: in.Path,
	}
}

func toMCPTrustStatus(in TrustStatus) mcp.TrustStatus {
	return mcp.TrustStatus{Supported: in.Supported, Trusted: in.Trusted, Platform: in.Platform}
}

func toMCPNetworkSettings(in NetworkSettings) mcp.NetworkSettings {
	out := mcp.NetworkSettings{
		ListenerAddr: in.ListenerAddr, InsecureUpstream: in.InsecureUpstream,
		UpstreamProxy: in.UpstreamProxy, EnableHTTP2: in.EnableHTTP2,
		InvisibleProxy: in.InvisibleProxy, SSLPassThrough: in.SSLPassThrough,
	}
	for _, c := range in.ClientCerts {
		out.ClientCerts = append(out.ClientCerts, mcp.ClientCert{HostPattern: c.HostPattern, CertPEM: c.CertPEM, KeyPEM: c.KeyPEM})
	}
	return out
}

func fromMCPNetworkSettings(in mcp.NetworkSettings) NetworkSettings {
	out := NetworkSettings{
		ListenerAddr: in.ListenerAddr, InsecureUpstream: in.InsecureUpstream,
		UpstreamProxy: in.UpstreamProxy, EnableHTTP2: in.EnableHTTP2,
		InvisibleProxy: in.InvisibleProxy, SSLPassThrough: in.SSLPassThrough,
	}
	for _, c := range in.ClientCerts {
		out.ClientCerts = append(out.ClientCerts, proxy.ClientCertConfig{HostPattern: c.HostPattern, CertPEM: c.CertPEM, KeyPEM: c.KeyPEM})
	}
	return out
}

func toMCPCrawlAuditState(s CrawlAuditState) mcp.CrawlAuditState {
	return mcp.CrawlAuditState{TaskID: s.TaskID, Stage: s.Stage, SeedURL: s.SeedURL, Host: s.Host, Message: s.Message}
}
