package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/sequencer"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/sitemap"
	"github.com/vexar/vexar/internal/tamper"
)

type cliMCPParams struct {
	Proxy      *proxy.Proxy
	CA         *cert.Authority
	Store      *history.Store
	SiteMap    func(func(scheme, host, path string) bool) []*sitemap.Node
	Findings   *scanner.Scanner
	Repeater   *repeater.Repeater
	RuleSet    *rules.Set
	SessEng    *session.Engine
	WS         *webSocketCapture
	ScopeMu    *sync.RWMutex
	ScopeCfg   *scope.Config
	OASTClient *oast.Client
	RaceEng    *race.Engine
	TamperEng  *tamper.Engine
	Middleware *proxy.SenderMiddleware
	Upstream   *string
	Insecure   *bool
	Opts       func() mcp.Options
}

type cliIntruderRun struct {
	id        string
	name      string
	status    string
	planned   int
	total     int
	startedAt int64
	cancel    context.CancelFunc
	results   []mcp.IntruderResultSummary
	flows     map[int]*proxy.Flow
	flowOrder []int
}

type cliScanJob struct {
	summary mcp.ScanJobSummary
	cancel  context.CancelFunc
}

type cliDiscoveryTask struct {
	mu      sync.Mutex
	prog    mcp.DiscoveryTaskProgress
	entries []mcp.TaskFlowSummary
	details map[int64]mcp.TaskFlowDetail
	cancel  context.CancelFunc
	nextID  int64
}

type cliCrawlTask struct {
	mu      sync.Mutex
	prog    crawler.Progress
	entries []mcp.TaskFlowSummary
	details map[int64]mcp.TaskFlowDetail
	cancel  context.CancelFunc
	nextID  int64
}

func buildCLIMCPServer(in cliMCPParams) *mcp.Server {
	var intrMu sync.Mutex
	var intrSeq int
	var intrLatestID string
	intrRuns := make(map[string]*cliIntruderRun)
	var intrOrder []string

	var scanMu sync.Mutex
	scanJobs := make(map[int64]*cliScanJob)

	var discMu sync.Mutex
	discTasks := make(map[string]*cliDiscoveryTask)

	var crawlMu sync.Mutex
	crawlTasks := make(map[string]*cliCrawlTask)

	cliOrg := organizer.New()
	cliSeq := &cliSequencer{}
	cliLive := &cliLiveManager{tasks: map[string]*cliLiveTask{}}

	getUpstream := func() string {
		if in.Upstream != nil {
			return *in.Upstream
		}
		return ""
	}
	getInsecure := func() bool {
		return in.Insecure != nil && *in.Insecure
	}

	urlScope := func(scheme, authority, path string) bool {
		if in.ScopeMu == nil || in.ScopeCfg == nil {
			return false
		}
		in.ScopeMu.RLock()
		cfg := *in.ScopeCfg
		in.ScopeMu.RUnlock()
		if len(cfg.Include) == 0 && len(cfg.Exclude) == 0 {
			if len(cfg.Hosts) == 0 {
				return false
			}
			return scope.Matcher(cfg.Hosts)(hostOnlyCLI(authority))
		}
		if um := scope.URLMatcher(cfg.Include, cfg.Exclude); um != nil {
			return um(scheme, authority, path)
		}
		if m := scope.Matcher(cfg.Hosts); m != nil {
			return m(hostOnlyCLI(authority))
		}
		return false
	}

	launchCLIIntruder := func(req mcp.IntruderAttackRequest) (string, int, error) {
		marker := req.Marker
		if marker == "" {
			marker = intruder.DefaultMarker
		}
		tmpl, err := intruder.Parse([]byte(req.Template), marker)
		if err != nil {
			return "", 0, err
		}
		payloads := req.Payloads
		if len(req.Specs) > 0 {
			payloads = make([][]string, 0, len(req.Specs))
			for _, sp := range req.Specs {
				payloads = append(payloads, sp.Generate())
			}
		}
		att, err := intruder.NewAttack(tmpl, intruder.Config{
			Type:             intruder.AttackType(req.Type),
			Scheme:           req.Scheme,
			Host:             req.Host,
			Payloads:         payloads,
			Concurrency:      req.Threads,
			DelayMs:          req.DelayMs,
			GrepMatch:        req.GrepMatch,
			ExtractGrep:      req.ExtractGrep,
			ExtractGreps:     req.ExtractGreps,
			FollowRedirects:  req.FollowRedirects,
			RedirectPolicy:   req.RedirectPolicy,
			RetryOnRateLimit: req.RetryOnRateLimit,
			Protocol:         req.Protocol,
			IncludeBaseline:  req.IncludeBaseline,
			MaxRequests:      req.MaxRequests,
			InsecureUpstream: getInsecure(),
			UpstreamProxy:    getUpstream(),
			Middleware:       in.Middleware,
			ScopeCheck:       urlScope,
		})
		if err != nil {
			return "", 0, err
		}
		ictx, icancel := context.WithCancel(context.Background())
		intrMu.Lock()
		intrSeq++
		runID := fmt.Sprintf("%d", intrSeq)
		run := &cliIntruderRun{
			id:        runID,
			name:      fmt.Sprintf("Attack #%d — %s", intrSeq, req.Host),
			status:    "running",
			planned:   att.Count(),
			startedAt: time.Now().UnixMilli(),
			cancel:    icancel,
			flows:     make(map[int]*proxy.Flow),
		}
		intrRuns[runID] = run
		intrOrder = append(intrOrder, runID)
		intrLatestID = runID
		for len(intrOrder) > 24 {
			evict := intrOrder[0]
			if r := intrRuns[evict]; r != nil && r.status == "running" {
				break
			}
			intrOrder = intrOrder[1:]
			delete(intrRuns, evict)
		}
		intrMu.Unlock()

		const maxCLIIntruderResults = 10000
		const maxCLIIntruderFlows = 1000
		go func() {
			defer icancel()
			for res := range att.Run(ictx) {
				intrMu.Lock()
				run.total++
				if len(run.results) < maxCLIIntruderResults {
					run.results = append(run.results, mcp.IntruderResultSummary{
						Index: res.Index, Payloads: res.Payloads, StatusCode: res.StatusCode,
						Length: res.Length, DurationMs: res.DurationMs, Matched: res.Matched,
						Extracted: res.Extracted, ExtractedVals: res.ExtractedValues,
						LengthDelta: res.LengthDelta, StatusChanged: res.StatusChanged, Error: res.Error,
					})
				}
				if res.Flow != nil {
					run.flows[res.Index] = res.Flow
					run.flowOrder = append(run.flowOrder, res.Index)
					for len(run.flowOrder) > maxCLIIntruderFlows {
						oldest := run.flowOrder[0]
						run.flowOrder = run.flowOrder[1:]
						delete(run.flows, oldest)
					}
				}
				intrMu.Unlock()
			}
			intrMu.Lock()
			if ictx.Err() != nil {
				run.status = "stopped"
			} else {
				run.status = "completed"
			}
			intrMu.Unlock()
		}()
		return runID, run.planned, nil
	}

	getCLIIntruderPage := func(runID string, offset, limit int) (string, int, []mcp.IntruderResultSummary) {
		intrMu.Lock()
		defer intrMu.Unlock()
		if runID == "" {
			runID = intrLatestID
		} else if intrRuns[runID] == nil {
			return "not_found", 0, nil
		}
		run := intrRuns[runID]
		if run == nil {
			return "idle", 0, nil
		}
		retained := len(run.results)
		if offset < 0 {
			offset = 0
		}
		if offset > retained {
			offset = retained
		}
		if limit <= 0 {
			limit = 50
		}
		end := min(offset+limit, retained)
		return run.status, max(run.total, retained), append([]mcp.IntruderResultSummary(nil), run.results[offset:end]...)
	}

	newSender := func() *proxy.Sender {
		return proxy.NewSender(proxy.SenderConfig{
			InsecureUpstream: getInsecure(),
			UpstreamProxy:    getUpstream(),
			Middleware:       in.Middleware,
		})
	}
	cliLive.findings = in.Findings
	cliLive.insecureFn = getInsecure
	cliLive.upstreamFn = getUpstream
	cliLive.middleware = in.Middleware
	cliLive.scopeFunc = func(scheme, authority, path string) bool {
		if in.ScopeMu == nil || in.ScopeCfg == nil {
			return false
		}
		in.ScopeMu.RLock()
		m := scope.URLMatcher(in.ScopeCfg.Include, in.ScopeCfg.Exclude)
		in.ScopeMu.RUnlock()
		return m != nil && m(scheme, authority, path)
	}
	if in.Store != nil {
		in.Store.Subscribe(func(id int64) {
			if f, ok := in.Store.Get(id); ok {
				cliLive.onFlow(f)
			}
		})
	}

	return mcp.NewServer(mcp.Deps{
		Store:        in.Store,
		SiteMapRoots: in.SiteMap,
		Scanner:      in.Findings,
		Repeater:     in.Repeater,
		WebSockets: func() []mcp.WebSocketSession {
			if in.WS == nil {
				return nil
			}
			return in.WS.list()
		},
		Scope: func() func(string) bool {
			if in.ScopeMu == nil || in.ScopeCfg == nil {
				return scope.Matcher(nil)
			}
			in.ScopeMu.RLock()
			hosts := append([]string(nil), in.ScopeCfg.Hosts...)
			in.ScopeMu.RUnlock()
			return scope.Matcher(hosts)
		},
		URLScope: urlScope,
		ScopeHosts: func() []string {
			if in.ScopeMu == nil || in.ScopeCfg == nil {
				return nil
			}
			in.ScopeMu.RLock()
			hosts := append([]string(nil), in.ScopeCfg.Hosts...)
			in.ScopeMu.RUnlock()
			return hosts
		},
		InsecureUpstream: getInsecure,
		UpstreamProxy:    getUpstream,
		Send: func(raw []byte, scheme, host string) *proxy.Flow {
			return newSender().Send(context.Background(), raw, scheme, host)
		},
		SendCtx: func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow {
			return newSender().Send(ctx, raw, scheme, host)
		},
		SendWithOptionsCtx: func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
			if opts.Tool == "" {
				opts.Tool = "mcp"
			}
			return newSender().SendWithOptions(ctx, raw, scheme, host, opts)
		},
		ListOrganizer: cliOrg.Snapshot,
		AddOrganizer: func(flowID int64, title, priority, notes string) (organizer.Item, error) {
			f, ok := in.Store.Get(flowID)
			if !ok {
				return organizer.Item{}, fmt.Errorf("flow %d not found", flowID)
			}
			if title == "" {
				title = f.Method + " " + f.Path
			}
			return cliOrg.Add(organizer.Item{
				FlowID: flowID, URL: f.URL, Method: f.Method,
				StatusCode: f.StatusCode, Title: title, Priority: priority, Status: "todo", Notes: notes,
			}), nil
		},
		UpdateOrganizer: func(item organizer.Item) (organizer.Item, error) {
			updated, ok := cliOrg.Update(item)
			if !ok {
				return organizer.Item{}, fmt.Errorf("organizer item %d not found", item.ID)
			}
			return updated, nil
		},
		DeleteOrganizer: cliOrg.Delete,
		ClearOrganizer:  cliOrg.Clear,
		RepeaterCloseTab: func(id int64) {
			if in.Repeater != nil {
				in.Repeater.Close(id)
			}
		},
		RepeaterAbortTab: func(id int64) {},
		RepeaterAbortAll: func() {},
		RepeaterSendGroup: func(ids []int64, inParallel bool) (int, error) {
			if in.Repeater == nil {
				return 0, fmt.Errorf("repeater unavailable")
			}
			sent := 0
			for _, id := range ids {
				if _, ok := in.Repeater.Send(context.Background(), id); ok {
					sent++
				}
			}
			return sent, nil
		},
		SeqStatus: cliSeq.statusJSON,
		SeqAnalyze: func() json.RawMessage {
			cliSeq.mu.Lock()
			defer cliSeq.mu.Unlock()
			return cliSeq.statusLocked()
		},
		SeqStop: cliSeq.stop,
		SeqClear: func() json.RawMessage {
			cliSeq.mu.Lock()
			defer cliSeq.mu.Unlock()
			cliSeq.samples = nil
			cliSeq.target, cliSeq.collected, cliSeq.errs, cliSeq.lastErr = 0, 0, 0, ""
			return cliSeq.statusLocked()
		},
		SeqStartLive: func(rawReq, protocol string, cfgJSON json.RawMessage, count, concurrency int) error {
			var cfg sequencer.ExtractConfig
			if len(cfgJSON) > 0 {
				if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
					return err
				}
			}
			return cliSeq.startLive(newSender(), rawReq, protocol, cfg, count, concurrency)
		},
		SeqImport: func(samplesText string, appendExisting bool) (json.RawMessage, error) {
			parsed := sequencer.ParseSampleLines(samplesText)
			if len(parsed) == 0 {
				return nil, fmt.Errorf("no token samples found in input")
			}
			cliSeq.mu.Lock()
			defer cliSeq.mu.Unlock()
			if !appendExisting {
				cliSeq.samples = nil
			}
			cliSeq.samples = append(cliSeq.samples, parsed...)
			cliSeq.collected = len(cliSeq.samples)
			cliSeq.target = cliSeq.collected
			return cliSeq.statusLocked(), nil
		},
		SeqExtractForJob: func(flowIDs []int64, cfgJSON json.RawMessage, appendExisting bool) (json.RawMessage, error) {
			var cfg sequencer.ExtractConfig
			if len(cfgJSON) > 0 {
				if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
					return nil, err
				}
			}
			var extracted []string
			var lastErr string
			for _, id := range flowIDs {
				f, ok := in.Store.Get(id)
				if !ok || f == nil {
					continue
				}
				tok, err := sequencer.ExtractFromResponse(string(f.Response.Raw), cfg)
				if err != nil {
					lastErr = err.Error()
					continue
				}
				extracted = append(extracted, tok)
			}
			if len(extracted) == 0 {
				if lastErr != "" {
					return nil, fmt.Errorf("no tokens extracted (%s)", lastErr)
				}
				return nil, fmt.Errorf("no tokens extracted from selected flows")
			}
			cliSeq.mu.Lock()
			defer cliSeq.mu.Unlock()
			if !appendExisting {
				cliSeq.samples = nil
			}
			cliSeq.samples = append(cliSeq.samples, extracted...)
			cliSeq.collected = len(cliSeq.samples)
			cliSeq.target = cliSeq.collected
			return cliSeq.statusLocked(), nil
		},
		SeqExport: func(format string) (string, error) {
			cliSeq.mu.Lock()
			samples := append([]string(nil), cliSeq.samples...)
			cliSeq.mu.Unlock()
			rep := sequencer.Analyze(samples)
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "", "json":
				return sequencer.ExportJSON(rep, samples)
			case "csv":
				return sequencer.ExportCSV(rep, samples), nil
			default:
				return "", fmt.Errorf("unsupported export format %q", format)
			}
		},
		LiveAuditList: cliLive.listJSON,
		LiveAuditCreate: func(raw json.RawMessage) (json.RawMessage, error) {
			var cfg cliLiveConfig
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return nil, err
			}
			view, err := cliLive.create(cfg)
			if err != nil {
				return nil, err
			}
			b, _ := json.Marshal(view)
			return b, nil
		},
		LiveAuditPause: func(id string, paused bool) error { cliLive.pause(id, paused); return nil },
		LiveAuditStop:  func(id string) error { cliLive.stop(id); return nil },
		LiveAuditDelete: func(id string) error {
			cliLive.stop(id)
			cliLive.mu.Lock()
			delete(cliLive.tasks, id)
			cliLive.mu.Unlock()
			return nil
		},
		LiveAuditItems: cliLive.itemsJSON,
		ListRules:      in.RuleSet.List,
		AddRule: func(rule rules.Rule) error {
			all := append(in.RuleSet.List(), rule)
			return in.RuleSet.Replace(all)
		},
		ReplaceRules: in.RuleSet.Replace,
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			return in.SessEng.Jar().Enabled(), in.SessEng.Jar().Cookies(), in.SessEng.Rules()
		},
		SetCookieJarEnabled: func(enabled bool) { in.SessEng.Jar().SetEnabled(enabled) },
		SetSessionRules:     in.SessEng.SetRules,
		InterceptList: func() ([]mcp.HeldInterceptItem, bool, bool) {
			if in.Proxy == nil {
				return nil, false, false
			}
			reqOn := in.Proxy.Interceptor().Enabled()
			respOn := in.Proxy.Interceptor().ResponsesEnabled()
			held := in.Proxy.Interceptor().Pending()
			items := make([]mcp.HeldInterceptItem, 0, len(held))
			for _, h := range held {
				items = append(items, mcp.HeldInterceptItem{
					ID: h.ID, Direction: string(h.Direction), Host: h.Host,
					Method: h.Method, URL: h.URL, Raw: append([]byte(nil), h.Raw...),
				})
			}
			sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
			return items, reqOn, respOn
		},
		InterceptResolve: func(id int64, decision string, editedRaw []byte) bool {
			if in.Proxy == nil {
				return false
			}
			found := false
			for _, h := range in.Proxy.Interceptor().Pending() {
				if h.ID == id {
					found = true
					break
				}
			}
			if !found {
				return false
			}
			dec := proxy.DecisionForward
			if decision == "drop" {
				dec = proxy.DecisionDrop
			}
			in.Proxy.Interceptor().Resolve(id, dec, editedRaw)
			return true
		},
		InterceptForwardAll: func() {
			if in.Proxy != nil {
				in.Proxy.Interceptor().ForwardAll()
			}
		},
		InterceptSetEnabled: func(reqEnabled, respEnabled *bool) error {
			if in.Proxy == nil {
				return errors.New("proxy unavailable")
			}
			if reqEnabled != nil {
				in.Proxy.Interceptor().SetEnabled(*reqEnabled)
			}
			if respEnabled != nil {
				in.Proxy.Interceptor().SetInterceptResponses(*respEnabled)
			}
			return nil
		},
		RunSessionMacro: func(ctx context.Context, m session.Macro, targetRaw string) (map[string]string, string, error) {
			updated, vars, err := in.SessEng.RunMacro(ctx, m, []byte(targetRaw))
			return vars, string(updated), err
		},
		SendWSFrame: func(sessionID int64, opcode, dataBase64 string) error {
			if in.Proxy == nil || in.WS == nil {
				return errors.New("websocket proxy unavailable")
			}
			_, open, found := in.WS.info(sessionID)
			if !found || !open {
				return errors.New("WebSocket session is no longer open")
			}
			var op proxy.WSOpcode
			switch opcode {
			case "text":
				op = proxy.WSOpText
			case "binary":
				op = proxy.WSOpBinary
			default:
				return errors.New("choose text or binary frame")
			}
			payload, err := base64.StdEncoding.DecodeString(dataBase64)
			if err != nil {
				return fmt.Errorf("decode WS frame: %w", err)
			}
			return in.Proxy.SendWebSocketFrame(sessionID, op, payload)
		},
		Version: "cli",
		OASTGeneratePayload: func(flowID int64, ruleID string) (string, error) {
			if in.OASTClient == nil {
				return "", fmt.Errorf("oast client unavailable")
			}
			_ = in.OASTClient.Start()
			return in.OASTClient.GeneratePayload(flowID, ruleID), nil
		},
		OASTGetInteractions: func(corr string) []oast.Interaction {
			if in.OASTClient == nil {
				return nil
			}
			all := in.OASTClient.Store().List()
			if corr == "" {
				return all
			}
			var out []oast.Interaction
			for _, inter := range all {
				if inter.CorrelationID == corr || inter.RuleID == corr {
					out = append(out, inter)
				}
			}
			return out
		},
		OASTClear: func() {
			if in.OASTClient != nil {
				in.OASTClient.Store().Clear()
			}
		},
		OASTPoll: func() (int, error) {
			if in.OASTClient == nil {
				return 0, fmt.Errorf("oast client unavailable")
			}
			before := len(in.OASTClient.Store().List())
			if err := in.OASTClient.PollOnce(); err != nil {
				return 0, err
			}
			after := len(in.OASTClient.Store().List())
			return max(0, after-before), nil
		},
		OASTGetStatus: func() map[string]any {
			if in.OASTClient == nil {
				return map[string]any{"running": false}
			}
			return map[string]any{
				"running":      true,
				"interactions": len(in.OASTClient.Store().List()),
				"payloads":     len(in.OASTClient.Payloads()),
			}
		},
		OASTGetPayloads: func() []oast.PayloadRecord {
			if in.OASTClient == nil {
				return nil
			}
			return in.OASTClient.Payloads()
		},
		SendRaceGroup: func(ctx context.Context, targets []race.Target, mode string) ([]*proxy.Flow, error) {
			return in.RaceEng.SendRace(ctx, targets, mode)
		},
		TamperGetScript: func() string {
			s, _ := in.TamperEng.GetScript()
			return s
		},
		TamperSetScript: func(code string) error {
			return in.TamperEng.SetScript(code)
		},
		TamperSetEnabled: in.TamperEng.SetEnabled,
		GetScopeConfig: func() scope.Config {
			if in.ScopeMu == nil || in.ScopeCfg == nil {
				return scope.Config{}
			}
			in.ScopeMu.RLock()
			defer in.ScopeMu.RUnlock()
			cp := *in.ScopeCfg
			cp.Hosts = append([]string(nil), in.ScopeCfg.Hosts...)
			cp.Include = append([]scope.Rule(nil), in.ScopeCfg.Include...)
			cp.Exclude = append([]scope.Rule(nil), in.ScopeCfg.Exclude...)
			return cp
		},
		AddScopeRule: func(exclude bool, pattern string) error {
			if in.ScopeMu == nil || in.ScopeCfg == nil {
				return errors.New("scope unavailable")
			}
			in.ScopeMu.Lock()
			defer in.ScopeMu.Unlock()
			rule := scope.ParseInputAdvanced(pattern, in.ScopeCfg.Advanced)
			if rule.Host == "" && rule.File == "" {
				return fmt.Errorf("invalid scope pattern")
			}
			if exclude {
				rule.ID = fmt.Sprintf("exc-%d", len(in.ScopeCfg.Exclude)+1)
				in.ScopeCfg.Exclude = append(in.ScopeCfg.Exclude, rule)
			} else {
				rule.ID = fmt.Sprintf("inc-%d", len(in.ScopeCfg.Include)+1)
				in.ScopeCfg.Include = append(in.ScopeCfg.Include, rule)
				in.ScopeCfg.Enabled = true
				if rule.Host != "" {
					in.ScopeCfg.Hosts = scope.Normalize(append(in.ScopeCfg.Hosts, rule.Host))
				}
			}
			return nil
		},
		ManageScope: func(action string, exclude bool, pattern string) error {
			if in.ScopeMu == nil || in.ScopeCfg == nil {
				return errors.New("scope unavailable")
			}
			in.ScopeMu.Lock()
			defer in.ScopeMu.Unlock()
			switch action {
			case "remove":
				norm := scope.Normalize([]string{pattern})
				target := strings.TrimSpace(pattern)
				if len(norm) > 0 {
					target = norm[0]
				}
				if exclude {
					kept := make([]scope.Rule, 0, len(in.ScopeCfg.Exclude))
					for _, r := range in.ScopeCfg.Exclude {
						if strings.EqualFold(r.ID, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, target) {
							continue
						}
						kept = append(kept, r)
					}
					in.ScopeCfg.Exclude = kept
				} else {
					kept := make([]scope.Rule, 0, len(in.ScopeCfg.Include))
					for _, r := range in.ScopeCfg.Include {
						if strings.EqualFold(r.ID, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, target) {
							continue
						}
						kept = append(kept, r)
					}
					in.ScopeCfg.Include = kept
					keptHosts := make([]string, 0, len(in.ScopeCfg.Hosts))
					for _, h := range in.ScopeCfg.Hosts {
						if !strings.EqualFold(h, target) {
							keptHosts = append(keptHosts, h)
						}
					}
					in.ScopeCfg.Hosts = keptHosts
				}
			case "clear":
				if exclude {
					in.ScopeCfg.Exclude = nil
				} else {
					in.ScopeCfg.Include = nil
					in.ScopeCfg.Hosts = nil
				}
			case "enable":
				in.ScopeCfg.Enabled = true
			case "disable":
				in.ScopeCfg.Enabled = false
			default:
				return fmt.Errorf("unsupported scope action %q", action)
			}
			return nil
		},
		GetProxyConfig: func() mcp.ProxyConfigState {
			addr := ""
			var reqOn, respOn bool
			if in.Proxy != nil {
				addr = in.Proxy.Addr()
				reqOn = in.Proxy.Interceptor().Enabled()
				respOn = in.Proxy.Interceptor().ResponsesEnabled()
			}
			return mcp.ProxyConfigState{
				Running:            in.Proxy != nil,
				ListenerAddr:       addr,
				UpstreamProxy:      getUpstream(),
				InsecureUpstream:   getInsecure(),
				InterceptRequests:  reqOn,
				InterceptResponses: respOn,
			}
		},
		ConfigureProxy: func(upd mcp.ProxyConfigUpdate) (mcp.ProxyConfigState, error) {
			if upd.UpstreamProxy != nil && in.Upstream != nil {
				*in.Upstream = *upd.UpstreamProxy
				in.Repeater.SetUpstreamProxy(*in.Upstream)
				in.RaceEng.UpstreamProxy = *in.Upstream
				in.SessEng.UpdateNetwork(getInsecure(), *in.Upstream)
			}
			if upd.InsecureUpstream != nil && in.Insecure != nil {
				*in.Insecure = *upd.InsecureUpstream
				in.Repeater.SetInsecureUpstream(*in.Insecure)
				in.RaceEng.InsecureUpstream = *in.Insecure
				in.SessEng.UpdateNetwork(*in.Insecure, getUpstream())
			}
			if in.Proxy != nil {
				if upd.InterceptRequests != nil {
					in.Proxy.Interceptor().SetEnabled(*upd.InterceptRequests)
				}
				if upd.InterceptResponses != nil {
					in.Proxy.Interceptor().SetInterceptResponses(*upd.InterceptResponses)
				}
			}
			addr := ""
			var reqOn, respOn bool
			if in.Proxy != nil {
				addr = in.Proxy.Addr()
				reqOn = in.Proxy.Interceptor().Enabled()
				respOn = in.Proxy.Interceptor().ResponsesEnabled()
			}
			return mcp.ProxyConfigState{
				Running:            in.Proxy != nil,
				ListenerAddr:       addr,
				UpstreamProxy:      getUpstream(),
				InsecureUpstream:   getInsecure(),
				InterceptRequests:  reqOn,
				InterceptResponses: respOn,
			}, nil
		},
		StartIntruder: func(req mcp.IntruderAttackRequest) (int, error) {
			_, total, err := launchCLIIntruder(req)
			return total, err
		},
		StartIntruderRun: launchCLIIntruder,
		ListIntruderRuns: func() []mcp.IntruderRunSummary {
			intrMu.Lock()
			defer intrMu.Unlock()
			out := make([]mcp.IntruderRunSummary, 0, len(intrOrder))
			for _, id := range intrOrder {
				if r := intrRuns[id]; r != nil {
					out = append(out, mcp.IntruderRunSummary{
						ID: r.id, Name: r.name, Status: r.status, Completed: r.total, Planned: r.planned, StartedAt: r.startedAt,
					})
				}
			}
			return out
		},
		StopIntruder: func() {
			intrMu.Lock()
			var cancels []context.CancelFunc
			for _, r := range intrRuns {
				if r.cancel != nil && r.status == "running" {
					r.status = "stopped"
					cancels = append(cancels, r.cancel)
				}
			}
			intrMu.Unlock()
			for _, c := range cancels {
				c()
			}
		},
		StopIntruderRun: func(runID string) {
			intrMu.Lock()
			if runID == "" {
				runID = intrLatestID
			}
			var cancel context.CancelFunc
			if r := intrRuns[runID]; r != nil && r.cancel != nil {
				cancel = r.cancel
				if r.status == "running" {
					r.status = "stopped"
				}
			}
			intrMu.Unlock()
			if cancel != nil {
				cancel()
			}
		},
		CloseIntruderRun: func(runID string) error {
			intrMu.Lock()
			defer intrMu.Unlock()
			if runID == "" {
				runID = intrLatestID
			}
			r, ok := intrRuns[runID]
			if !ok {
				return fmt.Errorf("intruder run %q not found", runID)
			}
			if r.cancel != nil && r.status == "running" {
				r.cancel()
			}
			delete(intrRuns, runID)
			return nil
		},
		FilterIntruderRun: func(runID string, filter mcp.IntruderFilterRequest) ([]mcp.IntruderResultSummary, error) {
			intrMu.Lock()
			defer intrMu.Unlock()
			if runID == "" {
				runID = intrLatestID
			}
			r := intrRuns[runID]
			if r == nil {
				return nil, fmt.Errorf("intruder run %q not found", runID)
			}
			q := strings.ToLower(strings.TrimSpace(filter.Query))
			var out []mcp.IntruderResultSummary
			for _, item := range r.results {
				if q != "" && !strings.Contains(strings.ToLower(strings.Join(item.Payloads, " ")+" "+item.Extracted+" "+item.Error), q) {
					continue
				}
				out = append(out, item)
			}
			return out, nil
		},
		GetIntruderResults: func(offset, limit int) (string, int, []mcp.IntruderResultSummary) {
			return getCLIIntruderPage("", offset, limit)
		},
		GetIntruderRunResult: getCLIIntruderPage,
		GetIntruderFlow: func(runID string, index int) (*proxy.Flow, error) {
			intrMu.Lock()
			defer intrMu.Unlock()
			if runID == "" {
				runID = intrLatestID
			}
			r := intrRuns[runID]
			if r == nil {
				return nil, fmt.Errorf("intruder run %q not found", runID)
			}
			f := r.flows[index]
			if f == nil {
				return nil, fmt.Errorf("attack result %d is no longer retained", index)
			}
			return f, nil
		},
		VerifyBrowser: func(ctx context.Context, req crawler.VerifyRequest) (*crawler.VerifyResult, error) {
			addr := ""
			if in.Proxy != nil {
				addr = in.Proxy.Addr()
			}
			return crawler.VerifyInBrowser(ctx, in.CA, addr, req)
		},
		ExtractTargetSecrets: func() []scanner.DiscoveryItem {
			return scanner.ExtractDiscovery(in.Store.Snapshot())
		},
		GetDiscoveryPresets: func() map[string][]string {
			out := make(map[string][]string, len(discovery.WordlistPresets))
			maps.Copy(out, discovery.WordlistPresets)
			return out
		},
		AllowedWordlistRoots: func() []string {
			raw := strings.TrimSpace(os.Getenv("VEXAR_WORDLISTS"))
			if raw == "" {
				return nil
			}
			var roots []string
			for _, part := range filepath.SplitList(raw) {
				if p := strings.TrimSpace(part); p != "" {
					roots = append(roots, p)
				}
			}
			return roots
		},
		RunDiscoveryTask: func(taskID string, cfg mcp.DiscoveryTaskRequest) ([]mcp.DiscoveryHitItem, error) {
			u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
			if err != nil || u.Host == "" {
				return nil, fmt.Errorf("invalid base URL %q", cfg.BaseURL)
			}
			if !urlScope(u.Scheme, u.Host, u.Path) {
				return nil, fmt.Errorf("target %q is not in configured Target Scope", cfg.BaseURL)
			}
			if taskID == "" {
				taskID = "default"
			}
			ctx, cancel := context.WithCancel(context.Background())
			task := &cliDiscoveryTask{
				prog:    mcp.DiscoveryTaskProgress{Running: true, Status: "running"},
				details: make(map[int64]mcp.TaskFlowDetail),
				cancel:  cancel,
			}
			discMu.Lock()
			if prev := discTasks[taskID]; prev != nil && prev.cancel != nil {
				prev.cancel()
			}
			discTasks[taskID] = task
			discMu.Unlock()

			hits, runErr := discovery.Run(ctx, discovery.Config{
				BaseURL: cfg.BaseURL, Preset: cfg.Preset, WordlistPath: cfg.WordlistPath,
				CustomPaths: cfg.CustomPaths, Extensions: cfg.Extensions, HideStatuses: cfg.HideStatuses,
				FollowRedirects: cfg.FollowRedirects, Concurrency: cfg.Concurrency, RateLimitMs: cfg.RateLimitMs,
				AutoThrottle: cfg.AutoThrottle, MaxRequests: cfg.MaxRequests,
				InsecureUpstream: getInsecure(), UpstreamProxy: getUpstream(),
			}, nil, func(fl *proxy.Flow) {
				if fl == nil {
					return
				}
				task.mu.Lock()
				defer task.mu.Unlock()
				task.nextID++
				id := task.nextID
				kind := "miss"
				if fl.Error != "" {
					kind = "error"
				} else if fl.StatusCode >= 200 && fl.StatusCode < 400 {
					kind = "hit"
					task.prog.Found++
				}
				task.prog.Done++
				sum := mcp.TaskFlowSummary{
					ID: id, Method: fl.Method, URL: fl.URL, Path: fl.Path, Kind: kind,
					StatusCode: fl.StatusCode, Length: len(fl.Response.Body), DurationMs: fl.Duration,
					ContentType: fl.Response.Headers.Get("Content-Type"), FlowID: fl.ID, Error: fl.Error,
				}
				task.entries = append(task.entries, sum)
				task.details[id] = mcp.TaskFlowDetail{TaskFlowSummary: sum, RequestRaw: string(fl.Request.Raw), ResponseRaw: string(fl.Response.Raw)}
			})
			task.mu.Lock()
			task.prog.Running = false
			if runErr != nil {
				task.prog.Status = "error"
			} else {
				task.prog.Status = "completed"
			}
			task.mu.Unlock()
			out := make([]mcp.DiscoveryHitItem, len(hits))
			for i, h := range hits {
				out[i] = mcp.DiscoveryHitItem{
					FlowID: h.FlowID, Path: h.Path, URL: h.URL, StatusCode: h.StatusCode,
					Length: h.Length, DurationMs: h.DurationMs, ContentType: h.ContentType,
				}
			}
			return out, runErr
		},
		StopDiscoveryTask: func(taskID string) {
			discMu.Lock()
			t := discTasks[taskID]
			discMu.Unlock()
			if t != nil && t.cancel != nil {
				t.cancel()
				t.mu.Lock()
				t.prog.Running = false
				t.prog.Status = "stopped"
				t.mu.Unlock()
			}
		},
		GetDiscoveryProgress: func(taskID string) mcp.DiscoveryTaskProgress {
			discMu.Lock()
			t := discTasks[taskID]
			discMu.Unlock()
			if t == nil {
				return mcp.DiscoveryTaskProgress{Status: "idle"}
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			return t.prog
		},
		GetDiscoveryEntries: func(taskID string) []mcp.TaskFlowSummary {
			discMu.Lock()
			t := discTasks[taskID]
			discMu.Unlock()
			if t == nil {
				return nil
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			return append([]mcp.TaskFlowSummary(nil), t.entries...)
		},
		GetDiscoveryEntry: func(taskID string, id int64) (mcp.TaskFlowDetail, error) {
			discMu.Lock()
			t := discTasks[taskID]
			discMu.Unlock()
			if t == nil {
				return mcp.TaskFlowDetail{}, fmt.Errorf("discovery task %q not found", taskID)
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			d, ok := t.details[id]
			if !ok {
				return mcp.TaskFlowDetail{}, fmt.Errorf("entry %d not found", id)
			}
			return d, nil
		},
		ClearDiscoveryTaskLog: func(taskID string) {
			discMu.Lock()
			delete(discTasks, taskID)
			discMu.Unlock()
		},
		StartCrawlTask: func(taskID string, cfg crawler.Config) error {
			u, err := url.Parse(strings.TrimSpace(cfg.SeedURL))
			if err != nil || u.Host == "" {
				return fmt.Errorf("invalid seed URL %q", cfg.SeedURL)
			}
			if !urlScope(u.Scheme, u.Host, u.Path) {
				return fmt.Errorf("target %q is not in configured Target Scope", cfg.SeedURL)
			}
			if taskID == "" {
				taskID = "default"
			}
			ctx, cancel := context.WithCancel(context.Background())
			task := &cliCrawlTask{
				prog:    crawler.Progress{Status: "running"},
				details: make(map[int64]mcp.TaskFlowDetail),
				cancel:  cancel,
			}
			crawlMu.Lock()
			if prev := crawlTasks[taskID]; prev != nil && prev.cancel != nil {
				prev.cancel()
			}
			crawlTasks[taskID] = task
			crawlMu.Unlock()

			cfg.InsecureUpstream = getInsecure()
			cfg.UpstreamProxy = getUpstream()
			cfg.Middleware = in.Middleware
			cfg.CA = in.CA
			if in.Proxy != nil {
				cfg.ProxyAddr = in.Proxy.Addr()
			}
			if in.ScopeMu != nil && in.ScopeCfg != nil {
				in.ScopeMu.RLock()
				cfg.ScopeInclude = append([]scope.Rule(nil), in.ScopeCfg.Include...)
				cfg.ScopeExclude = append([]scope.Rule(nil), in.ScopeCfg.Exclude...)
				in.ScopeMu.RUnlock()
			}
			onProg := func(p crawler.Progress) {
				task.mu.Lock()
				task.prog = p
				task.mu.Unlock()
			}
			onFl := func(fl *proxy.Flow) {
				if fl == nil {
					return
				}
				in.Store.Add(fl)
				in.Findings.Inspect(fl)
				task.mu.Lock()
				defer task.mu.Unlock()
				task.nextID++
				id := task.nextID
				sum := mcp.TaskFlowSummary{
					ID: id, Method: fl.Method, URL: fl.URL, Path: fl.Path, Kind: "page",
					StatusCode: fl.StatusCode, Length: len(fl.Response.Body), DurationMs: fl.Duration,
					ContentType: fl.Response.Headers.Get("Content-Type"), FlowID: fl.ID, Error: fl.Error,
				}
				task.entries = append(task.entries, sum)
				task.details[id] = mcp.TaskFlowDetail{TaskFlowSummary: sum, RequestRaw: string(fl.Request.Raw), ResponseRaw: string(fl.Response.Raw)}
			}
			go func() {
				defer cancel()
				_, cerr := crawler.Crawl(ctx, cfg, onFl, onProg)
				task.mu.Lock()
				if cerr != nil && ctx.Err() == nil {
					task.prog.Status = "error"
					task.prog.Error = cerr.Error()
				} else if ctx.Err() != nil {
					task.prog.Status = "stopped"
				} else {
					task.prog.Status = "completed"
				}
				task.mu.Unlock()
			}()
			return nil
		},
		StopCrawlTask: func(taskID string) {
			crawlMu.Lock()
			t := crawlTasks[taskID]
			crawlMu.Unlock()
			if t != nil && t.cancel != nil {
				t.cancel()
			}
		},
		GetCrawlProgress: func(taskID string) crawler.Progress {
			crawlMu.Lock()
			t := crawlTasks[taskID]
			crawlMu.Unlock()
			if t == nil {
				return crawler.Progress{Status: "idle"}
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			return t.prog
		},
		GetCrawlEntries: func(taskID string) []mcp.TaskFlowSummary {
			crawlMu.Lock()
			t := crawlTasks[taskID]
			crawlMu.Unlock()
			if t == nil {
				return nil
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			return append([]mcp.TaskFlowSummary(nil), t.entries...)
		},
		GetCrawlEntry: func(taskID string, id int64) (mcp.TaskFlowDetail, error) {
			crawlMu.Lock()
			t := crawlTasks[taskID]
			crawlMu.Unlock()
			if t == nil {
				return mcp.TaskFlowDetail{}, fmt.Errorf("crawl task %q not found", taskID)
			}
			t.mu.Lock()
			defer t.mu.Unlock()
			d, ok := t.details[id]
			if !ok {
				return mcp.TaskFlowDetail{}, fmt.Errorf("entry %d not found", id)
			}
			return d, nil
		},
		ClearCrawlTaskLog: func(taskID string) {
			crawlMu.Lock()
			delete(crawlTasks, taskID)
			crawlMu.Unlock()
		},
		StartActiveScan: func(flowID int64, opts mcp.ActiveScanRequest) error {
			fl, ok := in.Store.Get(flowID)
			if !ok || fl == nil {
				return fmt.Errorf("flow %d not found", flowID)
			}
			if !urlScope(fl.Scheme, fl.Host, fl.Path) {
				return fmt.Errorf("target %q is not in configured Target Scope", fl.Host)
			}
			ctx, cancel := context.WithCancel(context.Background())
			scanMu.Lock()
			if prev := scanJobs[flowID]; prev != nil && prev.cancel != nil {
				prev.cancel()
			}
			scanJobs[flowID] = &cliScanJob{
				summary: mcp.ScanJobSummary{FlowID: flowID, URL: fl.URL, Status: "running", Aggressive: opts.Aggressive, Plus: opts.Plus},
				cancel:  cancel,
			}
			scanMu.Unlock()

			go func() {
				defer cancel()
				var sent int
				found, serr := activescan.Run(ctx, activescan.Config{
					Scheme: fl.Scheme, Host: fl.Host, Raw: fl.Request.Raw, FlowID: flowID,
					InsecureUpstream: getInsecure(), UpstreamProxy: getUpstream(), Middleware: in.Middleware,
					Aggressive: opts.Aggressive, Plus: opts.Plus, SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody,
					SkipJSON: opts.SkipJSON, EnabledChecks: opts.EnabledChecks,
					BeforeSend: func() bool {
						if opts.RateLimitMs > 0 {
							time.Sleep(time.Duration(opts.RateLimitMs) * time.Millisecond)
						}
						if opts.MaxRequests > 0 {
							sent++
							return sent <= opts.MaxRequests
						}
						return true
					},
				})
				for _, f := range found {
					f.FlowID = flowID
					in.Findings.Add(f)
				}
				scanMu.Lock()
				if job := scanJobs[flowID]; job != nil {
					job.summary.Found = len(found)
					if serr != nil {
						job.summary.Status = "error"
						job.summary.Error = serr.Error()
					} else if ctx.Err() != nil {
						job.summary.Status = "stopped"
					} else {
						job.summary.Status = "completed"
					}
				}
				scanMu.Unlock()
			}()
			return nil
		},
		StopActiveScan: func(flowID int64) error {
			scanMu.Lock()
			job := scanJobs[flowID]
			scanMu.Unlock()
			if job != nil && job.cancel != nil {
				job.cancel()
			}
			return nil
		},
		GetActiveScanJobs: func() []mcp.ScanJobSummary {
			scanMu.Lock()
			defer scanMu.Unlock()
			out := make([]mcp.ScanJobSummary, 0, len(scanJobs))
			for _, j := range scanJobs {
				out = append(out, j.summary)
			}
			return out
		},
		RunPassiveAudit: func(seedOrHost string) (int, int, error) {
			before := len(in.Findings.Findings())
			inspected := 0
			needle := strings.ToLower(strings.TrimSpace(seedOrHost))
			for _, f := range in.Store.Snapshot() {
				if f == nil {
					continue
				}
				if needle != "" && !strings.Contains(strings.ToLower(f.Host), needle) && !strings.Contains(strings.ToLower(f.URL), needle) {
					continue
				}
				in.Findings.Inspect(f)
				inspected++
			}
			after := len(in.Findings.Findings())
			return inspected, max(0, after-before), nil
		},
		GetBChecks: func() []mcp.BCheckRule {
			src := activescan.GetBChecks()
			out := make([]mcp.BCheckRule, len(src))
			for i, b := range src {
				out[i] = mcp.BCheckRule{
					ID: b.ID, Name: b.Name, Enabled: b.Enabled, Severity: string(b.Severity),
					Method: b.Method, PathSuffix: b.PathSuffix, MatchStatus: b.MatchStatus, MatchRegex: b.MatchRegex,
				}
			}
			return out
		},
		SetBChecks: func(rules []mcp.BCheckRule) error {
			conv := make([]activescan.BCheck, len(rules))
			for i, r := range rules {
				conv[i] = activescan.BCheck{
					ID: r.ID, Name: r.Name, Enabled: r.Enabled, Severity: scanner.Severity(r.Severity),
					Method: r.Method, PathSuffix: r.PathSuffix, MatchStatus: r.MatchStatus, MatchRegex: r.MatchRegex,
				}
			}
			return activescan.SetBChecks(conv)
		},
		ParseBCheckYAML: func(yamlSource string) ([]mcp.BCheckRule, error) {
			parsed, err := activescan.ParseBCheckYAML(yamlSource)
			if err != nil {
				return nil, err
			}
			out := make([]mcp.BCheckRule, len(parsed))
			for i, b := range parsed {
				out[i] = mcp.BCheckRule{
					ID: b.ID, Name: b.Name, Enabled: b.Enabled, Severity: string(b.Severity),
					Method: b.Method, PathSuffix: b.PathSuffix, MatchStatus: b.MatchStatus, MatchRegex: b.MatchRegex,
				}
			}
			return out, nil
		},
	}, in.Opts)
}

// cliSequencer is the headless token-sampling session for the CLI MCP server.
type cliSequencer struct {
	mu        sync.Mutex
	samples   []string
	running   bool
	cancel    context.CancelFunc
	target    int
	collected int
	errs      int
	lastErr   string
}

func (c *cliSequencer) statusLocked() json.RawMessage {
	samples := c.samples
	if len(samples) > 200 {
		samples = samples[:200]
	}
	view := map[string]any{
		"running": c.running, "collected": c.collected, "target": c.target,
		"errors": c.errs, "lastError": c.lastErr, "samples": samples,
		"report": sequencer.Analyze(c.samples),
	}
	b, _ := json.Marshal(view)
	return b
}

func (c *cliSequencer) statusJSON() json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

func (c *cliSequencer) stop() {
	c.mu.Lock()
	cancel := c.cancel
	c.running = false
	c.cancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *cliSequencer) startLive(sender *proxy.Sender, rawReq, protocol string, cfg sequencer.ExtractConfig, count, concurrency int) error {
	if strings.TrimSpace(rawReq) == "" {
		return fmt.Errorf("raw HTTP request is required")
	}
	if !strings.Contains(rawReq, "\r\n") && strings.Contains(rawReq, "\n") {
		rawReq = strings.ReplaceAll(rawReq, "\n", "\r\n")
	}
	if !strings.Contains(rawReq, "\r\n\r\n") {
		rawReq = strings.TrimRight(rawReq, "\r\n") + "\r\n\r\n"
	}
	if count <= 0 {
		count = 100
	}
	if count > 5000 {
		count = 5000
	}
	if concurrency <= 0 {
		concurrency = 5
	}
	if concurrency > 25 {
		concurrency = 25
	}
	scheme := strings.ToLower(strings.TrimSpace(protocol))
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	host := ""
	for _, line := range strings.Split(rawReq, "\r\n") {
		if len(line) > 5 && strings.EqualFold(line[:5], "Host:") {
			host = strings.TrimSpace(line[5:])
			break
		}
	}
	if host == "" {
		return fmt.Errorf("request must include a Host header")
	}
	if strings.TrimSpace(cfg.Param) == "" {
		return fmt.Errorf("extraction parameter is required")
	}
	c.stop()
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.running, c.cancel = true, cancel
	c.samples = nil
	c.collected, c.target, c.errs, c.lastErr = 0, count, 0, ""
	c.mu.Unlock()
	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.cancel = nil
			c.mu.Unlock()
		}()
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				f := sender.Send(ctx, []byte(rawReq), scheme, host)
				c.mu.Lock()
				defer c.mu.Unlock()
				if f == nil || f.Error != "" {
					c.errs++
					if f != nil {
						c.lastErr = f.Error
					}
					return
				}
				tok, err := sequencer.ExtractFromResponse(string(f.Response.Raw), cfg)
				if err != nil {
					c.errs++
					c.lastErr = err.Error()
					return
				}
				c.samples = append(c.samples, tok)
				c.collected = len(c.samples)
			}()
		}
		wg.Wait()
	}()
	return nil
}

// cliLiveManager is the headless live-audit task manager for the CLI MCP
// server. It audits captured flows matching each task's scope and records
// findings into the session scanner (probe traffic stays in desktop scan
// traffic; the CLI server has no equivalent retained probe store).
type cliLiveConfig struct {
	Name         string         `json:"name"`
	ToolsScope   []string       `json:"toolsScope,omitempty"`
	URLScopeMode string         `json:"urlScopeMode,omitempty"`
	CustomHosts  []string       `json:"customHosts,omitempty"`
	Dedup        bool           `json:"dedup"`
	Options      cliLiveOptions `json:"options"`
	PoolID       string         `json:"poolId,omitempty"`
}

type cliLiveOptions struct {
	Aggressive    bool     `json:"aggressive"`
	Plus          bool     `json:"plus"`
	SkipQuery     bool     `json:"skipQuery"`
	SkipBody      bool     `json:"skipBody"`
	SkipJSON      bool     `json:"skipJson"`
	RateLimitMs   int      `json:"rateLimitMs"`
	MaxRequests   int      `json:"maxRequests"`
	EnabledChecks []string `json:"enabledChecks"`
}

type cliLiveItem struct {
	FlowID   int64  `json:"flowId"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   string `json:"status"`
	Requests int    `json:"requests"`
	Findings int    `json:"findings"`
	Reason   string `json:"reason,omitempty"`
}

type cliLiveTask struct {
	id        string
	cfg       cliLiveConfig
	status    string
	capturing bool
	createdAt int64
	cancel    context.CancelFunc
	queue     chan *proxy.Flow
	mu        sync.Mutex
	items     []*cliLiveItem
	seen      map[string]bool
	requests  int
	found     int
	netErrs   int
}

type cliLiveManager struct {
	mu         sync.Mutex
	tasks      map[string]*cliLiveTask
	seq        int64
	findings   *scanner.Scanner
	scopeFunc  func(scheme, authority, path string) bool
	insecureFn func() bool
	upstreamFn func() string
	middleware *proxy.SenderMiddleware
}

func (m *cliLiveManager) view(t *cliLiveTask) map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	pending, inProg, completed := 0, 0, 0
	for _, it := range t.items {
		switch it.Status {
		case "queued":
			pending++
		case "running":
			inProg++
		case "completed", "partial":
			completed++
		}
	}
	tools := t.cfg.ToolsScope
	if len(tools) == 0 {
		tools = []string{"proxy"}
	}
	mode := t.cfg.URLScopeMode
	if mode == "" {
		mode = "scope"
	}
	return map[string]any{
		"id": t.id, "name": t.cfg.Name, "status": t.status, "capturing": t.capturing,
		"createdAt": t.createdAt, "toolsScope": tools, "urlScopeMode": mode,
		"dedup": t.cfg.Dedup, "poolId": t.cfg.PoolID,
		"total": len(t.items), "pending": pending, "inProgress": inProg, "completed": completed,
		"requests": t.requests, "networkErrors": t.netErrs, "found": t.found,
	}
}

func (m *cliLiveManager) listJSON() json.RawMessage {
	m.mu.Lock()
	tasks := make([]*cliLiveTask, 0, len(m.tasks))
	for _, t := range m.tasks {
		tasks = append(tasks, t)
	}
	m.mu.Unlock()
	views := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		views = append(views, m.view(t))
	}
	b, _ := json.Marshal(views)
	return b
}

func (m *cliLiveManager) create(cfg cliLiveConfig) (map[string]any, error) {
	if strings.TrimSpace(cfg.Name) == "" {
		cfg.Name = "Live audit"
	}
	if err := activescan.ValidateCheckSelection(cfg.Options.EnabledChecks, cfg.Options.Aggressive, cfg.Options.Plus); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.seq++
	id := fmt.Sprintf("live-%d", m.seq)
	t := &cliLiveTask{id: id, cfg: cfg, status: "running", capturing: true,
		createdAt: time.Now().UnixMilli(), cancel: cancel,
		queue: make(chan *proxy.Flow, 1000), seen: map[string]bool{}}
	m.tasks[id] = t
	m.mu.Unlock()
	go m.run(t, ctx)
	return m.view(t), nil
}

func cliLiveDedupKey(f *proxy.Flow) string {
	path := f.Path
	if u, err := url.Parse(f.URL); err == nil && u.Path != "" {
		path = u.Path
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return strings.ToUpper(f.Method) + " " + path
}

func (m *cliLiveManager) inScope(t *cliLiveTask, f *proxy.Flow) bool {
	switch strings.ToLower(strings.TrimSpace(t.cfg.URLScopeMode)) {
	case "everything", "":
		return true
	case "custom":
		host := f.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(host)
		for _, h := range t.cfg.CustomHosts {
			h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "*.")
			if host == h || strings.HasSuffix(host, "."+h) {
				return true
			}
		}
		return false
	default:
		return m.scopeFunc != nil && m.scopeFunc(f.Scheme, f.Host, f.Path)
	}
}

func (m *cliLiveManager) onFlow(f *proxy.Flow) {
	if f == nil || f.Error != "" || f.StatusCode == 0 || len(f.Request.Raw) == 0 {
		return
	}
	m.mu.Lock()
	tasks := make([]*cliLiveTask, 0, len(m.tasks))
	for _, t := range m.tasks {
		tasks = append(tasks, t)
	}
	m.mu.Unlock()
	for _, t := range tasks {
		t.mu.Lock()
		active := t.status == "running" && t.capturing
		t.mu.Unlock()
		if !active || !m.inScope(t, f) {
			continue
		}
		if !t.cfg.Options.Plus {
			plan, err := activescan.PlanRequest(activescan.Config{
				Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw,
				SkipQuery: t.cfg.Options.SkipQuery, SkipBody: t.cfg.Options.SkipBody, SkipJSON: t.cfg.Options.SkipJSON,
			})
			if err != nil || plan.PointCount == 0 {
				continue
			}
		}
		t.mu.Lock()
		if t.cfg.Dedup {
			key := cliLiveDedupKey(f)
			if t.seen[key] {
				t.mu.Unlock()
				continue
			}
			t.seen[key] = true
		}
		item := &cliLiveItem{FlowID: f.ID, Method: f.Method, URL: f.URL, Status: "queued"}
		t.items = append(t.items, item)
		t.mu.Unlock()
		cp := *f
		select {
		case t.queue <- &cp:
		default:
			t.mu.Lock()
			item.Status, item.Reason = "error", "audit queue full"
			t.mu.Unlock()
		}
	}
}

func (m *cliLiveManager) run(t *cliLiveTask, ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-t.queue:
			t.mu.Lock()
			var item *cliLiveItem
			for i := len(t.items) - 1; i >= 0; i-- {
				if t.items[i].FlowID == f.ID && t.items[i].Status == "queued" {
					item = t.items[i]
					break
				}
			}
			t.mu.Unlock()
			if item == nil {
				continue
			}
			t.mu.Lock()
			item.Status = "running"
			t.mu.Unlock()
			opts := t.cfg.Options
			maxReq := opts.MaxRequests
			if maxReq <= 0 {
				maxReq = 200
			}
			var sent int64
			var sentMu sync.Mutex
			res, stats, runErr := activescan.RunWithStats(ctx, activescan.Config{
				Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw, FlowID: f.ID,
				InsecureUpstream: m.insecureFn != nil && m.insecureFn(),
				UpstreamProxy:    m.upstreamFn(),
				Middleware:       m.middleware,
				Aggressive:       opts.Aggressive, Plus: opts.Plus,
				SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
				EnabledChecks: opts.EnabledChecks,
				BeforeSend: func() bool {
					sentMu.Lock()
					defer sentMu.Unlock()
					if sent >= int64(maxReq) {
						return false
					}
					sent++
					return true
				},
			})
			found := 0
			if m.findings != nil {
				for _, fnd := range res {
					fnd.FlowID = f.ID
					_, inserted, promoted := m.findings.AddDetailed(fnd)
					if inserted || promoted {
						found++
					}
				}
			}
			t.mu.Lock()
			item.Requests = int(sent)
			item.Findings = found
			t.requests += int(sent)
			t.found += found
			t.netErrs += int(stats.TransportFailures())
			switch {
			case ctx.Err() != nil:
				item.Status, item.Reason = "skipped", "Live audit task stopped"
			case runErr != nil:
				item.Status, item.Reason = "error", runErr.Error()
			case stats.InconclusiveChecks > 0 || stats.SkippedChecks > 0 || stats.CircuitOpen:
				item.Status, item.Reason = "partial", fmt.Sprintf("%d inconclusive check(s)", stats.InconclusiveChecks)
			default:
				item.Status = "completed"
			}
			t.mu.Unlock()
		}
	}
}

func (m *cliLiveManager) pause(id string, paused bool) {
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	t.capturing = !paused
	if paused {
		t.status = "paused"
	} else if t.status == "paused" {
		t.status = "running"
	}
	t.mu.Unlock()
}

func (m *cliLiveManager) stop(id string) {
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.status != "stopped" {
		t.status, t.capturing = "stopped", false
		for _, it := range t.items {
			if it.Status == "queued" {
				it.Status, it.Reason = "skipped", "Live audit task stopped"
			}
		}
	}
	cancel := t.cancel
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *cliLiveManager) itemsJSON(id string) json.RawMessage {
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t == nil {
		return json.RawMessage(`[]`)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	items := make([]cliLiveItem, 0, len(t.items))
	for _, it := range t.items {
		items = append(items, *it)
	}
	b, _ := json.Marshal(items)
	return b
}
