// Command vexar runs the VEXAR Professional intercepting proxy headlessly,
// printing a live log of captured transactions. It is handy for servers, CI
// and for verifying the engine without the desktop UI.
//
// Configure your browser or system HTTP/HTTPS proxy to point at the listen
// address, then install the printed root CA to intercept TLS. Use only against
// systems you are authorised to test.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/launcher"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/sitemap"
	"github.com/vexar/vexar/internal/tamper"
)

func main() {
	// AI assistants reach a running VEXAR via
	// "vexar mcp-stdio", which bridges stdio JSON-RPC to the local HTTP
	// endpoint (desktop app or "vexar -mcp").
	if len(os.Args) > 1 && os.Args[1] == "mcp-stdio" {
		if err := mcp.RunStdioBridge(defaultCADir(), os.Stdin, os.Stdout); err != nil {
			fatal("mcp-stdio: %v", err)
		}
		return
	}

	var (
		addr     = flag.String("addr", "127.0.0.1:8080", "proxy listen address")
		caDir    = flag.String("cadir", defaultCADir(), "directory holding the root CA")
		exportCA = flag.String("export-ca", "", "write the root CA certificate to this path and exit")
		insecure = flag.Bool("insecure-upstream", false, "skip verification of upstream TLS certificates")
		upstream = flag.String("upstream", "", "optional upstream HTTP/HTTPS/SOCKS5 proxy URL")
		tamperJS = flag.String("tamper", "", "path to JavaScript tamper script executed across proxy/tools")
		jarOn    = flag.Bool("cookies", false, "enable shared Cookie Jar capture/injection for outbound tools")
		maxFlows = flag.Int("max-flows", 100000, "maximum retained transactions")
		hotFlows = flag.Int("hot-flows", 2000, "in-memory uncompressed flow cache threshold")
		spoolDir = flag.String("spool-dir", "", "optional disk spool directory for cold flow payloads")
		projFile = flag.String("project", "", "load and auto-save session project (.vexar.gz, .vexar, .json)")
		scanURL  = flag.String("scan", "", "run a one-shot headless scan against URL and exit")
		expFmt   = flag.String("export", "sarif", "with -scan: report format (sarif, html, markdown)")
		outPath  = flag.String("out", "", "with -scan: write report to file instead of stdout")
		failOn   = flag.String("fail-on", "", "with -scan: exit non-zero (2) if finding >= severity (info|low|medium|high|critical)")
		scanAggr = flag.Bool("scan-aggressive", false, "with -scan: include aggressive active checks")
		scanPlus = flag.Bool("scan-plus", false, "with -scan: include ActiveScan++ probes")
		specFile = flag.String("spec", "", "with -scan: OpenAPI/Swagger or GraphQL JSON schema file to seed endpoints")
		specGQL  = flag.Bool("graphql", false, "with -spec: treat schema file as GraphQL introspection JSON")
		browser  = flag.Bool("browser", false, "open Chrome/Edge/Brave in a dedicated profile already routed through the proxy")
		scopeArg = flag.String("scope", "", "comma-separated target hosts; only these are recorded, and the only ones an AI assistant may test")
		aiFlag   = flag.Bool("mcp", false, "let AI assistants use VEXAR over MCP on 127.0.0.1:8765")
		aiRead   = flag.Bool("mcp-readonly", false, "with -mcp: the assistant may read traffic but not send requests")
		aiMask   = flag.Bool("mcp-mask", false, "with -mcp: mask recognized credentials in tool responses")
		aiFull   = flag.Bool("mcp-full-raw", false, "with -mcp: enable Full Raw unfiltered automation mode (unmasked, 4 MiB body limit)")
		aiBudget = flag.Int("mcp-budget", 0, "with -mcp: max requests per session (0 = Unlimited when -mcp-full-raw, else 500)")
		aiUnlim  = flag.Bool("mcp-unlimited", false, "with -mcp: remove per-session request budget cap")
		aiAll    = flag.Bool("mcp-allow-all-scope", false, "with -mcp: allow testing any host without pre-listed -scope (authorized labs only)")
		aiRaw    = flag.Bool("mcp-no-mask", false, "deprecated alias: raw MCP responses are already the default")
	)
	flag.Parse()

	ca, err := cert.NewAuthority(*caDir)
	if err != nil {
		fatal("initialising CA: %v", err)
	}

	if *exportCA != "" {
		if err := os.WriteFile(*exportCA, ca.RootCertPEM(), 0o644); err != nil {
			fatal("exporting CA: %v", err)
		}
		fmt.Printf("root CA written to %s\n", *exportCA)
		return
	}

	store := history.New(*maxFlows)
	store.Configure(*maxFlows, *hotFlows, *spoolDir)
	defer store.Close()
	findings := scanner.New()
	ruleSet := rules.NewSet()
	tamperEng := tamper.NewEngine()
	if *tamperJS != "" {
		src, err := os.ReadFile(*tamperJS)
		if err != nil {
			fatal("reading tamper script: %v", err)
		}
		if err := tamperEng.SetScript(string(src)); err != nil {
			fatal("compiling tamper script: %v", err)
		}
		tamperEng.SetEnabled(true)
	}
	sessEng := session.NewEngine(*insecure, *upstream)
	sessEng.Jar().SetEnabled(*jarOn)
	cliMW := &proxy.SenderMiddleware{
		PrepareRequestCtx: func(ctx context.Context, tool, scheme, host string, raw []byte, skipSession bool) ([]byte, bool, error) {
			cur := raw
			if !skipSession {
				cur = sessEng.PrepareRequestCtx(ctx, tool, scheme, host, cur)
			}
			cur = ruleSet.Apply(rules.PhaseRequest, host, cur)
			return tamperEng.ToolProcessRequest(tool, cur, scheme, host)
		},
		OnResponseCtx: func(ctx context.Context, tool, scheme, host string, reqRaw []byte, f *proxy.Flow, retryFn func([]byte) *proxy.Flow, skipSession bool) *proxy.Flow {
			if skipSession {
				return f
			}
			return sessEng.ProcessResponseCtx(ctx, tool, scheme, host, reqRaw, f, retryFn)
		},
	}

	oastStore := oast.NewStore(1000)
	oastClient, _ := oast.NewClient(oast.DefaultConfig(), oastStore)
	if oastClient != nil {
		oastStore.Subscribe(func(it oast.Interaction) {
			var host, fullURL string
			if it.FlowID > 0 {
				if fl, ok := store.Get(it.FlowID); ok {
					host = fl.Host
					fullURL = fl.URL
				}
			}
			_ = scanner.PromoteOASTCallback(findings, host, fullURL, scanner.OASTCallback{
				FlowID:        it.FlowID,
				RuleID:        it.RuleID,
				Protocol:      string(it.Protocol),
				RemoteAddr:    it.RemoteAddr,
				CorrelationID: it.CorrelationID,
				QName:         it.QName,
				RawQuery:      it.RawQuery,
			})
		})
	}

	if *scanURL != "" {
		code, err := runOneShotCIScan(context.Background(), ciScanConfig{
			TargetURL:  *scanURL,
			SpecPath:   *specFile,
			GraphQL:    *specGQL,
			Export:     *expFmt,
			OutPath:    *outPath,
			FailOn:     *failOn,
			Aggressive: *scanAggr,
			Plus:       *scanPlus,
			Insecure:   *insecure,
			Upstream:   *upstream,
			Middleware: cliMW,
			OASTClient: oastClient,
		})
		if err != nil {
			fatal("%v", err)
		}
		os.Exit(code)
	}

	rep := repeater.New(*insecure)
	if *upstream != "" {
		rep.SetUpstreamProxy(*upstream)
	}
	rep.SetMiddleware(cliMW)
	raceEng := race.NewEngine(*insecure)
	raceEng.UpstreamProxy = *upstream
	ws := newWebSocketCapture()
	siteMap := sitemap.NewIndex()
	store.Subscribe(func(id int64) {
		if f, ok := store.Get(id); ok {
			findings.Inspect(f)
		}
	})
	scopeHosts := scope.Normalize(strings.Split(*scopeArg, ","))
	var scopeMu sync.RWMutex
	scopeCfg := scope.Config{Enabled: len(scopeHosts) > 0, Hosts: scopeHosts}
	for i, h := range scopeHosts {
		scopeCfg.Include = append(scopeCfg.Include, scope.Rule{ID: fmt.Sprintf("inc-%d", i+1), Enabled: true, Host: h})
	}
	if *projFile != "" {
		if err := loadCLIProject(*projFile, store, findings, rep, ruleSet, sessEng, tamperEng, &scopeMu, &scopeCfg); err != nil {
			fatal("loading project %s: %v", *projFile, err)
		}
		siteMap.Rebuild(store.Snapshot())
	}

	p, err := proxy.New(proxy.Config{Addr: *addr, CA: ca, InsecureUpstream: *insecure, UpstreamProxy: *upstream})
	if err != nil {
		fatal("creating proxy: %v", err)
	}
	p.SetRewriter(func(phase, host string, raw []byte) []byte { return ruleSet.Apply(rules.Phase(phase), host, raw) })
	p.SetWSRewriter(func(phase, host string, payload []byte) []byte {
		return ruleSet.Apply(rules.Phase(phase), host, payload)
	})
	p.SetTamperHooks(tamperEng.AsHooks())
	p.SetScope(func(host string) bool {
		scopeMu.RLock()
		cfg := scopeCfg
		scopeMu.RUnlock()
		return scope.Matcher(cfg.Hosts)(host)
	})
	p.OnFlow(func(f *proxy.Flow) {
		store.Add(f)
		siteMap.Add(f)
		printFlow(f)
	})
	p.OnWSOpen(ws.onOpen)
	p.OnWSFrame(ws.onFrame)
	p.OnWSClose(ws.onClose)

	if err := p.Start(); err != nil {
		fatal("starting proxy: %v", err)
	}

	fmt.Printf("VEXAR Professional proxy listening on http://%s\n", p.Addr())
	fmt.Printf("Root CA: %s (import into your browser/OS to intercept HTTPS)\n", filepath.Join(*caDir, "ca-cert.pem"))
	fmt.Println("Set this as your HTTP/HTTPS proxy. Ctrl-C to stop.")
	if *browser {
		b, err := launcher.Open(ca, p.Addr(), filepath.Join(*caDir, "browser-profile"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "vexar: opening browser: %v\n", err)
		} else {
			fmt.Printf("Opened %s, routed through VEXAR (HTTPS works without installing the CA).\n", b.Name)
		}
	}

	if *aiFlag {
		startMCP(*caDir, p, ca, store, siteMap, findings, rep, ruleSet, sessEng, ws, &scopeMu, &scopeCfg, oastClient, raceEng, tamperEng, cliMW, *upstream, *insecure, *aiRead, *aiMask && !*aiRaw && !*aiFull, *aiFull, *aiBudget, *aiUnlim || *aiFull, *aiAll)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = p.Stop(ctx)
	if *projFile != "" {
		if err := saveCLIProject(*projFile, store, findings, rep, ruleSet, sessEng, tamperEng, &scopeMu, &scopeCfg); err != nil {
			fmt.Fprintf(os.Stderr, "vexar: saving project %s: %v\n", *projFile, err)
		} else {
			fmt.Printf("saved project to %s\n", *projFile)
		}
	}
	fmt.Printf("\nstopped; %d transactions captured\n", store.Len())
}

// startMCP serves the AI assistant endpoint for this session and prints how
// to connect Claude Code/Desktop and Opencode (remote HTTP + local stdio).
func startMCP(
	dir string, p *proxy.Proxy, ca *cert.Authority, store *history.Store, siteMap *sitemap.Index, findings *scanner.Scanner, rep *repeater.Repeater,
	ruleSet *rules.Set, sessEng *session.Engine,
	ws *webSocketCapture, scopeMu *sync.RWMutex, scopeCfg *scope.Config,
	oastClient *oast.Client, raceEng *race.Engine, tamperEng *tamper.Engine,
	mw *proxy.SenderMiddleware, upstream string, insecure, readOnly, mask, fullRaw bool,
	budget int, unlimited, allowAllScope bool,
) {
	cfg, err := mcp.LoadConfig(dir)
	if err != nil {
		fatal("loading AI settings: %v", err)
	}
	if err := mcp.SaveConfig(dir, cfg); err != nil {
		fatal("saving AI settings: %v", err)
	}
	cfg.Mask, cfg.Level = mask, mcp.LevelReadWrite
	cfg.FullRaw = fullRaw
	if budget > 0 {
		cfg.Budget = budget
	}
	cfg.UnlimitedBudget = unlimited
	cfg.AllowAllScope = allowAllScope
	if readOnly {
		cfg.Level = mcp.LevelRead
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
	var intrMu sync.Mutex
	var intrSeq int
	var intrLatestID string
	intrRuns := make(map[string]*cliIntruderRun)
	var intrOrder []string
	cliOrg := organizer.New()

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
			Type: intruder.AttackType(req.Type), Scheme: req.Scheme, Host: req.Host,
			Payloads: payloads, Concurrency: req.Threads, DelayMs: req.DelayMs,
			GrepMatch: req.GrepMatch, ExtractGrep: req.ExtractGrep, ExtractGreps: req.ExtractGreps,
			FollowRedirects: req.FollowRedirects, RetryOnRateLimit: req.RetryOnRateLimit,
			Protocol: req.Protocol, IncludeBaseline: req.IncludeBaseline, MaxRequests: req.MaxRequests,
			InsecureUpstream: insecure, UpstreamProxy: upstream, Middleware: mw,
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

	srv := mcp.NewServer(mcp.Deps{
		Store:        store,
		SiteMapRoots: siteMap.Roots,
		Scanner:      findings,
		Repeater:     rep,
		WebSockets:   ws.list,
		Scope: func() func(string) bool {
			scopeMu.RLock()
			hosts := append([]string(nil), scopeCfg.Hosts...)
			scopeMu.RUnlock()
			return scope.Matcher(hosts)
		},
		URLScope: func(scheme, authority, path string) bool {
			scopeMu.RLock()
			cfg := *scopeCfg
			scopeMu.RUnlock()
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
		},
		ScopeHosts: func() []string {
			scopeMu.RLock()
			hosts := append([]string(nil), scopeCfg.Hosts...)
			scopeMu.RUnlock()
			return hosts
		},
		InsecureUpstream: func() bool { return insecure },
		UpstreamProxy:    func() string { return upstream },
		Send: func(raw []byte, scheme, host string) *proxy.Flow {
			sender := proxy.NewSender(proxy.SenderConfig{
				InsecureUpstream: insecure,
				UpstreamProxy:    upstream,
				Middleware:       mw,
			})
			return sender.Send(context.Background(), raw, scheme, host)
		},
		SendCtx: func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow {
			sender := proxy.NewSender(proxy.SenderConfig{
				InsecureUpstream: insecure,
				UpstreamProxy:    upstream,
				Middleware:       mw,
			})
			return sender.Send(ctx, raw, scheme, host)
		},
		SendWithOptionsCtx: func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
			sender := proxy.NewSender(proxy.SenderConfig{
				InsecureUpstream: insecure,
				UpstreamProxy:    upstream,
				Middleware:       mw,
			})
			if opts.Tool == "" {
				opts.Tool = "mcp"
			}
			return sender.SendWithOptions(ctx, raw, scheme, host, opts)
		},
		ListOrganizer: cliOrg.Snapshot,
		AddOrganizer: func(flowID int64, title, priority, notes string) (organizer.Item, error) {
			f, ok := store.Get(flowID)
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
		ListRules: ruleSet.List,
		AddRule: func(rule rules.Rule) error {
			all := append(ruleSet.List(), rule)
			return ruleSet.Replace(all)
		},
		ReplaceRules: ruleSet.Replace,
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			return sessEng.Jar().Enabled(), sessEng.Jar().Cookies(), sessEng.Rules()
		},
		SetCookieJarEnabled: func(enabled bool) { sessEng.Jar().SetEnabled(enabled) },
		SetSessionRules:     sessEng.SetRules,
		InterceptList: func() ([]mcp.HeldInterceptItem, bool, bool) {
			reqOn := p.Interceptor().Enabled()
			respOn := p.Interceptor().ResponsesEnabled()
			held := p.Interceptor().Pending()
			items := make([]mcp.HeldInterceptItem, 0, len(held))
			for _, h := range held {
				items = append(items, mcp.HeldInterceptItem{
					ID:        h.ID,
					Direction: string(h.Direction),
					Host:      h.Host,
					Method:    h.Method,
					URL:       h.URL,
					Raw:       append([]byte(nil), h.Raw...),
				})
			}
			sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
			return items, reqOn, respOn
		},
		InterceptResolve: func(id int64, decision string, editedRaw []byte) bool {
			found := false
			for _, h := range p.Interceptor().Pending() {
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
			p.Interceptor().Resolve(id, dec, editedRaw)
			return true
		},
		InterceptForwardAll: func() { p.Interceptor().ForwardAll() },
		InterceptSetEnabled: func(reqEnabled, respEnabled *bool) error {
			if reqEnabled != nil {
				p.Interceptor().SetEnabled(*reqEnabled)
			}
			if respEnabled != nil {
				p.Interceptor().SetInterceptResponses(*respEnabled)
			}
			return nil
		},
		RunSessionMacro: func(ctx context.Context, m session.Macro, targetRaw string) (map[string]string, string, error) {
			updated, vars, err := sessEng.RunMacro(ctx, m, []byte(targetRaw))
			return vars, string(updated), err
		},
		SendWSFrame: func(sessionID int64, opcode, dataBase64 string) error {
			host, open, found := ws.info(sessionID)
			if !found || !open {
				return errors.New("WebSocket session is no longer open")
			}
			_ = host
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
			return p.SendWebSocketFrame(sessionID, op, payload)
		},
		Version: "cli",
		OASTGeneratePayload: func(flowID int64, ruleID string) (string, error) {
			if oastClient == nil {
				return "", fmt.Errorf("oast client unavailable")
			}
			_ = oastClient.Start()
			return oastClient.GeneratePayload(flowID, ruleID), nil
		},
		OASTGetInteractions: func(corr string) []oast.Interaction {
			if oastClient == nil {
				return nil
			}
			all := oastClient.Store().List()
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
			if oastClient != nil {
				oastClient.Store().Clear()
			}
		},
		SendRaceGroup: func(ctx context.Context, targets []race.Target, mode string) ([]*proxy.Flow, error) {
			return raceEng.SendRace(ctx, targets, mode)
		},
		TamperGetScript: func() string {
			s, _ := tamperEng.GetScript()
			return s
		},
		TamperSetScript: func(code string) error {
			return tamperEng.SetScript(code)
		},
		GetScopeConfig: func() scope.Config {
			scopeMu.RLock()
			defer scopeMu.RUnlock()
			cp := *scopeCfg
			cp.Hosts = append([]string(nil), scopeCfg.Hosts...)
			cp.Include = append([]scope.Rule(nil), scopeCfg.Include...)
			cp.Exclude = append([]scope.Rule(nil), scopeCfg.Exclude...)
			return cp
		},
		AddScopeRule: func(exclude bool, pattern string) error {
			scopeMu.Lock()
			defer scopeMu.Unlock()
			rule := scope.ParseInputAdvanced(pattern, scopeCfg.Advanced)
			if rule.Host == "" && rule.File == "" {
				return fmt.Errorf("invalid scope pattern")
			}
			if exclude {
				rule.ID = fmt.Sprintf("exc-%d", len(scopeCfg.Exclude)+1)
				scopeCfg.Exclude = append(scopeCfg.Exclude, rule)
			} else {
				rule.ID = fmt.Sprintf("inc-%d", len(scopeCfg.Include)+1)
				scopeCfg.Include = append(scopeCfg.Include, rule)
				scopeCfg.Enabled = true
				if rule.Host != "" {
					scopeCfg.Hosts = scope.Normalize(append(scopeCfg.Hosts, rule.Host))
				}
			}
			return nil
		},
		ManageScope: func(action string, exclude bool, pattern string) error {
			scopeMu.Lock()
			defer scopeMu.Unlock()
			switch action {
			case "remove":
				norm := scope.Normalize([]string{pattern})
				target := strings.TrimSpace(pattern)
				if len(norm) > 0 {
					target = norm[0]
				}
				if exclude {
					kept := make([]scope.Rule, 0, len(scopeCfg.Exclude))
					for _, r := range scopeCfg.Exclude {
						if strings.EqualFold(r.ID, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, target) {
							continue
						}
						kept = append(kept, r)
					}
					scopeCfg.Exclude = kept
				} else {
					kept := make([]scope.Rule, 0, len(scopeCfg.Include))
					for _, r := range scopeCfg.Include {
						if strings.EqualFold(r.ID, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, strings.TrimSpace(pattern)) || strings.EqualFold(r.Host, target) {
							continue
						}
						kept = append(kept, r)
					}
					scopeCfg.Include = kept
					keptHosts := make([]string, 0, len(scopeCfg.Hosts))
					for _, h := range scopeCfg.Hosts {
						if !strings.EqualFold(h, target) {
							keptHosts = append(keptHosts, h)
						}
					}
					scopeCfg.Hosts = keptHosts
				}
			case "clear":
				if exclude {
					scopeCfg.Exclude = nil
				} else {
					scopeCfg.Include = nil
					scopeCfg.Hosts = nil
				}
			case "enable":
				scopeCfg.Enabled = true
			case "disable":
				scopeCfg.Enabled = false
			default:
				return fmt.Errorf("unsupported scope action %q", action)
			}
			return nil
		},
		GetProxyConfig: func() mcp.ProxyConfigState {
			return mcp.ProxyConfigState{
				Running:            true,
				ListenerAddr:       p.Addr(),
				UpstreamProxy:      upstream,
				InsecureUpstream:   insecure,
				InterceptRequests:  p.Interceptor().Enabled(),
				InterceptResponses: p.Interceptor().ResponsesEnabled(),
			}
		},
		ConfigureProxy: func(upd mcp.ProxyConfigUpdate) (mcp.ProxyConfigState, error) {
			if upd.UpstreamProxy != nil {
				upstream = *upd.UpstreamProxy
				rep.SetUpstreamProxy(upstream)
				raceEng.UpstreamProxy = upstream
				sessEng.UpdateNetwork(insecure, upstream)
			}
			if upd.InsecureUpstream != nil {
				insecure = *upd.InsecureUpstream
				rep.SetInsecureUpstream(insecure)
				raceEng.InsecureUpstream = insecure
				sessEng.UpdateNetwork(insecure, upstream)
			}
			if upd.InterceptRequests != nil {
				p.Interceptor().SetEnabled(*upd.InterceptRequests)
			}
			if upd.InterceptResponses != nil {
				p.Interceptor().SetInterceptResponses(*upd.InterceptResponses)
			}
			return mcp.ProxyConfigState{
				Running:            true,
				ListenerAddr:       p.Addr(),
				UpstreamProxy:      upstream,
				InsecureUpstream:   insecure,
				InterceptRequests:  p.Interceptor().Enabled(),
				InterceptResponses: p.Interceptor().ResponsesEnabled(),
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
			return crawler.VerifyInBrowser(ctx, ca, p.Addr(), req)
		},
	}, func() mcp.Options {
		// AllowDelete is a persisted user setting, not a session flag: the
		// desktop app (or a hand-edited mcp.json) decides whether assistants
		// may send DELETE.
		return mcp.Options{
			Level:              cfg.Level,
			Mask:               cfg.Mask,
			FullRaw:            cfg.FullRaw,
			Budget:             cfg.Budget,
			UnlimitedBudget:    cfg.UnlimitedBudget,
			MaxBodyBytes:       cfg.MaxBodyBytes,
			AllowDelete:        cfg.AllowDelete,
			AllowAllScope:      cfg.AllowAllScope,
			AllowScopeMutation: cfg.AllowScopeMutation,
		}
	})
	if err := (&mcp.Service{Server: srv}).Start(cfg.Addr, cfg.Token); err != nil {
		fatal("starting AI endpoint: %v", err)
	}
	fmt.Printf("\nAI assistant endpoint: %s (%s", cfg.URL(), cfg.Level)
	if cfg.Mask {
		fmt.Print(", secrets masked")
	}
	fmt.Println(")")
	scopeMu.RLock()
	hasScope := len(scopeCfg.Hosts) > 0
	scopeMu.RUnlock()
	if !hasScope {
		fmt.Println("  No -scope given: the assistant can read traffic but not send requests.")
	}
	fmt.Printf("  Claude Code:    claude mcp add --transport http vexar %s --header \"Authorization: Bearer %s\"\n", cfg.URL(), cfg.Token)
	exe, _ := os.Executable()
	fmt.Printf("  Codex CLI:      codex mcp add vexar -- %q mcp-stdio\n", exe)
	fmt.Printf("  Claude Desktop: add {\"command\": %q, \"args\": [\"mcp-stdio\"]} under mcpServers.vexar\n", exe)
	fmt.Printf("  Opencode (remote): add to opencode.json under mcp.vexar: {\"type\":\"remote\",\"url\":%q,\"headers\":{\"Authorization\":\"Bearer {env:VEXAR_MCP_TOKEN}\"},\"oauth\":false}\n", cfg.URL())
	fmt.Printf("    then: export VEXAR_MCP_TOKEN=\"$(jq -r .token %s)\"\n", shellQuote(filepath.Join(dir, "mcp.json")))
	fmt.Printf("  Opencode (local):  add to opencode.json under mcp.vexar: {\"type\":\"local\",\"command\":[%q, \"mcp-stdio\"]}\n", exe)
	fmt.Println(`  Verify: opencode mcp list  # vexar should appear as connected; opencode mcp debug vexar on 401/OAuth issues`)
}

func printFlow(f *proxy.Flow) {
	status := f.StatusCode
	marker := "→"
	detail := fmt.Sprintf("%d", status)
	if f.Error != "" {
		marker = "✗"
		detail = f.Error
	}
	fmt.Printf("%s %-6s %s %s  (%dms, %s)\n",
		marker, f.Method, f.URL, detail, f.Duration, humanBytes(len(f.Response.Body)))
}

func humanBytes(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	}
}

func defaultCADir() string {
	if dir := os.Getenv("VEXAR_DATA_DIR"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".vexar"
	}
	return filepath.Join(home, ".vexar")
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func hostOnlyCLI(authority string) string {
	if i := strings.LastIndex(authority, ":"); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "vexar: "+format+"\n", args...)
	os.Exit(1)
}
