package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/sitemap"
	"github.com/vexar/vexar/internal/storage"
	"github.com/vexar/vexar/internal/tamper"
	"github.com/vexar/vexar/internal/trust"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// appVersion is stamped into exported HAR and project files.
const appVersion = "2.6.1"

// App is the Wails-bound backend. Every exported method is callable from the
// TypeScript frontend; live updates are pushed as Wails events.
type App struct {
	snapshots snapshotServer
	ctx       context.Context

	ca      *cert.Authority
	store   *history.Store
	siteMap *sitemap.Index
	dbMu    sync.Mutex
	db      *storage.DB
	rep     *repeater.Repeater

	mu               sync.Mutex
	perfMu           sync.Mutex
	perfSettings     PerformanceSettings
	proxy            *proxy.Proxy
	running          bool
	addr             string
	insecureUpstream bool
	upstreamProxy    string
	enableHTTP2      bool
	invisibleProxy   bool
	sslPassThrough   []string
	clientCerts      []proxy.ClientCertConfig
	extraListeners   map[string]*proxy.Proxy
	poolMgr          *pool.Manager

	attackMu     sync.Mutex
	attackCancel context.CancelFunc
	// attack is the running attack, kept so the UI can pause/resume it.
	attack *intruder.Attack
	// Keep a bounded set of completed Intruder exchanges for row inspection.
	intruderResultMu   sync.Mutex
	intruderFlows      map[int]*FlowView
	intruderOrder      []int
	intruderFlowLimit  int
	intruderResults    []intruder.Result
	intruderRunID      int64
	intruderTotal      int
	intruderConfig     IntruderConfig
	intruderStatus     string
	intruderGeneration int64
	intruderRuns       map[int64]*intruderRunState
	intruderRunOrder   []int64
	intruderRunSeq     int

	scopeMu       sync.Mutex
	scopeEnabled  bool // record only target traffic
	scopeAdvanced bool
	scopeHosts    []string
	scopeInclude  []scope.Rule
	scopeExclude  []scope.Rule

	siteScanMu     sync.Mutex
	siteScanCancel context.CancelFunc
	siteScanLast   *SiteScanProgress
	siteScanGate   *scanGate

	seq                   sequencerSession
	siteScanJob           *SiteScanJob
	siteScanItems         []SiteAuditItem
	siteScanSkipped       map[int64]bool
	crawlAuditState       CrawlAuditState
	crawlAuditCrawlCancel context.CancelFunc
	crawlAuditCancel      context.CancelFunc
	// siteScanStopped is set by StopSiteScan so the done event can tell an
	// explicit stop apart from a clean finish.
	siteScanStopped bool

	// activeScanMu guards one cancellable single-flow scan per flow ID.
	activeScanMu      sync.Mutex
	activeScanCancel  map[string]*activeScanHandle
	activeScanJobs    map[string]*ActiveScanJob
	scanActivity      []ScanActivity
	scanActivitySeq   int64
	scanTraffic       []ScanTraffic
	scanTrafficSeq    int64
	scanDefaults      SingleScanOptions
	scanProfiles      []ScanProfile
	scanRetention     int
	scanActivityLimit int
	scanGeneration    int64
	scanJobSeq        int64
	liveMu            sync.Mutex
	liveTasks         map[string]*liveTaskState
	liveSeq           int64
	baselineCache     *activescan.BaselineCache

	rules   *rules.Set
	scanner *scanner.Scanner
	ws      *wsStore
	org     *organizer.Store

	interceptRulesMu sync.RWMutex
	interceptRules   []proxy.InterceptRule

	// Repeater in-flight cancellation
	repCancels  map[int64]context.CancelFunc
	repCancelMu sync.Mutex

	// AI assistant (MCP) endpoint.
	mcpMu  sync.Mutex
	mcpCfg mcp.Config
	mcpSvc *mcp.Service
	mcpErr string

	// Enterprise subsystems
	oastClient            *oast.Client
	oastLocal             *oast.LocalListener
	oastActivePayload     string
	oastActiveCorrelation string
	raceEngine            *race.Engine
	tamperEngine          *tamper.Engine
	sessionEngine         *session.Engine

	suppressEvents atomic.Bool
	crawlMu        sync.Mutex
	crawlTasks     map[string]*crawlTaskState
	crawlCancel    context.CancelFunc
	crawlProgress  crawler.Progress
	crawlLog       []*TaskFlowRecord
	crawlNextID    int64
	discMu         sync.Mutex
	discTasks      map[string]*discTaskState
	discCancel     context.CancelFunc
	discProgress   DiscoveryProgress
	discLog        []*TaskFlowRecord
	discNextID     int64
}

// activeScanHandle identifies one single-flow scan so a stale completion
// cannot forget its replacement.
type activeScanHandle struct {
	cancel context.CancelFunc
	gate   *scanGate
}

// NewApp constructs the application backend, loading (or creating) the root CA.
func NewApp() (*App, error) {
	dir := configDir()
	network, networkErr := loadNetworkSettings(networkSettingsPath())
	if networkErr != nil {
		log.Printf("vexar: network settings could not be loaded: %v; using defaults", networkErr)
		network = defaultNetworkSettings()
	}
	ca, err := cert.NewAuthority(dir)
	if err != nil {
		return nil, err
	}
	oastStore := oast.NewStore(2500)
	oastClient, _ := oast.NewClient(oast.DefaultConfig(), oastStore)
	rep := repeater.New(network.InsecureUpstream)
	if network.UpstreamProxy != "" {
		rep.SetUpstreamProxy(network.UpstreamProxy)
	}
	perf := loadPerformanceSettings(performanceSettingsPath())
	app := &App{
		ca:                ca,
		store:             history.New(perf.MaxHistoryFlows),
		siteMap:           sitemap.NewIndex(),
		rep:               rep,
		perfSettings:      perf,
		intruderFlowLimit: perf.IntruderFlowLimit,
		scanRetention:     perf.ScanRetention,
		scanActivityLimit: perf.ScanActivityLimit,
		addr:              network.ListenerAddr,
		insecureUpstream:  network.InsecureUpstream,
		upstreamProxy:     network.UpstreamProxy,
		enableHTTP2:       network.EnableHTTP2,
		invisibleProxy:    network.InvisibleProxy,
		sslPassThrough:    network.SSLPassThrough,
		clientCerts:       network.ClientCerts,
		extraListeners:    make(map[string]*proxy.Proxy),
		poolMgr:           pool.NewManager(),
		rules:             rules.NewSet(),
		scanner:           scanner.New(),
		ws:                newWSStore(),
		org:               organizer.New(),
		interceptRules:    proxy.DefaultInterceptRules(),
		scopeHosts:        []string{},
		activeScanCancel:  map[string]*activeScanHandle{},
		activeScanJobs:    map[string]*ActiveScanJob{},
		liveTasks:         map[string]*liveTaskState{},
		baselineCache:     activescan.NewBaselineCache(5 * time.Minute),
		repCancels:        map[int64]context.CancelFunc{},
		oastClient:        oastClient,
		raceEngine: func() *race.Engine {
			re := race.NewEngine(network.InsecureUpstream)
			re.UpstreamProxy = network.UpstreamProxy
			return re
		}(),
		tamperEngine: func() *tamper.Engine {
			te := tamper.NewEngine()
			return te
		}(),
		sessionEngine: session.NewEngine(network.InsecureUpstream, network.UpstreamProxy),
	}
	app.applyPerformanceSettings(perf)
	app.restorePersistedState()
	app.rep.SetMiddleware(app.outboundMiddleware())
	if app.tamperEngine != nil {
		app.tamperEngine.SetScopeCheck(app.inScopeRedirectCheck())
	}
	app.loadMCPConfig()
	return app, nil
}

// shutdown stops active proxies, scanners, crawlers, OAST listeners, and storage on exit.
func (a *App) shutdown(ctx context.Context) {
	a.StopCrawlAudit()

	a.crawlMu.Lock()
	crawlIDs := make([]string, 0, len(a.crawlTasks))
	for id := range a.crawlTasks {
		crawlIDs = append(crawlIDs, id)
	}
	defaultCrawlCancel := a.crawlCancel
	a.crawlCancel = nil
	a.crawlMu.Unlock()
	for _, id := range crawlIDs {
		a.StopCrawlTask(id)
	}
	if defaultCrawlCancel != nil {
		defaultCrawlCancel()
	}

	a.discMu.Lock()
	discIDs := make([]string, 0, len(a.discTasks))
	for id := range a.discTasks {
		discIDs = append(discIDs, id)
	}
	defaultDiscCancel := a.discCancel
	a.discCancel = nil
	a.discMu.Unlock()
	for _, id := range discIDs {
		a.StopContentDiscoveryTask(id)
	}
	if defaultDiscCancel != nil {
		defaultDiscCancel()
	}

	a.activeScanMu.Lock()
	for flowID, h := range a.activeScanCancel {
		if h != nil && h.cancel != nil {
			h.cancel()
		}
		delete(a.activeScanCancel, flowID)
	}
	a.activeScanMu.Unlock()

	if a.rep != nil {
		a.RepeaterAbortAll()
	}
	a.StopIntruder()
	a.SequencerStop()
	a.StopOASTLocal()
	if client := a.getOASTClient(); client != nil {
		client.Stop()
	}

	_ = a.StopProxy()
	a.mu.Lock()
	extraAddrs := make([]string, 0, len(a.extraListeners))
	for addr := range a.extraListeners {
		extraAddrs = append(extraAddrs, addr)
	}
	a.mu.Unlock()
	for _, addr := range extraAddrs {
		_ = a.StopExtraListener(addr)
	}

	a.snapshots.close()
	a.stopMCP()
	if a.store != nil {
		a.store.Close()
	}
	a.closeWorkspaceDB()
}

// startup is invoked by Wails once the frontend is ready.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.store.Subscribe(func(id int64) {
		if a.suppressEvents.Load() {
			return
		}
		if f, ok := a.store.Get(id); ok {
			if a.siteMap != nil {
				a.siteMap.Add(f)
			}
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "proxy:flow", toEntryView(f))
			}
			a.scanner.Inspect(f)
			a.liveAuditOnFlow(f)
		}
	})
	a.scanner.OnFinding(func(fnd scanner.Finding) {
		wruntime.EventsEmit(a.ctx, "scanner:finding", fnd)
	})
	a.ws.onEvent = func(kind string, session *WSSession, frame *WSFrameView) {
		wruntime.EventsEmit(a.ctx, "ws:"+kind, session)
	}
	if client := a.getOASTClient(); client != nil {
		client.Store().SubscribeKey("desktop-app", func(interaction oast.Interaction) {
			a.handleOASTInteraction(interaction)
		})
		_ = client.Start()
	}
	if a.tamperEngine != nil {
		a.tamperEngine.SetOnLog(func(entry tamper.LogEntry) {
			wruntime.EventsEmit(a.ctx, "tamper:log", entry)
		})
	}
	a.initWorkspaceDB()
	a.initMCP()
}

// ---- Proxy lifecycle -------------------------------------------------------

// ProxyStatus reports the listener state.
type ProxyStatus struct {
	Running bool   `json:"running"`
	Addr    string `json:"addr"`
}

// GetStatus returns whether the proxy is running and on what address.
func (a *App) GetStatus() ProxyStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return ProxyStatus{Running: a.running, Addr: a.addr}
}

// StartProxy binds and starts the intercepting proxy on addr.
func (a *App) StartProxy(addr string) (ProxyStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running {
		return ProxyStatus{Running: true, Addr: a.addr}, nil
	}
	if addr == "" {
		addr = a.addr
	}
	if err := validateNetworkSettings(NetworkSettings{ListenerAddr: addr, UpstreamProxy: a.upstreamProxy}); err != nil {
		return ProxyStatus{}, err
	}
	p, err := proxy.New(proxy.Config{
		Addr:             addr,
		CA:               a.ca,
		InsecureUpstream: a.insecureUpstream,
		UpstreamProxy:    a.upstreamProxy,
		EnableHTTP2:      a.enableHTTP2,
		InvisibleProxy:   a.invisibleProxy,
		SSLPassThrough:   append([]string(nil), a.sslPassThrough...),
		ClientCerts:      append([]proxy.ClientCertConfig(nil), a.clientCerts...),
	})
	if err != nil {
		return ProxyStatus{}, err
	}
	p.OnFlow(func(f *proxy.Flow) {
		if a.sessionEngine != nil && len(f.Response.Headers) > 0 {
			a.sessionEngine.Jar().CaptureFromResponse(f.Scheme, f.Host, f.Response.Headers)
		}
		a.store.Add(f)
	})
	p.OnHold(func(h *proxy.Held) {
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "intercept:hold", toHeldView(h))
		}
	})
	p.WSInterceptor().SetOnHold(func(h *proxy.HeldWSFrame) {
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "ws:hold", toHeldWSView(h))
		}
	})
	p.SetScope(a.recordMatcher())
	p.SetURLScope(a.recordURLMatcher())
	p.SetRewriter(a.rulesRewriter())
	p.SetWSRewriter(a.rulesRewriter())
	if a.tamperEngine != nil {
		p.SetTamperHooks(a.tamperEngine.AsHooks())
	}
	a.interceptRulesMu.RLock()
	rulesSnapshot := append([]proxy.InterceptRule(nil), a.interceptRules...)
	a.interceptRulesMu.RUnlock()
	_ = p.Interceptor().SetRules(rulesSnapshot)
	p.OnWSOpen(a.ws.onOpen)
	p.OnWSHandshake(a.ws.onHandshake)
	p.OnWSFrame(a.ws.onFrame)
	p.OnWSClose(a.ws.onClose)
	if err := p.Start(); err != nil {
		return ProxyStatus{}, err
	}
	a.proxy = p
	a.running = true
	a.addr = p.Addr()
	if addr != "" {
		netCfg := a.networkSettingsLocked()
		netCfg.ListenerAddr = addr
		_ = saveNetworkSettings(networkSettingsPath(), netCfg)
	}
	return ProxyStatus{Running: true, Addr: a.addr}, nil
}

// StopProxy stops the listener.
func (a *App) StopProxy() error {
	a.mu.Lock()
	p := a.proxy
	a.running = false
	a.proxy = nil
	a.mu.Unlock()
	if p == nil {
		return nil
	}
	return p.Stop(context.Background())
}

// ---- Certificate authority -------------------------------------------------

// GetRootCAPEM returns the PEM-encoded root certificate for the user to import.
func (a *App) GetRootCAPEM() string { return string(a.ca.RootCertPEM()) }

// CAInfo describes the active root certificate for the Certificate Manager.
type CAInfo struct {
	Subject            string `json:"subject"`
	CommonName         string `json:"commonName"`
	Organization       string `json:"organization"`
	Serial             string `json:"serial"`
	Fingerprint        string `json:"fingerprint"`
	NotBefore          string `json:"notBefore"`
	NotAfter           string `json:"notAfter"`
	KeyType            string `json:"keyType"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	Path               string `json:"path"`
}

// GetCAInfo returns details about the root certificate currently in use.
func (a *App) GetCAInfo() CAInfo {
	block, _ := pem.Decode(a.ca.RootCertPEM())
	if block == nil {
		return CAInfo{}
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CAInfo{}
	}
	sum := sha256.Sum256(crt.Raw)
	fp := make([]string, len(sum))
	for i, b := range sum {
		fp[i] = fmt.Sprintf("%02X", b)
	}
	return CAInfo{
		Subject:            crt.Subject.String(),
		CommonName:         crt.Subject.CommonName,
		Organization:       strings.Join(crt.Subject.Organization, ", "),
		Serial:             strings.ToUpper(crt.SerialNumber.Text(16)),
		Fingerprint:        strings.Join(fp, ":"),
		NotBefore:          crt.NotBefore.Format(time.RFC3339),
		NotAfter:           crt.NotAfter.Format(time.RFC3339),
		KeyType:            crt.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: crt.SignatureAlgorithm.String(),
		Path:               filepath.Join(configDir(), "ca-cert.pem"),
	}
}

// RegenerateCA creates and persists a brand-new root CA and key, replacing the
// current authority. The running proxy is updated immediately.
func (a *App) RegenerateCA() (CAInfo, error) {
	dir := configDir()
	newCA, err := cert.Regenerate(dir)
	if err != nil {
		return CAInfo{}, fmt.Errorf("regenerating CA: %w", err)
	}
	a.mu.Lock()
	a.ca = newCA
	p := a.proxy
	a.mu.Unlock()
	if p != nil {
		p.SetCA(newCA)
	}
	a.trustChanged()
	return a.GetCAInfo(), nil
}

// ExportRootCA asks where to save the root certificate and writes it there,
// returning the chosen path ("" when the dialog is cancelled). A dialog is
// needed because an app launched from Finder runs with "/" as its working
// directory, where a relative path can't be written.
func (a *App) ExportRootCA() (string, error) {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Save VEXAR root certificate",
		DefaultFilename: "vexar-ca.crt",
		Filters:         []wruntime.FileFilter{{DisplayName: "Certificate (*.crt)", Pattern: "*.crt;*.pem"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, os.WriteFile(path, a.ca.RootCertPEM(), 0o644)
}

// TrustStatus says whether this computer trusts the certificates VEXAR issues,
// and whether one-click install is available here.
type TrustStatus struct {
	Supported bool   `json:"supported"`
	Trusted   bool   `json:"trusted"`
	Platform  string `json:"platform"`
}

// GetTrustStatus checks trust with the operating system's own verifier.
func (a *App) GetTrustStatus() TrustStatus {
	return TrustStatus{Supported: trust.Supported(), Trusted: trust.Trusted(a.ca), Platform: runtime.GOOS}
}

// InstallCA adds the root certificate to the platform trust store. macOS shows
// its own authorisation prompt; Linux uses pkexec/sudo for the system bundle and
// certutil for the browser NSS databases.
func (a *App) InstallCA() (TrustStatus, error) {
	if err := trust.Install(a.ca); err != nil {
		return a.trustChanged(), err
	}
	st := a.trustChanged()
	if !st.Trusted {
		if runtime.GOOS == "darwin" {
			return st, fmt.Errorf("the certificate was added, but the system still doesn't trust it; open Keychain Access, find \"VEXAR Root CA\" and set it to Always Trust")
		}
		return st, fmt.Errorf("the certificate was added, but this system still doesn't trust it; import \"VEXAR Root CA\" in your browser's certificate settings")
	}
	return st, nil
}

// RemoveCA removes the trust setting and the root certificate.
func (a *App) RemoveCA() (TrustStatus, error) {
	err := trust.Remove(a.ca)
	st := a.trustChanged()
	if err == nil && st.Trusted {
		if runtime.GOOS == "darwin" {
			err = fmt.Errorf("removed from your login keychain, but this Mac still trusts VEXAR's certificate because it is also installed system-wide: in Keychain Access, open the System keychain and delete \"VEXAR Root CA\"")
		} else {
			err = fmt.Errorf("removed from the stores VEXAR manages, but the certificate is still trusted elsewhere; remove \"VEXAR Root CA\" from your browser and system certificate settings")
		}
	}
	return st, err
}

// trustChanged re-checks trust and tells every view, so the trust banner and
// CA / Settings agree.
func (a *App) trustChanged() TrustStatus {
	st := a.GetTrustStatus()
	wruntime.EventsEmit(a.ctx, "trust:status", st)
	return st
}

// ---- Scope -----------------------------------------------------------------

// ScopeConfig is the frontend-facing target scope configuration supporting
// Include/Exclude rules and legacy Hosts target lists.
type ScopeConfig struct {
	Enabled  bool         `json:"enabled"`
	Advanced bool         `json:"advanced,omitempty"`
	Hosts    []string     `json:"hosts"`
	Include  []scope.Rule `json:"include,omitempty"`
	Exclude  []scope.Rule `json:"exclude,omitempty"`
}

func nonNilRules(in []scope.Rule) []scope.Rule {
	if len(in) == 0 {
		return []scope.Rule{}
	}
	out := make([]scope.Rule, len(in))
	copy(out, in)
	return out
}

// GetScope returns the current scope configuration.
func (a *App) GetScope() ScopeConfig {
	a.scopeMu.Lock()
	defer a.scopeMu.Unlock()
	hosts := a.scopeHosts
	if hosts == nil {
		hosts = []string{}
	} else {
		hosts = append([]string{}, hosts...)
	}
	return ScopeConfig{
		Enabled:  a.scopeEnabled,
		Advanced: a.scopeAdvanced,
		Hosts:    hosts,
		Include:  nonNilRules(a.scopeInclude),
		Exclude:  nonNilRules(a.scopeExclude),
	}
}

// SetScope updates targets, Include/Exclude rules, and proxy recording filtering.
func (a *App) SetScope(cfg ScopeConfig) {
	norm := scope.NormalizeConfig(scope.Config{
		Enabled:  cfg.Enabled,
		Advanced: cfg.Advanced,
		Hosts:    cfg.Hosts,
		Include:  cfg.Include,
		Exclude:  cfg.Exclude,
	})
	a.scopeMu.Lock()
	a.scopeEnabled = norm.Enabled
	a.scopeAdvanced = norm.Advanced
	a.scopeHosts = norm.Hosts
	if a.scopeHosts == nil {
		a.scopeHosts = []string{}
	}
	a.scopeInclude = norm.Include
	a.scopeExclude = norm.Exclude
	a.scopeMu.Unlock()
	a.withProxy(func(p *proxy.Proxy) {
		p.SetScope(a.recordMatcher())
		p.SetURLScope(a.recordURLMatcher())
	})
	a.saveScopeState()
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "scope:changed", a.GetScope())
	}
}

// AddTarget adds host (a host, host:port or URL) as an Include host target.
func (a *App) AddTarget(host string) ScopeConfig {
	normHosts := scope.Normalize([]string{host})
	if len(normHosts) == 0 {
		return a.GetScope()
	}
	cfg := a.GetScope()
	targetHost := normHosts[0]
	exists := false
	for _, r := range cfg.Include {
		if !r.Regex && strings.EqualFold(r.Host, targetHost) && r.File == "" && r.Port == "" && (r.Protocol == "" || r.Protocol == "any") {
			exists = true
			break
		}
	}
	if !exists {
		cfg.Include = append(cfg.Include, scope.Rule{
			ID:       fmt.Sprintf("inc-%d", len(cfg.Include)+1),
			Enabled:  true,
			Protocol: "any",
			Host:     targetHost,
		})
	}
	cfg.Hosts = append(cfg.Hosts, targetHost)
	a.SetScope(cfg)
	return a.GetScope()
}

// AddScopeRule parses raw (host, wildcard, or full URL prefix) into a rule and adds it to Include or Exclude.
func (a *App) AddScopeRule(exclude bool, raw string) ScopeConfig {
	cfg := a.GetScope()
	parsed := scope.ParseInputAdvanced(raw, cfg.Advanced)
	if parsed.Host == "" && parsed.File == "" {
		return cfg
	}
	list := cfg.Include
	prefix := "inc"
	if exclude {
		list = cfg.Exclude
		prefix = "exc"
	}
	for _, r := range list {
		if r.Regex == parsed.Regex && strings.EqualFold(r.Host, parsed.Host) && r.Protocol == parsed.Protocol && r.Port == parsed.Port && r.File == parsed.File {
			return cfg
		}
	}
	parsed.ID = fmt.Sprintf("%s-%d", prefix, len(list)+1)
	if exclude {
		cfg.Exclude = append(cfg.Exclude, parsed)
	} else {
		cfg.Include = append(cfg.Include, parsed)
		if !cfg.Enabled {
			cfg.Enabled = true
		}
	}
	a.SetScope(cfg)
	return a.GetScope()
}

// RemoveTarget removes all Include rules matching hostOrPattern from scope.
func (a *App) RemoveTarget(hostOrPattern string) ScopeConfig {
	trimmed := strings.TrimSpace(hostOrPattern)
	norm := scope.Normalize([]string{trimmed})
	target := strings.ToLower(trimmed)
	if len(norm) > 0 {
		target = norm[0]
	}
	cfg := a.GetScope()
	kept := make([]scope.Rule, 0, len(cfg.Include))
	for _, r := range cfg.Include {
		if strings.EqualFold(r.ID, trimmed) || strings.EqualFold(r.Host, trimmed) || strings.EqualFold(r.Host, target) {
			continue
		}
		kept = append(kept, r)
	}
	cfg.Include = kept
	keptHosts := make([]string, 0, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		if !strings.EqualFold(h, target) {
			keptHosts = append(keptHosts, h)
		}
	}
	cfg.Hosts = keptHosts
	a.SetScope(cfg)
	return a.GetScope()
}

// TestScopeURL evaluates a URL or host against the current Include and Exclude scope rules.
func (a *App) TestScopeURL(raw string) scope.TestResult {
	cfg := a.GetScope()
	return scope.MatchDetail(scope.Config{
		Enabled:  cfg.Enabled,
		Advanced: cfg.Advanced,
		Hosts:    cfg.Hosts,
		Include:  cfg.Include,
		Exclude:  cfg.Exclude,
	}, raw)
}

func (a *App) scopeSnapshot() scope.Config {
	a.scopeMu.Lock()
	defer a.scopeMu.Unlock()
	return scope.NormalizeConfig(scope.Config{
		Enabled:  a.scopeEnabled,
		Advanced: a.scopeAdvanced,
		Hosts:    a.scopeHosts,
		Include:  a.scopeInclude,
		Exclude:  a.scopeExclude,
	})
}

// recordMatcher is the proxy's recording filter, or nil to record everything.
func (a *App) recordMatcher() func(host string) bool {
	cfg := a.scopeSnapshot()
	if !cfg.Enabled {
		return nil
	}
	if len(cfg.Hosts) > 0 && len(cfg.Exclude) == 0 {
		return scope.Matcher(cfg.Hosts)
	}
	um := scope.URLMatcher(cfg.Include, cfg.Exclude)
	if um == nil {
		return scope.Matcher(cfg.Hosts)
	}
	return func(host string) bool { return um("https", host, "/") }
}

func (a *App) recordURLMatcher() func(scheme, authority, path string) bool {
	cfg := a.scopeSnapshot()
	if !cfg.Enabled {
		return nil
	}
	return scope.URLMatcher(cfg.Include, cfg.Exclude)
}

// targetMatcher reports which hosts may be tested, or nil when no targets are
// set (then nothing may be).
func (a *App) targetMatcher() func(host string) bool {
	cfg := a.scopeSnapshot()
	um := scope.URLMatcher(cfg.Include, cfg.Exclude)
	if um == nil {
		return scope.Matcher(cfg.Hosts)
	}
	// If host-only rules are configured without strict scheme/path restrictions, allow host test;
	// checkTargetFlow also validates full scheme/path/Exclude rules.
	m := scope.Matcher(cfg.Hosts)
	return func(host string) bool {
		if um != nil {
			return um("https", host, "/") || um("http", host, "/")
		}
		return m != nil && m(host)
	}
}

func (a *App) targetURLMatcher() func(scheme, authority, path string) bool {
	cfg := a.scopeSnapshot()
	return scope.URLMatcher(cfg.Include, cfg.Exclude)
}

// checkTarget explains that a host has to be added to the targets first.
func (a *App) checkTarget(authority string) error {
	if m := a.targetMatcher(); m != nil && m(hostOnlyApp(authority)) {
		return nil
	}
	return fmt.Errorf("%s is not one of your targets; add it in Target > Scope or the Scanner tab to scan it", hostOnlyApp(authority))
}

func (a *App) checkTargetFlow(scheme, authority, path string) error {
	if um := a.targetURLMatcher(); um != nil {
		if um(scheme, authority, path) {
			return nil
		}
		return fmt.Errorf("%s is not one of your targets or is excluded by Target Scope", hostOnlyApp(authority))
	}
	return a.checkTarget(authority)
}

// ---- Match & replace rules -------------------------------------------------

// GetRules returns the current match-and-replace rules.
func (a *App) GetRules() []rules.Rule { return a.rules.List() }

// SetRules replaces the rule set. Invalid regexps are rejected as a whole.
func (a *App) SetRules(in []rules.Rule) error {
	if err := a.rules.Replace(in); err != nil {
		return err
	}
	a.saveRulesState()
	return nil
}

// rulesRewriter adapts the rule set to the proxy's rewrite hook.
func (a *App) rulesRewriter() func(phase, host string, raw []byte) []byte {
	return func(phase, host string, raw []byte) []byte {
		return a.rules.Apply(rules.Phase(phase), host, raw)
	}
}

// ---- Passive scanner -------------------------------------------------------

// GetFindings returns all passive scanner findings.
func (a *App) GetFindings() []scanner.Finding { return a.scanner.Findings() }

// SetFindingStatus moves a finding through the triage workflow
// (new/confirmed/resolved/false-positive).
func (a *App) SetFindingStatus(id int64, status string) error {
	if !a.scanner.SetStatus(id, scanner.Status(status)) {
		return fmt.Errorf("finding %d not found or invalid status %q", id, status)
	}
	return nil
}

// ClearFindings discards recorded findings.
func (a *App) ClearFindings() { a.scanner.Clear() }

// ActiveScanDone is emitted as "activescan:done" when a single-flow scan ends.
type ActiveScanDone struct {
	FlowID  int64  `json:"flowId"`
	Message string `json:"message"`
}

type SingleScanOptions struct {
	Aggressive    bool     `json:"aggressive"`
	Plus          bool     `json:"plus"`
	SkipQuery     bool     `json:"skipQuery"`
	SkipBody      bool     `json:"skipBody"`
	SkipJSON      bool     `json:"skipJson"`
	MaxParams     int      `json:"maxParams"`
	MaxRequests   int      `json:"maxRequests"`
	TimeDelayMs   int      `json:"timeDelayMs"`
	RateLimitMs   int      `json:"rateLimitMs"`
	EnabledChecks []string `json:"enabledChecks"`
	PoolID        string   `json:"poolId,omitempty"`
}

// ActiveScan runs a bounded set of probes against a single captured request and
// merges any findings into the Findings list. Only targets may be scanned.
// When aggressive is true it additionally runs
// boolean/time-based SQLi and time-based command-injection probes, which make the
// target do observable work; plus adds the checks ported from ActiveScan++.
// Probing runs in the background; results arrive as scanner:finding events, then
// activescan:done.
func (a *App) ActiveScan(flowID int64, aggressive, plus bool) error {
	return a.ActiveScanWithOptions(flowID, SingleScanOptions{Aggressive: aggressive, Plus: plus})
}

// scanScopeCheck enforces Target Scope inside the scan engine itself.
func (a *App) scanScopeCheck() func(scheme, authority, path string) bool {
	return func(scheme, authority, path string) bool {
		return a.checkTargetFlow(scheme, authority, path) == nil
	}
}

// scanOptionsFingerprint identifies a request+options combination for resume.
func scanOptionsFingerprint(flowID int64, raw []byte, opts SingleScanOptions) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%t|%t|%t|%t|%t|%d|%s|", flowID, opts.Aggressive, opts.Plus, opts.SkipQuery, opts.SkipBody, opts.SkipJSON, opts.MaxParams, opts.PoolID)
	checks := append([]string(nil), opts.EnabledChecks...)
	sort.Strings(checks)
	h.Write([]byte(strings.Join(checks, ",")))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// browserConfirmFunc verifies DOM-XSS candidates in headless Chromium.
func (a *App) browserConfirmFunc() func(ctx context.Context, url string) (bool, string, error) {
	return func(ctx context.Context, target string) (bool, string, error) {
		var proxyAddr string
		if st := a.GetStatus(); st.Running {
			proxyAddr = st.Addr
		}
		res, err := crawler.VerifyInBrowser(ctx, a.ca, proxyAddr, crawler.VerifyRequest{URL: target, WaitMs: 2500})
		if err != nil {
			return false, "", err
		}
		executed := len(res.Dialogs) > 0
		detail := fmt.Sprintf("browser dialogs=%d domFindings=%d", len(res.Dialogs), len(res.DOMFindings))
		for _, df := range res.DOMFindings {
			if strings.EqualFold(df.Severity, "high") {
				executed = true
				detail += "; " + df.Title
			}
		}
		return executed, detail, nil
	}
}

// ActiveScanWithOptions starts a visible, cancellable single-request audit.
func (a *App) ActiveScanWithOptions(flowID int64, opts SingleScanOptions) error {
	if err := activescan.ValidateCheckSelection(opts.EnabledChecks, opts.Aggressive, opts.Plus); err != nil {
		return err
	}
	f, ok := a.store.Get(flowID)
	if !ok {
		return fmt.Errorf("flow %d not found", flowID)
	}
	if err := a.checkTargetFlow(f.Scheme, f.Host, f.Path); err != nil {
		return err
	}
	if opts.MaxParams <= 0 {
		opts.MaxParams = 20
	}
	if opts.MaxParams > 100 {
		opts.MaxParams = 100
	}
	if opts.MaxRequests <= 0 {
		opts.MaxRequests = 200
	}
	if opts.MaxRequests > 1000 {
		opts.MaxRequests = 1000
	}
	if opts.TimeDelayMs <= 0 {
		opts.TimeDelayMs = 3000
	}
	if opts.TimeDelayMs < 500 {
		opts.TimeDelayMs = 500
	}
	if opts.TimeDelayMs > 10000 {
		opts.TimeDelayMs = 10000
	}
	if opts.RateLimitMs < 0 {
		opts.RateLimitMs = 0
	}
	if opts.RateLimitMs > 5000 {
		opts.RateLimitMs = 5000
	}
	jobID := a.nextScanJobID()
	fingerprint := scanOptionsFingerprint(flowID, f.Request.Raw, opts)
	var resumeDone []string
	a.activeScanMu.Lock()
	for _, prev := range a.activeScanJobs {
		if prev.FlowID == flowID && prev.OptionsHash == fingerprint && len(prev.CompletedChecksList) > len(resumeDone) {
			resumeDone = append([]string(nil), prev.CompletedChecksList...)
		}
	}
	a.activeScanMu.Unlock()
	skipTasks := map[string]bool{}
	for _, label := range resumeDone {
		skipTasks[label] = true
	}
	job := &ActiveScanJob{ID: jobID, FlowID: flowID, URL: f.URL, Aggressive: opts.Aggressive,
		Plus: opts.Plus, Status: "running", StartedAt: time.Now().UnixMilli(), Current: "Preparing baseline",
		OptionsHash: fingerprint, CompletedChecksList: append([]string(nil), resumeDone...), ResumedChecks: len(resumeDone)}
	var requests atomic.Int64
	var limitReached atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	gate := &scanGate{}
	var generation int64
	netCfg := a.GetNetworkSettings()
	cfg := activescan.Config{
		FlowID:           flowID,
		Scheme:           f.Scheme,
		Host:             f.Host,
		Raw:              f.Request.Raw,
		InsecureUpstream: netCfg.InsecureUpstream,
		UpstreamProxy:    netCfg.UpstreamProxy,
		Middleware:       a.outboundMiddleware(),
		Aggressive:       opts.Aggressive,
		Plus:             opts.Plus,
		MaxParams:        opts.MaxParams,
		TimeDelay:        time.Duration(opts.TimeDelayMs) * time.Millisecond,
		SkipQuery:        opts.SkipQuery,
		SkipBody:         opts.SkipBody,
		SkipJSON:         opts.SkipJSON,
		EnabledChecks:    opts.EnabledChecks,
		PoolLimiter:      a.scannerHostLimiter(f.Host, opts.PoolID),
		BaselineCache:    a.baselineCache,
		ScopeCheck:       a.scanScopeCheck(),
		SkipTasks:        skipTasks,
		PayloadLibrary:   func(listID string) []string { return intruder.GetPresetWordlist(listID) },
		BrowserConfirm:   a.browserConfirmFunc(),
		OnTaskDone: func(label string) {
			a.updateScanJob(job, func(j *ActiveScanJob) {
				for _, done := range j.CompletedChecksList {
					if done == label {
						return
					}
				}
				j.CompletedChecksList = append(j.CompletedChecksList, label)
			})
		},
		OASTGenerator: func(id int64, ruleID string) string {
			if client := a.getOASTClient(); client != nil {
				return client.GeneratePayload(id, ruleID)
			}
			return ""
		},
		CanaryTracker: a.scanner.TrackCanary,
		BeforeSend: func() bool {
			if !a.isScanGeneration(generation) || !a.isCurrentActiveScanJob(job) {
				return false
			}
			if !gate.BeforeSend(ctx, f.Host, time.Duration(opts.RateLimitMs)*time.Millisecond) {
				return false
			}
			n := requests.Add(1)
			if n > int64(opts.MaxRequests) {
				requests.Add(-1)
				limitReached.Store(true)
				return false
			}
			a.updateScanJob(job, func(j *ActiveScanJob) { j.Requests = int(n) })
			return true
		},
		OnProgress: func(step, total int, label string) {
			if !a.isScanGeneration(generation) || !a.isCurrentActiveScanJob(job) {
				return
			}
			a.updateScanJob(job, func(j *ActiveScanJob) { j.Step, j.TotalSteps, j.Current = step, total, label })
		},
		OnExchange: func(check string, raw []byte, exchange *proxy.Flow) int64 {
			if !a.isScanGeneration(generation) || !a.isCurrentActiveScanJob(job) {
				return 0
			}
			id := a.recordScanTrafficForJob(jobID, "request", flowID, check, raw, exchange)
			a.noteScanExchange(job, exchange)
			return id
		},
	}
	h := &activeScanHandle{cancel: cancel, gate: gate}
	a.activeScanMu.Lock()
	if a.activeScanCancel == nil {
		a.activeScanCancel = make(map[string]*activeScanHandle)
	}
	if a.activeScanJobs == nil {
		a.activeScanJobs = make(map[string]*ActiveScanJob)
	}
	// Jobs are keyed by run ID: several scans of the same flow run
	// independently instead of cancelling each other.
	a.activeScanCancel[jobID] = h
	a.activeScanJobs[jobID] = job
	generation = a.scanGeneration
	jobSnapshot := *job
	a.activeScanMu.Unlock()
	a.emit("activescan:job", jobSnapshot)
	a.logScanJob("request", flowID, jobID, "Started "+map[bool]string{true: "aggressive", false: "standard"}[opts.Aggressive]+" scan of "+f.URL)
	go func() {
		defer func() {
			a.activeScanMu.Lock()
			if a.activeScanCancel[jobID] == h {
				delete(a.activeScanCancel, jobID)
			}
			a.activeScanMu.Unlock()
			cancel()
		}()
		findings, stats, err := activescan.RunWithStats(ctx, cfg)
		if !a.isScanGeneration(generation) || !a.isCurrentActiveScanJob(job) {
			return
		}
		added := 0
		for _, fnd := range findings {
			fnd.FlowID = flowID
			stored, inserted, promoted := a.scanner.AddDetailed(fnd)
			if inserted || promoted {
				added++
				a.logScanJob("request", flowID, jobID, "Finding: "+stored.Title)
			}
		}
		a.updateScanJob(job, func(j *ActiveScanJob) {
			j.Found = added
			applyRunStats(j, stats)
			j.FinishedAt = time.Now().UnixMilli()
			switch {
			case ctx.Err() != nil:
				j.Status, j.Current = "stopped", "Stopped by operator"
			case err != nil:
				j.Status, j.Current, j.Error = "error", "Scan failed", err.Error()
			case limitReached.Load():
				j.Status, j.Current = "limited", "Request budget reached"
			case stats.CircuitOpen || stats.InconclusiveChecks > 0:
				j.Status = "partial"
				j.Current = fmt.Sprintf("Completed with %d inconclusive check(s)", stats.InconclusiveChecks)
			default:
				j.Status, j.Current = "completed", "Scan completed"
			}
		})
		a.logScanJob("request", flowID, jobID, fmt.Sprintf("Finished: %d findings, %d requests, %d inconclusive checks", added, requests.Load(), stats.InconclusiveChecks))
		if a.ctx != nil {
			msg := ""
			if err != nil {
				msg = err.Error()
			} else if ctx.Err() != nil {
				msg = "stopped"
			} else if limitReached.Load() {
				msg = "request budget reached"
			}
			wruntime.EventsEmit(a.ctx, "activescan:done", ActiveScanDone{FlowID: flowID, Message: msg})
		}
	}()
	return nil
}

// latestActiveScanJobForFlowLocked returns the most recent job for a flow,
// preferring non-terminal ones. Caller must hold activeScanMu.
func (a *App) latestActiveScanJobForFlowLocked(flowID int64) *ActiveScanJob {
	var best *ActiveScanJob
	bestScore := -1
	for _, job := range a.activeScanJobs {
		if job.FlowID != flowID {
			continue
		}
		score := 0
		switch job.Status {
		case "running", "paused", "stopping", "queued":
			score = 2
		case "completed", "partial", "limited", "error", "stopped":
			score = 1
		}
		if score > bestScore || (score == bestScore && best != nil && job.StartedAt > best.StartedAt) {
			best, bestScore = job, score
		}
	}
	return best
}

// PauseActiveScan pauses or resumes the latest scan job for a flow.
func (a *App) PauseActiveScan(flowID int64, paused bool) {
	a.activeScanMu.Lock()
	job := a.latestActiveScanJobForFlowLocked(flowID)
	a.activeScanMu.Unlock()
	if job != nil && job.ID != "" {
		a.PauseActiveScanJob(job.ID, paused)
	}
}

// PauseActiveScanJob pauses or resumes one scan run by ID.
func (a *App) PauseActiveScanJob(jobID string, paused bool) {
	a.activeScanMu.Lock()
	h := a.activeScanCancel[jobID]
	job := a.activeScanJobs[jobID]
	a.activeScanMu.Unlock()
	if h == nil || job == nil {
		return
	}
	h.gate.SetPaused(paused)
	a.updateScanJob(job, func(j *ActiveScanJob) {
		if paused && j.Status == "running" {
			j.Status, j.Current = "paused", "Paused by operator"
		}
		if !paused && j.Status == "paused" {
			j.Status, j.Current = "running", "Resuming scan"
		}
	})
	if paused {
		a.logScanJob("request", job.FlowID, jobID, "Paused")
	} else {
		a.logScanJob("request", job.FlowID, jobID, "Resumed")
	}
}

// StopActiveScan cancels the latest scan job for a flow.
func (a *App) StopActiveScan(flowID int64) {
	a.activeScanMu.Lock()
	job := a.latestActiveScanJobForFlowLocked(flowID)
	a.activeScanMu.Unlock()
	if job != nil && job.ID != "" {
		a.StopActiveScanJob(job.ID)
	}
}

// StopActiveScanJob cancels one scan run by ID.
func (a *App) StopActiveScanJob(jobID string) {
	a.activeScanMu.Lock()
	job := a.activeScanJobs[jobID]
	hadHandle := false
	if h := a.activeScanCancel[jobID]; h != nil {
		hadHandle = true
		h.cancel()
		delete(a.activeScanCancel, jobID)
	}
	a.activeScanMu.Unlock()
	if job != nil && hadHandle {
		a.updateScanJob(job, func(j *ActiveScanJob) {
			if j.Status == "running" || j.Status == "paused" {
				j.Status, j.Current = "stopping", "Stopping…"
			}
		})
		a.logScanJob("request", job.FlowID, jobID, "Stop requested")
	}
}

// scannerHostLimiter bounds concurrent request scans against one host across
// all jobs, instead of giving every job its own full worker pool.
func (a *App) scannerHostLimiter(host string, poolID ...string) *pool.Limiter {
	if a.poolMgr == nil {
		return nil
	}
	if len(poolID) > 0 && strings.TrimSpace(poolID[0]) != "" {
		return a.poolMgr.Limiter(poolID[0])
	}
	key := "scanner-host:" + strings.ToLower(hostOnlyApp(host))
	return a.poolMgr.LimiterForKey(key, pool.Spec{ID: key, Name: "Scanner per-host", Concurrency: 8})
}

// hostOnlyApp strips a port from an authority for scope matching.
func hostOnlyApp(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}

// ---- WebSocket sessions -----------------------------------------------------

// GetWSSessions returns all captured WebSocket connections and their frames.
func (a *App) GetWSSessions() []WSSession { return a.ws.List() }

// SendWSFrame replays a text or binary client frame on an open, in-scope
// WebSocket connection. The payload is base64 so binary data survives Wails.
func (a *App) SendWSFrame(sessionID int64, opcode, dataBase64 string) error {
	return a.sendWSFrameInternal(sessionID, opcode, dataBase64, true)
}

func (a *App) sendWSFrameInternal(sessionID int64, opcode, dataBase64 string, checkScope bool) error {
	host, open, found := a.ws.Info(sessionID)
	if !found || !open {
		return fmt.Errorf("WebSocket session %d is no longer open (the page was closed or reloaded); reopen the page to create a new session, then retry", sessionID)
	}
	if checkScope {
		if err := a.checkTarget(host); err != nil {
			return err
		}
	}
	if len(dataBase64) > 90000 {
		return errors.New("WebSocket replay payload exceeds 64 KiB")
	}
	payload, err := base64.StdEncoding.DecodeString(dataBase64)
	if err != nil {
		return fmt.Errorf("decode WebSocket payload: %w", err)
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
	a.mu.Lock()
	p := a.proxy
	a.mu.Unlock()
	if p == nil {
		return errors.New("proxy is not running")
	}
	return p.SendWebSocketFrame(sessionID, op, payload)
}

// ClearWSSessions discards all captured WebSocket sessions and frames.
func (a *App) ClearWSSessions() { a.ws.Clear() }

// HeldWSView is a live paused WebSocket frame exposed to the UI.
type HeldWSView struct {
	ID         int64  `json:"id"`
	SessionID  int64  `json:"sessionId"`
	Direction  string `json:"direction"`
	Host       string `json:"host"`
	URL        string `json:"url"`
	Opcode     string `json:"opcode"`
	Text       string `json:"text"`
	DataBase64 string `json:"dataBase64"`
}

func toHeldWSView(h *proxy.HeldWSFrame) HeldWSView {
	return HeldWSView{
		ID:         h.ID,
		SessionID:  h.SessionID,
		Direction:  h.Direction,
		Host:       h.Host,
		URL:        h.URL,
		Opcode:     h.Opcode,
		Text:       string(h.Payload),
		DataBase64: base64.StdEncoding.EncodeToString(h.Payload),
	}
}

func (a *App) SetWSIntercept(enabled bool) {
	a.withProxy(func(p *proxy.Proxy) { p.WSInterceptor().SetEnabled(enabled) })
}

func (a *App) GetWSIntercept() bool {
	enabled := false
	a.withProxy(func(p *proxy.Proxy) { enabled = p.WSInterceptor().Enabled() })
	return enabled
}

func (a *App) GetPendingWSFrames() []HeldWSView {
	out := make([]HeldWSView, 0)
	a.withProxy(func(p *proxy.Proxy) {
		for _, h := range p.WSInterceptor().Pending() {
			out = append(out, toHeldWSView(h))
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (a *App) ForwardHeldWSFrame(id int64, opcode, dataBase64 string) error {
	var payload []byte
	if dataBase64 != "" {
		dec, err := base64.StdEncoding.DecodeString(dataBase64)
		if err != nil {
			return fmt.Errorf("decode WS frame: %w", err)
		}
		payload = dec
	}
	var op proxy.WSOpcode
	switch opcode {
	case "text":
		op = proxy.WSOpText
	case "binary":
		op = proxy.WSOpBinary
	}
	a.withProxy(func(p *proxy.Proxy) { p.WSInterceptor().Resolve(id, true, op, payload) })
	return nil
}

func (a *App) DropHeldWSFrame(id int64) {
	a.withProxy(func(p *proxy.Proxy) { p.WSInterceptor().Resolve(id, false, 0, nil) })
}

// SendWSBatch sequentially fuzzes an open WebSocket session with multiple text or base64 binary payloads.
func (a *App) SendWSBatch(sessionID int64, opcode string, payloads []string, delayMs int) (int, error) {
	host, open, found := a.ws.Info(sessionID)
	if !found || !open {
		return 0, fmt.Errorf("WebSocket session %d is no longer open (the page was closed or reloaded); reopen the page to create a new session, then retry", sessionID)
	}
	if err := a.checkTarget(host); err != nil {
		return 0, err
	}
	var op proxy.WSOpcode
	switch opcode {
	case "text":
		op = proxy.WSOpText
	case "binary":
		op = proxy.WSOpBinary
	default:
		return 0, errors.New("choose text or binary frame")
	}
	a.mu.Lock()
	p := a.proxy
	a.mu.Unlock()
	if p == nil {
		return 0, errors.New("proxy is not running")
	}
	sent := 0
	for i, item := range payloads {
		var data []byte
		if op == proxy.WSOpBinary {
			dec, err := base64.StdEncoding.DecodeString(item)
			if err != nil {
				return sent, fmt.Errorf("payload %d invalid base64: %w", i+1, err)
			}
			data = dec
		} else {
			data = []byte(item)
		}
		if err := p.SendWebSocketFrame(sessionID, op, data); err != nil {
			return sent, err
		}
		sent++
		if delayMs > 0 && i+1 < len(payloads) {
			time.Sleep(time.Duration(delayMs) * time.Millisecond)
		}
	}
	return sent, nil
}

// SendWSBatchFuzz replaces §...§ markers (or raw §) inside template for each payload and sends over WebSocket.
func (a *App) SendWSBatchFuzz(sessionID int64, opcode, template string, payloads []string, delayMs int) (int, error) {
	if template == "" {
		return a.SendWSBatch(sessionID, opcode, payloads, delayMs)
	}
	return a.SendWSBatch(sessionID, opcode, expandWSFuzzTemplate(template, payloads), delayMs)
}

// expandWSFuzzTemplate substitutes each payload into a WebSocket message
// template. It accepts the MCP token {{PAYLOAD}}, the Intruder-style §...§
// marker, a bare §, or no marker at all (payload appended).
func expandWSFuzzTemplate(template string, payloads []string) []string {
	expanded := make([]string, 0, len(payloads))
	start := strings.Index(template, "§")
	end := -1
	if start >= 0 {
		if rel := strings.Index(template[start+len("§"):], "§"); rel >= 0 {
			end = start + len("§") + rel + len("§")
		}
	}
	for _, p := range payloads {
		switch {
		case strings.Contains(template, "{{PAYLOAD}}"):
			expanded = append(expanded, strings.ReplaceAll(template, "{{PAYLOAD}}", p))
		case start >= 0 && end > start:
			expanded = append(expanded, template[:start]+p+template[end:])
		case start >= 0:
			expanded = append(expanded, strings.ReplaceAll(template, "§", p))
		default:
			expanded = append(expanded, template+p)
		}
	}
	return expanded
}

// ---- Site map ---------------------------------------------------------------

func (a *App) ensureSiteMap() *sitemap.Index {
	if a.siteMap == nil {
		a.siteMap = sitemap.NewIndex()
		a.siteMap.Rebuild(a.store.Snapshot())
	}
	return a.siteMap
}

// GetSiteMap returns the captured traffic arranged as a per-host path tree.
func (a *App) GetSiteMap() []*sitemap.Node {
	return a.ensureSiteMap().Roots(nil)
}

// GetSiteMapInScope returns a path tree restricted to in-scope Include/Exclude URL rules.
func (a *App) GetSiteMapInScope() []*sitemap.Node {
	um := a.targetURLMatcher()
	if um == nil {
		return []*sitemap.Node{}
	}
	return a.ensureSiteMap().Roots(um)
}

// GetSiteMapEntries pages the captured exchanges for a selected tree node.
func (a *App) GetSiteMapEntries(scheme, host, path string, descendants bool, offset, limit int) history.Page {
	return a.store.ListSitePage(scheme, host, path, descendants, offset, limit)
}

// ---- Diff -------------------------------------------------------------------

// maxDiffInputBytes caps each side of a UI diff so a huge response cannot
// stall the desktop thread (diff.Lines caps the comparison itself too).
const maxDiffInputBytes = 2 << 20

// DiffText returns a line-oriented diff of two texts (e.g. two repeater
// responses), for side-by-side comparison in the UI.
func (a *App) DiffText(before, after string) diff.Result {
	return diff.Lines(
		diff.CapInput(before, maxDiffInputBytes),
		diff.CapInput(after, maxDiffInputBytes),
	)
}

// DiffTextMode returns a line-, word-, or byte-oriented diff of two texts.
func (a *App) DiffTextMode(before, after, mode string) diff.Result {
	return diff.Compare(
		diff.CapInput(before, maxDiffInputBytes),
		diff.CapInput(after, maxDiffInputBytes),
		mode,
	)
}

// ---- History ---------------------------------------------------------------

// ListHistory returns filtered, newest-first history entries. When
// searchBodies is true, the text also matches request/response bodies;
// hideStatus omits those status codes (e.g. 404 noise).
func (a *App) ListHistory(text string, methods []string, searchBodies bool, hideStatus []int) []history.Entry {
	hide := map[int]bool{}
	for _, s := range hideStatus {
		hide[s] = true
	}
	return a.store.List(history.Filter{Text: text, Methods: methods, SearchBodies: searchBodies, HideStatus: hide})
}

// HistoryQuery is the desktop's bounded History list contract.
type HistoryQuery struct {
	Text            string   `json:"text"`
	Methods         []string `json:"methods"`
	SearchBodies    bool     `json:"searchBodies"`
	HideStatus      []int    `json:"hideStatus"`
	ScopeHosts      []string `json:"scopeHosts"`
	InScopeOnly     bool     `json:"inScopeOnly,omitempty"`
	MinStatus       int      `json:"minStatus"`
	MaxStatus       int      `json:"maxStatus"`
	MinLength       int      `json:"minLength"`
	MaxLength       int      `json:"maxLength"`
	MaxLengthSet    bool     `json:"maxLengthSet"`
	MinDuration     int64    `json:"minDuration"`
	MaxDuration     int64    `json:"maxDuration"`
	MaxDurationSet  bool     `json:"maxDurationSet"`
	MIME            string   `json:"mime"`
	Extension       string   `json:"extension"`
	HasParameters   bool     `json:"hasParameters"`
	Annotated       bool     `json:"annotated"`
	Edited          bool     `json:"edited"`
	Listener        string   `json:"listener"`
	Host            string   `json:"host,omitempty"`
	Path            string   `json:"path,omitempty"`
	Query           string   `json:"query,omitempty"`
	Bambda          string   `json:"bambda,omitempty"`
	CustomColScript string   `json:"customColScript,omitempty"`
	Deduplicate     bool     `json:"deduplicate,omitempty"`
	SortBy          string   `json:"sortBy,omitempty"`
	SortDir         string   `json:"sortDir,omitempty"`
	Offset          int      `json:"offset"`
	Limit           int      `json:"limit"`
}

// ValidateHistoryQuery validates an HTTPQL expression and returns an error message or "".
func (a *App) ValidateHistoryQuery(query string) string {
	if _, err := history.ParseQuery(query); err != nil {
		return err.Error()
	}
	return ""
}

func (a *App) ListHistoryPage(q HistoryQuery) history.Page {
	return a.store.ListPage(a.buildHistoryFilter(q), q.Offset, q.Limit)
}

// ListHistorySnapshot returns one consistent filtered set for an explicit export.
// Normal browsing uses ListHistoryPage so this bulk transfer is opt-in.
func (a *App) ListHistorySnapshot(q HistoryQuery) []history.Entry {
	return a.store.List(a.buildHistoryFilter(q))
}

func (a *App) buildHistoryFilter(q HistoryQuery) history.Filter {
	f := historyFilter(q)
	if q.InScopeOnly {
		if um := a.targetURLMatcher(); um != nil {
			f.URLScope = um
		}
	}
	return f
}

func historyFilter(q HistoryQuery) history.Filter {
	hide := make(map[int]bool, len(q.HideStatus))
	for _, status := range q.HideStatus {
		hide[status] = true
	}
	return history.Filter{
		Text: q.Text, Methods: q.Methods, SearchBodies: q.SearchBodies,
		HideStatus: hide, Scope: scope.Matcher(q.ScopeHosts),
		MinStatus: q.MinStatus, MaxStatus: q.MaxStatus,
		MinLength: q.MinLength, MaxLength: q.MaxLength, MaxLengthSet: q.MaxLengthSet,
		MinDuration: q.MinDuration, MaxDuration: q.MaxDuration, MaxDurationSet: q.MaxDurationSet, MIME: q.MIME,
		Extension: q.Extension, HasParameters: q.HasParameters, Annotated: q.Annotated,
		Edited: q.Edited, Listener: q.Listener, Host: q.Host, Path: q.Path, Query: q.Query,
		Bambda: q.Bambda, CustomColScript: q.CustomColScript, Deduplicate: q.Deduplicate,
		SortBy: q.SortBy, SortDir: q.SortDir,
	}
}

func (a *App) HistoryEntriesByID(ids []int64) []history.Entry { return a.store.EntriesByID(ids) }

// ClearHistory discards all captured flows.
func (a *App) ClearHistory() {
	a.store.Clear()
	if a.siteMap != nil {
		a.siteMap.Clear()
	}
}

// AnnotateFlow sets a flow's user comment and highlight colour (empty clears).
func (a *App) AnnotateFlow(id int64, comment, highlight string) error {
	if !a.store.Annotate(id, comment, highlight) {
		return fmt.Errorf("flow %d not found", id)
	}
	return nil
}

// GetFlow returns the full detail (raw request/response) for a flow id.
func (a *App) GetFlow(id int64) (*FlowView, error) {
	f, ok := a.store.Get(id)
	if !ok {
		return nil, fmt.Errorf("flow %d not found", id)
	}
	return toFlowView(f), nil
}

// ---- Interception ----------------------------------------------------------

// GetPendingHeld restores the queue when the Intercept view opens after a hold event.
func (a *App) GetPendingHeld() []HeldView {
	out := make([]HeldView, 0)
	a.withProxy(func(p *proxy.Proxy) {
		for _, h := range p.Interceptor().Pending() {
			out = append(out, toHeldView(h))
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ArmInterceptForFlow pauses the next live request with the captured authority and path.
func (a *App) ArmInterceptForFlow(flowID int64) error {
	f, ok := a.store.Get(flowID)
	if !ok {
		return fmt.Errorf("flow %d not found", flowID)
	}
	a.mu.Lock()
	p := a.proxy
	a.mu.Unlock()
	if p == nil {
		return fmt.Errorf("start the proxy before arming interception")
	}
	p.Interceptor().ArmNextRequest(f.Host, f.Path)
	a.emit("intercept:armed", true)
	return nil
}

func (a *App) GetArmedIntercepts() []proxy.ArmedRequest {
	out := make([]proxy.ArmedRequest, 0)
	a.withProxy(func(p *proxy.Proxy) { out = p.Interceptor().ArmedRequests() })
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host == out[j].Host {
			return out[i].Path < out[j].Path
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func (a *App) CancelArmedIntercept(host, path string) {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().CancelArmedRequest(host, path) })
	a.emit("intercept:armed", true)
}

// SetIntercept toggles request interception.
func (a *App) SetIntercept(enabled bool) {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().SetEnabled(enabled) })
}

// SetInterceptResponses toggles response interception.
func (a *App) SetInterceptResponses(enabled bool) {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().SetInterceptResponses(enabled) })
}

func (a *App) GetInterceptResponses() bool {
	enabled := false
	a.withProxy(func(p *proxy.Proxy) { enabled = p.Interceptor().ResponsesEnabled() })
	return enabled
}

// ForwardHeld forwards a held item, optionally replacing its bytes with raw.
func (a *App) ForwardHeld(id int64, raw string) {
	a.withProxy(func(p *proxy.Proxy) {
		var edited []byte
		if raw != "" {
			edited = []byte(raw)
		}
		p.Interceptor().Resolve(id, proxy.DecisionForward, edited)
	})
}

// ForwardHeldWithResponseIntercept forwards this held request and pauses its response.
func (a *App) ForwardHeldWithResponseIntercept(id int64, raw string) {
	a.withProxy(func(p *proxy.Proxy) {
		var edited []byte
		if raw != "" {
			edited = []byte(raw)
		}
		p.Interceptor().ResolveWithResponseIntercept(id, edited)
	})
}

// DropHeld drops a held item.
func (a *App) DropHeld(id int64) {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().Resolve(id, proxy.DecisionDrop, nil) })
}

// ForwardAll releases every held item.
func (a *App) ForwardAll() {
	a.withProxy(func(p *proxy.Proxy) { p.Interceptor().ForwardAll() })
}

// GetInterceptRules returns conditional interception match/pass rules.
func (a *App) GetInterceptRules() []proxy.InterceptRule {
	a.interceptRulesMu.RLock()
	defer a.interceptRulesMu.RUnlock()
	out := make([]proxy.InterceptRule, len(a.interceptRules))
	copy(out, a.interceptRules)
	return out
}

// SetInterceptRules validates and updates conditional interception rules.
func (a *App) SetInterceptRules(rules []proxy.InterceptRule) error {
	a.interceptRulesMu.Lock()
	defer a.interceptRulesMu.Unlock()
	var applyErr error
	a.withProxy(func(p *proxy.Proxy) {
		applyErr = p.Interceptor().SetRules(rules)
	})
	if applyErr != nil {
		return applyErr
	}
	a.interceptRules = append([]proxy.InterceptRule(nil), rules...)
	return nil
}

// ---- Organizer -------------------------------------------------------------

func (a *App) ensureOrg() *organizer.Store {
	if a.org == nil {
		a.org = organizer.New()
	}
	return a.org
}

func (a *App) OrganizerList() []organizer.Item {
	return a.ensureOrg().List()
}

func (a *App) OrganizerAdd(item organizer.Item) organizer.Item {
	return a.ensureOrg().Add(item)
}

func (a *App) OrganizerAddFlow(flowID int64, title, priority string) (organizer.Item, error) {
	f, ok := a.store.Get(flowID)
	if !ok {
		return organizer.Item{}, fmt.Errorf("flow %d not found", flowID)
	}
	if title == "" {
		title = fmt.Sprintf("%s %s", f.Method, f.Path)
	}
	return a.ensureOrg().Add(organizer.Item{
		FlowID:     f.ID,
		Method:     f.Method,
		URL:        f.URL,
		StatusCode: f.StatusCode,
		Title:      title,
		Notes:      f.Comment,
		Priority:   priority,
		Status:     "todo",
	}), nil
}

func (a *App) OrganizerUpdate(item organizer.Item) (organizer.Item, error) {
	updated, ok := a.ensureOrg().Update(item)
	if !ok {
		return organizer.Item{}, fmt.Errorf("organizer item %d not found", item.ID)
	}
	return updated, nil
}

func (a *App) OrganizerDelete(id int64) bool {
	return a.ensureOrg().Delete(id)
}

func (a *App) OrganizerClear() {
	a.ensureOrg().Clear()
}

// ---- helpers ---------------------------------------------------------------

func (a *App) withProxy(fn func(*proxy.Proxy)) {
	a.mu.Lock()
	targets := make([]*proxy.Proxy, 0, 1+len(a.extraListeners))
	if a.proxy != nil {
		targets = append(targets, a.proxy)
	}
	for _, ep := range a.extraListeners {
		if ep != nil {
			targets = append(targets, ep)
		}
	}
	a.mu.Unlock()
	for _, p := range targets {
		fn(p)
	}
}

func configDir() string {
	if dir := os.Getenv("VEXAR_DATA_DIR"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".vexar"
	}
	return filepath.Join(home, ".vexar")
}

// LoadIntruderWordlistFile opens a file selection dialog and loads wordlist payloads.
func (a *App) LoadIntruderWordlistFile() ([]string, error) {
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title: "Open Wordlist File",
		Filters: []wruntime.FileFilter{
			{DisplayName: "Wordlists (*.txt;*.lst;*.dic;*.csv)", Pattern: "*.txt;*.lst;*.dic;*.csv"},
			{DisplayName: "All Files (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil || path == "" {
		return nil, err
	}
	return intruder.LoadPayloadFile(path, 50000)
}

// GetIntruderWordlistPresets returns the map of curated security wordlists.
func (a *App) GetIntruderWordlistPresets() map[string][]string {
	return intruder.GetPresetWordlists()
}

// IntruderPayloadMetaView is the catalog shape exposed to the desktop UI.
type IntruderPayloadMetaView struct {
	ID             string   `json:"id"`
	Label          string   `json:"label"`
	Category       string   `json:"category"`
	Subcategory    string   `json:"subcategory"`
	VulnClass      string   `json:"vulnClass"`
	Description    string   `json:"description"`
	Contexts       []string `json:"contexts"`
	Safety         string   `json:"safety"`
	Flags          uint32   `json:"flags"`
	Placeholders   []string `json:"placeholders,omitempty"`
	DefaultEnabled bool     `json:"defaultEnabled"`
	Count          int      `json:"count"`
}

// GetIntruderPayloadCatalog returns every payload list with metadata so the UI
// can render the full catalog instead of a hardcoded subset.
func (a *App) GetIntruderPayloadCatalog() []IntruderPayloadMetaView {
	lists := intruder.GetPresetWordlists()
	catalog := intruder.GetWordlistCatalog()
	out := make([]IntruderPayloadMetaView, 0, len(catalog))
	for id, m := range catalog {
		ctxs := make([]string, 0, len(m.Contexts))
		for _, c := range m.Contexts {
			ctxs = append(ctxs, string(c))
		}
		out = append(out, IntruderPayloadMetaView{
			ID:             id,
			Label:          m.Label,
			Category:       m.Category,
			Subcategory:    m.Subcategory,
			VulnClass:      m.VulnClass,
			Description:    m.Description,
			Contexts:       ctxs,
			Safety:         m.Safety.String(),
			Flags:          uint32(m.Flags),
			Placeholders:   m.Placeholders,
			DefaultEnabled: m.DefaultEnable,
			Count:          len(lists[id]),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		if out[i].Subcategory != out[j].Subcategory {
			return out[i].Subcategory < out[j].Subcategory
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetIntruderPayloadList returns one preset list by id.
func (a *App) GetIntruderPayloadList(id string) []string {
	return intruder.GetPresetWordlist(id)
}

// ---- Enterprise OAST and Tampering -----------------------------------------

// OASTPayloadView describes a generated OAST correlation payload.
type OASTPayloadView struct {
	Domain      string `json:"domain"`
	Correlation string `json:"correlation"`
}

// OASTStatusView reports the current OAST operational state and active payload.
type OASTStatusView struct {
	Running       bool   `json:"running"`
	ServerURL     string `json:"serverUrl"`
	StatusMessage string `json:"statusMessage"`
	ActivePayload string `json:"activePayload"`
	Count         int    `json:"count"`
}

func (a *App) getOASTClient() *oast.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.oastClient
}

// OASTGetStatus returns the operational status and active payload of the OAST subsystem.
func (a *App) OASTGetStatus() OASTStatusView {
	a.mu.Lock()
	client := a.oastClient
	activePayload := a.oastActivePayload
	a.mu.Unlock()
	status := OASTStatusView{
		ActivePayload: activePayload,
	}
	if client != nil {
		msg, running, host := client.Status()
		status.Running = running
		status.ServerURL = host
		status.StatusMessage = msg
		status.Count = client.Store().Count()
	}
	return status
}

// OASTPoll triggers an immediate poll against the OAST server and returns the count of interactions.
func (a *App) OASTPoll() (int, error) {
	client := a.getOASTClient()
	if client == nil {
		return 0, errors.New("oast client not initialized")
	}
	if !client.Running() {
		_ = client.Start()
	}
	err := client.PollOnce()
	count := client.Store().Count()
	if err != nil {
		return count, err
	}
	return count, nil
}

// OASTConfigure updates the server URL, token, and auto-poll settings.
func (a *App) OASTConfigure(serverURL, token string, autoPoll bool) error {
	if serverURL == "" {
		serverURL = "oast.live"
	}
	prev := a.getOASTClient()
	if prev != nil {
		prev.Stop()
	}
	store := oast.NewStore(1000)
	if prev != nil {
		store = prev.Store()
	}
	client, err := oast.NewClient(oast.Config{
		ServerURL:  serverURL,
		Token:      token,
		PollPeriod: 5 * time.Second,
		AutoPoll:   autoPoll,
	}, store)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.oastClient = client
	hasCtx := a.ctx != nil
	a.mu.Unlock()
	if hasCtx {
		client.Store().SubscribeKey("desktop-app", func(interaction oast.Interaction) {
			a.handleOASTInteraction(interaction)
		})
	}
	_ = client.Start()
	return nil
}

func (a *App) handleOASTInteraction(interaction oast.Interaction) {
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "oast:interaction", interaction)
	}
	if a.scanner == nil {
		return
	}
	var host, fullURL string
	if interaction.FlowID > 0 && a.store != nil {
		if fl, ok := a.store.Get(interaction.FlowID); ok {
			host = fl.Host
			fullURL = fl.URL
		}
	}
	if scanner.PromoteOASTCallback(a.scanner, host, fullURL, scanner.OASTCallback{
		FlowID:        interaction.FlowID,
		RuleID:        interaction.RuleID,
		Protocol:      string(interaction.Protocol),
		RemoteAddr:    interaction.RemoteAddr,
		CorrelationID: interaction.CorrelationID,
		QName:         interaction.QName,
		RawQuery:      interaction.RawQuery,
	}) {
		a.logScan("oast", interaction.FlowID, "OAST callback promoted to verified finding ("+interaction.RuleID+")")
	}
}

// OASTGetInteractions returns all recorded out-of-band interactions.
func (a *App) OASTGetInteractions() []oast.Interaction {
	client := a.getOASTClient()
	if client == nil {
		return []oast.Interaction{}
	}
	return client.Store().List()
}

// OASTGeneratePayload creates a unique correlated DNS/HTTP callback domain.
func (a *App) OASTGeneratePayload(ruleID string) (OASTPayloadView, error) {
	client := a.getOASTClient()
	if client == nil {
		return OASTPayloadView{}, errors.New("oast client not initialized")
	}
	if !client.Running() {
		_ = client.Start()
	}
	domain := client.GeneratePayload(0, ruleID)
	a.mu.Lock()
	a.oastActivePayload = domain
	a.oastActiveCorrelation = ruleID
	a.mu.Unlock()
	return OASTPayloadView{
		Domain:      domain,
		Correlation: ruleID,
	}, nil
}

// OASTClear removes all recorded interactions.
func (a *App) OASTClear() {
	if client := a.getOASTClient(); client != nil {
		client.Store().Clear()
	}
}

// TamperSetScript compiles and sets the JavaScript tamper script.
func (a *App) TamperSetScript(code string) error {
	if a.tamperEngine == nil {
		return errors.New("tamper engine not available")
	}
	return a.tamperEngine.SetScript(code)
}

// TamperState returns both the active JS tamper script and enabled toggle in a single struct
// so Wails v2 serializes both fields cleanly to TypeScript.
type TamperState struct {
	Script  string `json:"script"`
	Enabled bool   `json:"enabled"`
}

// TamperGetScript returns the current script code and enabled status.
func (a *App) TamperGetScript() TamperState {
	if a.tamperEngine == nil {
		return TamperState{}
	}
	code, enabled := a.tamperEngine.GetScript()
	return TamperState{Script: code, Enabled: enabled}
}

// TamperSetEnabled toggles the tamper engine on or off.
func (a *App) TamperSetEnabled(enabled bool) {
	if a.tamperEngine != nil {
		a.tamperEngine.SetEnabled(enabled)
	}
}

// TamperGetLogs returns buffered execution logs from console.log/warn/error.
func (a *App) TamperGetLogs() []tamper.LogEntry {
	if a.tamperEngine == nil {
		return []tamper.LogEntry{}
	}
	return a.tamperEngine.GetLogs()
}

// TamperClearLogs clears the tamper log buffer.
func (a *App) TamperClearLogs() {
	if a.tamperEngine != nil {
		a.tamperEngine.ClearLogs()
	}
}

// TamperTestRun executes a dry run against a sample HTTP request and response.
func (a *App) TamperTestRun() ([]tamper.LogEntry, error) {
	if a.tamperEngine == nil {
		return nil, errors.New("tamper engine not initialized")
	}
	return a.tamperEngine.TestRun()
}

// TamperGetLibrary returns the multi-script library.
func (a *App) TamperGetLibrary() []tamper.ScriptItem {
	if a.tamperEngine == nil {
		return []tamper.ScriptItem{}
	}
	return a.tamperEngine.Library()
}

// TamperSetLibrary compiles and stores the multi-script tamper library.
func (a *App) TamperSetLibrary(items []tamper.ScriptItem) error {
	if a.tamperEngine == nil {
		return errors.New("tamper engine not initialized")
	}
	return a.tamperEngine.SetLibrary(items)
}

// OASTGetPayloads returns recently generated OAST callback domains.
func (a *App) OASTGetPayloads() []oast.PayloadRecord {
	client := a.getOASTClient()
	if client == nil {
		return []oast.PayloadRecord{}
	}
	return client.Payloads()
}

// ExtractTargetDiscovery mines endpoints, tokens, and comments across captured flows.
func (a *App) ExtractTargetDiscovery() []scanner.DiscoveryItem {
	snaps := a.store.Snapshot()
	return scanner.ExtractDiscoveryStream(func(yield func(*proxy.Flow) bool) {
		for _, f := range snaps {
			if !yield(f) {
				return
			}
		}
	})
}

// GetCustomScanRules returns user-defined passive scanner rules.
func (a *App) GetCustomScanRules() []scanner.CustomRule {
	return a.scanner.CustomRules()
}

// SetCustomScanRules validates and installs user-defined passive scanner rules.
func (a *App) SetCustomScanRules(rules []scanner.CustomRule) error {
	return a.scanner.SetCustomRules(rules)
}

// ExportScanReport formats all scanner findings as "html", "markdown", or "sarif".
func (a *App) ExportScanReport(format string) (string, error) {
	return scanner.ExportReport(a.scanner.Findings(), format)
}
