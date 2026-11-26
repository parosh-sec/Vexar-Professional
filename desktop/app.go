package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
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
	"github.com/vexar/vexar/internal/diff"
	"github.com/vexar/vexar/internal/har"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/sitemap"
	"github.com/vexar/vexar/internal/tamper"
	"github.com/vexar/vexar/internal/trust"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// appVersion is stamped into exported HAR and project files.
const appVersion = "2.0.0"

// App is the Wails-bound backend. Every exported method is callable from the
// TypeScript frontend; live updates are pushed as Wails events.
type App struct {
	ctx context.Context

	ca      *cert.Authority
	store   *history.Store
	siteMap *sitemap.Index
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
	intruderConfig     IntruderConfig
	intruderStatus     string
	intruderGeneration int64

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
	siteScanJob    *SiteScanJob
	// siteScanStopped is set by StopSiteScan so the done event can tell an
	// explicit stop apart from a clean finish.
	siteScanStopped bool

	// activeScanMu guards one cancellable single-flow scan per flow ID.
	activeScanMu      sync.Mutex
	activeScanCancel  map[int64]*activeScanHandle
	activeScanJobs    map[int64]*ActiveScanJob
	scanActivity      []ScanActivity
	scanActivitySeq   int64
	scanTraffic       []ScanTraffic
	scanTrafficSeq    int64
	scanDefaults      SingleScanOptions
	scanProfiles      []ScanProfile
	scanRetention     int
	scanActivityLimit int
	scanGeneration    int64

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
		activeScanCancel:  map[int64]*activeScanHandle{},
		activeScanJobs:    map[int64]*ActiveScanJob{},
		repCancels:        map[int64]context.CancelFunc{},
		oastClient:        oastClient,
		raceEngine:        race.NewEngine(network.InsecureUpstream),
		tamperEngine:      tamper.NewEngine(),
		sessionEngine:     session.NewEngine(network.InsecureUpstream, network.UpstreamProxy),
	}
	app.applyPerformanceSettings(perf)
	app.rep.SetMiddleware(app.outboundMiddleware())
	return app, nil
}

// shutdown cleans up temporary disk spool resources when the app exits.
func (a *App) shutdown(ctx context.Context) {
	if a.store != nil {
		a.store.Close()
	}
}

// startup is invoked by Wails once the frontend is ready.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.store.Subscribe(func(id int64) {
		if f, ok := a.store.Get(id); ok {
			if a.siteMap != nil {
				a.siteMap.Add(f)
			}
			wruntime.EventsEmit(a.ctx, "proxy:flow", toEntryView(f))
			a.scanner.Inspect(f)
		}
	})
	a.scanner.OnFinding(func(fnd scanner.Finding) {
		wruntime.EventsEmit(a.ctx, "scanner:finding", fnd)
	})
	a.ws.onEvent = func(kind string, session *WSSession, frame *WSFrameView) {
		wruntime.EventsEmit(a.ctx, "ws:"+kind, session)
	}
	if a.oastClient != nil {
		a.oastClient.Store().Subscribe(func(interaction oast.Interaction) {
			wruntime.EventsEmit(a.ctx, "oast:interaction", interaction)
		})
		_ = a.oastClient.Start()
	}
	if a.tamperEngine != nil {
		a.tamperEngine.SetOnLog(func(entry tamper.LogEntry) {
			wruntime.EventsEmit(a.ctx, "tamper:log", entry)
		})
	}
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
	p.OnFlow(func(f *proxy.Flow) { a.store.Add(f) })
	p.OnHold(func(h *proxy.Held) {
		wruntime.EventsEmit(a.ctx, "intercept:hold", toHeldView(h))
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
	p.OnWSFrame(a.ws.onFrame)
	p.OnWSClose(a.ws.onClose)
	if err := p.Start(); err != nil {
		return ProxyStatus{}, err
	}
	a.proxy = p
	a.running = true
	a.addr = p.Addr()
	if addr != "" {
		_ = saveNetworkSettings(networkSettingsPath(), NetworkSettings{ListenerAddr: addr, InsecureUpstream: a.insecureUpstream, UpstreamProxy: a.upstreamProxy})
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
	parsed := scope.ParseInput(raw)
	if parsed.Host == "" && parsed.File == "" {
		return a.GetScope()
	}
	cfg := a.GetScope()
	list := cfg.Include
	prefix := "inc"
	if exclude {
		list = cfg.Exclude
		prefix = "exc"
	}
	for _, r := range list {
		if !r.Regex && strings.EqualFold(r.Host, parsed.Host) && r.Protocol == parsed.Protocol && r.Port == parsed.Port && r.File == parsed.File {
			return cfg
		}
	}
	parsed.ID = fmt.Sprintf("%s-%d", prefix, len(list)+1)
	if exclude {
		cfg.Exclude = append(cfg.Exclude, parsed)
	} else {
		cfg.Include = append(cfg.Include, parsed)
	}
	a.SetScope(cfg)
	return a.GetScope()
}

// RemoveTarget removes all Include rules matching hostOrPattern from scope.
func (a *App) RemoveTarget(hostOrPattern string) ScopeConfig {
	norm := scope.Normalize([]string{hostOrPattern})
	target := strings.ToLower(strings.TrimSpace(hostOrPattern))
	if len(norm) > 0 {
		target = norm[0]
	}
	cfg := a.GetScope()
	kept := make([]scope.Rule, 0, len(cfg.Include))
	for _, r := range cfg.Include {
		if strings.EqualFold(r.Host, target) {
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
		if m != nil && m(host) {
			return true
		}
		return um("https", host, "/") || um("http", host, "/")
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
func (a *App) SetRules(in []rules.Rule) error { return a.rules.Replace(in) }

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
	job := &ActiveScanJob{FlowID: flowID, URL: f.URL, Aggressive: opts.Aggressive,
		Plus: opts.Plus, Status: "running", StartedAt: time.Now().UnixMilli(), Current: "Preparing baseline"}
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
		OASTGenerator: func(id int64, ruleID string) string {
			if a.oastClient != nil {
				return a.oastClient.GeneratePayload(id, ruleID)
			}
			return ""
		},
		BeforeSend: func() bool {
			if !a.isScanGeneration(generation) {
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
			if !a.isScanGeneration(generation) {
				return
			}
			a.updateScanJob(job, func(j *ActiveScanJob) { j.Step, j.TotalSteps, j.Current = step, total, label })
			a.logScan("request", flowID, label)
		},
		OnExchange: func(check string, raw []byte, exchange *proxy.Flow) int64 {
			if !a.isScanGeneration(generation) {
				return 0
			}
			return a.recordScanTraffic("request", flowID, check, raw, exchange)
		},
	}
	h := &activeScanHandle{cancel: cancel, gate: gate}
	a.activeScanMu.Lock()
	if a.activeScanCancel == nil {
		a.activeScanCancel = make(map[int64]*activeScanHandle)
	}
	if a.activeScanJobs == nil {
		a.activeScanJobs = make(map[int64]*ActiveScanJob)
	}
	if prev := a.activeScanCancel[flowID]; prev != nil {
		prev.cancel()
	}
	a.activeScanCancel[flowID] = h
	a.activeScanJobs[flowID] = job
	generation = a.scanGeneration
	jobSnapshot := *job
	a.activeScanMu.Unlock()
	a.emit("activescan:job", jobSnapshot)
	a.logScan("request", flowID, "Started "+map[bool]string{true: "aggressive", false: "standard"}[opts.Aggressive]+" scan of "+f.URL)
	go func() {
		defer func() {
			a.activeScanMu.Lock()
			if a.activeScanCancel[flowID] == h {
				delete(a.activeScanCancel, flowID)
			}
			a.activeScanMu.Unlock()
			cancel()
		}()
		findings, err := activescan.Run(ctx, cfg)
		if !a.isScanGeneration(generation) {
			return
		}
		for _, fnd := range findings {
			fnd.FlowID = flowID
			if a.scanner.Add(fnd) {
				a.logScan("request", flowID, "Finding: "+fnd.Title)
			}
		}
		a.updateScanJob(job, func(j *ActiveScanJob) {
			j.Found = len(findings)
			j.FinishedAt = time.Now().UnixMilli()
			if ctx.Err() != nil {
				j.Status, j.Current = "stopped", "Stopped by operator"
			} else if err != nil {
				j.Status, j.Current, j.Error = "error", "Scan failed", err.Error()
			} else if limitReached.Load() {
				j.Status, j.Current = "limited", "Request budget reached"
			} else {
				j.Status, j.Current = "completed", "Scan completed"
			}
		})
		a.logScan("request", flowID, fmt.Sprintf("Finished: %d findings, %d requests", len(findings), requests.Load()))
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

// StopActiveScan cancels a running single-flow scan.
func (a *App) PauseActiveScan(flowID int64, paused bool) {
	a.activeScanMu.Lock()
	h := a.activeScanCancel[flowID]
	job := a.activeScanJobs[flowID]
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
		a.logScan("request", flowID, "Paused")
	} else {
		a.logScan("request", flowID, "Resumed")
	}
}

// StopActiveScan cancels a running single-flow scan.
func (a *App) StopActiveScan(flowID int64) {
	a.activeScanMu.Lock()
	job := a.activeScanJobs[flowID]
	hadHandle := false
	if h := a.activeScanCancel[flowID]; h != nil {
		hadHandle = true
		h.cancel()
		delete(a.activeScanCancel, flowID)
	}
	a.activeScanMu.Unlock()
	if job != nil && hadHandle {
		a.updateScanJob(job, func(j *ActiveScanJob) {
			if j.Status == "running" || j.Status == "paused" {
				j.Status, j.Current = "stopping", "Stopping…"
			}
		})
		a.logScan("request", flowID, "Stop requested")
	}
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
	host, open, found := a.ws.Info(sessionID)
	if !found || !open {
		return errors.New("WebSocket session is no longer open")
	}
	if err := a.checkTarget(host); err != nil {
		return err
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
		return 0, errors.New("WebSocket session is no longer open")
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

// ---- Export & project ------------------------------------------------------

// ExportHAR prompts for a location and writes the captured history as a HAR
// 1.2 archive. A cancelled dialog is a no-op.
func (a *App) ExportHAR() error {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Export HAR",
		DefaultFilename: "vexar-export.har",
		Filters:         []wruntime.FileFilter{{DisplayName: "HAR archive (*.har)", Pattern: "*.har"}},
	})
	if err != nil || path == "" {
		return err
	}
	data, err := har.Marshal(a.store.Snapshot(), appVersion)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// SaveProject prompts for a location and writes flows, rules, findings and
// scope to a project file. A cancelled dialog is a no-op.
func (a *App) SaveProject() error {
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title:           "Save VEXAR project",
		DefaultFilename: "session.vexar.gz",
		Filters: []wruntime.FileFilter{
			{DisplayName: "Compressed VEXAR project (*.vexar.gz)", Pattern: "*.vexar.gz"},
			{DisplayName: "VEXAR JSON project (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil || path == "" {
		return err
	}
	return a.saveProjectTo(path)
}

// SaveProjectWithWorkspace first captures unsent Repeater edits from the UI.
func (a *App) SaveProjectWithWorkspace(workspace []RepeaterTabView) error {
	tabs := make([]*repeater.Tab, 0, len(workspace))
	for _, t := range workspace {
		tabs = append(tabs, &repeater.Tab{
			ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host,
			Raw: []byte(t.Raw), Group: t.Group,
			Notes: t.Notes, Protocol: t.Protocol, FollowRedirects: t.FollowRedirects, PreserveCL: t.PreserveCL,
		})
	}
	a.rep.Sync(tabs)
	return a.SaveProject()
}

func (a *App) saveProjectTo(path string) error {
	flows := a.store.Snapshot()
	dtos := make([]project.FlowDTO, 0, len(flows))
	for _, f := range flows {
		dtos = append(dtos, project.FromFlow(f))
	}
	sc := a.GetScope()
	repTabs := a.rep.Tabs()
	sort.Slice(repTabs, func(i, j int) bool { return repTabs[i].ID < repTabs[j].ID })
	repDTOs := make([]project.RepeaterDTO, 0, len(repTabs))
	for _, t := range repTabs {
		d := project.RepeaterDTO{
			ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host,
			Raw: t.Raw, Group: t.Group,
			Notes: t.Notes, Protocol: t.Protocol, FollowRedirects: t.FollowRedirects, PreserveCL: t.PreserveCL,
		}
		for _, sent := range t.History {
			d.History = append(d.History, project.FromFlow(sent))
		}
		repDTOs = append(repDTOs, d)
	}
	scanState, err := a.snapshotScanState()
	if err != nil {
		return err
	}
	a.interceptRulesMu.RLock()
	iRules := append([]proxy.InterceptRule(nil), a.interceptRules...)
	a.interceptRulesMu.RUnlock()
	var tamperLib []tamper.ScriptItem
	var tamperScript string
	var tamperEnabled bool
	if a.tamperEngine != nil {
		tamperLib = a.tamperEngine.Library()
		tamperScript, tamperEnabled = a.tamperEngine.GetScript()
	}
	var oastPayloads []oast.PayloadRecord
	if a.oastClient != nil {
		oastPayloads = a.oastClient.Payloads()
	}
	var wsDTOs []project.WSSessionDTO
	if a.ws != nil {
		wsList := a.ws.List()
		wsDTOs = make([]project.WSSessionDTO, 0, len(wsList))
		for _, sess := range wsList {
			sd := project.WSSessionDTO{
				ID: sess.ID, Host: sess.Host, URL: sess.URL, Open: sess.Open,
				OpenedAt: sess.OpenedAt, ClosedAt: sess.ClosedAt,
				Frames: make([]project.WSFrameDTO, 0, len(sess.Frames)),
			}
			for _, fr := range sess.Frames {
				sd.Frames = append(sd.Frames, project.WSFrameDTO{
					Direction: fr.Direction, Opcode: fr.Opcode, Final: fr.Final, Masked: fr.Masked,
					Length: fr.Length, Text: fr.Text, IsText: fr.IsText, DataBase64: fr.DataBase64,
					Truncated: fr.Truncated, At: fr.At,
				})
			}
			wsDTOs = append(wsDTOs, sd)
		}
	}
	sessEng := a.ensureSession()
	return project.Save(path, project.File{
		Version:          appVersion,
		Flows:            dtos,
		Rules:            a.rules.List(),
		Findings:         a.scanner.Findings(),
		Repeater:         repDTOs,
		ScanState:        scanState,
		ScopeOn:          sc.Enabled,
		ScopeAdvanced:    sc.Advanced,
		ScopeHosts:       sc.Hosts,
		ScopeInclude:     sc.Include,
		ScopeExclude:     sc.Exclude,
		Organizer:        a.ensureOrg().Snapshot(),
		InterceptRules:   iRules,
		CustomScanRules:  a.scanner.CustomRules(),
		BChecks:          activescan.GetBChecks(),
		BambdaRules:      a.store.AutoTagRules(),
		TamperLibrary:    tamperLib,
		TamperScript:     tamperScript,
		TamperEnabled:    tamperEnabled,
		SessionRules:     sessEng.Rules(),
		Cookies:          sessEng.Jar().Cookies(),
		CookieJarEnabled: sessEng.Jar().Enabled(),
		OASTPayloads:     oastPayloads,
		WSSessions:       wsDTOs,
	})
}

// LoadProject prompts for a project file, replaces the current session with
// its contents, and tells the frontend to refresh. A cancelled dialog is a
// no-op.
func (a *App) LoadProject() (bool, error) {
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Open VEXAR project",
		Filters: []wruntime.FileFilter{{DisplayName: "VEXAR project (*.vexar.gz, *.json)", Pattern: "*.vexar.gz;*.vexar;*.json"}},
	})
	if err != nil || path == "" {
		return false, err
	}
	if err := a.loadProjectFrom(path); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) loadProjectFrom(path string) error {
	f, err := project.Load(path)
	if err != nil {
		return err
	}
	validatedRules := rules.NewSet()
	if err := validatedRules.Replace(f.Rules); err != nil {
		return fmt.Errorf("load project rules: %w", err)
	}
	if err := a.restoreScanState(f.ScanState); err != nil {
		return err
	}
	a.store.Clear()
	if a.siteMap != nil {
		a.siteMap.Clear()
	}
	a.scanner.Clear()
	// Re-inspecting each loaded flow regenerates findings deterministically.
	for _, fl := range f.FlowList() {
		a.store.Add(fl)
		if a.siteMap != nil {
			a.siteMap.Add(fl)
		}
	}
	a.scanner.Restore(f.Findings)
	a.ensureOrg().Restore(f.Organizer)
	repTabs := make([]*repeater.Tab, 0, len(f.Repeater))
	for _, d := range f.Repeater {
		t := &repeater.Tab{
			ID: d.ID, Name: d.Name, Scheme: d.Scheme, Host: d.Host,
			Raw: d.Raw, Group: d.Group,
			Notes: d.Notes, Protocol: d.Protocol, FollowRedirects: d.FollowRedirects, PreserveCL: d.PreserveCL,
		}
		for _, sent := range d.History {
			t.History = append(t.History, sent.ToFlow())
		}
		repTabs = append(repTabs, t)
	}
	a.rep.Restore(repTabs)
	if err := a.rules.Replace(f.Rules); err != nil {
		return fmt.Errorf("load project rules: %w", err)
	}
	a.SetScope(ScopeConfig{
		Enabled:  f.ScopeOn,
		Advanced: f.ScopeAdvanced,
		Hosts:    f.ScopeHosts,
		Include:  f.ScopeInclude,
		Exclude:  f.ScopeExclude,
	})
	if len(f.InterceptRules) > 0 {
		_ = a.SetInterceptRules(f.InterceptRules)
	}
	if len(f.CustomScanRules) > 0 {
		_ = a.scanner.SetCustomRules(f.CustomScanRules)
	}
	if len(f.BChecks) > 0 {
		_ = activescan.SetBChecks(f.BChecks)
	}
	if len(f.BambdaRules) > 0 {
		_ = a.store.SetAutoTagRules(f.BambdaRules)
	}
	if a.tamperEngine != nil {
		if f.TamperScript != "" {
			_ = a.tamperEngine.SetScript(f.TamperScript)
		}
		if len(f.TamperLibrary) > 0 {
			_ = a.tamperEngine.SetLibrary(f.TamperLibrary)
		}
		a.tamperEngine.SetEnabled(f.TamperEnabled)
	}
	sessEng := a.ensureSession()
	_ = sessEng.SetRules(f.SessionRules)
	sessEng.Jar().SetCookies(f.Cookies)
	sessEng.Jar().SetEnabled(f.CookieJarEnabled)
	if a.oastClient != nil && len(f.OASTPayloads) > 0 {
		a.oastClient.RestorePayloads(f.OASTPayloads)
	}
	if a.ws != nil && len(f.WSSessions) > 0 {
		restoredWS := make([]WSSession, 0, len(f.WSSessions))
		for _, sd := range f.WSSessions {
			s := WSSession{
				ID: sd.ID, Host: sd.Host, URL: sd.URL, Open: sd.Open,
				OpenedAt: sd.OpenedAt, ClosedAt: sd.ClosedAt,
				Frames: make([]WSFrameView, 0, len(sd.Frames)),
			}
			for _, fr := range sd.Frames {
				s.Frames = append(s.Frames, WSFrameView{
					Direction: fr.Direction, Opcode: fr.Opcode, Final: fr.Final, Masked: fr.Masked,
					Length: fr.Length, Text: fr.Text, IsText: fr.IsText, DataBase64: fr.DataBase64,
					Truncated: fr.Truncated, At: fr.At,
				})
			}
			restoredWS = append(restoredWS, s)
		}
		a.ws.Restore(restoredWS)
	}
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "project:loaded", len(f.Flows))
	}
	return nil
}

// ImportHAR prompts for a HAR file and loads its entries into the history,
// replacing the current capture (a HAR has no rules/scope of its own). The
// scanner re-inspects imported flows. A cancelled dialog is a no-op.
func (a *App) ImportHAR() error {
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:   "Import HAR",
		Filters: []wruntime.FileFilter{{DisplayName: "HAR archive (*.har, *.json)", Pattern: "*.har;*.json"}},
	})
	if err != nil || path == "" {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	flows, err := har.Unmarshal(data)
	if err != nil {
		return err
	}
	a.store.Clear()
	if a.siteMap != nil {
		a.siteMap.Clear()
	}
	a.scanner.Clear()
	a.rep.Restore(nil)
	for _, fl := range flows {
		a.store.Add(fl)
		if a.siteMap != nil {
			a.siteMap.Add(fl)
		}
	}
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "project:loaded", len(flows))
	}
	return nil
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
	Query           string   `json:"query,omitempty"`
	Bambda          string   `json:"bambda,omitempty"`
	CustomColScript string   `json:"customColScript,omitempty"`
	Deduplicate     bool     `json:"deduplicate,omitempty"`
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
		Edited: q.Edited, Listener: q.Listener, Query: q.Query,
		Bambda: q.Bambda, CustomColScript: q.CustomColScript, Deduplicate: q.Deduplicate,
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

// ---- Repeater --------------------------------------------------------------

// RepeaterTabView is a repeater tab as the frontend sees it. Raw must be a
// string: encoding/json would serialise repeater.Tab's []byte as base64.
type RepeaterTabView struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Scheme          string `json:"scheme"`
	Host            string `json:"host"`
	Raw             string `json:"raw"`
	Group           string `json:"group"`
	Notes           string `json:"notes,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	FollowRedirects bool   `json:"followRedirects,omitempty"`
	PreserveCL      bool   `json:"preserveCL,omitempty"`
}

func toRepeaterTabView(t *repeater.Tab) *RepeaterTabView {
	return &RepeaterTabView{
		ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: string(t.Raw), Group: t.Group,
		Notes: t.Notes, Protocol: t.Protocol, FollowRedirects: t.FollowRedirects, PreserveCL: t.PreserveCL,
	}
}

// RepeaterWorkspaceTabView includes the latest two responses for the editor.
type RepeaterWorkspaceTabView struct {
	RepeaterTabView
	Response     *FlowView `json:"response,omitempty"`
	PrevResponse *FlowView `json:"prevResponse,omitempty"`
}

// GetRepeaterWorkspace returns tabs restored from the open project.
func (a *App) GetRepeaterWorkspace() []RepeaterWorkspaceTabView {
	tabs := a.rep.Tabs()
	sort.Slice(tabs, func(i, j int) bool { return tabs[i].ID < tabs[j].ID })
	out := make([]RepeaterWorkspaceTabView, 0, len(tabs))
	for _, t := range tabs {
		v := RepeaterWorkspaceTabView{RepeaterTabView: *toRepeaterTabView(t)}
		if n := len(t.History); n > 0 {
			v.Response = toFlowView(t.History[n-1])
			if n > 1 {
				v.PrevResponse = toFlowView(t.History[n-2])
			}
		}
		out = append(out, v)
	}
	return out
}

type RepeaterSendSummary struct {
	Index      int    `json:"index"`
	StatusCode int    `json:"statusCode"`
	Length     int    `json:"length"`
	DurationMs int64  `json:"durationMs"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Error      string `json:"error,omitempty"`
}

type RepeaterSendPage struct {
	Summaries []RepeaterSendSummary `json:"summaries"`
	Total     int                   `json:"total"`
	Offset    int                   `json:"offset"`
}

func (a *App) GetRepeaterSendPage(id int64, offset, limit int) RepeaterSendPage {
	flows := a.rep.History(id)
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = ((len(flows) - 1) / limit) * limit
	}
	if offset < 0 {
		offset = 0
	}
	if offset > len(flows) {
		offset = len(flows)
	}
	end := min(offset+limit, len(flows))
	out := RepeaterSendPage{Summaries: make([]RepeaterSendSummary, 0, end-offset), Total: len(flows), Offset: offset}
	for i := offset; i < end; i++ {
		f := flows[i]
		out.Summaries = append(out.Summaries, RepeaterSendSummary{Index: i, StatusCode: f.StatusCode, Length: len(f.Response.Body), DurationMs: f.Duration, Method: f.Method, Path: f.Path, Error: f.Error})
	}
	return out
}

func (a *App) GetRepeaterSendSummaries(id int64) []RepeaterSendSummary {
	flows := a.rep.History(id)
	out := make([]RepeaterSendSummary, 0, len(flows))
	for i, f := range flows {
		out = append(out, RepeaterSendSummary{Index: i, StatusCode: f.StatusCode,
			Length: len(f.Response.Body), DurationMs: f.Duration, Method: f.Method,
			Path: f.Path, Error: f.Error})
	}
	return out
}

func (a *App) GetRepeaterSend(id int64, index int) (*FlowView, error) {
	f, ok := a.rep.HistoryAt(id, index)
	if !ok {
		return nil, fmt.Errorf("repeater send %d for tab %d not found", index, id)
	}
	return toFlowView(f), nil
}

// RepeaterFromFlow opens a new repeater tab seeded from a captured flow.
func (a *App) RepeaterFromFlow(id int64) (*RepeaterTabView, error) {
	f, ok := a.store.Get(id)
	if !ok {
		return nil, fmt.Errorf("flow %d not found", id)
	}
	return toRepeaterTabView(a.rep.NewTab("", f.Scheme, f.Host, f.Request.Raw)), nil
}

// RepeaterNewTab creates an empty tab with a starter request line.
func (a *App) RepeaterNewTab(scheme, host, raw string) *RepeaterTabView {
	return toRepeaterTabView(a.rep.NewTab("", scheme, host, []byte(raw)))
}

// RepeaterUpdate stores edits to a tab.
func (a *App) RepeaterUpdate(id int64, scheme, host, raw string) bool {
	return a.rep.Update(id, scheme, host, []byte(raw))
}

// RepeaterUpdateMeta updates tab notes and transport options.
func (a *App) RepeaterUpdateMeta(id int64, name, group, notes, protocol string, followRedirects, preserveCL bool) bool {
	return a.rep.UpdateMeta(id, name, group, notes, protocol, followRedirects, preserveCL)
}

// RepeaterSend dispatches a tab's request and returns the resulting flow view.
func (a *App) RepeaterSend(id int64) (*FlowView, error) {
	return a.RepeaterSendWithOptions(id, "", false, false)
}

// RepeaterSendWithOptions dispatches a tab's request using explicit send options.
func (a *App) RepeaterSendWithOptions(id int64, protocol string, followRedirects, preserveCL bool) (*FlowView, error) {
	ctx, cancel := context.WithCancel(context.Background())
	a.repCancelMu.Lock()
	a.repCancels[id] = cancel
	a.repCancelMu.Unlock()
	defer func() {
		a.repCancelMu.Lock()
		delete(a.repCancels, id)
		a.repCancelMu.Unlock()
	}()

	var f *proxy.Flow
	var ok bool
	if protocol == "" && !followRedirects && !preserveCL {
		f, ok = a.rep.Send(ctx, id)
	} else {
		f, ok = a.rep.SendWithOptions(ctx, id, proxy.SendOptions{
			Protocol:        protocol,
			FollowRedirects: followRedirects,
			PreserveCL:      preserveCL,
		})
	}
	if !ok {
		return nil, fmt.Errorf("repeater tab %d not found", id)
	}
	return toFlowView(f), nil
}

// RepeaterAbort cancels an in-flight request for a tab.
func (a *App) RepeaterAbort(id int64) {
	a.repCancelMu.Lock()
	if cancel, ok := a.repCancels[id]; ok {
		cancel()
		delete(a.repCancels, id)
	}
	a.repCancelMu.Unlock()
}

// RepeaterAbortAll cancels all in-flight repeater requests.
func (a *App) RepeaterAbortAll() {
	a.repCancelMu.Lock()
	for id, cancel := range a.repCancels {
		cancel()
		delete(a.repCancels, id)
	}
	a.repCancelMu.Unlock()
}

// RepeaterClose removes a tab.
func (a *App) RepeaterClose(id int64) { a.rep.Close(id) }

// RepeaterSendGroupMode dispatches multiple tabs concurrently or sequentially.
func (a *App) RepeaterSendGroupMode(ids []int64, mode string) ([]*FlowView, error) {
	if len(ids) == 0 {
		return []*FlowView{}, nil
	}
	results := make([]*FlowView, len(ids))
	switch mode {
	case "sequence":
		for i, id := range ids {
			f, err := a.RepeaterSend(id)
			if err == nil {
				results[i] = f
			}
		}
	case "single_packet", "single_packet_h2":
		targets := make([]race.Target, len(ids))
		tabs := a.rep.Tabs()
		tabMap := make(map[int64]*repeater.Tab, len(tabs))
		for _, t := range tabs {
			tabMap[t.ID] = t
		}
		for i, id := range ids {
			if t, ok := tabMap[id]; ok {
				targets[i] = race.Target{
					ID:     id,
					Scheme: t.Scheme,
					Host:   t.Host,
					Raw:    append([]byte(nil), t.Raw...),
				}
			}
		}
		flows, err := a.raceEngine.SendRace(a.ctx, targets, "single_packet")
		if err != nil {
			return nil, err
		}
		for i, f := range flows {
			if f != nil {
				a.rep.AddHistory(targets[i].ID, f)
				results[i] = toFlowView(f)
			}
		}
	case "parallel":
		var wg sync.WaitGroup
		barrier := make(chan struct{})
		ready := make(chan struct{}, len(ids))
		for i, id := range ids {
			wg.Add(1)
			go func(idx int, tabID int64) {
				defer wg.Done()
				ready <- struct{}{}
				<-barrier
				f, err := a.RepeaterSend(tabID)
				if err == nil {
					results[idx] = f
				}
			}(i, id)
		}
		for range ids {
			<-ready
		}
		close(barrier)
		wg.Wait()
	default:
		return nil, fmt.Errorf("unsupported group send mode %q", mode)
	}
	return results, nil
}

// RepeaterSendGroup dispatches multiple repeater tabs concurrently (in parallel
// for race condition testing) or sequentially, returning the resulting flow views.
func (a *App) RepeaterSendGroup(ids []int64, inParallel bool) ([]*FlowView, error) {
	mode := "sequence"
	if inParallel {
		mode = "parallel"
	}
	return a.RepeaterSendGroupMode(ids, mode)
}

// ---- Intruder --------------------------------------------------------------

// IntruderConfig is the frontend-facing attack description.
type IntruderConfig struct {
	Type     string `json:"type"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Template string `json:"template"`
	Marker   string `json:"marker"`
	// Payloads is the literal, pre-expanded form (kept for compatibility).
	Payloads [][]string `json:"payloads"`
	// Specs, when non-empty, is expanded (numeric ranges + processors) into
	// the payload sets and takes precedence over Payloads.
	Specs     []intruder.PayloadSpec `json:"specs,omitempty"`
	GrepMatch string                 `json:"grepMatch"`
	// ExtractGrep harvests the first match (or capture group) per response.
	ExtractGrep  string                   `json:"extractGrep"`
	ExtractGreps []string                 `json:"extractGreps"`
	ExtractRules []intruder.ExtractRule   `json:"extractRules,omitempty"`
	Chaining     *intruder.RecursiveChain `json:"chaining,omitempty"`
	Threads      int                      `json:"threads"`
	// DelayMs waits this long between dispatches (WAF/rate-limit courtesy).
	DelayMs          int    `json:"delayMs"`
	FollowRedirects  bool   `json:"followRedirects,omitempty"`
	RetryOnRateLimit bool   `json:"retryOnRateLimit,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	IncludeBaseline  bool   `json:"includeBaseline,omitempty"`
	MaxRequests      int    `json:"maxRequests,omitempty"`
	PoolID           string `json:"poolId,omitempty"`
}

// resolvePayloads expands Specs when present, otherwise returns the literal
// Payloads unchanged.
func (cfg IntruderConfig) resolvePayloads() [][]string {
	if len(cfg.Specs) == 0 {
		return cfg.Payloads
	}
	out := make([][]string, 0, len(cfg.Specs))
	for _, s := range cfg.Specs {
		out = append(out, s.Generate())
	}
	return out
}

// IntruderPreview reports how many requests a config would issue and how many
// positions the template defines, for confirmation before launching.
type IntruderPreview struct {
	Positions int `json:"positions"`
	Requests  int `json:"requests"`
	// Capped is true when the combination space exceeded
	// intruder.MaxPlannedRequests and the tail was dropped.
	Capped bool `json:"capped"`
}

// PreviewIntruder validates a config and returns its size without running.
func (a *App) PreviewIntruder(cfg IntruderConfig) (*IntruderPreview, error) {
	att, tmpl, err := a.buildAttack(cfg)
	if err != nil {
		return nil, err
	}
	return &IntruderPreview{Positions: tmpl.Positions(), Requests: att.Count(), Capped: att.Truncated()}, nil
}

// StartIntruder launches an attack, streaming each result as an
// "intruder:result" event and an "intruder:done" event on completion.
func (a *App) StartIntruder(cfg IntruderConfig) error {
	att, _, err := a.buildAttack(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	total := att.Count()

	a.attackMu.Lock()
	if a.attackCancel != nil {
		a.attackCancel() // stop any previous attack
	}
	a.attackCancel = cancel
	a.attack = att
	a.attackMu.Unlock()
	a.intruderResultMu.Lock()
	a.intruderGeneration++
	generation := a.intruderGeneration
	a.intruderConfig = cfg
	a.intruderStatus = "running"
	a.intruderResults = nil
	a.intruderFlows = make(map[int]*FlowView)
	a.intruderOrder = nil
	a.intruderResultMu.Unlock()

	go func() {
		defer cancel() // release the context once the run drains
		for res := range att.Run(ctx) {
			inspection := intruderInspectionView(res.Flow)
			a.intruderResultMu.Lock()
			if a.intruderGeneration != generation {
				a.intruderResultMu.Unlock()
				continue
			}
			res.Flow = nil // full messages are fetched only when a result is selected
			a.intruderResults = append(a.intruderResults, res)
			a.intruderFlows[res.Index] = inspection
			a.intruderOrder = append(a.intruderOrder, res.Index)
			flowCap := a.intruderFlowLimit
			if flowCap <= 0 {
				flowCap = 1000
			}
			for len(a.intruderOrder) > flowCap {
				oldest := a.intruderOrder[0]
				a.intruderOrder = a.intruderOrder[1:]
				delete(a.intruderFlows, oldest)
			}
			a.intruderResultMu.Unlock()
			wruntime.EventsEmit(a.ctx, "intruder:result", res)
		}
		a.intruderResultMu.Lock()
		current := a.intruderGeneration == generation
		if current {
			if ctx.Err() != nil {
				a.intruderStatus = "stopped"
			} else {
				a.intruderStatus = "completed"
			}
		}
		a.intruderResultMu.Unlock()
		if current {
			wruntime.EventsEmit(a.ctx, "intruder:done", total)
		}
		a.attackMu.Lock()
		if a.attack == att {
			a.attack = nil
			a.attackCancel = nil
		}
		a.attackMu.Unlock()
	}()
	return nil
}

// GetIntruderFlow opens a recent attack result without streaming raw bodies in
// every result event. Older results are evicted after 100 completed requests.
func (a *App) GetIntruderFlow(index int) (*FlowView, error) {
	a.intruderResultMu.Lock()
	f := a.intruderFlows[index]
	a.intruderResultMu.Unlock()
	if f == nil {
		return nil, fmt.Errorf("attack result %d is no longer retained", index)
	}
	return f, nil
}

const maxIntruderInspectionBytes = 64 << 10

func intruderInspectionView(f *proxy.Flow) *FlowView {
	if f == nil {
		return nil
	}
	view := toFlowView(f)
	truncate := func(raw string) string {
		if len(raw) <= maxIntruderInspectionBytes {
			return raw
		}
		return raw[:maxIntruderInspectionBytes] + "\n\n[Inspection copy truncated at 64 KiB]"
	}
	view.RequestRaw = truncate(view.RequestRaw)
	view.ResponseRaw = truncate(view.ResponseRaw)
	return view
}

// PauseIntruder freezes (true) or resumes (false) dispatching on the running
// attack. In-flight requests still finish.
func (a *App) PauseIntruder(paused bool) {
	a.attackMu.Lock()
	att := a.attack
	a.attackMu.Unlock()
	if att != nil {
		att.SetPaused(paused)
		a.intruderResultMu.Lock()
		if paused {
			a.intruderStatus = "paused"
		} else {
			a.intruderStatus = "running"
		}
		a.intruderResultMu.Unlock()
	}
}

// StopIntruder cancels a running attack.
func (a *App) StopIntruder() {
	a.attackMu.Lock()
	if a.attackCancel != nil {
		a.attackCancel()
		a.attackCancel = nil
	}
	a.attack = nil
	a.attackMu.Unlock()
	a.intruderResultMu.Lock()
	if a.intruderStatus == "running" || a.intruderStatus == "paused" {
		a.intruderStatus = "stopped"
	}
	a.intruderResultMu.Unlock()
}

func (a *App) buildAttack(cfg IntruderConfig) (*intruder.Attack, *intruder.Template, error) {
	tmpl, err := intruder.Parse([]byte(cfg.Template), cfg.Marker)
	if err != nil {
		return nil, nil, err
	}
	netCfg := a.GetNetworkSettings()
	var poolSpec *pool.Spec
	if cfg.PoolID != "" {
		s := a.ensurePools().Get(cfg.PoolID)
		poolSpec = &s
	}
	att, err := intruder.NewAttack(tmpl, intruder.Config{
		Type:             intruder.AttackType(cfg.Type),
		Scheme:           cfg.Scheme,
		Host:             cfg.Host,
		Payloads:         cfg.resolvePayloads(),
		Concurrency:      cfg.Threads,
		Pool:             poolSpec,
		GrepMatch:        cfg.GrepMatch,
		ExtractGrep:      cfg.ExtractGrep,
		ExtractGreps:     cfg.ExtractGreps,
		ExtractRules:     cfg.ExtractRules,
		Chaining:         cfg.Chaining,
		DelayMs:          cfg.DelayMs,
		InsecureUpstream: netCfg.InsecureUpstream,
		UpstreamProxy:    netCfg.UpstreamProxy,
		FollowRedirects:  cfg.FollowRedirects,
		RetryOnRateLimit: cfg.RetryOnRateLimit,
		Protocol:         cfg.Protocol,
		IncludeBaseline:  cfg.IncludeBaseline,
		MaxRequests:      cfg.MaxRequests,
		Middleware:       a.outboundMiddleware(),
	})
	if err != nil {
		return nil, nil, err
	}
	return att, tmpl, nil
}

// ---- helpers ---------------------------------------------------------------

func (a *App) withProxy(fn func(*proxy.Proxy)) {
	a.mu.Lock()
	p := a.proxy
	a.mu.Unlock()
	if p != nil {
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

// OASTGetStatus returns the operational status and active payload of the OAST subsystem.
func (a *App) OASTGetStatus() OASTStatusView {
	status := OASTStatusView{
		ActivePayload: a.oastActivePayload,
	}
	if a.oastClient != nil {
		msg, running, host := a.oastClient.Status()
		status.Running = running
		status.ServerURL = host
		status.StatusMessage = msg
		status.Count = a.oastClient.Store().Count()
	}
	return status
}

// OASTPoll triggers an immediate poll against the OAST server and returns the count of interactions.
func (a *App) OASTPoll() (int, error) {
	if a.oastClient == nil {
		return 0, errors.New("oast client not initialized")
	}
	if !a.oastClient.Running() {
		_ = a.oastClient.Start()
	}
	err := a.oastClient.PollOnce()
	count := a.oastClient.Store().Count()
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
	if a.oastClient != nil {
		a.oastClient.Stop()
	}
	store := oast.NewStore(1000)
	if a.oastClient != nil {
		store = a.oastClient.Store()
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
	a.oastClient = client
	if a.ctx != nil {
		a.oastClient.Store().Subscribe(func(interaction oast.Interaction) {
			wruntime.EventsEmit(a.ctx, "oast:interaction", interaction)
		})
	}
	_ = a.oastClient.Start()
	return nil
}

// OASTGetInteractions returns all recorded out-of-band interactions.
func (a *App) OASTGetInteractions() []oast.Interaction {
	if a.oastClient == nil {
		return []oast.Interaction{}
	}
	return a.oastClient.Store().List()
}

// OASTGeneratePayload creates a unique correlated DNS/HTTP callback domain.
func (a *App) OASTGeneratePayload(ruleID string) (OASTPayloadView, error) {
	if a.oastClient == nil {
		return OASTPayloadView{}, errors.New("oast client not initialized")
	}
	if !a.oastClient.Running() {
		_ = a.oastClient.Start()
	}
	domain := a.oastClient.GeneratePayload(0, ruleID)
	a.oastActivePayload = domain
	a.oastActiveCorrelation = ruleID
	return OASTPayloadView{
		Domain:      domain,
		Correlation: ruleID,
	}, nil
}

// OASTClear removes all recorded interactions.
func (a *App) OASTClear() {
	if a.oastClient != nil {
		a.oastClient.Store().Clear()
	}
}

// TamperSetScript compiles and sets the JavaScript tamper script.
func (a *App) TamperSetScript(code string) error {
	if a.tamperEngine == nil {
		return errors.New("tamper engine not available")
	}
	return a.tamperEngine.SetScript(code)
}

// TamperGetScript returns the current script code and enabled status.
func (a *App) TamperGetScript() (string, bool) {
	if a.tamperEngine == nil {
		return "", false
	}
	return a.tamperEngine.GetScript()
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
	if a.oastClient == nil {
		return []oast.PayloadRecord{}
	}
	return a.oastClient.Payloads()
}

// ExtractTargetDiscovery mines endpoints, tokens, and comments across captured flows.
func (a *App) ExtractTargetDiscovery() []scanner.DiscoveryItem {
	return scanner.ExtractDiscovery(a.store.Snapshot())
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
