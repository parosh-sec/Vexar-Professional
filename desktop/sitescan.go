package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// SiteScanPlan tells the user what a site scan would probe before it starts.
type SiteScanPlan struct {
	Host string `json:"host"`
	// Safe counts GET requests with parameters; Unsafe counts state-changing
	// ones (forms, API writes), which are only scanned when asked.
	Safe   int `json:"safe"`
	Unsafe int `json:"unsafe"`
}

// SiteScanProgress is emitted as "sitescan:progress" before each request.
type SiteScanProgress struct {
	Host    string `json:"host"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Current string `json:"current"`
	Found   int    `json:"found"`
	Paused  bool   `json:"paused"`
}

// SiteScanDone is emitted as "sitescan:done" when a site scan ends.
type SiteScanDone struct {
	Host    string `json:"host"`
	Scanned int    `json:"scanned"`
	Found   int    `json:"found"`
	Stopped bool   `json:"stopped"`
	Limited bool   `json:"limited"`
	// Errors counts requests whose probes failed to run (network/target
	// errors); ErrorSample holds the first one for display.
	Errors      int    `json:"errors"`
	ErrorSample string `json:"errorSample,omitempty"`
	// Inconclusive counts checks that ran but never received a usable
	// response (timeouts and other transport failures).
	Inconclusive int `json:"inconclusive"`
	Timeouts     int `json:"timeouts"`
}

type SiteScanJob struct {
	ID         string `json:"id,omitempty"`
	Host       string `json:"host"`
	Status     string `json:"status"`
	StartedAt  int64  `json:"startedAt"`
	FinishedAt int64  `json:"finishedAt,omitempty"`
	Done       int    `json:"done"`
	Total      int    `json:"total"`
	Found      int    `json:"found"`
	Requests   int    `json:"requests"`
	Errors     int    `json:"errors"`
	// Transport/check outcomes aggregated over items. Kept separate from
	// Errors (whole-request failures) and Found (findings).
	Responses          int    `json:"responses"`
	Timeouts           int    `json:"timeouts"`
	ConnectionErrors   int    `json:"connectionErrors"`
	TLSErrors          int    `json:"tlsErrors"`
	TransportErrors    int    `json:"transportErrors"`
	SkippedAttempts    int    `json:"skippedAttempts"`
	InconclusiveChecks int    `json:"inconclusiveChecks"`
	SkippedChecks      int    `json:"skippedChecks"`
	CircuitOpen        bool   `json:"circuitOpen"`
	Current            string `json:"current"`
}

// SiteAuditItem tracks the live audit status of one endpoint queued in a Site Scan.
type SiteAuditItem struct {
	FlowID     int64  `json:"flowId"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	StatusCode int    `json:"statusCode"`
	Status     string `json:"status"` // "queued", "running", "completed", "partial", "skipped", "skipped-waf", "error"
	Requests   int    `json:"requests"`
	Findings   int    `json:"findings"`
	Reason     string `json:"reason,omitempty"`
}

// CrawlAuditConfig configures a coordinated crawl followed by active audit.
type CrawlAuditConfig struct {
	TaskID            string          `json:"taskId"`
	SeedURL           string          `json:"seedUrl"`
	MaxDepth          int             `json:"maxDepth"`
	MaxPages          int             `json:"maxPages"`
	Concurrency       int             `json:"concurrency"`
	RateLimitMs       int             `json:"rateLimitMs"`
	UseBrowser        bool            `json:"useBrowser"`
	AutoBrowser       bool            `json:"autoBrowser"`
	ParseRobots       bool            `json:"parseRobots"`
	SkipStatic        bool            `json:"skipStatic"`
	ExcludePatterns   []string        `json:"excludePatterns,omitempty"`
	SubmitForms       bool            `json:"submitForms,omitempty"`
	SubmitUnsafeForms bool            `json:"submitUnsafeForms,omitempty"`
	SubmitFiles       bool            `json:"submitFiles,omitempty"`
	MaxForms          int             `json:"maxForms,omitempty"`
	FormMarker        string          `json:"formMarker,omitempty"`
	FetchScripts      *bool           `json:"fetchScripts,omitempty"`
	MaxScripts        int             `json:"maxScripts,omitempty"`
	ResumeURLs        []string        `json:"resumeUrls,omitempty"`
	SiteOpts          SiteScanOptions `json:"siteOpts"`
}

// CrawlAuditState reports the active stage of a backend Crawl & Audit workflow.
type CrawlAuditState struct {
	TaskID  string `json:"taskId"`
	Stage   string `json:"stage"` // "idle", "crawling", "paused", "auditing", "completed", "stopped", "error"
	SeedURL string `json:"seedUrl"`
	Host    string `json:"host"`
	Message string `json:"message,omitempty"`
}

func (a *App) GetSiteScanJob() *SiteScanJob {
	a.siteScanMu.Lock()
	defer a.siteScanMu.Unlock()
	if a.siteScanJob == nil {
		return nil
	}
	copyJob := *a.siteScanJob
	return &copyJob
}

// GetSiteScanItems returns the per-endpoint Audit Queue items for the active/last site scan.
func (a *App) GetSiteScanItems() []SiteAuditItem {
	a.siteScanMu.Lock()
	defer a.siteScanMu.Unlock()
	out := make([]SiteAuditItem, len(a.siteScanItems))
	copy(out, a.siteScanItems)
	return out
}

// SkipSiteScanItem skips a queued (or running) endpoint in the current Site Scan.
func (a *App) SkipSiteScanItem(flowID int64) bool {
	if flowID <= 0 {
		return false
	}
	a.siteScanMu.Lock()
	if a.siteScanSkipped == nil {
		a.siteScanSkipped = make(map[int64]bool)
	}
	a.siteScanSkipped[flowID] = true
	changed := false
	for i := range a.siteScanItems {
		if a.siteScanItems[i].FlowID == flowID && a.siteScanItems[i].Status == "queued" {
			a.siteScanItems[i].Status = "skipped"
			a.siteScanItems[i].Reason = "Skipped by operator"
			changed = true
		}
	}
	snap := make([]SiteAuditItem, len(a.siteScanItems))
	copy(snap, a.siteScanItems)
	a.siteScanMu.Unlock()
	if changed {
		a.emit("sitescan:items", snap)
		a.logScan("site", flowID, "Endpoint skipped from audit queue")
	}
	return changed
}

// PrioritizeSiteScanItem moves a queued endpoint to the front of the queue.
func (a *App) PrioritizeSiteScanItem(flowID int64) bool {
	a.siteScanMu.Lock()
	firstQueued := -1
	idx := -1
	for i := range a.siteScanItems {
		if a.siteScanItems[i].Status != "queued" {
			continue
		}
		if firstQueued < 0 {
			firstQueued = i
		}
		if a.siteScanItems[i].FlowID == flowID {
			idx = i
			break
		}
	}
	if idx < 0 || firstQueued < 0 || idx == firstQueued {
		a.siteScanMu.Unlock()
		return false
	}
	item := a.siteScanItems[idx]
	copy(a.siteScanItems[firstQueued+1:idx+1], a.siteScanItems[firstQueued:idx])
	a.siteScanItems[firstQueued] = item
	snap := make([]SiteAuditItem, len(a.siteScanItems))
	copy(snap, a.siteScanItems)
	a.siteScanMu.Unlock()
	a.emit("sitescan:items", snap)
	a.logScan("site", flowID, "Endpoint prioritized in audit queue")
	return true
}

// GetCrawlAuditState returns the current coordinated Crawl & Audit stage state.
func (a *App) GetCrawlAuditState() CrawlAuditState {
	a.siteScanMu.Lock()
	defer a.siteScanMu.Unlock()
	if a.crawlAuditState.Stage == "" {
		return CrawlAuditState{Stage: "idle"}
	}
	return a.crawlAuditState
}

// SiteScanOptions tunes ScanSite from the UI.
type SiteScanOptions struct {
	// IncludeUnsafe adds state-changing requests (each probe repeats them).
	IncludeUnsafe bool `json:"includeUnsafe"`
	// IncludeDelete adds DELETE requests (as unsafe). Off by default.
	IncludeDelete bool `json:"includeDelete"`
	// Aggressive adds boolean/time SQLi and time command-injection probes.
	Aggressive bool `json:"aggressive"`
	// Plus adds the ActiveScan++ checks, and with them requests without
	// parameters.
	Plus bool `json:"plus"`
	// SkipQuery/SkipBody/SkipJSON restrict insertion points.
	SkipQuery     bool     `json:"skipQuery"`
	SkipBody      bool     `json:"skipBody"`
	SkipJSON      bool     `json:"skipJson"`
	RateLimitMs   int      `json:"rateLimitMs"`
	MaxRequests   int      `json:"maxRequests"`
	EnabledChecks []string `json:"enabledChecks"`
	ExcludePaths  []string `json:"excludePaths,omitempty"`
	PoolID        string   `json:"poolId,omitempty"`
}

// PassiveAuditResult reports counts produced by an on-demand passive scan pass.
type PassiveAuditResult struct {
	FlowsInspected int `json:"flowsInspected"`
	FindingsBefore int `json:"findingsBefore"`
	FindingsAfter  int `json:"findingsAfter"`
	NewFindings    int `json:"newFindings"`
}

func matchesExcludePath(flow *proxy.Flow, excludes []string) bool {
	if flow == nil || len(excludes) == 0 {
		return false
	}
	pathLower := strings.ToLower(flow.Path)
	urlLower := strings.ToLower(flow.URL)
	for _, raw := range excludes {
		sub := strings.ToLower(strings.TrimSpace(raw))
		if sub != "" && (strings.Contains(pathLower, sub) || strings.Contains(urlLower, sub)) {
			return true
		}
	}
	return false
}

// PlanSiteScan counts the captured requests a scan would probe: on host
// (host:port, as the site map shows it), which must be a target, or on every
// target when host is "". The same options as ScanSite apply, so the preview
// matches what ScanSite would probe.
func (a *App) siteFlows(host string, excludePaths []string) ([]*proxy.Flow, func(authority string) bool, error) {
	include, err := a.scanFilter(host)
	if err != nil {
		return nil, nil, err
	}
	flows := a.store.Snapshot()
	um := a.targetURLMatcher()
	if um != nil || len(excludePaths) > 0 {
		filtered := make([]*proxy.Flow, 0, len(flows))
		for _, f := range flows {
			if um != nil && !um(f.Scheme, f.Host, f.Path) {
				continue
			}
			if matchesExcludePath(f, excludePaths) {
				continue
			}
			filtered = append(filtered, f)
		}
		flows = filtered
	}
	return flows, include, nil
}

func (a *App) PlanSiteScan(host string, opts SiteScanOptions) (SiteScanPlan, error) {
	flows, include, err := a.siteFlows(host, opts.ExcludePaths)
	if err != nil {
		return SiteScanPlan{Host: host}, err
	}
	p := activescan.PlanSite(flows, include, activescan.SiteOptions{
		IncludeDelete: opts.IncludeDelete, Plus: opts.Plus,
		SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
	})
	return SiteScanPlan{Host: host, Safe: len(p.Safe), Unsafe: len(p.Unsafe)}, nil
}

func sameScanHost(authority, targetHost string) bool {
	if strings.EqualFold(authority, targetHost) {
		return true
	}
	aHost, aPort := hostOnlyApp(authority), ""
	tHost, tPort := hostOnlyApp(targetHost), ""
	if _, p, err := net.SplitHostPort(authority); err == nil {
		aPort = p
	}
	if _, p, err := net.SplitHostPort(targetHost); err == nil {
		tPort = p
	}
	if aPort != "" && tPort != "" && aPort != tPort {
		return false
	}
	return strings.EqualFold(strings.TrimPrefix(strings.ToLower(aHost), "www."), strings.TrimPrefix(strings.ToLower(tHost), "www."))
}

// RunPassiveAudit executes passive checks and custom matching rules across
// captured flows matching seedOrHost (or configured targets if blank) without
// sending any network requests.
func (a *App) RunPassiveAudit(seedOrHost string) (PassiveAuditResult, error) {
	if a.store == nil || a.scanner == nil {
		return PassiveAuditResult{}, nil
	}
	host := strings.TrimSpace(seedOrHost)
	if strings.Contains(host, "://") {
		if idx := strings.Index(host, "://"); idx >= 0 {
			rest := host[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			host = rest
		}
	}
	before := len(a.scanner.Findings())
	flows := a.store.Snapshot()
	matcher := a.targetMatcher()
	inspected := 0
	a.resetCrawlTaskLog("scanner-passive", seedOrHost, "passive-audit")
	for _, f := range flows {
		if f == nil {
			continue
		}
		if host != "" {
			if !sameScanHost(f.Host, host) {
				continue
			}
		} else if matcher != nil {
			h := hostOnlyApp(f.Host)
			if !matcher(h) && !matcher(strings.TrimPrefix(strings.ToLower(h), "www.")) {
				continue
			}
		}
		prevN := len(a.scanner.Findings())
		a.scanner.Inspect(f)
		added := max(0, len(a.scanner.Findings())-prevN)
		a.recordCrawlTaskEntry("scanner-passive", "passive", f, added)
		if added > 0 {
			a.logScan("site", f.ID, fmt.Sprintf("Passive audit: %d new finding(s) on %s %s", added, f.Method, f.URL))
		}
		inspected++
	}
	after := len(a.scanner.Findings())
	res := PassiveAuditResult{
		FlowsInspected: inspected,
		FindingsBefore: before,
		FindingsAfter:  after,
		NewFindings:    max(0, after-before),
	}
	a.finishCrawlTaskProgress("scanner-passive", "completed", "passive-audit", inspected, res.NewFindings)
	a.logScan("site", 0, fmt.Sprintf("Passive audit inspected %d captured flow(s): %d new finding(s)", inspected, res.NewFindings))
	a.emit("scanner:changed", nil)
	return res, nil
}

// scanFilter selects the flows a scan of host may probe ("" = all targets).
func (a *App) scanFilter(host string) (func(authority string) bool, error) {
	if host != "" {
		if err := a.checkTarget(host); err != nil {
			return nil, err
		}
		return func(authority string) bool { return sameScanHost(authority, host) }, nil
	}
	m := a.targetMatcher()
	if m == nil {
		return nil, errors.New("add the sites you're allowed to test as targets first")
	}
	return func(authority string) bool {
		h := hostOnlyApp(authority)
		return m(h) || m(strings.TrimPrefix(strings.ToLower(h), "www."))
	}, nil
}

// ScanSite actively scans every captured request with parameters on host, or
// on every target when host is "", one at a time in the background, adding
// what it finds to Findings. Forms and other state-changing requests are
// included only with opts.IncludeUnsafe, DELETE only with opts.IncludeDelete,
// since each probe repeats them. Progress arrives as sitescan:progress events,
// then sitescan:done.
func (a *App) ScanSite(host string, opts SiteScanOptions) error {
	if err := activescan.ValidateCheckSelection(opts.EnabledChecks, opts.Aggressive, opts.Plus); err != nil {
		return err
	}
	flowsSnapshot, include, err := a.siteFlows(host, opts.ExcludePaths)
	if err != nil {
		return err
	}
	plan := activescan.PlanSite(flowsSnapshot, include, activescan.SiteOptions{
		IncludeDelete: opts.IncludeDelete, Plus: opts.Plus,
		SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
	})
	flows := make([]*proxy.Flow, len(plan.Safe))
	copy(flows, plan.Safe)
	if opts.IncludeUnsafe {
		flows = append(flows, plan.Unsafe...)
	}
	if len(flows) == 0 {
		return errors.New("VEXAR hasn't captured any live requests with parameters to scan yet: browse or crawl the target first")
	}
	return a.runSiteAuditFlows(host, flows, opts)
}

func isWAFExchange(ex *proxy.Flow) bool {
	if ex == nil || ex.Error != "" {
		return false
	}
	if ex.StatusCode == 429 {
		return true
	}
	if ex.StatusCode != 403 && ex.StatusCode != 503 {
		return false
	}
	if strings.EqualFold(ex.Response.Headers.Get("Cf-Mitigated"), "challenge") {
		return true
	}
	srv := strings.ToLower(ex.Response.Headers.Get("Server"))
	lower := strings.ToLower(ex.Response.DecodedBodyString())
	if strings.Contains(srv, "cloudflare") && (ex.StatusCode == 503 || strings.Contains(lower, "just a moment") || strings.Contains(lower, "attention required") || strings.Contains(lower, "you have been blocked")) {
		return true
	}
	for _, m := range []string{"just a moment...", "cf-browser-verification", "_cf_chl_opt", "attention required! | cloudflare", "sorry, you have been blocked", "request blocked by waf"} {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func (a *App) emitSiteItemsLocked() {
	snap := make([]SiteAuditItem, len(a.siteScanItems))
	copy(snap, a.siteScanItems)
	a.siteScanMu.Unlock()
	a.emit("sitescan:items", snap)
	a.siteScanMu.Lock()
}

func (a *App) runSiteAuditFlows(host string, flows []*proxy.Flow, opts SiteScanOptions) error {
	// Host-level checks run once per host for the whole scan.
	plusHosts := &activescan.HostSet{}

	ctx, cancel := context.WithCancel(context.Background())
	if opts.RateLimitMs < 0 {
		opts.RateLimitMs = 0
	}
	if opts.RateLimitMs > 5000 {
		opts.RateLimitMs = 5000
	}
	if opts.MaxRequests <= 0 {
		opts.MaxRequests = a.GetScanDefaults().MaxRequests
	}
	if opts.MaxRequests > 20000 {
		opts.MaxRequests = 20000
	}
	gate := &scanGate{}
	a.activeScanMu.Lock()
	generation := a.scanGeneration
	a.activeScanMu.Unlock()

	items := make([]SiteAuditItem, len(flows))
	for i, f := range flows {
		items[i] = SiteAuditItem{
			FlowID:     f.ID,
			Method:     f.Method,
			URL:        f.URL,
			StatusCode: f.StatusCode,
			Status:     "queued",
		}
	}

	a.siteScanMu.Lock()
	if a.siteScanCancel != nil {
		a.siteScanMu.Unlock()
		cancel()
		return errors.New("a site scan is already running")
	}
	a.siteScanCancel, a.siteScanStopped, a.siteScanGate = cancel, false, gate
	a.siteScanItems = items
	a.siteScanSkipped = make(map[int64]bool)
	jobID := a.nextScanJobID()
	a.siteScanJob = &SiteScanJob{ID: jobID, Host: host, Status: "running", StartedAt: time.Now().UnixMilli(), Total: len(flows), Current: "Preparing baseline"}
	jobHandle := a.siteScanJob
	initialJob := *a.siteScanJob
	itemsSnap := make([]SiteAuditItem, len(a.siteScanItems))
	copy(itemsSnap, a.siteScanItems)
	a.siteScanMu.Unlock()
	a.emit("sitescan:job", initialJob)
	a.emit("sitescan:items", itemsSnap)

	scanTarget := host
	if scanTarget == "" {
		scanTarget = "all targets"
	}
	a.logScanJob("site", 0, jobID, "Started audit of "+scanTarget+" with "+fmt.Sprint(len(flows))+" queued endpoint(s)")

	go func() {
		defer func() {
			a.siteScanMu.Lock()
			a.siteScanCancel, a.siteScanLast, a.siteScanStopped, a.siteScanGate = nil, nil, false, nil
			a.siteScanMu.Unlock()
			cancel()
		}()
		scanned, found, scanErrs := 0, 0, 0
		var totalStats activescan.RunStats
		var requests atomic.Int64
		var wafBlocks atomic.Int64
		var wafAlerted atomic.Bool
		var limited atomic.Bool
		var errSample string
		for idx, f := range flows {
			if ctx.Err() != nil || !a.isScanGeneration(generation) {
				break
			}
			a.siteScanMu.Lock()
			isSkipped := a.siteScanSkipped[f.ID]
			if isSkipped && idx < len(a.siteScanItems) {
				a.siteScanItems[idx].Status = "skipped"
				a.siteScanItems[idx].Reason = "Skipped by operator"
			} else if idx < len(a.siteScanItems) {
				a.siteScanItems[idx].Status = "running"
			}
			a.emitSiteItemsLocked()
			a.siteScanMu.Unlock()
			if isSkipped {
				scanned++
				a.setSiteScanProgress(jobHandle, &SiteScanProgress{
					Host: host, Done: scanned, Total: len(flows), Current: "Skipped " + f.Method + " " + f.Path, Found: found, Paused: gate.Paused(),
				})
				continue
			}

			a.setSiteScanProgress(jobHandle, &SiteScanProgress{
				Host: host, Done: scanned, Total: len(flows), Current: f.Method + " " + f.Path, Found: found, Paused: gate.Paused(),
			})
			a.logScanJob("site", f.ID, jobID, "Probing "+f.Method+" "+f.URL)
			netCfg := a.GetNetworkSettings()
			var itemReqs atomic.Int64
			var lastProgEmit atomic.Int64
			res, itemStats, runErr := activescan.RunWithStats(ctx, activescan.Config{
				Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw, FlowID: f.ID,
				InsecureUpstream: netCfg.InsecureUpstream, UpstreamProxy: netCfg.UpstreamProxy,
				Middleware: a.outboundMiddleware(),
				Aggressive: opts.Aggressive,
				Plus:       opts.Plus, PlusHosts: plusHosts,
				SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
				EnabledChecks: opts.EnabledChecks,
				PoolLimiter:   a.scannerHostLimiter(f.Host, opts.PoolID),
				BaselineCache: a.baselineCache,
				ScopeCheck:    a.scanScopeCheck(),
				PayloadLibrary: func(listID string) []string {
					return intruder.GetPresetWordlist(listID)
				},
				BrowserConfirm: a.browserConfirmFunc(),
				OASTGenerator: func(id int64, ruleID string) string {
					if client := a.getOASTClient(); client != nil {
						return client.GeneratePayload(id, ruleID)
					}
					return ""
				},
				CanaryTracker: a.scanner.TrackCanary,
				OnProgress: func(doneChecks, totalChecks int, label string) {
					if !a.isScanGeneration(generation) {
						return
					}
					nowMs := time.Now().UnixMilli()
					prev := lastProgEmit.Load()
					if nowMs-prev >= 220 && lastProgEmit.CompareAndSwap(prev, nowMs) {
						a.setSiteScanProgress(jobHandle, &SiteScanProgress{
							Host:    host,
							Done:    scanned,
							Total:   len(flows),
							Current: fmt.Sprintf("%s %s — %s", f.Method, f.Path, label),
							Found:   found,
							Paused:  gate.Paused(),
						})
					}
				},
				BeforeSend: func() bool {
					if !a.isScanGeneration(generation) {
						return false
					}
					a.siteScanMu.Lock()
					skippedNow := a.siteScanSkipped[f.ID]
					a.siteScanMu.Unlock()
					if skippedNow {
						return false
					}
					if requests.Load() >= int64(opts.MaxRequests) {
						limited.Store(true)
						return false
					}
					if !gate.BeforeSend(ctx, f.Host, time.Duration(opts.RateLimitMs)*time.Millisecond) {
						return false
					}
					n := requests.Add(1)
					if n > int64(opts.MaxRequests) {
						requests.Add(-1)
						limited.Store(true)
						return false
					}
					itemReqs.Add(1)
					a.siteScanMu.Lock()
					if a.siteScanJob == jobHandle {
						a.siteScanJob.Requests = int(n)
					}
					a.siteScanMu.Unlock()
					return true
				},
				OnExchange: func(check string, raw []byte, exchange *proxy.Flow) int64 {
					if !a.isScanGeneration(generation) {
						return 0
					}
					if exchange != nil && exchange.Error == "" {
						if isWAFExchange(exchange) {
							cooldown := 3 * time.Second
							if ra := exchange.Response.Headers.Get("Retry-After"); ra != "" {
								var n int
								if parsed, _ := fmt.Sscanf(strings.TrimSpace(ra), "%d", &n); parsed == 1 && n > 0 && n <= 15 {
									cooldown = time.Duration(n) * time.Second
								}
							}
							gate.Backoff(f.Host, cooldown)
							wb := wafBlocks.Add(1)
							if wb >= 6 && wafAlerted.CompareAndSwap(false, true) {
								a.PauseSiteScan(true)
								a.logScanJob("site", f.ID, jobID, fmt.Sprintf("WAF/rate-limit detected (%d consecutive blocks) — paused audit. Refresh cookies or increase delay before resuming.", wb))
								a.emit("sitescan:waf-paused", map[string]any{"host": host, "blocks": wb, "status": exchange.StatusCode})
							}
						} else if exchange.StatusCode >= 200 && exchange.StatusCode < 400 {
							wafBlocks.Store(0)
							wafAlerted.Store(false)
						}
					}
					return a.recordScanTrafficForJob(jobID, "site", f.ID, check, raw, exchange)
				},
			})
			if !a.isScanGeneration(generation) {
				return
			}
			isWAFSkip := runErr != nil && strings.Contains(runErr.Error(), "blocked by WAF")
			if runErr != nil && !isWAFSkip {
				scanErrs++
				if errSample == "" {
					errSample = runErr.Error()
				}
			}
			totalStats.Attempts += itemStats.Attempts
			totalStats.Responses += itemStats.Responses
			totalStats.Timeouts += itemStats.Timeouts
			totalStats.ConnectionErrors += itemStats.ConnectionErrors
			totalStats.TLSErrors += itemStats.TLSErrors
			totalStats.TransportErrors += itemStats.TransportErrors
			totalStats.SkippedAttempts += itemStats.SkippedAttempts
			totalStats.InconclusiveChecks += itemStats.InconclusiveChecks
			totalStats.SkippedChecks += itemStats.SkippedChecks
			if itemStats.CircuitOpen {
				totalStats.CircuitOpen = true
			}
			itemFound := 0
			for _, fnd := range res {
				fnd.FlowID = f.ID
				_, inserted, promoted := a.scanner.AddDetailed(fnd)
				if inserted || promoted {
					found++
					itemFound++
				}
			}
			a.siteScanMu.Lock()
			if idx < len(a.siteScanItems) {
				a.siteScanItems[idx].Requests = int(itemReqs.Load())
				a.siteScanItems[idx].Findings = itemFound
				switch {
				case a.siteScanSkipped[f.ID]:
					a.siteScanItems[idx].Status = "skipped"
					a.siteScanItems[idx].Reason = "Skipped by operator"
				case isWAFSkip:
					a.siteScanItems[idx].Status = "skipped-waf"
					a.siteScanItems[idx].Reason = runErr.Error()
				case runErr != nil:
					a.siteScanItems[idx].Status = "error"
					a.siteScanItems[idx].Reason = runErr.Error()
				case itemStats.InconclusiveChecks > 0 || itemStats.SkippedChecks > 0 || itemStats.CircuitOpen:
					a.siteScanItems[idx].Status = "partial"
					a.siteScanItems[idx].Reason = fmt.Sprintf("%d inconclusive check(s) (transport failures)", itemStats.InconclusiveChecks)
				default:
					a.siteScanItems[idx].Status = "completed"
				}
			}
			a.emitSiteItemsLocked()
			a.siteScanMu.Unlock()

			if isWAFSkip {
				a.logScanJob("site", f.ID, jobID, "Skipped endpoint (WAF/rate-limit baseline): "+runErr.Error())
			} else if runErr != nil {
				a.logScanJob("site", f.ID, jobID, "Request failed: "+runErr.Error())
			} else {
				a.logScanJob("site", f.ID, jobID, fmt.Sprintf("Finished %s %s: %d findings, %d inconclusive checks", f.Method, f.Path, itemFound, itemStats.InconclusiveChecks))
			}
			scanned++
			a.setSiteScanProgress(jobHandle, &SiteScanProgress{
				Host: host, Done: scanned, Total: len(flows), Current: f.Method + " " + f.Path, Found: found, Paused: gate.Paused(),
			})
			if limited.Load() {
				a.logScanJob("site", 0, jobID, fmt.Sprintf("Request budget reached after %d sends", requests.Load()))
				break
			}
		}
		a.siteScanMu.Lock()
		stopped := a.siteScanStopped || ctx.Err() != nil
		limReached := limited.Load()
		if a.siteScanJob == jobHandle {
			a.siteScanJob.Done, a.siteScanJob.Found, a.siteScanJob.Errors = scanned, found, scanErrs
			a.siteScanJob.Responses = int(totalStats.Responses)
			a.siteScanJob.Timeouts = int(totalStats.Timeouts)
			a.siteScanJob.ConnectionErrors = int(totalStats.ConnectionErrors)
			a.siteScanJob.TLSErrors = int(totalStats.TLSErrors)
			a.siteScanJob.TransportErrors = int(totalStats.TransportErrors)
			a.siteScanJob.SkippedAttempts = int(totalStats.SkippedAttempts)
			a.siteScanJob.InconclusiveChecks = int(totalStats.InconclusiveChecks)
			a.siteScanJob.SkippedChecks = int(totalStats.SkippedChecks)
			a.siteScanJob.CircuitOpen = totalStats.CircuitOpen
			a.siteScanJob.FinishedAt = time.Now().UnixMilli()
			switch {
			case stopped:
				a.siteScanJob.Status = "stopped"
			case limReached:
				a.siteScanJob.Status = "limited"
			case scanErrs > 0:
				a.siteScanJob.Status = "completed with errors"
			case totalStats.InconclusiveChecks > 0 || totalStats.SkippedChecks > 0 || totalStats.CircuitOpen:
				a.siteScanJob.Status = "partial"
			default:
				a.siteScanJob.Status = "completed"
			}
			job := *a.siteScanJob
			var caDone *CrawlAuditState
			if a.crawlAuditState.Stage == "auditing" {
				if stopped {
					a.crawlAuditState.Stage = "stopped"
					a.crawlAuditState.Message = "Audit stopped."
				} else {
					a.crawlAuditState.Stage = "completed"
					a.crawlAuditState.Message = fmt.Sprintf("Crawl & Audit finished: %d endpoint(s), %d finding(s).", scanned, found)
				}
				stCopy := a.crawlAuditState
				caDone = &stCopy
			}
			a.siteScanMu.Unlock()
			a.emit("sitescan:job", job)
			if caDone != nil {
				a.emit("scanner:crawl-audit", *caDone)
			}
		} else {
			a.siteScanMu.Unlock()
		}
		if !a.isScanGeneration(generation) {
			return
		}
		a.emit("sitescan:done", SiteScanDone{Host: host, Scanned: scanned, Found: found, Stopped: stopped, Limited: limReached, Errors: scanErrs, ErrorSample: errSample, Inconclusive: int(totalStats.InconclusiveChecks), Timeouts: int(totalStats.Timeouts)})
		a.logScanJob("site", 0, jobID, fmt.Sprintf("Audit %s: %d requests, %d findings, %d errors", map[bool]string{true: "stopped", false: "finished"}[stopped], scanned, found, scanErrs))
	}()
	return nil
}

func (a *App) emitCrawlAuditState(st CrawlAuditState) {
	a.siteScanMu.Lock()
	a.crawlAuditState = st
	a.siteScanMu.Unlock()
	a.emit("scanner:crawl-audit", st)
}

// StartCrawlAudit executes a deterministic two-stage workflow in Go:
// the crawl stage discovers endpoints from SeedURL into a dedicated captured flow list
// (respecting pause/proceed), then the audit stage automatically audits only the
// discovered live endpoints in scope.
func (a *App) StartCrawlAudit(cfg CrawlAuditConfig) error {
	seed, err := url.Parse(strings.TrimSpace(cfg.SeedURL))
	if err != nil || seed.Host == "" || (seed.Scheme != "http" && seed.Scheme != "https") {
		return errors.New("valid http(s) target URL is required")
	}
	if err := activescan.ValidateCheckSelection(cfg.SiteOpts.EnabledChecks, cfg.SiteOpts.Aggressive, cfg.SiteOpts.Plus); err != nil {
		return err
	}
	host := seed.Hostname()
	if err := a.checkTarget(seed.Host); err != nil {
		return err
	}

	taskID := strings.TrimSpace(cfg.TaskID)
	if taskID == "" {
		taskID = "scanner-crawl"
	}

	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	workflowCtx, workflowCancel := context.WithCancel(baseCtx)
	crawlCtx, crawlCancel := context.WithCancel(workflowCtx)

	gate := &scanGate{}
	a.crawlMu.Lock()
	st := a.ensureCrawlTaskLocked(taskID)
	if st.cancel != nil {
		st.cancel()
	}
	st.cancel = crawlCancel
	st.gate = gate
	st.progress = crawler.Progress{Status: "running", Current: cfg.SeedURL}
	st.log = nil
	st.nextID = 0
	a.crawlMu.Unlock()

	a.siteScanMu.Lock()
	if a.crawlAuditCancel != nil {
		a.crawlAuditCancel()
	}
	a.crawlAuditCancel = workflowCancel
	a.crawlAuditCrawlCancel = crawlCancel
	a.siteScanMu.Unlock()

	netCfg := a.GetNetworkSettings()
	sc := a.GetScope()
	crawlCfg := crawler.Config{
		SeedURL:           cfg.SeedURL,
		MaxDepth:          cfg.MaxDepth,
		MaxPages:          cfg.MaxPages,
		Concurrency:       cfg.Concurrency,
		RateLimitMs:       cfg.RateLimitMs,
		AutoThrottle:      true,
		UseBrowser:        cfg.UseBrowser,
		AutoBrowser:       cfg.AutoBrowser,
		ParseRobots:       cfg.ParseRobots,
		SkipStatic:        cfg.SkipStatic,
		ExcludePatterns:   cfg.ExcludePatterns,
		SubmitForms:       cfg.SubmitForms,
		SubmitUnsafeForms: cfg.SubmitUnsafeForms,
		SubmitFiles:       cfg.SubmitFiles,
		MaxForms:          cfg.MaxForms,
		FormMarker:        cfg.FormMarker,
		FetchScripts:      cfg.FetchScripts == nil || *cfg.FetchScripts,
		MaxScripts:        cfg.MaxScripts,
		ResumeURLs:        cfg.ResumeURLs,
		InsecureUpstream:  netCfg.InsecureUpstream,
		UpstreamProxy:     netCfg.UpstreamProxy,
		CA:                a.ca,
		Middleware:        a.outboundMiddleware(),
		WaitIfPaused:      gate.WaitIfPaused,
	}
	if pst := a.GetStatus(); pst.Running {
		crawlCfg.ProxyAddr = pst.Addr
	}
	if sc.Enabled {
		crawlCfg.ScopeInclude = sc.Include
		crawlCfg.ScopeExclude = sc.Exclude
	}
	crawlCfg.OnVisit = func(ev crawler.VisitEvent) {
		a.crawlMu.Lock()
		task := a.ensureCrawlTaskLocked(taskID)
		task.nextID++
		id := task.nextID
		errMsg := ""
		if ev.Flow != nil {
			errMsg = ev.Flow.Error
		}
		rec := a.makeTaskRecord(id, ev.Method, ev.URL, "", ev.Kind, ev.LinksFound, ev.Flow, errMsg)
		task.log = appendTaskRecord(task.log, rec)
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:task:entry", CrawlTaskEntryEvent{TaskID: taskID, Entry: rec.Summary})
		}
	}

	a.emitCrawlAuditState(CrawlAuditState{
		TaskID:  taskID,
		Stage:   "crawling",
		SeedURL: cfg.SeedURL,
		Host:    host,
		Message: "Crawl: discovering live endpoints on target...",
	})
	a.logScan("site", 0, "Crawl & Audit started on "+cfg.SeedURL)

	go func() {
		defer workflowCancel()
		defer crawlCancel()

		var capMu sync.Mutex
		var captured []*proxy.Flow
		res, crawlErr := crawler.Crawl(crawlCtx, crawlCfg, func(f *proxy.Flow) {
			if f == nil {
				return
			}
			if a.store != nil {
				a.store.Add(f)
			}
			if a.scanner != nil {
				a.scanner.Inspect(f)
			}
			capMu.Lock()
			captured = append(captured, f)
			capMu.Unlock()
		}, func(p crawler.Progress) {
			a.crawlMu.Lock()
			task := a.ensureCrawlTaskLocked(taskID)
			if gate.Paused() && p.Status == "running" {
				p.Status = "paused"
			}
			task.progress = p
			a.crawlMu.Unlock()
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: p})
			}
		})

		a.crawlMu.Lock()
		task := a.ensureCrawlTaskLocked(taskID)
		if crawlErr != nil && !errors.Is(crawlErr, context.Canceled) {
			task.progress.Status = "error"
			task.progress.Error = crawlErr.Error()
		} else if errors.Is(crawlErr, context.Canceled) && workflowCtx.Err() != nil {
			task.progress.Status = "stopped"
		} else {
			task.progress.Status = "completed"
			task.progress.Visited = res.Visited
			task.progress.Found = len(res.URLs)
			task.progress.Mode = res.Mode
		}
		finalCrawl := task.progress
		task.cancel = nil
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: finalCrawl})
		}

		// Record any DOM taint findings found during browser crawl.
		if a.scanner != nil {
			for _, df := range res.Findings {
				sev := scanner.Medium
				if strings.EqualFold(df.Severity, "high") {
					sev = scanner.High
				}
				fHost := seed.Host
				if du, perr := url.Parse(df.URL); perr == nil && du.Host != "" {
					fHost = du.Host
				}
				a.scanner.Add(scanner.Finding{
					RuleID:           "dom." + df.Kind,
					Severity:         sev,
					Confidence:       "firm",
					ConfidenceReason: df.Source + " -> " + df.Sink + " (" + df.Evidence + ")",
					Kind:             "issue",
					Title:            df.Title,
					Detail:           df.Detail,
					Host:             fHost,
					URL:              df.URL,
				})
			}
		}

		// If the entire Crawl & Audit workflow was cancelled, do not enter the audit stage.
		if workflowCtx.Err() != nil {
			a.emitCrawlAuditState(CrawlAuditState{
				TaskID:  taskID,
				Stage:   "stopped",
				SeedURL: cfg.SeedURL,
				Host:    host,
				Message: "Crawl & Audit stopped during crawl.",
			})
			return
		}
		if crawlErr != nil && !errors.Is(crawlErr, context.Canceled) {
			a.emitCrawlAuditState(CrawlAuditState{
				TaskID:  taskID,
				Stage:   "error",
				SeedURL: cfg.SeedURL,
				Host:    host,
				Message: "Crawl failed: " + crawlErr.Error(),
			})
			return
		}

		capMu.Lock()
		crawlFlows := append([]*proxy.Flow(nil), captured...)
		capMu.Unlock()

		// Merge any recently captured flows for the same host if crawl only returned redirects/links.
		include, _ := a.scanFilter(seed.Host)
		if include == nil {
			include = func(auth string) bool { return sameScanHost(auth, seed.Host) }
		}
		if len(crawlFlows) == 0 && a.store != nil {
			if storeFlows, _, serr := a.siteFlows(seed.Host, cfg.ExcludePatterns); serr == nil {
				crawlFlows = storeFlows
			}
		}
		// Filter excludePaths on crawled flows too.
		if len(cfg.ExcludePatterns) > 0 {
			filtered := make([]*proxy.Flow, 0, len(crawlFlows))
			for _, fl := range crawlFlows {
				if !matchesExcludePath(fl, cfg.ExcludePatterns) {
					filtered = append(filtered, fl)
				}
			}
			crawlFlows = filtered
		}

		auditOpts := cfg.SiteOpts
		if len(auditOpts.ExcludePaths) == 0 {
			auditOpts.ExcludePaths = cfg.ExcludePatterns
		}
		plan := activescan.PlanSite(crawlFlows, include, activescan.SiteOptions{
			IncludeDelete: auditOpts.IncludeDelete,
			Plus:          auditOpts.Plus,
			SkipQuery:     auditOpts.SkipQuery,
			SkipBody:      auditOpts.SkipBody,
			SkipJSON:      auditOpts.SkipJSON,
		})
		auditFlows := make([]*proxy.Flow, len(plan.Safe))
		copy(auditFlows, plan.Safe)
		if auditOpts.IncludeUnsafe {
			auditFlows = append(auditFlows, plan.Unsafe...)
		}
		if len(auditFlows) == 0 && len(crawlFlows) > 0 && !auditOpts.Plus {
			// Fallback to Plus checks on live crawled pages without query params so endpoints are still audited.
			auditOpts.Plus = true
			plan = activescan.PlanSite(crawlFlows, include, activescan.SiteOptions{
				IncludeDelete: auditOpts.IncludeDelete,
				Plus:          true,
				SkipQuery:     auditOpts.SkipQuery,
				SkipBody:      auditOpts.SkipBody,
				SkipJSON:      auditOpts.SkipJSON,
			})
			auditFlows = append(auditFlows[:0], plan.Safe...)
			if auditOpts.IncludeUnsafe {
				auditFlows = append(auditFlows, plan.Unsafe...)
			}
		}
		if len(auditFlows) == 0 {
			msg := fmt.Sprintf("Crawl visited %d URLs (%d non-blocked flows), but no auditable live endpoints remained.", res.Visited, len(crawlFlows))
			a.logScan("site", 0, msg)
			a.emitCrawlAuditState(CrawlAuditState{
				TaskID:  taskID,
				Stage:   "completed",
				SeedURL: cfg.SeedURL,
				Host:    host,
				Message: msg,
			})
			return
		}

		a.emitCrawlAuditState(CrawlAuditState{
			TaskID:  taskID,
			Stage:   "auditing",
			SeedURL: cfg.SeedURL,
			Host:    host,
			Message: fmt.Sprintf("Audit: probing %d live endpoint(s) discovered from crawl...", len(auditFlows)),
		})
		if err := a.runSiteAuditFlows(seed.Host, auditFlows, auditOpts); err != nil {
			a.emitCrawlAuditState(CrawlAuditState{
				TaskID:  taskID,
				Stage:   "error",
				SeedURL: cfg.SeedURL,
				Host:    host,
				Message: err.Error(),
			})
		}
	}()
	return nil
}

// ProceedCrawlToAudit ends crawling cleanly and immediately enters active auditing.
func (a *App) ProceedCrawlToAudit() bool {
	a.siteScanMu.Lock()
	cancelCrawl := a.crawlAuditCrawlCancel
	stage := a.crawlAuditState.Stage
	a.siteScanMu.Unlock()
	if cancelCrawl != nil && (stage == "crawling" || stage == "paused") {
		a.logScan("site", 0, "Finishing crawl early and advancing to active audit")
		cancelCrawl()
		return true
	}
	return false
}

// StopCrawlAudit cancels both the crawl and audit stages cleanly.
func (a *App) StopCrawlAudit() {
	a.siteScanMu.Lock()
	cancelWF := a.crawlAuditCancel
	cancelCrawl := a.crawlAuditCrawlCancel
	a.siteScanMu.Unlock()
	if cancelWF != nil {
		cancelWF()
	}
	if cancelCrawl != nil {
		cancelCrawl()
	}
	a.StopSiteScan()
}

// PauseCrawlAudit pauses or resumes whichever stage of Crawl & Audit is currently active.
func (a *App) PauseCrawlAudit(paused bool) CrawlAuditState {
	a.siteScanMu.Lock()
	st := a.crawlAuditState
	a.siteScanMu.Unlock()
	if st.Stage == "crawling" || st.Stage == "paused" {
		taskID := st.TaskID
		if taskID == "" {
			taskID = "scanner-crawl"
		}
		a.PauseCrawlTask(taskID, paused)
		st.Stage = map[bool]string{true: "paused", false: "crawling"}[paused]
		a.emitCrawlAuditState(st)
		return st
	}
	if st.Stage == "auditing" {
		a.PauseSiteScan(paused)
	}
	return st
}

// SiteScanStatus returns the running site scan's progress, or nil, so a view
// opened mid-scan can show it.
func (a *App) SiteScanStatus() *SiteScanProgress {
	a.siteScanMu.Lock()
	defer a.siteScanMu.Unlock()
	if a.siteScanLast == nil {
		return nil
	}
	p := *a.siteScanLast
	return &p
}

func (a *App) setSiteScanProgress(handle *SiteScanJob, p *SiteScanProgress) {
	a.siteScanMu.Lock()
	if a.siteScanJob != handle {
		a.siteScanMu.Unlock()
		return
	}
	if a.siteScanGate != nil {
		p.Paused = a.siteScanGate.Paused()
	}
	a.siteScanLast = p
	var job *SiteScanJob
	if a.siteScanJob != nil {
		a.siteScanJob.Done, a.siteScanJob.Total, a.siteScanJob.Found, a.siteScanJob.Current = p.Done, p.Total, p.Found, p.Current
		copyJob := *a.siteScanJob
		job = &copyJob
	}
	a.siteScanMu.Unlock()
	a.emit("sitescan:progress", *p)
	if job != nil {
		a.emit("sitescan:job", *job)
	}
}

func (a *App) PauseSiteScan(paused bool) {
	a.siteScanMu.Lock()
	gate := a.siteScanGate
	if gate != nil {
		gate.SetPaused(paused)
	}
	if gate != nil && a.siteScanJob != nil {
		if paused {
			a.siteScanJob.Status = "paused"
		} else {
			a.siteScanJob.Status = "running"
		}
		job := *a.siteScanJob
		defer a.emit("sitescan:job", job)
	}
	if a.siteScanLast != nil {
		a.siteScanLast.Paused = paused
	}
	var progress *SiteScanProgress
	if a.siteScanLast != nil {
		p := *a.siteScanLast
		progress = &p
	}
	a.siteScanMu.Unlock()
	if progress != nil {
		a.emit("sitescan:progress", *progress)
	}
	if gate != nil {
		if paused {
			a.logScan("site", 0, "Paused")
		} else {
			a.logScan("site", 0, "Resumed")
		}
	}
}

// StopSiteScan stops a running site scan after the current request.
func (a *App) StopSiteScan() {
	a.siteScanMu.Lock()
	requested := false
	var job *SiteScanJob
	if a.siteScanCancel != nil {
		a.siteScanStopped = true
		a.siteScanCancel()
		if a.siteScanJob != nil {
			a.siteScanJob.Status = "stopping"
			copyJob := *a.siteScanJob
			job = &copyJob
		}
		requested = true
	}
	a.siteScanMu.Unlock()
	if job != nil {
		a.emit("sitescan:job", *job)
	}
	if requested {
		a.logScan("site", 0, "Stop requested")
	}
}

func (a *App) emit(event string, data any) {
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, event, data)
	}
}

func (a *App) parseSchemaSeeds(schema string, isGraphQL bool, endpointURL string) ([]apischema.Seed, error) {
	if isGraphQL {
		return apischema.ParseGraphQL(schema, endpointURL)
	}
	return apischema.ParseOpenAPI(schema)
}

// PreviewAPISchema parses an OpenAPI/Swagger or GraphQL schema and returns discovered endpoint seeds.
func (a *App) PreviewAPISchema(schema string, isGraphQL bool, endpointURL string) ([]apischema.Seed, error) {
	return a.parseSchemaSeeds(schema, isGraphQL, endpointURL)
}

// SeedSiteMapFromSchema imports authorized API schema seeds into Proxy History & Site Map without scanning.
func (a *App) SeedSiteMapFromSchema(schema string, isGraphQL bool, endpointURL string) (int, error) {
	seeds, err := a.parseSchemaSeeds(schema, isGraphQL, endpointURL)
	if err != nil {
		return 0, err
	}
	if len(seeds) == 0 {
		return 0, errors.New("schema produced zero API request seeds")
	}
	return a.seedSchemaFlows(seeds)
}

func (a *App) seedSchemaFlows(seeds []apischema.Seed) (int, error) {
	if err := a.checkTarget(seeds[0].Host); err != nil {
		return 0, err
	}
	var seeded int
	var lastID int64
	for _, s := range seeds {
		if a.checkTarget(s.Host) != nil {
			continue
		}
		pathVal := "/"
		if pu, err := url.Parse(s.URL); err == nil {
			if reqURI := pu.RequestURI(); reqURI != "" {
				pathVal = reqURI
			}
		}
		fl := &proxy.Flow{
			Scheme: s.Scheme,
			Host:   s.Host,
			Method: s.Method,
			URL:    s.URL,
			Path:   pathVal,
			Request: proxy.Message{
				Raw: []byte(s.Raw),
			},
		}
		a.store.Add(fl)
		lastID = fl.ID
		seeded++
	}
	if seeded == 0 {
		return 0, errors.New("no schema seeds matched an authorized scope target")
	}
	a.emit("history:changed", lastID)
	return seeded, nil
}

// SiteScanFromSchema imports an OpenAPI or GraphQL schema JSON/YAML into seed flows
// and launches an active scan across the parsed endpoints for an authorized target.
func (a *App) SiteScanFromSchema(schemaJSON string, isGraphQL bool, endpointURL string, opts SiteScanOptions) (int, error) {
	if err := activescan.ValidateCheckSelection(opts.EnabledChecks, opts.Aggressive, opts.Plus); err != nil {
		return 0, err
	}
	seeds, err := a.parseSchemaSeeds(schemaJSON, isGraphQL, endpointURL)
	if err != nil {
		return 0, err
	}
	if len(seeds) == 0 {
		return 0, errors.New("schema produced zero API request seeds")
	}
	seeded, err := a.seedSchemaFlows(seeds)
	if err != nil {
		return 0, err
	}
	if err := a.ScanSite(seeds[0].Host, opts); err != nil {
		return seeded, err
	}
	return seeded, nil
}
