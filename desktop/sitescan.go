package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/apischema"
	"github.com/vexar/vexar/internal/proxy"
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
}

type SiteScanJob struct {
	Host       string `json:"host"`
	Status     string `json:"status"`
	StartedAt  int64  `json:"startedAt"`
	FinishedAt int64  `json:"finishedAt,omitempty"`
	Done       int    `json:"done"`
	Total      int    `json:"total"`
	Found      int    `json:"found"`
	Requests   int    `json:"requests"`
	Errors     int    `json:"errors"`
	Current    string `json:"current"`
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
}

// PlanSiteScan counts the captured requests a scan would probe: on host
// (host:port, as the site map shows it), which must be a target, or on every
// target when host is "". The same options as ScanSite apply, so the preview
// matches what ScanSite would probe.
func (a *App) siteFlows(host string) ([]*proxy.Flow, func(authority string) bool, error) {
	include, err := a.scanFilter(host)
	if err != nil {
		return nil, nil, err
	}
	flows := a.store.Snapshot()
	if um := a.targetURLMatcher(); um != nil {
		filtered := make([]*proxy.Flow, 0, len(flows))
		for _, f := range flows {
			if um(f.Scheme, f.Host, f.Path) {
				filtered = append(filtered, f)
			}
		}
		flows = filtered
	}
	return flows, include, nil
}

func (a *App) PlanSiteScan(host string, opts SiteScanOptions) (SiteScanPlan, error) {
	flows, include, err := a.siteFlows(host)
	if err != nil {
		return SiteScanPlan{Host: host}, err
	}
	p := activescan.PlanSite(flows, include, activescan.SiteOptions{
		IncludeDelete: opts.IncludeDelete, Plus: opts.Plus,
		SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
	})
	return SiteScanPlan{Host: host, Safe: len(p.Safe), Unsafe: len(p.Unsafe)}, nil
}

// scanFilter selects the flows a scan of host may probe ("" = all targets).
func (a *App) scanFilter(host string) (func(authority string) bool, error) {
	if host != "" {
		if err := a.checkTarget(host); err != nil {
			return nil, err
		}
		return func(authority string) bool { return strings.EqualFold(authority, host) }, nil
	}
	m := a.targetMatcher()
	if m == nil {
		return nil, errors.New("add the sites you're allowed to test as targets first")
	}
	return func(authority string) bool { return m(hostOnlyApp(authority)) }, nil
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
	flowsSnapshot, include, err := a.siteFlows(host)
	if err != nil {
		return err
	}
	plan := activescan.PlanSite(flowsSnapshot, include, activescan.SiteOptions{
		IncludeDelete: opts.IncludeDelete, Plus: opts.Plus,
		SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
	})
	// Copy: appending Unsafe onto plan.Safe directly could write into the
	// plan's backing array.
	flows := make([]*proxy.Flow, len(plan.Safe))
	copy(flows, plan.Safe)
	if opts.IncludeUnsafe {
		flows = append(flows, plan.Unsafe...)
	}
	if len(flows) == 0 {
		return errors.New("VEXAR hasn't captured any requests with parameters to scan yet: browse the site through VEXAR first")
	}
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
	a.siteScanMu.Lock()
	if a.siteScanCancel != nil {
		a.siteScanMu.Unlock()
		cancel()
		return errors.New("a site scan is already running")
	}
	a.siteScanCancel, a.siteScanStopped, a.siteScanGate = cancel, false, gate
	a.siteScanJob = &SiteScanJob{Host: host, Status: "running", StartedAt: time.Now().UnixMilli(), Total: len(flows), Current: "Preparing baseline"}
	jobHandle := a.siteScanJob
	initialJob := *a.siteScanJob
	a.siteScanMu.Unlock()
	a.emit("sitescan:job", initialJob)
	scanTarget := host
	if scanTarget == "" {
		scanTarget = "all targets"
	}
	a.logScan("site", 0, "Started audit of "+scanTarget+" with "+fmt.Sprint(len(flows))+" captured requests")

	go func() {
		defer func() {
			a.siteScanMu.Lock()
			a.siteScanCancel, a.siteScanLast, a.siteScanStopped, a.siteScanGate = nil, nil, false, nil
			a.siteScanMu.Unlock()
			cancel()
		}()
		scanned, found, scanErrs := 0, 0, 0
		var requests atomic.Int64
		var limited atomic.Bool
		var errSample string
		for _, f := range flows {
			if ctx.Err() != nil || !a.isScanGeneration(generation) {
				break
			}
			a.setSiteScanProgress(jobHandle, &SiteScanProgress{
				Host: host, Done: scanned, Total: len(flows), Current: f.Method + " " + f.Path, Found: found,
			})
			a.logScan("site", f.ID, "Probing "+f.Method+" "+f.URL)
			netCfg := a.GetNetworkSettings()
			res, runErr := activescan.Run(ctx, activescan.Config{
				Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw, FlowID: f.ID,
				InsecureUpstream: netCfg.InsecureUpstream, UpstreamProxy: netCfg.UpstreamProxy,
				Middleware: a.outboundMiddleware(),
				Aggressive: opts.Aggressive,
				Plus:       opts.Plus, PlusHosts: plusHosts,
				SkipQuery: opts.SkipQuery, SkipBody: opts.SkipBody, SkipJSON: opts.SkipJSON,
				EnabledChecks: opts.EnabledChecks,
				OASTGenerator: func(id int64, ruleID string) string {
					if a.oastClient != nil {
						return a.oastClient.GeneratePayload(id, ruleID)
					}
					return ""
				},
				CanaryTracker: a.scanner.TrackCanary,
				BeforeSend: func() bool {
					if !a.isScanGeneration(generation) {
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
					if exchange != nil && exchange.Error == "" && (exchange.StatusCode == 429 || exchange.StatusCode == 503) {
						cooldown := 3 * time.Second
						if ra := exchange.Response.Headers.Get("Retry-After"); ra != "" {
							var n int
							if parsed, _ := fmt.Sscanf(strings.TrimSpace(ra), "%d", &n); parsed == 1 && n > 0 && n <= 15 {
								cooldown = time.Duration(n) * time.Second
							}
						}
						gate.Backoff(f.Host, cooldown)
					}
					return a.recordScanTraffic("site", f.ID, check, raw, exchange)
				},
			})
			if !a.isScanGeneration(generation) {
				return
			}
			if runErr != nil {
				scanErrs++
				if errSample == "" {
					errSample = runErr.Error()
				}
			}
			for _, fnd := range res {
				fnd.FlowID = f.ID
				if a.scanner.Add(fnd) {
					found++
				}
			}
			if runErr != nil {
				a.logScan("site", f.ID, "Request failed: "+runErr.Error())
			} else {
				a.logScan("site", f.ID, fmt.Sprintf("Finished request: %d leads", len(res)))
			}
			scanned++
			a.setSiteScanProgress(jobHandle, &SiteScanProgress{
				Host: host, Done: scanned, Total: len(flows), Current: f.Method + " " + f.Path, Found: found,
			})
			if limited.Load() {
				a.logScan("site", 0, fmt.Sprintf("Request budget reached after %d sends", requests.Load()))
				break
			}
		}
		a.siteScanMu.Lock()
		stopped := a.siteScanStopped || ctx.Err() != nil
		limReached := limited.Load()
		if a.siteScanJob == jobHandle {
			a.siteScanJob.Done, a.siteScanJob.Found, a.siteScanJob.Errors = scanned, found, scanErrs
			a.siteScanJob.FinishedAt = time.Now().UnixMilli()
			switch {
			case stopped:
				a.siteScanJob.Status = "stopped"
			case limReached:
				a.siteScanJob.Status = "limited"
			case scanErrs > 0:
				a.siteScanJob.Status = "completed with errors"
			default:
				a.siteScanJob.Status = "completed"
			}
			job := *a.siteScanJob
			a.siteScanMu.Unlock()
			a.emit("sitescan:job", job)
		} else {
			a.siteScanMu.Unlock()
		}
		if !a.isScanGeneration(generation) {
			return
		}
		a.emit("sitescan:done", SiteScanDone{Host: host, Scanned: scanned, Found: found, Stopped: stopped, Limited: limReached, Errors: scanErrs, ErrorSample: errSample})
		a.logScan("site", 0, fmt.Sprintf("Audit %s: %d requests, %d findings, %d errors", map[bool]string{true: "stopped", false: "finished"}[stopped], scanned, found, scanErrs))
	}()
	return nil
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

// SiteScanFromSchema imports an OpenAPI or GraphQL schema JSON into seed flows
// and launches an active scan across the parsed endpoints for an authorized target.
func (a *App) SiteScanFromSchema(schemaJSON string, isGraphQL bool, endpointURL string, opts SiteScanOptions) (int, error) {
	if err := activescan.ValidateCheckSelection(opts.EnabledChecks, opts.Aggressive, opts.Plus); err != nil {
		return 0, err
	}
	var (
		seeds []apischema.Seed
		err   error
	)
	if isGraphQL {
		seeds, err = apischema.ParseGraphQL(schemaJSON, endpointURL)
	} else {
		seeds, err = apischema.ParseOpenAPI(schemaJSON)
	}
	if err != nil {
		return 0, err
	}
	if len(seeds) == 0 {
		return 0, errors.New("schema produced zero API request seeds")
	}
	if err := a.checkTarget(seeds[0].Host); err != nil {
		return 0, err
	}
	var seeded int
	for _, s := range seeds {
		if a.checkTarget(s.Host) != nil {
			continue
		}
		fl := &proxy.Flow{
			Scheme: s.Scheme,
			Host:   s.Host,
			Method: s.Method,
			URL:    s.URL,
			Path:   s.URL,
			Request: proxy.Message{
				Raw: []byte(s.Raw),
			},
		}
		a.store.Add(fl)
		seeded++
	}
	if seeded == 0 {
		return 0, errors.New("no schema seeds matched an authorized scope target")
	}
	if err := a.ScanSite(seeds[0].Host, opts); err != nil {
		return seeded, err
	}
	return seeded, nil
}
