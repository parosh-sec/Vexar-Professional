package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// DiscoveryProgress reports live Content Discovery progress.
type DiscoveryProgress struct {
	Running     bool   `json:"running"`
	Done        int    `json:"done"`
	Total       int    `json:"total"`
	Found       int    `json:"found"`
	RateLimited int    `json:"rateLimited"`
	Status      string `json:"status"` // "idle", "running", "completed", "stopped", "error"
}

// TaskFlowSummary is one live request/response row in Crawler or Content Discovery results.
type TaskFlowSummary struct {
	ID          int64  `json:"id"`
	Time        int64  `json:"time"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	StatusCode  int    `json:"statusCode"`
	Length      int    `json:"length"`
	DurationMs  int64  `json:"durationMs"`
	ContentType string `json:"contentType"`
	LinksFound  int    `json:"linksFound,omitempty"`
	FlowID      int64  `json:"flowId,omitempty"`
	Error       string `json:"error,omitempty"`
}

// TaskFlowDetail returns the full raw HTTP request and response for one Crawler or Discovery row.
type TaskFlowDetail struct {
	TaskFlowSummary
	RequestRaw  string `json:"requestRaw"`
	ResponseRaw string `json:"responseRaw"`
}

type TaskFlowRecord struct {
	Summary     TaskFlowSummary
	RequestRaw  string
	ResponseRaw string
}

const maxTaskLogEntries = 5000

func clipTaskRaw(b []byte) string {
	const limit = 256 * 1024
	if len(b) <= limit {
		return string(b)
	}
	return string(b[:limit])
}

func makeTaskRecord(id int64, method, urlStr, pathStr, kind string, linksFound int, f *proxy.Flow, errStr string) *TaskFlowRecord {
	rec := &TaskFlowRecord{
		Summary: TaskFlowSummary{
			ID:         id,
			Time:       time.Now().UnixMilli(),
			Method:     method,
			URL:        urlStr,
			Path:       pathStr,
			Kind:       kind,
			LinksFound: linksFound,
			Error:      errStr,
		},
	}
	if rec.Summary.Method == "" {
		rec.Summary.Method = "GET"
	}
	if f != nil {
		if f.Method != "" {
			rec.Summary.Method = f.Method
		}
		if f.URL != "" {
			rec.Summary.URL = f.URL
		}
		if f.Path != "" && rec.Summary.Path == "" {
			rec.Summary.Path = f.Path
		}
		if rec.Summary.Path == "" && rec.Summary.URL != "" {
			if u, perr := url.Parse(rec.Summary.URL); perr == nil {
				rec.Summary.Path = u.RequestURI()
			}
		}
		rec.Summary.StatusCode = f.StatusCode
		rec.Summary.Length = len(f.Response.Body)
		rec.Summary.DurationMs = f.Duration
		rec.Summary.ContentType = f.Response.Headers.Get("Content-Type")
		rec.Summary.FlowID = f.ID
		if f.Error != "" {
			rec.Summary.Error = f.Error
		}
		rec.RequestRaw = clipTaskRaw(f.Request.Raw)
		if len(f.Response.Raw) > 0 {
			rec.ResponseRaw = clipTaskRaw(f.Response.Raw)
		} else if len(f.Response.Body) > 0 {
			rec.ResponseRaw = clipTaskRaw(f.Response.Body)
		}
	}
	if rec.Summary.Path == "" && urlStr != "" {
		if u, perr := url.Parse(urlStr); perr == nil {
			rec.Summary.Path = u.RequestURI()
		}
	}
	if rec.Summary.Path == "" {
		rec.Summary.Path = "/"
	}
	return rec
}

func appendTaskRecord(log []*TaskFlowRecord, rec *TaskFlowRecord) []*TaskFlowRecord {
	if len(log) >= maxTaskLogEntries {
		log = append(log[:0], log[len(log)-maxTaskLogEntries+1:]...)
	}
	return append(log, rec)
}

// StartCrawl begins autonomous target spidering (browser CDP, fast HTTP, or passive history mode) within scope.
func (a *App) StartCrawl(cfg crawler.Config) error {
	a.crawlMu.Lock()
	if a.crawlCancel != nil {
		a.crawlCancel()
	}
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	a.crawlCancel = cancel
	a.crawlProgress = crawler.Progress{Status: "running", Current: cfg.SeedURL}
	a.crawlLog = nil
	a.crawlNextID = 0
	a.crawlMu.Unlock()

	netCfg := a.GetNetworkSettings()
	sc := a.GetScope()
	cfg.InsecureUpstream = netCfg.InsecureUpstream
	cfg.UpstreamProxy = netCfg.UpstreamProxy
	cfg.CA = a.ca
	cfg.ProxyAddr = netCfg.ListenerAddr
	if sc.Enabled {
		cfg.ScopeInclude = sc.Include
		cfg.ScopeExclude = sc.Exclude
	}
	if cfg.PassiveOnly && a.store != nil {
		cfg.SeedFlows = a.store.Snapshot()
	}
	cfg.OnVisit = func(ev crawler.VisitEvent) {
		a.crawlMu.Lock()
		a.crawlNextID++
		id := a.crawlNextID
		errMsg := ""
		if ev.Flow != nil {
			errMsg = ev.Flow.Error
		}
		rec := makeTaskRecord(id, ev.Method, ev.URL, "", ev.Kind, ev.LinksFound, ev.Flow, errMsg)
		a.crawlLog = appendTaskRecord(a.crawlLog, rec)
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:entry", rec.Summary)
		}
	}

	go func() {
		defer cancel()
		res, err := crawler.Crawl(ctx, cfg, func(f *proxy.Flow) {
			if f != nil {
				a.store.Add(f)
			}
		}, func(p crawler.Progress) {
			a.crawlMu.Lock()
			a.crawlProgress = p
			a.crawlMu.Unlock()
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "crawler:progress", p)
			}
		})
		if a.scanner != nil {
			for _, df := range res.Findings {
				sev := scanner.Medium
				if strings.EqualFold(df.Severity, "high") {
					sev = scanner.High
				}
				host := ""
				if du, perr := url.Parse(df.URL); perr == nil {
					host = du.Host
				}
				a.scanner.Add(scanner.Finding{
					RuleID:           "dom." + df.Kind,
					Severity:         sev,
					Confidence:       "firm",
					ConfidenceReason: df.Source + " -> " + df.Sink + " (" + df.Evidence + ")",
					Kind:             "issue",
					Title:            df.Title,
					Detail:           df.Detail,
					Host:             host,
					URL:              df.URL,
				})
			}
		}
		a.crawlMu.Lock()
		if err != nil && !errors.Is(err, context.Canceled) {
			a.crawlProgress.Status = "error"
			a.crawlProgress.Error = err.Error()
		} else if errors.Is(err, context.Canceled) {
			a.crawlProgress.Status = "stopped"
		} else {
			a.crawlProgress.Status = "completed"
			a.crawlProgress.Visited = res.Visited
			a.crawlProgress.Found = len(res.URLs)
			a.crawlProgress.Mode = res.Mode
		}
		final := a.crawlProgress
		a.crawlCancel = nil
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:progress", final)
		}
	}()
	return nil
}

// StopCrawl aborts an active crawl job.
func (a *App) StopCrawl() {
	a.crawlMu.Lock()
	if a.crawlCancel != nil {
		a.crawlCancel()
		a.crawlCancel = nil
	}
	a.crawlMu.Unlock()
}

// GetCrawlProgress returns the latest crawler status snapshot.
func (a *App) GetCrawlProgress() crawler.Progress {
	a.crawlMu.Lock()
	defer a.crawlMu.Unlock()
	return a.crawlProgress
}

// GetCrawlEntries returns captured Crawler per-request summaries for UI inspection.
func (a *App) GetCrawlEntries() []TaskFlowSummary {
	a.crawlMu.Lock()
	defer a.crawlMu.Unlock()
	out := make([]TaskFlowSummary, len(a.crawlLog))
	for i, r := range a.crawlLog {
		out[i] = r.Summary
	}
	return out
}

// GetCrawlEntry returns the full HTTP request/response raw messages for one Crawler row.
func (a *App) GetCrawlEntry(id int64) (*TaskFlowDetail, error) {
	a.crawlMu.Lock()
	defer a.crawlMu.Unlock()
	for _, r := range a.crawlLog {
		if r.Summary.ID == id {
			return &TaskFlowDetail{TaskFlowSummary: r.Summary, RequestRaw: r.RequestRaw, ResponseRaw: r.ResponseRaw}, nil
		}
	}
	return nil, errors.New("crawler entry not found")
}

// ClearCrawlLog clears stored Crawler per-request entries.
func (a *App) ClearCrawlLog() {
	a.crawlMu.Lock()
	a.crawlLog = nil
	a.crawlNextID = 0
	a.crawlMu.Unlock()
}

// RunContentDiscovery probes paths under BaseURL with soft-404 calibration and adds discovered flows to History.
func (a *App) RunContentDiscovery(cfg discovery.Config) ([]discovery.Hit, error) {
	netCfg := a.GetNetworkSettings()
	cfg.InsecureUpstream = netCfg.InsecureUpstream
	cfg.UpstreamProxy = netCfg.UpstreamProxy
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	a.discMu.Lock()
	if a.discCancel != nil {
		a.discCancel()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	a.discCancel = cancel
	a.discProgress = DiscoveryProgress{Running: true, Status: "running"}
	a.discLog = nil
	a.discNextID = 0
	a.discMu.Unlock()

	cfg.OnProbe = func(ev discovery.ProbeEvent) {
		a.discMu.Lock()
		a.discNextID++
		id := a.discNextID
		rec := makeTaskRecord(id, "GET", ev.URL, ev.Path, ev.Kind, 0, ev.Flow, ev.Error)
		if rec.Summary.StatusCode == 0 {
			rec.Summary.StatusCode = ev.StatusCode
		}
		if rec.Summary.Length == 0 {
			rec.Summary.Length = ev.Length
		}
		if rec.Summary.DurationMs == 0 {
			rec.Summary.DurationMs = ev.DurationMs
		}
		if rec.Summary.ContentType == "" {
			rec.Summary.ContentType = ev.ContentType
		}
		a.discLog = appendTaskRecord(a.discLog, rec)
		a.discMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "discovery:entry", rec.Summary)
		}
	}

	defer func() {
		cancel()
		a.discMu.Lock()
		a.discCancel = nil
		a.discProgress.Running = false
		if a.discProgress.Status == "running" {
			a.discProgress.Status = "completed"
		}
		final := a.discProgress
		a.discMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "discovery:progress", final)
		}
	}()

	cfg.OnProgress = func(done, total, rl int) {
		a.discMu.Lock()
		a.discProgress.Done = done
		a.discProgress.Total = total
		a.discProgress.RateLimited = rl
		snap := a.discProgress
		a.discMu.Unlock()
		if a.ctx != nil && (done == total || done%10 == 0) {
			wruntime.EventsEmit(a.ctx, "discovery:progress", snap)
		}
	}

	hits, err := discovery.Run(ctx, cfg, func(_ discovery.Hit) {
		a.discMu.Lock()
		a.discProgress.Found++
		a.discMu.Unlock()
	}, func(f *proxy.Flow) {
		if f != nil {
			a.store.Add(f)
		}
	})
	a.discMu.Lock()
	if errors.Is(err, context.Canceled) {
		a.discProgress.Status = "stopped"
	} else if err != nil {
		a.discProgress.Status = "error"
	} else {
		a.discProgress.Status = "completed"
	}
	a.discMu.Unlock()
	if hits == nil {
		hits = []discovery.Hit{}
	}
	return hits, err
}

// StopContentDiscovery cancels any running content discovery job.
func (a *App) StopContentDiscovery() {
	a.discMu.Lock()
	if a.discCancel != nil {
		a.discCancel()
		a.discProgress.Status = "stopped"
	}
	a.discMu.Unlock()
}

// GetDiscoveryProgress returns the latest content discovery progress snapshot.
func (a *App) GetDiscoveryProgress() DiscoveryProgress {
	a.discMu.Lock()
	defer a.discMu.Unlock()
	return a.discProgress
}

// GetDiscoveryEntries returns captured Content Discovery per-probe summaries for UI inspection.
func (a *App) GetDiscoveryEntries() []TaskFlowSummary {
	a.discMu.Lock()
	defer a.discMu.Unlock()
	out := make([]TaskFlowSummary, len(a.discLog))
	for i, r := range a.discLog {
		out[i] = r.Summary
	}
	return out
}

// GetDiscoveryEntry returns the full HTTP request/response raw messages for one Content Discovery probe.
func (a *App) GetDiscoveryEntry(id int64) (*TaskFlowDetail, error) {
	a.discMu.Lock()
	defer a.discMu.Unlock()
	for _, r := range a.discLog {
		if r.Summary.ID == id {
			return &TaskFlowDetail{TaskFlowSummary: r.Summary, RequestRaw: r.RequestRaw, ResponseRaw: r.ResponseRaw}, nil
		}
	}
	return nil, errors.New("discovery entry not found")
}

// ClearDiscoveryLog clears stored Content Discovery per-probe entries.
func (a *App) ClearDiscoveryLog() {
	a.discMu.Lock()
	a.discLog = nil
	a.discNextID = 0
	a.discMu.Unlock()
}

// GetDiscoveryPresets returns available built-in content discovery wordlists.
func (a *App) GetDiscoveryPresets() map[string][]string {
	return discovery.WordlistPresets
}

// GetBChecks returns configured YAML/JSON active BCheck rules.
func (a *App) GetBChecks() []activescan.BCheck {
	list := activescan.GetBChecks()
	if list == nil {
		return []activescan.BCheck{}
	}
	return list
}

// SetBChecks compiles and installs custom active BCheck rules.
func (a *App) SetBChecks(rules []activescan.BCheck) error {
	return activescan.SetBChecks(rules)
}

// ParseBCheckYAML parses declarative YAML BCheck source into validated BCheck structs.
func (a *App) ParseBCheckYAML(yamlSource string) ([]activescan.BCheck, error) {
	return activescan.ParseBCheckYAML(yamlSource)
}

// Unused import guard when Wails binds cleanly
var _ = http.MethodGet
