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

type crawlTaskState struct {
	cancel   context.CancelFunc
	gate     *scanGate
	progress crawler.Progress
	log      []*TaskFlowRecord
	nextID   int64
}

type discTaskState struct {
	cancel   context.CancelFunc
	gate     *scanGate
	progress DiscoveryProgress
	log      []*TaskFlowRecord
	nextID   int64
}

// CrawlTaskEntryEvent wraps a single crawler visit row with its taskId.
type CrawlTaskEntryEvent struct {
	TaskID string          `json:"taskId"`
	Entry  TaskFlowSummary `json:"entry"`
}

// CrawlTaskProgressEvent wraps crawler progress with its taskId.
type CrawlTaskProgressEvent struct {
	TaskID   string           `json:"taskId"`
	Progress crawler.Progress `json:"progress"`
}

// DiscoveryTaskEntryEvent wraps a single discovery probe row with its taskId.
type DiscoveryTaskEntryEvent struct {
	TaskID string          `json:"taskId"`
	Entry  TaskFlowSummary `json:"entry"`
}

// DiscoveryTaskProgressEvent wraps content discovery progress with its taskId.
type DiscoveryTaskProgressEvent struct {
	TaskID   string            `json:"taskId"`
	Progress DiscoveryProgress `json:"progress"`
}

const maxTaskLogEntries = 5000

func clipTaskRaw(b []byte, limit int) string {
	if len(b) <= limit {
		return string(b)
	}
	return string(b[:limit])
}

func (a *App) makeTaskRecord(id int64, method, urlStr, pathStr, kind string, linksFound int, f *proxy.Flow, errStr string) *TaskFlowRecord {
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
		inStore := false
		if a.store != nil && f.ID > 0 {
			if _, ok := a.store.Get(f.ID); ok {
				rec.Summary.FlowID = f.ID
				inStore = true
			}
		}
		if f.Error != "" {
			rec.Summary.Error = f.Error
		}
		// Avoid duplicating raw bytes in RAM for flows already persisted in a.store;
		// cap ephemeral non-hit probe buffers at 64 KiB.
		if !inStore {
			rec.RequestRaw = clipTaskRaw(f.Request.Raw, 64*1024)
			if len(f.Response.Raw) > 0 {
				rec.ResponseRaw = clipTaskRaw(f.Response.Raw, 64*1024)
			} else if len(f.Response.Body) > 0 {
				rec.ResponseRaw = clipTaskRaw(f.Response.Body, 64*1024)
			}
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

func (a *App) resolveTaskDetail(r *TaskFlowRecord) *TaskFlowDetail {
	detail := &TaskFlowDetail{
		TaskFlowSummary: r.Summary,
		RequestRaw:      r.RequestRaw,
		ResponseRaw:     r.ResponseRaw,
	}
	if (detail.RequestRaw == "" || detail.ResponseRaw == "") && r.Summary.FlowID > 0 && a.store != nil {
		if f, ok := a.store.Get(r.Summary.FlowID); ok && f != nil {
			if detail.RequestRaw == "" {
				detail.RequestRaw = clipTaskRaw(f.Request.Raw, 256*1024)
			}
			if detail.ResponseRaw == "" {
				if len(f.Response.Raw) > 0 {
					detail.ResponseRaw = clipTaskRaw(f.Response.Raw, 256*1024)
				} else if len(f.Response.Body) > 0 {
					detail.ResponseRaw = clipTaskRaw(f.Response.Body, 256*1024)
				}
			}
		}
	}
	return detail
}

func appendTaskRecord(log []*TaskFlowRecord, rec *TaskFlowRecord) []*TaskFlowRecord {
	if len(log) >= maxTaskLogEntries {
		log = append(log[:0], log[len(log)-maxTaskLogEntries+1:]...)
	}
	return append(log, rec)
}

func (a *App) ensureCrawlTaskLocked(taskID string) *crawlTaskState {
	if taskID == "" {
		taskID = "default"
	}
	if a.crawlTasks == nil {
		a.crawlTasks = make(map[string]*crawlTaskState)
	}
	st := a.crawlTasks[taskID]
	if st == nil {
		st = &crawlTaskState{}
		a.crawlTasks[taskID] = st
	}
	return st
}

func (a *App) resetCrawlTaskLog(taskID, current, mode string) {
	a.crawlMu.Lock()
	st := a.ensureCrawlTaskLocked(taskID)
	st.log = nil
	st.nextID = 0
	st.progress = crawler.Progress{Status: "running", Current: current, Mode: mode}
	snap := st.progress
	a.crawlMu.Unlock()
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: snap})
	}
}

func (a *App) recordCrawlTaskEntry(taskID, kind string, f *proxy.Flow, linksFound int) {
	if f == nil {
		return
	}
	a.crawlMu.Lock()
	st := a.ensureCrawlTaskLocked(taskID)
	st.nextID++
	rec := a.makeTaskRecord(st.nextID, f.Method, f.URL, f.Path, kind, linksFound, f, f.Error)
	st.log = appendTaskRecord(st.log, rec)
	a.crawlMu.Unlock()
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "crawler:task:entry", CrawlTaskEntryEvent{TaskID: taskID, Entry: rec.Summary})
	}
}

func (a *App) finishCrawlTaskProgress(taskID, status, mode string, visited, found int) {
	a.crawlMu.Lock()
	st := a.ensureCrawlTaskLocked(taskID)
	st.progress = crawler.Progress{Status: status, Mode: mode, Visited: visited, Found: found}
	snap := st.progress
	a.crawlMu.Unlock()
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: snap})
	}
}

func (a *App) ensureDiscTaskLocked(taskID string) *discTaskState {
	if taskID == "" {
		taskID = "default"
	}
	if a.discTasks == nil {
		a.discTasks = make(map[string]*discTaskState)
	}
	st := a.discTasks[taskID]
	if st == nil {
		st = &discTaskState{}
		a.discTasks[taskID] = st
	}
	return st
}

// StartCrawlTask launches a crawler job scoped cleanly to taskID.
func (a *App) StartCrawlTask(taskID string, cfg crawler.Config) error {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	st := a.ensureCrawlTaskLocked(taskID)
	if st.cancel != nil {
		st.cancel()
	}
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	gate := &scanGate{}
	st.cancel = cancel
	st.gate = gate
	st.progress = crawler.Progress{Status: "running", Current: cfg.SeedURL}
	st.log = nil
	st.nextID = 0
	if taskID == "default" {
		a.crawlCancel = cancel
		a.crawlProgress = st.progress
		a.crawlLog = nil
		a.crawlNextID = 0
	}
	a.crawlMu.Unlock()

	netCfg := a.GetNetworkSettings()
	sc := a.GetScope()
	cfg.InsecureUpstream = netCfg.InsecureUpstream
	cfg.UpstreamProxy = netCfg.UpstreamProxy
	cfg.CA = a.ca
	cfg.Middleware = a.outboundMiddleware()
	cfg.ProxyAddr = ""
	if pst := a.GetStatus(); pst.Running {
		cfg.ProxyAddr = pst.Addr
	}
	cfg.WaitIfPaused = gate.WaitIfPaused
	if sc.Enabled {
		cfg.ScopeInclude = sc.Include
		cfg.ScopeExclude = sc.Exclude
	}
	if cfg.PassiveOnly && a.store != nil {
		cfg.SeedFlows = a.store.Snapshot()
	}
	cfg.OnVisit = func(ev crawler.VisitEvent) {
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
		if taskID == "default" {
			a.crawlNextID = task.nextID
			a.crawlLog = task.log
		}
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:task:entry", CrawlTaskEntryEvent{TaskID: taskID, Entry: rec.Summary})
			if taskID == "default" {
				wruntime.EventsEmit(a.ctx, "crawler:entry", rec.Summary)
			}
		}
	}

	go func() {
		defer cancel()
		res, err := crawler.Crawl(ctx, cfg, func(f *proxy.Flow) {
			if f != nil {
				a.store.Add(f)
				if a.scanner != nil {
					a.scanner.Inspect(f)
				}
			}
		}, func(p crawler.Progress) {
			a.crawlMu.Lock()
			task := a.ensureCrawlTaskLocked(taskID)
			if gate.Paused() && p.Status == "running" {
				p.Status = "paused"
			}
			task.progress = p
			if taskID == "default" {
				a.crawlProgress = p
			}
			a.crawlMu.Unlock()
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: p})
				if taskID == "default" {
					wruntime.EventsEmit(a.ctx, "crawler:progress", p)
				}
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
		task := a.ensureCrawlTaskLocked(taskID)
		if err != nil && !errors.Is(err, context.Canceled) {
			task.progress.Status = "error"
			task.progress.Error = err.Error()
		} else if errors.Is(err, context.Canceled) {
			task.progress.Status = "stopped"
		} else {
			task.progress.Status = "completed"
			task.progress.Visited = res.Visited
			task.progress.Found = len(res.URLs)
			task.progress.Mode = res.Mode
			if task.progress.Current == cfg.SeedURL && res.Mode != "passive-history" {
				task.progress.Current = ""
			}
		}
		final := task.progress
		task.cancel = nil
		if taskID == "default" {
			a.crawlProgress = final
			a.crawlCancel = nil
		}
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: final})
			if taskID == "default" {
				wruntime.EventsEmit(a.ctx, "crawler:progress", final)
			}
		}
	}()
	return nil
}

// StartCrawl begins autonomous target spidering on the default task slot.
func (a *App) StartCrawl(cfg crawler.Config) error {
	return a.StartCrawlTask("default", cfg)
}

// PauseCrawlTask pauses or resumes an active crawl task without losing progress.
func (a *App) PauseCrawlTask(taskID string, paused bool) crawler.Progress {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	st := a.crawlTasks[taskID]
	var snap crawler.Progress
	if st != nil {
		if st.gate != nil {
			st.gate.SetPaused(paused)
		}
		if paused && st.progress.Status == "running" {
			st.progress.Status = "paused"
		} else if !paused && st.progress.Status == "paused" {
			st.progress.Status = "running"
		}
		snap = st.progress
		if taskID == "default" {
			a.crawlProgress = snap
		}
	}
	a.crawlMu.Unlock()
	if a.ctx != nil && snap.Status != "" {
		wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: snap})
		if taskID == "default" {
			wruntime.EventsEmit(a.ctx, "crawler:progress", snap)
		}
	}
	return snap
}

// StopCrawlTask aborts a specific active crawl job.
func (a *App) StopCrawlTask(taskID string) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	st := a.crawlTasks[taskID]
	var snap *crawler.Progress
	if st != nil {
		if st.gate != nil {
			st.gate.SetPaused(false)
		}
		if st.cancel != nil {
			st.cancel()
			st.cancel = nil
		}
		if st.progress.Status == "running" || st.progress.Status == "paused" {
			st.progress.Status = "stopped"
			cp := st.progress
			snap = &cp
		}
	}
	if taskID == "default" && a.crawlCancel != nil {
		a.crawlCancel()
		a.crawlCancel = nil
	}
	if taskID == "default" && snap != nil {
		a.crawlProgress = *snap
	}
	a.crawlMu.Unlock()
	if a.ctx != nil && snap != nil {
		wruntime.EventsEmit(a.ctx, "crawler:task:progress", CrawlTaskProgressEvent{TaskID: taskID, Progress: *snap})
		if taskID == "default" {
			wruntime.EventsEmit(a.ctx, "crawler:progress", *snap)
		}
	}
}

// StopCrawl aborts the default active crawl job.
func (a *App) StopCrawl() {
	a.StopCrawlTask("default")
}

// GetCrawlTaskProgress returns the crawler status snapshot for taskID.
func (a *App) GetCrawlTaskProgress(taskID string) crawler.Progress {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	defer a.crawlMu.Unlock()
	if st := a.crawlTasks[taskID]; st != nil {
		return st.progress
	}
	if taskID == "default" {
		return a.crawlProgress
	}
	return crawler.Progress{}
}

// GetCrawlProgress returns the default crawler status snapshot.
func (a *App) GetCrawlProgress() crawler.Progress {
	return a.GetCrawlTaskProgress("default")
}

// GetCrawlTaskEntries returns Crawler summaries for taskID.
func (a *App) GetCrawlTaskEntries(taskID string) []TaskFlowSummary {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	defer a.crawlMu.Unlock()
	var list []*TaskFlowRecord
	if st := a.crawlTasks[taskID]; st != nil {
		list = st.log
	} else if taskID == "default" {
		list = a.crawlLog
	}
	out := make([]TaskFlowSummary, len(list))
	for i, r := range list {
		out[i] = r.Summary
	}
	return out
}

// GetCrawlEntries returns captured Crawler per-request summaries for UI inspection.
func (a *App) GetCrawlEntries() []TaskFlowSummary {
	return a.GetCrawlTaskEntries("default")
}

// GetCrawlTaskEntry returns full HTTP request/response raw messages for one task row.
func (a *App) GetCrawlTaskEntry(taskID string, id int64) (*TaskFlowDetail, error) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	var list []*TaskFlowRecord
	if st := a.crawlTasks[taskID]; st != nil {
		list = st.log
	} else if taskID == "default" {
		list = a.crawlLog
	}
	var hit *TaskFlowRecord
	for _, r := range list {
		if r.Summary.ID == id {
			hit = r
			break
		}
	}
	a.crawlMu.Unlock()
	if hit == nil {
		return nil, errors.New("crawler entry not found")
	}
	return a.resolveTaskDetail(hit), nil
}

// GetCrawlEntry returns full HTTP request/response raw messages for the default task row.
func (a *App) GetCrawlEntry(id int64) (*TaskFlowDetail, error) {
	return a.GetCrawlTaskEntry("default", id)
}

// ClearCrawlTaskLog clears stored Crawler entries for taskID.
func (a *App) ClearCrawlTaskLog(taskID string) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.crawlMu.Lock()
	if st := a.crawlTasks[taskID]; st != nil {
		st.log = nil
		st.nextID = 0
	}
	if taskID == "default" {
		a.crawlLog = nil
		a.crawlNextID = 0
	}
	a.crawlMu.Unlock()
}

// ClearCrawlLog clears stored default Crawler per-request entries.
func (a *App) ClearCrawlLog() {
	a.ClearCrawlTaskLog("default")
}

// RunContentDiscoveryTask runs content discovery scoped to taskID so multiple tasks stay isolated.
func (a *App) RunContentDiscoveryTask(taskID string, cfg discovery.Config) ([]discovery.Hit, error) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	netCfg := a.GetNetworkSettings()
	cfg.InsecureUpstream = netCfg.InsecureUpstream
	cfg.UpstreamProxy = netCfg.UpstreamProxy
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	a.discMu.Lock()
	st := a.ensureDiscTaskLocked(taskID)
	if st.cancel != nil {
		st.cancel()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	gate := &scanGate{}
	st.cancel = cancel
	st.gate = gate
	st.progress = DiscoveryProgress{Running: true, Status: "running"}
	st.log = nil
	st.nextID = 0
	if taskID == "default" {
		a.discCancel = cancel
		a.discProgress = st.progress
		a.discLog = nil
		a.discNextID = 0
	}
	a.discMu.Unlock()
	cfg.WaitIfPaused = gate.WaitIfPaused
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "discovery:task:progress", DiscoveryTaskProgressEvent{TaskID: taskID, Progress: st.progress})
		if taskID == "default" {
			wruntime.EventsEmit(a.ctx, "discovery:progress", st.progress)
		}
	}

	cfg.OnProbe = func(ev discovery.ProbeEvent) {
		a.discMu.Lock()
		task := a.ensureDiscTaskLocked(taskID)
		task.nextID++
		id := task.nextID
		rec := a.makeTaskRecord(id, "GET", ev.URL, ev.Path, ev.Kind, 0, ev.Flow, ev.Error)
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
		task.log = appendTaskRecord(task.log, rec)
		if taskID == "default" {
			a.discNextID = task.nextID
			a.discLog = task.log
		}
		a.discMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "discovery:task:entry", DiscoveryTaskEntryEvent{TaskID: taskID, Entry: rec.Summary})
			if taskID == "default" {
				wruntime.EventsEmit(a.ctx, "discovery:entry", rec.Summary)
			}
		}
	}

	defer func() {
		cancel()
		a.discMu.Lock()
		task := a.ensureDiscTaskLocked(taskID)
		task.cancel = nil
		task.progress.Running = false
		if task.progress.Status == "running" {
			task.progress.Status = "completed"
		}
		final := task.progress
		if taskID == "default" {
			a.discCancel = nil
			a.discProgress = final
		}
		a.discMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "discovery:task:progress", DiscoveryTaskProgressEvent{TaskID: taskID, Progress: final})
			if taskID == "default" {
				wruntime.EventsEmit(a.ctx, "discovery:progress", final)
			}
		}
	}()

	cfg.OnProgress = func(done, total, rl int) {
		a.discMu.Lock()
		task := a.ensureDiscTaskLocked(taskID)
		task.progress.Done = done
		task.progress.Total = total
		task.progress.RateLimited = rl
		if gate.Paused() && task.progress.Status == "running" {
			task.progress.Status = "paused"
		}
		snap := task.progress
		if taskID == "default" {
			a.discProgress = snap
		}
		a.discMu.Unlock()
		if a.ctx != nil && (done == total || done%10 == 0) {
			wruntime.EventsEmit(a.ctx, "discovery:task:progress", DiscoveryTaskProgressEvent{TaskID: taskID, Progress: snap})
			if taskID == "default" {
				wruntime.EventsEmit(a.ctx, "discovery:progress", snap)
			}
		}
	}

	hits, err := discovery.Run(ctx, cfg, func(_ discovery.Hit) {
		a.discMu.Lock()
		task := a.ensureDiscTaskLocked(taskID)
		task.progress.Found++
		if taskID == "default" {
			a.discProgress.Found = task.progress.Found
		}
		a.discMu.Unlock()
	}, func(f *proxy.Flow) {
		if f != nil {
			a.store.Add(f)
			if a.scanner != nil {
				a.scanner.Inspect(f)
			}
		}
	})
	a.discMu.Lock()
	task := a.ensureDiscTaskLocked(taskID)
	if errors.Is(err, context.Canceled) {
		task.progress.Status = "stopped"
	} else if err != nil {
		task.progress.Status = "error"
	} else {
		task.progress.Status = "completed"
	}
	if taskID == "default" {
		a.discProgress.Status = task.progress.Status
	}
	a.discMu.Unlock()
	if hits == nil {
		hits = []discovery.Hit{}
	}
	return hits, err
}

// RunContentDiscovery probes paths under BaseURL on the default task slot.
func (a *App) RunContentDiscovery(cfg discovery.Config) ([]discovery.Hit, error) {
	return a.RunContentDiscoveryTask("default", cfg)
}

// PauseContentDiscoveryTask pauses or resumes a running content discovery task.
func (a *App) PauseContentDiscoveryTask(taskID string, paused bool) DiscoveryProgress {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.discMu.Lock()
	st := a.discTasks[taskID]
	var snap DiscoveryProgress
	if st != nil {
		if st.gate != nil {
			st.gate.SetPaused(paused)
		}
		if paused && st.progress.Status == "running" {
			st.progress.Status = "paused"
		} else if !paused && st.progress.Status == "paused" {
			st.progress.Status = "running"
		}
		snap = st.progress
		if taskID == "default" {
			a.discProgress = snap
		}
	}
	a.discMu.Unlock()
	if a.ctx != nil && snap.Status != "" {
		wruntime.EventsEmit(a.ctx, "discovery:task:progress", DiscoveryTaskProgressEvent{TaskID: taskID, Progress: snap})
		if taskID == "default" {
			wruntime.EventsEmit(a.ctx, "discovery:progress", snap)
		}
	}
	return snap
}

// StopContentDiscoveryTask cancels a specific running content discovery task.
func (a *App) StopContentDiscoveryTask(taskID string) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.discMu.Lock()
	st := a.discTasks[taskID]
	var snap *DiscoveryProgress
	if st != nil {
		if st.gate != nil {
			st.gate.SetPaused(false)
		}
		if st.cancel != nil {
			st.cancel()
			st.cancel = nil
		}
		st.progress.Running = false
		st.progress.Status = "stopped"
		cp := st.progress
		snap = &cp
	}
	if taskID == "default" && a.discCancel != nil {
		a.discCancel()
		a.discCancel = nil
		a.discProgress.Running = false
		a.discProgress.Status = "stopped"
	}
	a.discMu.Unlock()
	if a.ctx != nil && snap != nil {
		wruntime.EventsEmit(a.ctx, "discovery:task:progress", DiscoveryTaskProgressEvent{TaskID: taskID, Progress: *snap})
		if taskID == "default" {
			wruntime.EventsEmit(a.ctx, "discovery:progress", *snap)
		}
	}
}

// StopContentDiscovery cancels the default running content discovery job.
func (a *App) StopContentDiscovery() {
	a.StopContentDiscoveryTask("default")
}

// GetDiscoveryTaskProgress returns the content discovery progress snapshot for taskID.
func (a *App) GetDiscoveryTaskProgress(taskID string) DiscoveryProgress {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.discMu.Lock()
	defer a.discMu.Unlock()
	if st := a.discTasks[taskID]; st != nil {
		return st.progress
	}
	if taskID == "default" {
		return a.discProgress
	}
	return DiscoveryProgress{}
}

// GetDiscoveryProgress returns the default content discovery progress snapshot.
func (a *App) GetDiscoveryProgress() DiscoveryProgress {
	return a.GetDiscoveryTaskProgress("default")
}

// GetDiscoveryTaskEntries returns captured Content Discovery summaries for taskID.
func (a *App) GetDiscoveryTaskEntries(taskID string) []TaskFlowSummary {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.discMu.Lock()
	defer a.discMu.Unlock()
	var list []*TaskFlowRecord
	if st := a.discTasks[taskID]; st != nil {
		list = st.log
	} else if taskID == "default" {
		list = a.discLog
	}
	out := make([]TaskFlowSummary, len(list))
	for i, r := range list {
		out[i] = r.Summary
	}
	return out
}

// GetDiscoveryEntries returns captured Content Discovery per-probe summaries for UI inspection.
func (a *App) GetDiscoveryEntries() []TaskFlowSummary {
	return a.GetDiscoveryTaskEntries("default")
}

// GetDiscoveryTaskEntry returns full HTTP request/response raw messages for one Content Discovery probe.
func (a *App) GetDiscoveryTaskEntry(taskID string, id int64) (*TaskFlowDetail, error) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.discMu.Lock()
	var list []*TaskFlowRecord
	if st := a.discTasks[taskID]; st != nil {
		list = st.log
	} else if taskID == "default" {
		list = a.discLog
	}
	var hit *TaskFlowRecord
	for _, r := range list {
		if r.Summary.ID == id {
			hit = r
			break
		}
	}
	a.discMu.Unlock()
	if hit == nil {
		return nil, errors.New("discovery entry not found")
	}
	return a.resolveTaskDetail(hit), nil
}

// GetDiscoveryEntry returns the full HTTP request/response raw messages for one default Content Discovery probe.
func (a *App) GetDiscoveryEntry(id int64) (*TaskFlowDetail, error) {
	return a.GetDiscoveryTaskEntry("default", id)
}

// ClearDiscoveryTaskLog clears stored Content Discovery entries for taskID.
func (a *App) ClearDiscoveryTaskLog(taskID string) {
	if strings.TrimSpace(taskID) == "" {
		taskID = "default"
	}
	a.discMu.Lock()
	if st := a.discTasks[taskID]; st != nil {
		st.log = nil
		st.nextID = 0
	}
	if taskID == "default" {
		a.discLog = nil
		a.discNextID = 0
	}
	a.discMu.Unlock()
}

// ClearDiscoveryLog clears stored Content Discovery per-probe entries.
func (a *App) ClearDiscoveryLog() {
	a.ClearDiscoveryTaskLog("default")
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
