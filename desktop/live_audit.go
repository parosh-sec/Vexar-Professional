package main

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
)

// LiveAuditConfig configures a live audit task: captured traffic matching the
// tools/URL scope is queued and actively audited as it arrives, deduplicated
// by method + normalized path + parameter names.
type LiveAuditConfig struct {
	Name         string          `json:"name"`
	ToolsScope   []string        `json:"toolsScope,omitempty"`   // proxy, repeater, intruder
	URLScopeMode string          `json:"urlScopeMode,omitempty"` // everything | scope | custom
	CustomHosts  []string        `json:"customHosts,omitempty"`
	Dedup        bool            `json:"dedup"`
	Options      SiteScanOptions `json:"options"`
	PoolID       string          `json:"poolId,omitempty"`
}

// LiveAuditItem is one queued/audited endpoint in a live task.
type LiveAuditItem struct {
	FlowID     int64  `json:"flowId"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     string `json:"status"` // queued, running, completed, partial, error, skipped
	Requests   int    `json:"requests"`
	Findings   int    `json:"findings"`
	Reason     string `json:"reason,omitempty"`
	QueuedAt   int64  `json:"queuedAt"`
	FinishedAt int64  `json:"finishedAt,omitempty"`
}

// LiveAuditTaskView is the dashboard-facing summary of one live task.
type LiveAuditTaskView struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Status        string   `json:"status"` // running, paused, stopped
	Capturing     bool     `json:"capturing"`
	CreatedAt     int64    `json:"createdAt"`
	FinishedAt    int64    `json:"finishedAt,omitempty"`
	ToolsScope    []string `json:"toolsScope,omitempty"`
	URLScopeMode  string   `json:"urlScopeMode,omitempty"`
	Dedup         bool     `json:"dedup"`
	PoolID        string   `json:"poolId,omitempty"`
	Total         int      `json:"total"`
	Pending       int      `json:"pending"`
	InProgress    int      `json:"inProgress"`
	Completed     int      `json:"completed"`
	Requests      int      `json:"requests"`
	NetworkErrors int      `json:"networkErrors"`
	Found         int      `json:"found"`
	Current       string   `json:"current,omitempty"`
}

type liveTaskState struct {
	id            string
	cfg           LiveAuditConfig
	status        string // running, paused, stopped
	capturing     bool
	createdAt     int64
	finishedAt    int64
	gate          *scanGate
	cancel        context.CancelFunc
	queue         chan *proxy.Flow
	mu            sync.Mutex
	items         []*LiveAuditItem
	seen          map[string]bool
	networkErrors int
	current       string
}

func liveAuditDedupKey(f *proxy.Flow) string {
	u, err := url.Parse(f.URL)
	path := f.Path
	if err == nil && u.Path != "" {
		path = u.Path
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		if isNumericSegment(s) || len(s) >= 12 && isHexSegment(s) {
			segs[i] = "{}"
		}
	}
	params := map[string]bool{}
	if err == nil {
		for k := range u.Query() {
			params[k] = true
		}
	}
	names := make([]string, 0, len(params))
	for k := range params {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.ToUpper(f.Method) + " " + strings.Join(segs, "/") + "?" + strings.Join(names, ",")
}

func isNumericSegment(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isHexSegment(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func liveToolAllowed(tools []string, f *proxy.Flow) bool {
	if len(tools) == 0 {
		return true // default proxy
	}
	for _, t := range tools {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "proxy":
			return true
		case "repeater":
			if f.Edited {
				return true
			}
		case "intruder":
			// Intruder exchanges are not recorded as history flows, so there
			// is nothing to audit from this scope today.
		}
	}
	return false
}

func (a *App) liveURLInScope(cfg LiveAuditConfig, f *proxy.Flow) bool {
	switch strings.ToLower(strings.TrimSpace(cfg.URLScopeMode)) {
	case "everything", "":
		return true
	case "custom":
		host := strings.ToLower(hostOnlyApp(f.Host))
		for _, h := range cfg.CustomHosts {
			h = strings.ToLower(strings.TrimSpace(h))
			h = strings.TrimPrefix(h, "*.")
			if host == h || strings.HasSuffix(host, "."+h) {
				return true
			}
		}
		return false
	default: // scope
		return a.checkTargetFlow(f.Scheme, f.Host, f.Path) == nil
	}
}

func (t *liveTaskState) view() LiveAuditTaskView {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := LiveAuditTaskView{
		ID: t.id, Name: t.cfg.Name, Status: t.status, Capturing: t.capturing,
		CreatedAt: t.createdAt, FinishedAt: t.finishedAt,
		ToolsScope: t.cfg.ToolsScope, URLScopeMode: t.cfg.URLScopeMode,
		Dedup: t.cfg.Dedup, PoolID: t.cfg.PoolID, Current: t.current,
		NetworkErrors: t.networkErrors,
	}
	if len(t.cfg.ToolsScope) == 0 {
		v.ToolsScope = []string{"proxy"}
	}
	if v.URLScopeMode == "" {
		v.URLScopeMode = "scope"
	}
	for _, it := range t.items {
		v.Total++
		v.Requests += it.Requests
		v.Found += it.Findings
		switch it.Status {
		case "queued":
			v.Pending++
		case "running":
			v.InProgress++
		case "completed", "partial":
			v.Completed++
		}
	}
	return v
}

func (t *liveTaskState) itemsCopy() []LiveAuditItem {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]LiveAuditItem, 0, len(t.items))
	for _, it := range t.items {
		out = append(out, *it)
	}
	return out
}

// CreateLiveAuditTask starts a live audit task over captured traffic.
func (a *App) CreateLiveAuditTask(cfg LiveAuditConfig) (LiveAuditTaskView, error) {
	if err := activescan.ValidateCheckSelection(cfg.Options.EnabledChecks, cfg.Options.Aggressive, cfg.Options.Plus); err != nil {
		return LiveAuditTaskView{}, err
	}
	if strings.TrimSpace(cfg.Name) == "" {
		cfg.Name = "Live audit"
	}
	if cfg.Options.MaxRequests <= 0 {
		cfg.Options.MaxRequests = a.GetScanDefaults().MaxRequests
	}
	if cfg.Options.MaxRequests > 20000 {
		cfg.Options.MaxRequests = 20000
	}
	if cfg.Options.RateLimitMs < 0 {
		cfg.Options.RateLimitMs = 0
	}
	if cfg.Options.RateLimitMs > 5000 {
		cfg.Options.RateLimitMs = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.liveMu.Lock()
	if a.liveTasks == nil {
		a.liveTasks = make(map[string]*liveTaskState)
	}
	a.liveSeq++
	id := fmt.Sprintf("live-%d", a.liveSeq)
	a.liveMu.Unlock()
	t := &liveTaskState{
		id: id, cfg: cfg, status: "running", capturing: true,
		createdAt: time.Now().UnixMilli(), gate: &scanGate{},
		cancel: cancel, queue: make(chan *proxy.Flow, 1000), seen: map[string]bool{},
	}
	a.liveMu.Lock()
	a.liveTasks[id] = t
	a.liveMu.Unlock()
	go t.run(a, ctx)
	a.logScanJob("live", 0, id, "Live audit task created: "+cfg.Name)
	a.emit("liveaudit:task", t.view())
	return t.view(), nil
}

func (t *liveTaskState) run(a *App, ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-t.queue:
			t.process(a, ctx, f)
		}
	}
}

func (t *liveTaskState) process(a *App, ctx context.Context, f *proxy.Flow) {
	t.mu.Lock()
	var item *LiveAuditItem
	for i := len(t.items) - 1; i >= 0; i-- {
		if t.items[i].FlowID == f.ID && t.items[i].Status == "queued" {
			item = t.items[i]
			break
		}
	}
	if item == nil {
		t.mu.Unlock()
		return
	}
	item.Status = "running"
	t.current = f.Method + " " + f.URL
	t.mu.Unlock()
	a.emit("liveaudit:items", t.id)

	opts := t.cfg.Options
	netCfg := a.GetNetworkSettings()
	var itemReqs int64
	var muReq sync.Mutex
	res, itemStats, runErr := activescan.RunWithStats(ctx, activescan.Config{
		Scheme: f.Scheme, Host: f.Host, Raw: f.Request.Raw, FlowID: f.ID,
		InsecureUpstream: netCfg.InsecureUpstream, UpstreamProxy: netCfg.UpstreamProxy,
		Middleware:    a.outboundMiddleware(),
		Aggressive:    opts.Aggressive,
		Plus:          opts.Plus,
		SkipQuery:     opts.SkipQuery,
		SkipBody:      opts.SkipBody,
		SkipJSON:      opts.SkipJSON,
		EnabledChecks: opts.EnabledChecks,
		PoolLimiter:   a.scannerHostLimiter(f.Host, t.cfg.PoolID),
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
		BeforeSend: func() bool {
			if !t.gate.BeforeSend(ctx, f.Host, time.Duration(opts.RateLimitMs)*time.Millisecond) {
				return false
			}
			muReq.Lock()
			defer muReq.Unlock()
			if itemReqs >= int64(opts.MaxRequests) {
				return false
			}
			itemReqs++
			return true
		},
		OnExchange: func(check string, raw []byte, exchange *proxy.Flow) int64 {
			return a.recordScanTrafficForJob(t.id, "live", f.ID, check, raw, exchange)
		},
	})
	itemFound := 0
	for _, fnd := range res {
		fnd.FlowID = f.ID
		_, inserted, promoted := a.scanner.AddDetailed(fnd)
		if inserted || promoted {
			itemFound++
		}
	}
	t.mu.Lock()
	item.Requests = int(itemReqs)
	item.Findings = itemFound
	item.FinishedAt = time.Now().UnixMilli()
	t.networkErrors += int(itemStats.TransportFailures())
	switch {
	case ctx.Err() != nil:
		item.Status, item.Reason = "skipped", "Live audit task stopped"
	case runErr != nil:
		item.Status, item.Reason = "error", runErr.Error()
	case itemStats.InconclusiveChecks > 0 || itemStats.SkippedChecks > 0 || itemStats.CircuitOpen:
		item.Status = "partial"
		item.Reason = fmt.Sprintf("%d inconclusive check(s)", itemStats.InconclusiveChecks)
	default:
		item.Status = "completed"
	}
	t.current = ""
	t.mu.Unlock()
	a.emit("liveaudit:items", t.id)
	a.emit("liveaudit:task", t.view())
}

// liveAuditOnFlow enqueues a newly captured flow into every capturing task
// whose tools/URL scope admits it. Called from the history subscription.
func (a *App) liveAuditOnFlow(f *proxy.Flow) {
	if f == nil || f.Error != "" || f.StatusCode == 0 || len(f.Request.Raw) == 0 {
		return
	}
	a.liveMu.Lock()
	tasks := make([]*liveTaskState, 0, len(a.liveTasks))
	for _, t := range a.liveTasks {
		tasks = append(tasks, t)
	}
	a.liveMu.Unlock()
	for _, t := range tasks {
		t.mu.Lock()
		active := t.status == "running" && t.capturing
		t.mu.Unlock()
		if !active {
			continue
		}
		if !liveToolAllowed(t.cfg.ToolsScope, f) {
			continue
		}
		if !a.liveURLInScope(t.cfg, f) {
			continue
		}
		// Only flows with probeable insertion points become audit items
		// (unless Plus host-level checks apply).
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
			key := liveAuditDedupKey(f)
			if t.seen[key] {
				t.mu.Unlock()
				continue
			}
			t.seen[key] = true
		}
		item := &LiveAuditItem{FlowID: f.ID, Method: f.Method, URL: f.URL, Status: "queued", QueuedAt: time.Now().UnixMilli()}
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
		a.emit("liveaudit:items", t.id)
		a.emit("liveaudit:task", t.view())
		a.logScanJob("live", f.ID, t.id, "Audit item queued: "+f.Method+" "+f.URL)
	}
}

// GetLiveAuditTasks returns summaries of all live audit tasks, newest first.
func (a *App) GetLiveAuditTasks() []LiveAuditTaskView {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	out := make([]LiveAuditTaskView, 0, len(a.liveTasks))
	for _, t := range a.liveTasks {
		out = append(out, t.view())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

// GetLiveAuditItems returns the audit items queued by one task.
func (a *App) GetLiveAuditItems(id string) []LiveAuditItem {
	a.liveMu.Lock()
	t := a.liveTasks[id]
	a.liveMu.Unlock()
	if t == nil {
		return []LiveAuditItem{}
	}
	return t.itemsCopy()
}

// PauseLiveAuditTask toggles capturing for one task.
func (a *App) PauseLiveAuditTask(id string, paused bool) {
	a.liveMu.Lock()
	t := a.liveTasks[id]
	a.liveMu.Unlock()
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
	a.logScanJob("live", 0, id, map[bool]string{true: "Live audit capturing paused", false: "Live audit capturing resumed"}[paused])
	a.emit("liveaudit:task", t.view())
}

// StopLiveAuditTask stops one task's worker and capturing.
func (a *App) StopLiveAuditTask(id string) {
	a.liveMu.Lock()
	t := a.liveTasks[id]
	a.liveMu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.status == "stopped" {
		t.mu.Unlock()
		return
	}
	t.status, t.capturing = "stopped", false
	t.finishedAt = time.Now().UnixMilli()
	for _, it := range t.items {
		if it.Status == "queued" {
			it.Status, it.Reason = "skipped", "Live audit task stopped"
		}
	}
	cancel := t.cancel
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.logScanJob("live", 0, id, "Live audit task stopped")
	a.emit("liveaudit:task", t.view())
	a.emit("liveaudit:items", t.id)
}

// DeleteLiveAuditTask stops and forgets one task.
func (a *App) DeleteLiveAuditTask(id string) {
	a.StopLiveAuditTask(id)
	a.liveMu.Lock()
	delete(a.liveTasks, id)
	a.liveMu.Unlock()
	a.emit("liveaudit:task", nil)
}

// liveTaskSnapshot is the persisted form of one task (restored stopped).
type liveTaskSnapshot struct {
	Config    LiveAuditConfig `json:"config"`
	ID        string          `json:"id"`
	CreatedAt int64           `json:"createdAt"`
	Items     []LiveAuditItem `json:"items"`
}

// snapshotLiveTasks serializes tasks for project save (must not hold liveMu
// while calling view helpers that lock task mutexes in a fixed order).
func (a *App) snapshotLiveTasks() []liveTaskSnapshot {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	out := make([]liveTaskSnapshot, 0, len(a.liveTasks))
	for _, t := range a.liveTasks {
		out = append(out, liveTaskSnapshot{Config: t.cfg, ID: t.id, CreatedAt: t.createdAt, Items: t.itemsCopy()})
	}
	return out
}

func (a *App) restoreLiveTasks(snaps []liveTaskSnapshot) {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	if a.liveTasks == nil {
		a.liveTasks = make(map[string]*liveTaskState)
	}
	for _, snap := range snaps {
		if snap.ID == "" {
			continue
		}
		t := &liveTaskState{
			id: snap.ID, cfg: snap.Config, status: "stopped", capturing: false,
			createdAt: snap.CreatedAt, gate: &scanGate{},
			queue: make(chan *proxy.Flow, 1000), seen: map[string]bool{},
			finishedAt: time.Now().UnixMilli(),
		}
		for i := range snap.Items {
			it := snap.Items[i]
			if it.Status == "queued" || it.Status == "running" {
				it.Status, it.Reason = "skipped", "Interrupted when project was saved"
			}
			t.items = append(t.items, &it)
			if snap.Config.Dedup {
				if u, err := url.Parse(it.URL); err == nil {
					t.seen[strings.ToUpper(it.Method)+" "+strings.Trim(u.Path, "/")] = true
				}
			}
		}
		a.liveTasks[t.id] = t
	}
}
