package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/storage"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// RepeaterTabView is a repeater tab as the frontend sees it. Raw must be a
// string: encoding/json would serialise repeater.Tab's []byte as base64.
type RepeaterTabView struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Scheme          string `json:"scheme"`
	Host            string `json:"host"`
	Raw             string `json:"raw"`
	RawBase64       string `json:"rawBase64,omitempty"`
	IsBinary        bool   `json:"isBinary,omitempty"`
	Group           string `json:"group"`
	Notes           string `json:"notes,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	FollowRedirects bool   `json:"followRedirects,omitempty"`
	RedirectPolicy  string `json:"redirectPolicy,omitempty"`
	MaxRedirects    int    `json:"maxRedirects,omitempty"`
	PreserveCL      bool   `json:"preserveCL,omitempty"`
}

func toRepeaterTabView(t *repeater.Tab) *RepeaterTabView {
	isBin := isBinaryBytes(t.Raw)
	var b64 string
	if isBin {
		b64 = base64.StdEncoding.EncodeToString(t.Raw)
	}
	policy := proxy.NormalizeRedirectPolicy(t.RedirectPolicy, t.FollowRedirects)
	return &RepeaterTabView{
		ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: string(t.Raw),
		RawBase64: b64, IsBinary: isBin, Group: t.Group,
		Notes: t.Notes, Protocol: t.Protocol,
		FollowRedirects: policy != proxy.RedirectPolicyNever,
		RedirectPolicy:  policy,
		MaxRedirects:    proxy.EffectiveMaxRedirects(t.MaxRedirects),
		PreserveCL:      t.PreserveCL,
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

// RepeaterUpdateBase64 stores raw binary edits to a tab without UTF-8 replacement loss.
func (a *App) RepeaterUpdateBase64(id int64, scheme, host, rawBase64 string) bool {
	raw, err := base64.StdEncoding.DecodeString(rawBase64)
	if err != nil {
		return false
	}
	return a.rep.Update(id, scheme, host, raw)
}

// RepeaterUpdateMeta updates tab notes and transport options.
func (a *App) RepeaterUpdateMeta(id int64, name, group, notes, protocol string, followRedirects, preserveCL bool) bool {
	return a.rep.UpdateMeta(id, name, group, notes, protocol, followRedirects, preserveCL)
}

// RepeaterUpdateConfig updates tab notes, protocol, redirect policy, maxRedirects, and CL options.
func (a *App) RepeaterUpdateConfig(id int64, name, group, notes, protocol, redirectPolicy string, maxRedirects int, preserveCL bool) bool {
	return a.rep.UpdateMetaConfig(id, name, group, notes, protocol, redirectPolicy, maxRedirects, preserveCL)
}

// RepeaterFollowResult holds the updated request tab and new hop response after manually following a redirect.
type RepeaterFollowResult struct {
	Tab      *RepeaterTabView `json:"tab"`
	Response *FlowView        `json:"response"`
}

func (a *App) inScopeRedirectCheck() func(scheme, host, path string) bool {
	return func(scheme, host, path string) bool {
		return a.checkTargetFlow(scheme, host, path) == nil
	}
}

// RepeaterSend dispatches a tab's request using its persisted configuration.
func (a *App) RepeaterSend(id int64) (*FlowView, error) {
	for _, t := range a.rep.Tabs() {
		if t.ID == id {
			policy := proxy.NormalizeRedirectPolicy(t.RedirectPolicy, t.FollowRedirects)
			return a.RepeaterSendConfigured(id, t.Protocol, policy, t.MaxRedirects, t.PreserveCL)
		}
	}
	return nil, fmt.Errorf("repeater tab %d not found", id)
}

// RepeaterSendWithOptions dispatches a tab's request using legacy boolean redirect options.
func (a *App) RepeaterSendWithOptions(id int64, protocol string, followRedirects, preserveCL bool) (*FlowView, error) {
	policy := proxy.NormalizeRedirectPolicy("", followRedirects)
	return a.RepeaterSendConfigured(id, protocol, policy, 0, preserveCL)
}

// RepeaterSendConfigured dispatches a tab's request with full protocol, redirect policy, and CL controls.
func (a *App) RepeaterSendConfigured(id int64, protocol, redirectPolicy string, maxRedirects int, preserveCL bool) (*FlowView, error) {
	ctx, cancel := context.WithCancel(context.Background())
	a.repCancelMu.Lock()
	if a.repCancels == nil {
		a.repCancels = make(map[int64]context.CancelFunc)
	}
	a.repCancels[id] = cancel
	a.repCancelMu.Unlock()
	defer func() {
		a.repCancelMu.Lock()
		delete(a.repCancels, id)
		a.repCancelMu.Unlock()
	}()

	policy := proxy.NormalizeRedirectPolicy(redirectPolicy, false)
	f, ok := a.rep.SendWithOptions(ctx, id, proxy.SendOptions{
		Protocol:        protocol,
		FollowRedirects: policy != proxy.RedirectPolicyNever,
		RedirectPolicy:  policy,
		MaxRedirects:    proxy.EffectiveMaxRedirects(maxRedirects),
		PreserveCL:      preserveCL,
		ScopeCheck:      a.inScopeRedirectCheck(),
	})
	if !ok {
		return nil, fmt.Errorf("repeater tab %d not found", id)
	}
	return toFlowView(f), nil
}

// RepeaterFollowRedirect advances a tab to the next redirect Location hop and dispatches it.
func (a *App) RepeaterFollowRedirect(id int64) (*RepeaterFollowResult, error) {
	ctx, cancel := context.WithCancel(context.Background())
	a.repCancelMu.Lock()
	if a.repCancels == nil {
		a.repCancels = make(map[int64]context.CancelFunc)
	}
	a.repCancels[id] = cancel
	a.repCancelMu.Unlock()
	defer func() {
		a.repCancelMu.Lock()
		delete(a.repCancels, id)
		a.repCancelMu.Unlock()
	}()

	tab, f, err := a.rep.FollowRedirectHop(ctx, id, proxy.SendOptions{
		ScopeCheck: a.inScopeRedirectCheck(),
	})
	if err != nil {
		return nil, err
	}
	return &RepeaterFollowResult{
		Tab:      toRepeaterTabView(tab),
		Response: toFlowView(f),
	}, nil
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
	case "single_packet", "single_packet_h2", "last_byte_h1", "last_byte":
		baseCtx := context.Background()
		if a.ctx != nil {
			baseCtx = a.ctx
		}
		raceCtx, cancel := context.WithCancel(baseCtx)
		a.repCancelMu.Lock()
		if a.repCancels == nil {
			a.repCancels = make(map[int64]context.CancelFunc)
		}
		for _, id := range ids {
			if id != 0 {
				a.repCancels[id] = cancel
			}
		}
		a.repCancelMu.Unlock()
		defer func() {
			cancel()
			a.repCancelMu.Lock()
			for _, id := range ids {
				if id != 0 {
					delete(a.repCancels, id)
				}
			}
			a.repCancelMu.Unlock()
		}()

		mw := a.outboundMiddleware()
		tabs := a.rep.Tabs()
		tabMap := make(map[int64]*repeater.Tab, len(tabs))
		for _, t := range tabs {
			tabMap[t.ID] = t
		}
		var targets []race.Target
		slotToTarget := make([]int, len(ids))
		slotTabs := make([]*repeater.Tab, len(ids))
		slotRaw := make([][]byte, len(ids))
		for i, id := range ids {
			slotToTarget[i] = -1
			t, ok := tabMap[id]
			if !ok {
				continue
			}
			slotTabs[i] = t
			raw := append([]byte(nil), t.Raw...)
			if !t.PreserveCL {
				raw = proxy.SyncRawContentLength(raw)
			}
			if mw != nil {
				var drop bool
				var prepErr error
				if mw.PrepareRequestCtx != nil {
					raw, drop, prepErr = mw.PrepareRequestCtx(raceCtx, "repeater", t.Scheme, t.Host, raw, false)
				} else if mw.PrepareRequest != nil {
					raw, drop, prepErr = mw.PrepareRequest("repeater", t.Scheme, t.Host, raw)
				}
				if drop || prepErr != nil {
					msg := "request dropped by middleware"
					if prepErr != nil {
						msg = prepErr.Error()
					}
					fl := &proxy.Flow{Scheme: t.Scheme, Host: t.Host, Error: msg}
					a.rep.AddHistory(id, fl)
					results[i] = toFlowView(fl)
					continue
				}
			}
			slotRaw[i] = raw
			policy := proxy.NormalizeRedirectPolicy(t.RedirectPolicy, t.FollowRedirects)
			slotToTarget[i] = len(targets)
			targets = append(targets, race.Target{
				ID:              id,
				Scheme:          t.Scheme,
				Host:            t.Host,
				Raw:             raw,
				Protocol:        t.Protocol,
				PreserveCL:      t.PreserveCL,
				FollowRedirects: policy != proxy.RedirectPolicyNever,
				RedirectPolicy:  policy,
				MaxRedirects:    proxy.EffectiveMaxRedirects(t.MaxRedirects),
				ScopeCheck:      a.inScopeRedirectCheck(),
			})
		}
		if len(targets) == 0 {
			return results, nil
		}
		flows, err := a.raceEngine.SendRace(raceCtx, targets, mode)
		if err != nil {
			return nil, err
		}
		for i, id := range ids {
			ti := slotToTarget[i]
			if ti < 0 || ti >= len(flows) {
				continue
			}
			f := flows[ti]
			if f == nil {
				continue
			}
			if t := slotTabs[i]; t != nil && mw != nil {
				retryFn := func(nextRaw []byte) *proxy.Flow {
					fv, _ := a.rep.SendWithOptions(raceCtx, id, proxy.SendOptions{
						Protocol:        t.Protocol,
						FollowRedirects: f != nil && len(f.RedirectChain) > 0,
						PreserveCL:      t.PreserveCL,
						ScopeCheck:      a.inScopeRedirectCheck(),
					})
					return fv
				}
				if mw.OnResponseCtx != nil {
					f = mw.OnResponseCtx(raceCtx, "repeater", t.Scheme, t.Host, slotRaw[i], f, retryFn, false)
				} else if mw.OnResponse != nil {
					f = mw.OnResponse("repeater", t.Scheme, t.Host, slotRaw[i], f, retryFn)
				}
			}
			if f != nil {
				a.rep.AddHistory(id, f)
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
	Specs []intruder.PayloadSpec `json:"specs,omitempty"`
	// PayloadFlags aligns with the resolved payload sets for encoder decisions.
	PayloadFlags []intruder.PayloadFlag `json:"payloadFlags,omitempty"`
	GrepMatch    string                 `json:"grepMatch"`
	// ExtractGrep harvests the first match (or capture group) per response.
	ExtractGrep  string                   `json:"extractGrep"`
	ExtractGreps []string                 `json:"extractGreps"`
	ExtractRules []intruder.ExtractRule   `json:"extractRules,omitempty"`
	Chaining     *intruder.RecursiveChain `json:"chaining,omitempty"`
	Threads      int                      `json:"threads"`
	// DelayMs waits this long between dispatches (WAF/rate-limit courtesy).
	DelayMs          int    `json:"delayMs"`
	FollowRedirects  bool   `json:"followRedirects,omitempty"`
	RedirectPolicy   string `json:"redirectPolicy,omitempty"`
	MaxRedirects     int    `json:"maxRedirects,omitempty"`
	RetryOnRateLimit bool   `json:"retryOnRateLimit,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	IncludeBaseline  bool   `json:"includeBaseline,omitempty"`
	MaxRequests      int    `json:"maxRequests,omitempty"`
	PoolID           string `json:"poolId,omitempty"`
	// Encoder selects payload encoding: "", "auto", "url", "json", "xml",
	// "html", "header", "cookie", "path", "base64", "hex".
	Encoder string `json:"encoder,omitempty"`
	// InsertionContext overrides automatic context detection for a position.
	InsertionContext string `json:"insertionContext,omitempty"`
	// PreserveCL skips Content-Length auto-fix (request-smuggling tests).
	PreserveCL bool `json:"preserveCL,omitempty"`
	// MatchReplace holds per-attack Match & Replace rules (MCP-driven only;
	// the desktop UI uses global rules). Applied after global middleware.
	MatchReplace []rules.Rule `json:"matchReplace,omitempty"`
	// Name overrides the derived run label when set.
	Name string `json:"name,omitempty"`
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

// IntruderRunMeta describes an individual concurrent Intruder attack run.
type IntruderRunMeta struct {
	ID        int64          `json:"id"`
	Seq       int            `json:"seq"`
	Name      string         `json:"name"`
	Status    string         `json:"status"`
	Total     int            `json:"total"`
	Planned   int            `json:"planned"`
	StartedAt int64          `json:"startedAt"`
	Config    IntruderConfig `json:"config"`
}

// IntruderRunResultEvent carries a single completed request result tagged by RunID.
type IntruderRunResultEvent struct {
	RunID  int64           `json:"runId"`
	Result intruder.Result `json:"result"`
}

// IntruderRunDoneEvent signals completion or cancellation of a specific run.
type IntruderRunDoneEvent struct {
	RunID  int64  `json:"runId"`
	Total  int    `json:"total"`
	Status string `json:"status"`
}

// IntruderRunStatusEvent notifies the UI when an attack is paused, resumed, or stopped.
type IntruderRunStatusEvent struct {
	RunID  int64  `json:"runId"`
	Status string `json:"status"`
}

type intruderRunState struct {
	id         int64
	seq        int
	name       string
	startedAt  int64
	planned    int
	attack     *intruder.Attack
	cancel     context.CancelFunc
	config     IntruderConfig
	status     string
	total      int
	results    []intruder.Result
	flows      map[int]*FlowView
	order      []int
	generation int64
}

func deriveAttackName(seq int, cfg IntruderConfig) string {
	if strings.TrimSpace(cfg.Name) != "" {
		return cfg.Name
	}
	line, _, _ := strings.Cut(strings.ReplaceAll(strings.TrimLeft(cfg.Template, "\r\n"), "\r\n", "\n"), "\n")
	parts := strings.Fields(line)
	label := ""
	if len(parts) >= 2 {
		target := parts[1]
		if len(target) > 36 {
			target = target[:36] + "…"
		}
		label = parts[0] + " " + target
	} else if cfg.Host != "" {
		label = cfg.Host
	} else {
		label = cfg.Type
	}
	return fmt.Sprintf("Attack #%d — %s", seq, label)
}

// StartIntruder launches an attack (kept compatible with single-attack callers/MCP).
func (a *App) StartIntruder(cfg IntruderConfig) error {
	_, err := a.StartIntruderAttack(cfg)
	return err
}

// StartIntruderAttack launches an independent Intruder attack alongside any
// already-running attacks, streaming "intruder:run:result" and "intruder:run:done" events.
func (a *App) StartIntruderAttack(cfg IntruderConfig) (IntruderRunMeta, error) {
	att, _, err := a.buildAttack(cfg)
	if err != nil {
		return IntruderRunMeta{}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	planned := att.Count()
	now := time.Now()
	nowMs := now.UnixMilli()

	a.intruderResultMu.Lock()
	a.intruderGeneration++
	generation := a.intruderGeneration
	if a.intruderRuns == nil {
		a.intruderRuns = make(map[int64]*intruderRunState)
	}
	// Use UnixMilli (<< 2^53) instead of UnixNano so Wails JS JSON preserves exact precision.
	runID := now.UnixMilli()
	if runID <= a.intruderRunID {
		runID = a.intruderRunID + 1
	}
	if runID <= a.intruderRunID {
		runID = a.intruderRunID + 1
	}
	a.intruderRunSeq++
	seq := a.intruderRunSeq
	name := deriveAttackName(seq, cfg)
	run := &intruderRunState{
		id:         runID,
		seq:        seq,
		name:       name,
		startedAt:  nowMs,
		planned:    planned,
		attack:     att,
		cancel:     cancel,
		config:     cfg,
		status:     "running",
		flows:      make(map[int]*FlowView),
		generation: generation,
	}
	a.intruderRuns[runID] = run
	a.intruderRunOrder = append(a.intruderRunOrder, runID)
	// Evict oldest finished runs if more than 24 accumulate.
	for len(a.intruderRunOrder) > 24 {
		evictIdx := -1
		for idx, id := range a.intruderRunOrder {
			if r, ok := a.intruderRuns[id]; ok && r.status != "running" && r.status != "paused" && id != runID {
				evictIdx = idx
				break
			}
		}
		if evictIdx < 0 {
			break
		}
		evictID := a.intruderRunOrder[evictIdx]
		a.intruderRunOrder = append(a.intruderRunOrder[:evictIdx], a.intruderRunOrder[evictIdx+1:]...)
		delete(a.intruderRuns, evictID)
	}
	a.intruderRunID = runID
	a.intruderTotal = 0
	a.intruderConfig = cfg
	a.intruderStatus = "running"
	a.intruderResults = nil
	a.intruderFlows = make(map[int]*FlowView)
	a.intruderOrder = nil
	a.intruderResultMu.Unlock()

	a.attackMu.Lock()
	a.attackCancel = cancel
	a.attack = att
	a.attackMu.Unlock()

	meta := IntruderRunMeta{
		ID:        runID,
		Seq:       seq,
		Name:      name,
		Status:    "running",
		Total:     0,
		Planned:   planned,
		StartedAt: nowMs,
		Config:    cfg,
	}

	db := a.getWorkspaceDB()
	go func() {
		defer cancel() // release the context once the run drains
		const inMemIntruderCap = 10000
		pendingRows := make([]storage.IntruderResultRow, 0, 32)
		flushRows := func() {
			if db != nil && len(pendingRows) > 0 {
				_ = db.AppendIntruderResults(pendingRows)
				pendingRows = pendingRows[:0]
			}
		}
		for res := range att.Run(ctx) {
			inspection := intruderInspectionView(res.Flow)
			a.intruderResultMu.Lock()
			res.Flow = nil // full messages are fetched only when a result is selected
			run.total++
			if len(run.results) < inMemIntruderCap {
				run.results = append(run.results, res)
			}
			flowCap := a.intruderFlowLimit
			if flowCap <= 0 {
				flowCap = 1000
			}
			run.flows[res.Index] = inspection
			run.order = append(run.order, res.Index)
			for len(run.order) > flowCap {
				oldest := run.order[0]
				run.order = run.order[1:]
				delete(run.flows, oldest)
			}
			isCurrent := a.intruderRunID == runID
			if isCurrent {
				a.intruderTotal = run.total
				if len(a.intruderResults) < inMemIntruderCap {
					a.intruderResults = append(a.intruderResults, res)
				}
				a.intruderFlows[res.Index] = inspection
				a.intruderOrder = append(a.intruderOrder, res.Index)
				for len(a.intruderOrder) > flowCap {
					oldest := a.intruderOrder[0]
					a.intruderOrder = a.intruderOrder[1:]
					delete(a.intruderFlows, oldest)
				}
			}
			if db != nil {
				sigJSON, _ := json.Marshal(res.Signals)
				pendingRows = append(pendingRows, storage.IntruderResultRow{
					RunID:        runID,
					Idx:          res.Index,
					Payloads:     res.Payloads,
					SentPayloads: res.SentPayloads,
					StatusCode:   res.StatusCode,
					Length:       res.Length,
					DurationMs:   res.DurationMs,
					Matched:      res.Matched,
					Extracted:    res.Extracted,
					ExtractedM:   res.ExtractedValues,
					SignalsJSON:  string(sigJSON),
					Confidence:   res.Confidence,
					Confirmed:    res.Confirmed,
					Error:        res.Error,
				})
			}
			a.intruderResultMu.Unlock()
			if len(pendingRows) >= 32 {
				flushRows()
			}
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "intruder:run:result", IntruderRunResultEvent{RunID: runID, Result: res})
				if isCurrent {
					wruntime.EventsEmit(a.ctx, "intruder:result", res)
				}
			}
		}
		flushRows()
		a.intruderResultMu.Lock()
		if ctx.Err() != nil {
			run.status = "stopped"
		} else {
			run.status = "completed"
		}
		finalStatus := run.status
		finalTotal := run.total
		isCurrent := a.intruderRunID == runID
		if isCurrent {
			a.intruderStatus = finalStatus
		}
		a.intruderResultMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "intruder:run:done", IntruderRunDoneEvent{RunID: runID, Total: finalTotal, Status: finalStatus})
			if isCurrent {
				wruntime.EventsEmit(a.ctx, "intruder:done", planned)
			}
		}
		a.attackMu.Lock()
		if a.attack == att {
			a.attack = nil
			a.attackCancel = nil
		}
		a.attackMu.Unlock()
	}()
	return meta, nil
}

// ListIntruderRuns returns metadata for all concurrent Intruder runs in chronological order.
func (a *App) ListIntruderRuns() []IntruderRunMeta {
	a.intruderResultMu.Lock()
	defer a.intruderResultMu.Unlock()
	out := make([]IntruderRunMeta, 0, len(a.intruderRunOrder))
	for _, id := range a.intruderRunOrder {
		if r, ok := a.intruderRuns[id]; ok {
			out = append(out, IntruderRunMeta{
				ID:        r.id,
				Seq:       r.seq,
				Name:      r.name,
				Status:    r.status,
				Total:     max(r.total, len(r.results)),
				Planned:   r.planned,
				StartedAt: r.startedAt,
				Config:    r.config,
			})
		}
	}
	return out
}

// GetIntruderRunFlow returns the captured inspection request/response for a run result index.
func (a *App) GetIntruderRunFlow(runID int64, index int) (*FlowView, error) {
	a.intruderResultMu.Lock()
	var f *FlowView
	var cfg IntruderConfig
	var summary *intruder.Result
	flowCap := a.intruderFlowLimit
	if flowCap <= 0 {
		flowCap = 1000
	}
	if run, ok := a.intruderRuns[runID]; ok {
		f = run.flows[index]
		cfg = run.config
		if f == nil {
			for i := range run.results {
				if run.results[i].Index == index {
					cp := run.results[i]
					summary = &cp
					break
				}
			}
		}
	} else if runID == a.intruderRunID || runID == 0 {
		f = a.intruderFlows[index]
		cfg = a.intruderConfig
		if f == nil {
			for i := range a.intruderResults {
				if a.intruderResults[i].Index == index {
					cp := a.intruderResults[i]
					summary = &cp
					break
				}
			}
		}
	}
	a.intruderResultMu.Unlock()
	if f != nil {
		return f, nil
	}
	if summary == nil && runID != 0 {
		if db := a.getWorkspaceDB(); db != nil {
			if row, ok, err := db.GetIntruderResult(runID, index); err == nil && ok {
				cp := toIntruderResult(row)
				summary = &cp
			}
		}
	}
	if summary != nil {
		reqRaw := ""
		if cfg.Template != "" {
			if tmpl, err := intruder.Parse([]byte(cfg.Template), cfg.Marker); err == nil {
				renderPayloads := summary.SentPayloads
				if len(renderPayloads) == 0 {
					renderPayloads = summary.Payloads
				}
				reqRaw = string(tmpl.Render(renderPayloads))
			}
		}
		notice := fmt.Sprintf("[Full response body was evicted beyond Intruder raw flow cache limit (%d flows). Raise Settings -> Performance -> Intruder raw cache to retain more exchanges.]", flowCap)
		if summary.Error != "" {
			notice = summary.Error
		}
		return &FlowView{
			Scheme:      cfg.Scheme,
			Host:        cfg.Host,
			StatusCode:  summary.StatusCode,
			DurationMs:  summary.DurationMs,
			RequestRaw:  reqRaw,
			ResponseRaw: notice,
			RespLength:  summary.Length,
			Error:       summary.Error,
		}, nil
	}
	return nil, fmt.Errorf("attack result %d is no longer retained", index)
}

// GetIntruderFlow opens a recent attack result for the latest attack run.
func (a *App) GetIntruderFlow(index int) (*FlowView, error) {
	a.intruderResultMu.Lock()
	runID := a.intruderRunID
	a.intruderResultMu.Unlock()
	return a.GetIntruderRunFlow(runID, index)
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

// IntruderSearchFilter defines full-text and attribute filters evaluated across
// retained Intruder attack results and captured Request/Response bodies.
type IntruderSearchFilter struct {
	Query      string `json:"query"`
	Regex      bool   `json:"regex"`
	Scope      string `json:"scope"`      // "", "all", "payload", "request", "response", "extracted"
	MatchOnly  bool   `json:"matchOnly"`  // only results where grepMatch matched
	HasExtract bool   `json:"hasExtract"` // only results with non-empty extracted values
	StatusExpr string `json:"statusExpr"` // comma-separated: "200, 3xx, !404, 200-299, err"
}

func matchIntruderStatusExpr(expr string, statusCode int, errMsg string) bool {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return true
	}
	parts := strings.Split(trimmed, ",")
	var positives []string
	for _, raw := range parts {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "!") {
			if matchStatusToken(tok[1:], statusCode, errMsg) {
				return false
			}
			continue
		}
		positives = append(positives, tok)
	}
	if len(positives) == 0 {
		return true
	}
	for _, tok := range positives {
		if matchStatusToken(tok, statusCode, errMsg) {
			return true
		}
	}
	return false
}

func matchStatusToken(tok string, statusCode int, errMsg string) bool {
	if tok == "err" || tok == "error" {
		return errMsg != "" || statusCode == 0
	}
	if len(tok) == 3 && strings.HasSuffix(tok, "xx") && tok[0] >= '1' && tok[0] <= '5' {
		base := int(tok[0]-'0') * 100
		return statusCode >= base && statusCode < base+100
	}
	if loStr, hiStr, ok := strings.Cut(tok, "-"); ok {
		lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
		hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
		return err1 == nil && err2 == nil && statusCode >= lo && statusCode <= hi
	}
	if code, err := strconv.Atoi(tok); err == nil {
		return statusCode == code
	}
	return false
}

// FilterIntruderRun filters retained Intruder results by grep/extract flags, status expressions,
// and full-text or regex search across payloads, extracted values, and Request/Response raw bodies.
func (a *App) FilterIntruderRun(runID int64, filter IntruderSearchFilter) ([]int, error) {
	query := strings.TrimSpace(filter.Query)
	var re *regexp.Regexp
	if query != "" && filter.Regex {
		var err error
		re, err = regexp.Compile("(?i)" + query)
		if err != nil {
			return nil, fmt.Errorf("invalid regex: %w", err)
		}
	}
	queryLower := strings.ToLower(query)

	a.intruderResultMu.Lock()
	var resultsCopy []intruder.Result
	var flowsCopy map[int]*FlowView
	var cfg IntruderConfig
	var runTotal int
	if run, ok := a.intruderRuns[runID]; ok {
		resultsCopy = make([]intruder.Result, len(run.results))
		copy(resultsCopy, run.results)
		cfg = run.config
		runTotal = max(run.total, len(run.results))
		flowsCopy = make(map[int]*FlowView, len(run.flows))
		for k, v := range run.flows {
			flowsCopy[k] = v
		}
	} else if runID == a.intruderRunID || runID == 0 {
		if runID == 0 {
			runID = a.intruderRunID
		}
		resultsCopy = make([]intruder.Result, len(a.intruderResults))
		copy(resultsCopy, a.intruderResults)
		cfg = a.intruderConfig
		runTotal = max(a.intruderTotal, len(a.intruderResults))
		flowsCopy = make(map[int]*FlowView, len(a.intruderFlows))
		for k, v := range a.intruderFlows {
			flowsCopy[k] = v
		}
	}
	a.intruderResultMu.Unlock()

	matchText := func(s string) bool {
		if query == "" {
			return true
		}
		if re != nil {
			return re.MatchString(s)
		}
		return strings.Contains(strings.ToLower(s), queryLower)
	}

	out := make([]int, 0, len(resultsCopy))
	scope := strings.ToLower(strings.TrimSpace(filter.Scope))
	if scope == "" {
		scope = "all"
	}
	var reqTmpl *intruder.Template
	if query != "" && (scope == "request" || scope == "all") && cfg.Template != "" {
		if t, err := intruder.Parse([]byte(cfg.Template), cfg.Marker); err == nil {
			reqTmpl = t
		}
	}

	seenIdx := make(map[int]struct{}, len(resultsCopy))
	checkAndAppend := func(r intruder.Result) {
		if _, dup := seenIdx[r.Index]; dup {
			return
		}
		seenIdx[r.Index] = struct{}{}
		if filter.MatchOnly && !r.Matched {
			return
		}
		extractedCombined := r.Extracted
		if len(r.ExtractedValues) > 0 {
			extractedCombined = strings.TrimSpace(strings.Join(r.ExtractedValues, " "))
		}
		if filter.HasExtract && extractedCombined == "" {
			return
		}
		if !matchIntruderStatusExpr(filter.StatusExpr, r.StatusCode, r.Error) {
			return
		}
		if query != "" {
			f := flowsCopy[r.Index]
			payloadStr := strings.Join(r.Payloads, " ")
			reqRaw := ""
			respRaw := ""
			if f != nil {
				reqRaw = f.RequestRaw
				respRaw = f.ResponseRaw
			} else if reqTmpl != nil {
				reqRaw = string(reqTmpl.Render(r.Payloads))
			}
			var hit bool
			switch scope {
			case "payload":
				hit = matchText(payloadStr)
			case "extracted":
				hit = matchText(extractedCombined)
			case "request":
				hit = matchText(reqRaw)
			case "response":
				hit = matchText(respRaw)
			default:
				hit = matchText(payloadStr) || matchText(extractedCombined) || matchText(r.Error) || matchText(reqRaw) || matchText(respRaw)
			}
			if !hit {
				return
			}
		}
		out = append(out, r.Index)
	}

	for _, r := range resultsCopy {
		checkAndAppend(r)
	}
	// Stream persisted SQLite rows whenever results exceeded the in-memory cap or only live in DB.
	if db := a.getWorkspaceDB(); db != nil && runID != 0 && (runTotal > len(resultsCopy) || len(resultsCopy) == 0) {
		afterIdx := -1
		if len(resultsCopy) > 0 && resultsCopy[len(resultsCopy)-1].Index == len(resultsCopy)-1 {
			afterIdx = resultsCopy[len(resultsCopy)-1].Index
		}
		const batchSize = 2000
		for {
			rows, err := db.ListIntruderResultsAfter(runID, afterIdx, batchSize)
			if err != nil || len(rows) == 0 {
				break
			}
			for _, row := range rows {
				checkAndAppend(toIntruderResult(row))
				afterIdx = row.Idx
			}
			if len(rows) < batchSize {
				break
			}
		}
	}
	return out, nil
}

// PauseIntruderRun freezes or resumes a specific running attack.
func (a *App) PauseIntruderRun(runID int64, paused bool) {
	a.intruderResultMu.Lock()
	var emittedStatus string
	run, ok := a.intruderRuns[runID]
	if ok && run.attack != nil && (run.status == "running" || run.status == "paused") {
		run.attack.SetPaused(paused)
		if paused {
			run.status = "paused"
		} else {
			run.status = "running"
		}
		emittedStatus = run.status
		if runID == a.intruderRunID {
			a.intruderStatus = run.status
		}
	}
	a.intruderResultMu.Unlock()
	if emittedStatus != "" && a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "intruder:run:status", IntruderRunStatusEvent{RunID: runID, Status: emittedStatus})
	}
}

// PauseIntruder freezes (true) or resumes (false) dispatching on the latest attack.
func (a *App) PauseIntruder(paused bool) {
	a.intruderResultMu.Lock()
	runID := a.intruderRunID
	hasRun := a.intruderRuns[runID] != nil
	a.intruderResultMu.Unlock()
	if hasRun {
		a.PauseIntruderRun(runID, paused)
		return
	}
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

// StopIntruderRun cancels one specific running attack.
func (a *App) StopIntruderRun(runID int64) {
	a.intruderResultMu.Lock()
	run, ok := a.intruderRuns[runID]
	var cancel context.CancelFunc
	var emittedStatus string
	if ok {
		cancel = run.cancel
		if run.status == "running" || run.status == "paused" {
			run.status = "stopped"
			emittedStatus = "stopped"
		}
		if runID == a.intruderRunID && (a.intruderStatus == "running" || a.intruderStatus == "paused") {
			a.intruderStatus = "stopped"
		}
	}
	a.intruderResultMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if emittedStatus != "" && a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "intruder:run:status", IntruderRunStatusEvent{RunID: runID, Status: emittedStatus})
	}
}

// CloseIntruderRun stops (if active) and removes a closed run tab/window from memory.
func (a *App) CloseIntruderRun(runID int64) {
	a.StopIntruderRun(runID)
	a.intruderResultMu.Lock()
	delete(a.intruderRuns, runID)
	kept := a.intruderRunOrder[:0]
	for _, id := range a.intruderRunOrder {
		if id != runID {
			kept = append(kept, id)
		}
	}
	a.intruderRunOrder = kept
	a.intruderResultMu.Unlock()
}

// StopIntruder cancels all running attacks.
func (a *App) StopIntruder() {
	a.attackMu.Lock()
	if a.attackCancel != nil {
		a.attackCancel()
		a.attackCancel = nil
	}
	a.attack = nil
	a.attackMu.Unlock()

	var cancels []context.CancelFunc
	a.intruderResultMu.Lock()
	for _, run := range a.intruderRuns {
		if run.cancel != nil {
			cancels = append(cancels, run.cancel)
		}
		if run.status == "running" || run.status == "paused" {
			run.status = "stopped"
		}
	}
	if a.intruderStatus == "running" || a.intruderStatus == "paused" {
		a.intruderStatus = "stopped"
	}
	a.intruderResultMu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func (a *App) buildAttack(cfg IntruderConfig) (*intruder.Attack, *intruder.Template, error) {
	tmpl, err := intruder.Parse([]byte(cfg.Template), cfg.Marker)
	if err != nil {
		return nil, nil, err
	}
	netCfg := a.GetNetworkSettings()
	var poolSpec *pool.Spec
	var poolLim *pool.Limiter
	if cfg.PoolID != "" {
		mgr := a.ensurePools()
		s := mgr.Get(cfg.PoolID)
		poolSpec = &s
		poolLim = mgr.Limiter(cfg.PoolID)
	}
	policy := proxy.NormalizeRedirectPolicy(cfg.RedirectPolicy, cfg.FollowRedirects)
	resolvedSets := cfg.resolvePayloads()
	var rv *intruder.ResolveVars
	for _, set := range resolvedSets {
		for _, p := range set {
			if strings.Contains(p, "{{") {
				if rv == nil {
					var genOAST func(param string) string
					if client := a.getOASTClient(); client != nil {
						genOAST = func(param string) string {
							_ = client.Start()
							tag := "intruder"
							if param != "" {
								tag = "intruder:" + param
							}
							return client.GeneratePayload(0, tag)
						}
					}
					rv = &intruder.ResolveVars{
						TargetScheme: cfg.Scheme,
						TargetHost:   cfg.Host,
						GenerateOAST: genOAST,
					}
				}
				break
			}
		}
		if rv != nil {
			break
		}
	}
	if rv != nil {
		for i, set := range resolvedSets {
			res := intruder.ResolveList(set, *rv)
			if len(res.Payloads) > 0 {
				resolvedSets[i] = res.Payloads
			}
		}
	}
	mw := a.outboundMiddleware()
	if len(cfg.MatchReplace) > 0 {
		mrSet := rules.NewSet()
		if err := mrSet.Replace(cfg.MatchReplace); err != nil {
			return nil, nil, err
		}
		mw = proxy.WrapMiddlewareRules(mw, mrSet)
	}
	att, err := intruder.NewAttack(tmpl, intruder.Config{
		Type:             intruder.AttackType(cfg.Type),
		Scheme:           cfg.Scheme,
		Host:             cfg.Host,
		Payloads:         resolvedSets,
		Concurrency:      cfg.Threads,
		Pool:             poolSpec,
		PoolLimiter:      poolLim,
		GrepMatch:        cfg.GrepMatch,
		ExtractGrep:      cfg.ExtractGrep,
		ExtractGreps:     cfg.ExtractGreps,
		ExtractRules:     cfg.ExtractRules,
		Chaining:         cfg.Chaining,
		DelayMs:          cfg.DelayMs,
		InsecureUpstream: netCfg.InsecureUpstream,
		UpstreamProxy:    netCfg.UpstreamProxy,
		FollowRedirects:  policy != proxy.RedirectPolicyNever,
		RedirectPolicy:   policy,
		MaxRedirects:     proxy.EffectiveMaxRedirects(cfg.MaxRedirects),
		ScopeCheck:       a.inScopeRedirectCheck(),
		RetryOnRateLimit: cfg.RetryOnRateLimit,
		Protocol:         cfg.Protocol,
		IncludeBaseline:  cfg.IncludeBaseline,
		MaxRequests:      cfg.MaxRequests,
		PreserveCL:       cfg.PreserveCL,
		Middleware:       mw,
		Encoder:          cfg.Encoder,
		InsertionContext: intruder.PayloadContext(cfg.InsertionContext),
		PayloadFlags:     cfg.PayloadFlags,
	})
	if err != nil {
		return nil, nil, err
	}
	return att, tmpl, nil
}
