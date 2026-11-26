package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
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
	PreserveCL      bool   `json:"preserveCL,omitempty"`
}

func toRepeaterTabView(t *repeater.Tab) *RepeaterTabView {
	isBin := isBinaryBytes(t.Raw)
	var b64 string
	if isBin {
		b64 = base64.StdEncoding.EncodeToString(t.Raw)
	}
	return &RepeaterTabView{
		ID: t.ID, Name: t.Name, Scheme: t.Scheme, Host: t.Host, Raw: string(t.Raw),
		RawBase64: b64, IsBinary: isBin, Group: t.Group,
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
	runID := time.Now().UnixNano()
	a.intruderResultMu.Lock()
	a.intruderGeneration++
	generation := a.intruderGeneration
	a.intruderRunID = runID
	a.intruderTotal = 0
	a.intruderConfig = cfg
	a.intruderStatus = "running"
	a.intruderResults = nil
	a.intruderFlows = make(map[int]*FlowView)
	a.intruderOrder = nil
	a.intruderResultMu.Unlock()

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
			if a.intruderGeneration != generation {
				a.intruderResultMu.Unlock()
				continue
			}
			res.Flow = nil // full messages are fetched only when a result is selected
			a.intruderTotal++
			if len(a.intruderResults) < inMemIntruderCap {
				a.intruderResults = append(a.intruderResults, res)
			}
			if db != nil {
				pendingRows = append(pendingRows, storage.IntruderResultRow{
					RunID:      runID,
					Idx:        res.Index,
					Payloads:   res.Payloads,
					StatusCode: res.StatusCode,
					Length:     res.Length,
					DurationMs: res.DurationMs,
					Matched:    res.Matched,
					Extracted:  res.Extracted,
					ExtractedM: res.ExtractedValues,
					Error:      res.Error,
				})
			}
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
			if len(pendingRows) >= 32 {
				flushRows()
			}
			wruntime.EventsEmit(a.ctx, "intruder:result", res)
		}
		flushRows()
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
