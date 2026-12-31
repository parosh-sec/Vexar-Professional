package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/storage"
)

type scanRunState struct {
	mu         sync.Mutex
	task       activescan.Task
	cancel     context.CancelFunc
	runner     *activescan.Runner
	cfg        activescan.Config
	auditItems []activescan.AuditItem
	txs        []activescan.ScanTransaction
	events     []activescan.ScanEvent
	auditLog   []activescan.ScanAuditEntry
}

// ScanTxPage is a paginated result of scanner HTTP transactions.
type ScanTxPage struct {
	Items []activescan.ScanTransaction `json:"items"`
	Total int                          `json:"total"`
}

func (a *App) scanDB() *storage.DB {
	if a.store == nil {
		return nil
	}
	db, _ := a.store.Backend().(*storage.DB)
	return db
}

func (a *App) inScopeURL(rawURL string) bool {
	sc := a.GetScope()
	if !sc.Enabled {
		return true
	}
	if sc.Advanced {
		res := scope.MatchDetail(scope.Config{
			Enabled:  sc.Enabled,
			Advanced: sc.Advanced,
			Hosts:    sc.Hosts,
			Include:  sc.Include,
			Exclude:  sc.Exclude,
		}, rawURL)
		return res.InScope
	}
	if len(sc.Hosts) == 0 {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return true
	}
	m := scope.Matcher(sc.Hosts)
	return m == nil || m(u.Hostname())
}

func (a *App) ensureScanRuns() {
	if a.scanRuns == nil {
		a.scanRuns = make(map[string]*scanRunState)
	}
}

// StartActiveScan launches an active scan task over captured flows and/or a
// hand-built raw request. Async: returns the run id immediately; progress is
// pushed via "scanner:progress" events and findings via "scanner:finding".
func (a *App) StartActiveScan(cfg activescan.Config) (string, error) {
	seeds, err := a.scanSeeds(cfg)
	if err != nil {
		return "", err
	}
	if len(seeds) == 0 {
		return "", fmt.Errorf("no seed requests: provide flowIds or rawRequest")
	}
	for _, seed := range seeds {
		if err := activescan.ValidateForcedPoints(seed.Raw, cfg.ForcedPoints); err != nil {
			return "", err
		}
	}
	netCfg := a.GetNetworkSettings()
	var limiter *pool.Limiter
	if cfg.PoolID != "" {
		limiter = a.ensurePools().Limiter(cfg.PoolID)
	}
	// Resolve OAST domain fallback and per-probe correlated generator for blind
	// probes (SSRF/XXE/SQLi/EL/CMD) so callbacks map back to the exact endpoint,
	// check, and insertion point instead of one shared domain.
	oastDomain := cfg.OASTDomain
	var genOAST func(flowID int64, contextTag string) string
	if client := a.getOASTClient(); client != nil {
		if oastDomain == "" {
			genOAST = func(flowID int64, contextTag string) string {
				_ = client.Start()
				if contextTag == "" {
					contextTag = "activescan"
				} else {
					contextTag = "activescan:" + contextTag
				}
				return client.GeneratePayload(flowID, contextTag)
			}
		}
	}
	attackerHost := cfg.AttackerHost
	if attackerHost == "" {
		attackerHost = oastDomain
	}
	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: netCfg.InsecureUpstream,
		UpstreamProxy:    netCfg.UpstreamProxy,
		Tool:             "activescan",
		Middleware:       a.outboundMiddleware(),
	})

	a.scanMu.Lock()
	a.ensureScanRuns()
	a.scanSeq++
	seq := a.scanSeq
	id := strconv.Itoa(seq)
	name := cfg.Name
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Scan #%d — %s", seq, seeds[0].Host)
	}
	ctx, cancel := context.WithCancel(context.Background())
	scanType := cfg.ScanType
	if scanType == "" {
		if strings.TrimSpace(cfg.CrawlTaskID) != "" {
			scanType = "crawl_and_audit"
		} else {
			scanType = "audit_messages"
		}
	}
	nowMs := time.Now().UnixMilli()
	run := &scanRunState{
		task: activescan.Task{
			ID: id, Name: name, Target: seeds[0].Host, ScanType: scanType,
			Status: "queued", Stage: activescan.StatusQueued,
			Preset: cfg.Preset, CreatedAt: nowMs, StartedAt: nowMs,
		},
		cancel: cancel,
		cfg:    cfg,
	}
	a.scanRuns[id] = run
	a.scanOrder = append(a.scanOrder, id)
	for len(a.scanOrder) > 24 {
		oldest := a.scanOrder[0]
		if a.scanRuns[oldest].task.Status == "running" {
			break
		}
		delete(a.scanRuns, oldest)
		a.scanOrder = a.scanOrder[1:]
	}
	a.scanMu.Unlock()

	db := a.scanDB()
	if db != nil {
		_ = db.SaveScanTask(run.task, cfg)
	}

	var blindMu sync.Mutex
	var blindProbes []string
	seenInteractions := map[string]bool{}
	if client := a.getOASTClient(); client != nil {
		for _, in := range client.Store().List() {
			seenInteractions[in.ID] = true
		}
	}
	runner := &activescan.Runner{
		Sender:       sender,
		Limiter:      limiter,
		OASTDomain:   oastDomain,
		AttackerHost: attackerHost,
		GenerateOAST: genOAST,
		ScopeCheck: func(u string) bool {
			return a.inScopeURL(u)
		},
		BrowserVerifier: func(ctx context.Context, url string) (*crawler.VerifyResult, error) {
			var proxyAddr string
			if st := a.GetStatus(); st.Running {
				proxyAddr = st.Addr
			}
			return crawler.VerifyInBrowser(ctx, a.ca, proxyAddr, crawler.VerifyRequest{URL: url, WaitMs: 1500})
		},
		OnBlindProbeDetail: func(resolved, probeDomain string, seed activescan.SeedRequest, pt activescan.InsertionPoint, chk activescan.Check, txID int64) {
			entry := fmt.Sprintf("%s (oast=%s, tx=#%d, check=%s) @ %s '%s'", resolved, probeDomain, txID, chk.ID, pt.Location, pt.Name)
			blindMu.Lock()
			blindProbes = append(blindProbes, entry)
			blindMu.Unlock()
		},
		OnCanary: func(token, sourceURL, param string) {
			if a.scanner != nil {
				a.scanner.TrackCanary(token, sourceURL, param)
			}
		},
		OnAuditItem: func(item activescan.AuditItem) {
			item.TaskID = id
			run.mu.Lock()
			replaced := false
			for i := range run.auditItems {
				if run.auditItems[i].ID == item.ID {
					if item.RawRequest == "" {
						item.RawRequest = run.auditItems[i].RawRequest
						item.Method = run.auditItems[i].Method
						item.URL = run.auditItems[i].URL
						item.Host = run.auditItems[i].Host
						item.Scheme = run.auditItems[i].Scheme
						item.Points = run.auditItems[i].Points
						item.ApplicableChecks = run.auditItems[i].ApplicableChecks
						item.SkippedChecks = run.auditItems[i].SkippedChecks
					}
					if item.BaseStatus == 0 {
						item.BaseStatus = run.auditItems[i].BaseStatus
						item.BaseResponseRaw = run.auditItems[i].BaseResponseRaw
					}
					run.auditItems[i] = item
					replaced = true
					break
				}
			}
			if !replaced {
				run.auditItems = append(run.auditItems, item)
			}
			run.mu.Unlock()
			if db != nil {
				_ = db.SaveScanAuditItem(item)
			}
		},
		OnTransaction: func(tx activescan.ScanTransaction) {
			tx.TaskID = id
			run.mu.Lock()
			if len(run.txs) < 5000 {
				run.txs = append(run.txs, tx)
			}
			run.mu.Unlock()
			if db != nil {
				_ = db.InsertScanTransaction(tx)
			}
			if tx.TxID%5 == 0 || tx.State != "received" {
				a.emit("scanner:tx", tx.TaskID)
			}
		},
		OnEvent: func(ev activescan.ScanEvent) {
			ev.TaskID = id
			run.mu.Lock()
			if len(run.events) < 1000 {
				run.events = append(run.events, ev)
			}
			run.mu.Unlock()
			if db != nil {
				_ = db.InsertScanEvent(ev)
			}
		},
		OnAuditLog: func(entry activescan.ScanAuditEntry) {
			entry.TaskID = id
			run.mu.Lock()
			run.auditLog = append(run.auditLog, entry)
			run.mu.Unlock()
			if db != nil {
				_ = db.InsertScanAuditEntry(entry)
			}
		},
		OnFinding: func(f scanner.Finding) {
			if a.scanner != nil {
				a.scanner.AddDetailed(f)
			}
			a.emit("scanner:finding", f)
		},
		OnProgress: func(t activescan.Task) {
			a.scanMu.Lock()
			cur := a.scanRuns[id]
			a.scanMu.Unlock()
			if cur != nil {
				cur.mu.Lock()
				cur.task = t
				cur.mu.Unlock()
			}
			if db != nil && (t.Done%15 == 0 || t.Status != "running") {
				_ = db.SaveScanTask(t, cfg)
			}
			if t.Done%10 == 0 || t.Status != "running" {
				a.emit("scanner:progress", t)
			}
		},
	}
	a.scanMu.Lock()
	run.runner = runner
	initialTask := run.task
	a.scanMu.Unlock()
	go func() {
		defer cancel()
		runner.Run(ctx, &initialTask, cfg, seeds)
		a.scanMu.Lock()
		cur := a.scanRuns[id]
		a.scanMu.Unlock()
		if cur != nil {
			cur.mu.Lock()
			cur.task = initialTask
			cur.mu.Unlock()
		}
		a.correlateBlindSSRF(run, seenInteractions, blindSnapshot(&blindMu, &blindProbes), seeds)
		run.mu.Lock()
		finalSnap := run.task
		run.mu.Unlock()
		if db != nil {
			_ = db.SaveScanTask(finalSnap, cfg)
		}
		a.emit("scanner:progress", finalSnap)
	}()
	return id, nil
}

func blindSnapshot(mu *sync.Mutex, probes *[]string) []string {
	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), (*probes)...)
}

// correlateBlindSSRF polls OAST briefly for callbacks from blind SSRF
// probes sent during the run and records a finding on the first match.
func (a *App) correlateBlindSSRF(run *scanRunState, seen map[string]bool, probes []string, seeds []activescan.SeedRequest) {
	if len(probes) == 0 {
		return
	}
	client := a.getOASTClient()
	if client == nil {
		return
	}
	for attempt := 0; attempt < 4; attempt++ {
		_ = client.PollOnce()
		for _, in := range client.Store().List() {
			if seen[in.ID] || in.RuleID != "activescan" {
				continue
			}
			title, ruleID := "Server-side request forgery (blind, OAST)", "active-ssrf-blind"
			if strings.Contains(probes[0], "<!DOCTYPE") {
				title, ruleID = "XML external entity injection (blind, OAST)", "active-xxe-blind"
			} else if kind := activescan.BlindJWTHeaderKind(probes[0]); kind != "" {
				title, ruleID = "JWT "+kind+" header injection (blind, OAST)", "active-jwt-"+kind
			}
			f := scanner.Finding{
				RuleID:           ruleID,
				Severity:         scanner.High,
				Title:            title,
				Detail:           "OAST callback " + in.CorrelationID + " (" + string(in.Protocol) + " from " + in.RemoteAddr + ") matched blind probe " + probes[0] + ".",
				Host:             seeds[0].Host,
				URL:              seeds[0].URL,
				FlowID:           seeds[0].FlowID,
				Confidence:       "certain",
				ConfidenceReason: "Out-of-band callback received for embedded OAST domain.",
				Kind:             "active",
			}
			if a.scanner != nil {
				if _, inserted, _ := a.scanner.AddDetailed(f); inserted {
					a.scanMu.Lock()
					run.task.Findings++
					snap := run.task
					a.scanMu.Unlock()
					a.emit("scanner:finding", f)
					a.emit("scanner:progress", snap)
					return
				}
			}
			a.emit("scanner:finding", f)
			a.scanMu.Lock()
			snap := run.task
			a.scanMu.Unlock()
			a.emit("scanner:progress", snap)
			return
		}
		time.Sleep(2 * time.Second)
	}
}

func (a *App) scanSeeds(cfg activescan.Config) ([]activescan.SeedRequest, error) {
	var seeds []activescan.SeedRequest
	// Crawl & Audit: seed from a crawl task's captured requests.
	if strings.TrimSpace(cfg.CrawlTaskID) != "" {
		maxSeeds := cfg.MaxSeeds
		if maxSeeds <= 0 {
			maxSeeds = 100
		}
		a.crawlMu.Lock()
		var list []*TaskFlowRecord
		if st := a.crawlTasks[cfg.CrawlTaskID]; st != nil {
			list = st.log
		} else if cfg.CrawlTaskID == "default" {
			list = a.crawlLog
		}
		a.crawlMu.Unlock()
		for _, rec := range list {
			if len(seeds) >= maxSeeds {
				break
			}
			if rec.RequestRaw == "" {
				continue
			}
			scheme, host := "https", ""
			if u, err := url.Parse(rec.Summary.URL); err == nil && u.Host != "" {
				scheme, host = u.Scheme, u.Host
			}
			seeds = append(seeds, activescan.SeedRequest{
				FlowID: rec.Summary.FlowID, Scheme: scheme, Host: host, URL: rec.Summary.URL,
				Raw: []byte(rec.RequestRaw),
			})
		}
		if len(seeds) == 0 {
			return nil, fmt.Errorf("crawl task %q has no usable entries", cfg.CrawlTaskID)
		}
	}
	for _, fid := range cfg.FlowIDs {
		if a.store == nil {
			return nil, fmt.Errorf("history store unavailable")
		}
		fl, ok := a.store.Get(fid)
		if !ok {
			return nil, fmt.Errorf("flow #%d not found", fid)
		}
		seeds = append(seeds, activescan.SeedRequest{
			FlowID: fl.ID, Scheme: fl.Scheme, Host: fl.Host, URL: fl.URL,
			Raw: append([]byte(nil), fl.Request.Raw...),
		})
	}
	if strings.TrimSpace(cfg.RawRequest) != "" {
		scheme := cfg.Scheme
		if scheme == "" {
			scheme = "https"
		}
		seeds = append(seeds, activescan.SeedRequest{
			Scheme: scheme, Host: cfg.Host, Raw: []byte(cfg.RawRequest),
		})
	}
	return seeds, nil
}

// StopActiveScan cancels a running scan task.
func (a *App) StopActiveScan(id string) error {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	run, ok := a.scanRuns[id]
	if !ok {
		return fmt.Errorf("scan %q not found", id)
	}
	if run.cancel != nil {
		run.cancel()
	}
	return nil
}

// PauseActiveScan pauses or resumes a running/paused active scan task.
func (a *App) PauseActiveScan(id string, paused bool) error {
	a.scanMu.Lock()
	run, ok := a.scanRuns[id]
	if !ok {
		a.scanMu.Unlock()
		return fmt.Errorf("scan %q not found", id)
	}
	runner := run.runner
	run.mu.Lock()
	status := run.task.Status
	run.mu.Unlock()
	a.scanMu.Unlock()
	if status == "done" || status == "stopped" || status == "failed" {
		return fmt.Errorf("scan %q already finished (%s)", id, status)
	}
	if runner == nil {
		return fmt.Errorf("scan %q runner not active", id)
	}
	runner.SetPaused(paused)
	return nil
}

// ListActiveScans returns recent scan tasks, newest first (merging live + persisted).
func (a *App) ListActiveScans() []activescan.Task {
	a.scanMu.Lock()
	out := make([]activescan.Task, 0, len(a.scanOrder))
	seen := make(map[string]bool, len(a.scanOrder))
	for i := len(a.scanOrder) - 1; i >= 0; i-- {
		if run, ok := a.scanRuns[a.scanOrder[i]]; ok {
			run.mu.Lock()
			tk := run.task
			run.mu.Unlock()
			out = append(out, tk)
			seen[tk.ID] = true
		}
	}
	a.scanMu.Unlock()

	if db := a.scanDB(); db != nil {
		if snaps, err := db.ListScanTasks(50); err == nil {
			for _, sn := range snaps {
				if !seen[sn.Task.ID] {
					if activescan.IsActiveStatus(sn.Task.Status) {
						sn.Task.Status = "stopped"
						sn.Task.Stage = activescan.StatusCancelled
					}
					out = append(out, sn.Task)
				}
			}
		}
	}
	return out
}

// GetActiveScanDetail returns the full task snapshot (task, config, audit items, events, audit log).
func (a *App) GetActiveScanDetail(id string) (activescan.TaskSnapshot, error) {
	a.scanMu.Lock()
	run, ok := a.scanRuns[id]
	a.scanMu.Unlock()
	if ok {
		run.mu.Lock()
		snap := activescan.TaskSnapshot{
			Task:       run.task,
			Config:     run.cfg,
			AuditItems: append([]activescan.AuditItem(nil), run.auditItems...),
			Events:     append([]activescan.ScanEvent(nil), run.events...),
			AuditLog:   append([]activescan.ScanAuditEntry(nil), run.auditLog...),
		}
		run.mu.Unlock()
		return snap, nil
	}
	if db := a.scanDB(); db != nil {
		if snaps, err := db.ListScanTasks(100); err == nil {
			for _, sn := range snaps {
				if sn.Task.ID == id {
					sn.AuditItems, _ = db.ListScanAuditItems(id)
					sn.Events, _ = db.ListScanEvents(id, 500)
					sn.AuditLog, _ = db.ListScanAuditLog(id, 200)
					return sn, nil
				}
			}
		}
	}
	return activescan.TaskSnapshot{}, fmt.Errorf("scan %q not found", id)
}

// ListScanTransactions returns filtered scanner HTTP transactions for a task.
func (a *App) ListScanTransactions(id, search, host, method, checkID, phase, state string, statusCode, limit, offset int) (ScanTxPage, error) {
	if db := a.scanDB(); db != nil {
		items, total, err := db.ListScanTransactions(id, search, host, method, checkID, phase, state, statusCode, limit, offset)
		if err == nil && (total > 0 || a.getScanRun(id) == nil) {
			return ScanTxPage{Items: items, Total: total}, nil
		}
	}
	run := a.getScanRun(id)
	if run == nil {
		return ScanTxPage{}, nil
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	var filtered []activescan.ScanTransaction
	q := strings.ToLower(strings.TrimSpace(search))
	for i := len(run.txs) - 1; i >= 0; i-- {
		tx := run.txs[i]
		if q != "" && !strings.Contains(strings.ToLower(tx.URL+" "+tx.Payload+" "+tx.CheckTitle+" "+tx.PointName+" "+tx.Error), q) {
			continue
		}
		if host != "" && tx.Host != host {
			continue
		}
		if method != "" && !strings.EqualFold(tx.Method, method) {
			continue
		}
		if checkID != "" && tx.CheckID != checkID {
			continue
		}
		if phase != "" && tx.Phase != phase {
			continue
		}
		if state != "" && tx.State != state {
			continue
		}
		if statusCode > 0 && tx.Status != statusCode {
			continue
		}
		tx.RawRequest = ""
		tx.RawResponse = ""
		filtered = append(filtered, tx)
	}
	total := len(filtered)
	if offset > total {
		return ScanTxPage{Total: total}, nil
	}
	end := total
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	return ScanTxPage{Items: filtered[offset:end], Total: total}, nil
}

// GetScanTransaction returns one transaction's full request/response (masked by default).
func (a *App) GetScanTransaction(id string, txID int64, unmask bool) (activescan.ScanTransaction, error) {
	var tx activescan.ScanTransaction
	var found bool
	if db := a.scanDB(); db != nil {
		if got, ok, err := db.GetScanTransaction(id, txID); err == nil && ok {
			tx, found = got, true
		}
	}
	if !found {
		if run := a.getScanRun(id); run != nil {
			run.mu.Lock()
			for _, item := range run.txs {
				if item.TxID == txID {
					tx = item
					found = true
					break
				}
			}
			run.mu.Unlock()
		}
	}
	if !found {
		return activescan.ScanTransaction{}, fmt.Errorf("transaction #%d not found", txID)
	}
	if !unmask {
		tx.RawRequest = activescan.MaskSensitiveHeaders(tx.RawRequest)
	}
	return tx, nil
}

// PreviewScanPoints returns discovered insertion points and scope status for launcher preview.
func (a *App) PreviewScanPoints(rawRequest string, flowIDs []int64, cfg activescan.Config) ([]activescan.AuditItem, error) {
	cfg.RawRequest = rawRequest
	cfg.FlowIDs = flowIDs
	seeds, err := a.scanSeeds(cfg)
	if err != nil {
		return nil, err
	}
	out := make([]activescan.AuditItem, 0, len(seeds))
	for i, s := range seeds {
		pts := activescan.DiscoverPointsForSeed(s.Raw, s.FlowID, cfg)
		out = append(out, activescan.AuditItem{
			ID:         fmt.Sprintf("preview-%d", i+1),
			FlowID:     s.FlowID,
			Method:     firstWord(string(s.Raw)),
			URL:        s.URL,
			Host:       s.Host,
			Scheme:     s.Scheme,
			RawRequest: string(s.Raw),
			Points:     pts,
			Status:     map[bool]string{true: "in_scope", false: "out_of_scope"}[a.inScopeURL(s.URL)],
		})
	}
	return out, nil
}

// SetActiveScanPool switches the resource pool on a running/paused scan task.
func (a *App) SetActiveScanPool(id, poolID string) error {
	run := a.getScanRun(id)
	if run == nil || run.runner == nil {
		return fmt.Errorf("scan %q not active", id)
	}
	lim := a.ensurePools().Limiter(poolID)
	run.runner.SetLimiter(lim)
	return nil
}

// ConsolidateScanFlows deduplicates flow IDs by method, host, path, and sorted
// query parameter names, preserving order and returning representative IDs.
func (a *App) ConsolidateScanFlows(flowIDs []int64) []int64 {
	seen := make(map[string]bool, len(flowIDs))
	out := make([]int64, 0, len(flowIDs))
	for _, id := range flowIDs {
		fl, ok := a.store.Get(id)
		if !ok {
			continue
		}
		p := fl.Path
		var keys []string
		if idx := strings.IndexByte(p, '?'); idx >= 0 {
			if vals, err := url.ParseQuery(p[idx+1:]); err == nil {
				for k := range vals {
					keys = append(keys, k)
				}
				sort.Strings(keys)
			}
			p = p[:idx]
		}
		sig := strings.ToUpper(fl.Method) + "|" + strings.ToLower(fl.Host) + "|" + p + "|" + strings.Join(keys, ",")
		if seen[sig] {
			continue
		}
		seen[sig] = true
		out = append(out, id)
	}
	return out
}

// AddFlowsToScan starts a continuation scan inheriting the exact configuration
// snapshot of an existing scan task while keeping the original task immutable.
func (a *App) AddFlowsToScan(taskID string, flowIDs []int64) (string, error) {
	if len(flowIDs) == 0 {
		return "", fmt.Errorf("no flowIds provided")
	}
	var baseCfg activescan.Config
	var baseName string
	if run := a.getScanRun(taskID); run != nil {
		run.mu.Lock()
		baseCfg = run.cfg
		baseName = run.task.Name
		run.mu.Unlock()
	} else if db, _ := a.store.Backend().(*storage.DB); db != nil {
		if snaps, err := db.ListScanTasks(50); err == nil {
			for _, s := range snaps {
				if s.Task.ID == taskID {
					baseCfg = s.Config
					baseName = s.Task.Name
					break
				}
			}
		}
	}
	if baseName == "" {
		return "", fmt.Errorf("scan task %q not found", taskID)
	}
	baseCfg.FlowIDs = flowIDs
	baseCfg.RawRequest = ""
	baseCfg.Name = fmt.Sprintf("%s (+%d)", baseName, len(flowIDs))
	return a.StartActiveScan(baseCfg)
}

func (a *App) getScanRun(id string) *scanRunState {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	return a.scanRuns[id]
}

func firstWord(s string) string {
	if i := strings.IndexByte(s, ' '); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return "GET"
}

// GetActiveScanChecks returns the active-check catalog.
func (a *App) GetActiveScanChecks() []activescan.CheckMeta {
	out := make([]activescan.CheckMeta, 0)
	for _, c := range activescan.AllChecks() {
		out = append(out, activescan.MetaOf(c))
	}
	return out
}

// GetActiveScanPresets returns the scan presets.
func (a *App) GetActiveScanPresets() []activescan.Preset {
	return activescan.Presets()
}

func (a *App) scanConfigStore() *activescan.ConfigStore {
	path := os.Getenv("VEXAR_SCAN_CONFIGS_FILE")
	if path == "" {
		path = filepath.Join(configDir(), "scan-configs.json")
	}
	return &activescan.ConfigStore{Path: path}
}

// SaveScanConfig persists a named scan configuration in the configuration library.
func (a *App) SaveScanConfig(name string, cfg activescan.Config) (activescan.SavedConfig, error) {
	return a.scanConfigStore().Save(name, cfg)
}

// ListScanConfigs returns saved scan configurations.
func (a *App) ListScanConfigs() ([]activescan.SavedConfig, error) {
	return a.scanConfigStore().List()
}

// DeleteScanConfig removes a saved scan configuration.
func (a *App) DeleteScanConfig(name string) error {
	return a.scanConfigStore().Delete(name)
}

// --- Live active scanning (opt-in per target, default off) ----------------

// LiveScanTarget is the desktop alias for the shared activescan type.
// Targets are persisted to live-scan-targets.json.
type LiveScanTarget = activescan.LiveScanTarget

func liveScanFilePath() string {
	if p := os.Getenv("VEXAR_LIVE_SCAN_FILE"); p != "" {
		return p
	}
	return filepath.Join(configDir(), "live-scan-targets.json")
}

func (a *App) ensureLiveLoadedLocked() {
	if a.liveTargets == nil {
		a.liveTargets = map[string]LiveScanTarget{}
	}
	if a.liveSeen == nil {
		a.liveSeen = map[string]bool{}
	}
	if a.liveLoaded {
		return
	}
	a.liveLoaded = true
	data, err := os.ReadFile(liveScanFilePath())
	if err != nil {
		return
	}
	var list []LiveScanTarget
	if json.Unmarshal(data, &list) == nil {
		for _, t := range list {
			a.liveTargets[liveHostKey(t.Host)] = t
		}
	}
}

func liveHostKey(hostport string) string {
	return activescan.HostKey(hostport)
}

func (a *App) saveLiveTargetsLocked() {
	list := make([]LiveScanTarget, 0, len(a.liveTargets))
	for _, t := range a.liveTargets {
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Host < list[j].Host })
	path := liveScanFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o600)
}

// SetLiveScanTarget enables (or updates) automatic active auditing for a host.
func (a *App) SetLiveScanTarget(t LiveScanTarget) error {
	if strings.TrimSpace(t.Host) == "" {
		return fmt.Errorf("live scan target host is required")
	}
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	a.ensureLiveLoadedLocked()
	t.Host = liveHostKey(t.Host)
	if strings.TrimSpace(t.Preset) != "" {
		t.Preset = activescan.PresetByID(t.Preset).ID
	}
	a.liveTargets[t.Host] = t
	a.saveLiveTargetsLocked()
	return nil
}

// RemoveLiveScanTarget disables automatic auditing for a host.
func (a *App) RemoveLiveScanTarget(host string) error {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	a.ensureLiveLoadedLocked()
	delete(a.liveTargets, liveHostKey(host))
	a.saveLiveTargetsLocked()
	return nil
}

// ListLiveScanTargets returns configured live-scan targets.
func (a *App) ListLiveScanTargets() []LiveScanTarget {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	a.ensureLiveLoadedLocked()
	out := make([]LiveScanTarget, 0, len(a.liveTargets))
	for _, t := range a.liveTargets {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// scanFingerprint consolidates captures of the same request shape
// (method + host + path + parameter names) to avoid duplicate scans.
func scanFingerprint(f *proxy.Flow) string {
	return activescan.ScanFingerprint(f.Method, f.Host, f.Path, activescan.DiscoverPoints(f.Request.Raw))
}

// maybeLiveScan enqueues an automatic audit for flows whose host has a live
// target, deduplicated by request-shape fingerprint. Called from the store
// subscription for every captured flow; cheap when no targets are configured.
func (a *App) maybeLiveScan(f *proxy.Flow) {
	if f == nil || f.Error != "" || len(f.Request.Raw) == 0 {
		return
	}
	a.liveMu.Lock()
	a.ensureLiveLoadedLocked()
	_, ok := a.liveTargets[liveHostKey(f.Host)]
	if !ok {
		a.liveMu.Unlock()
		return
	}
	fp := scanFingerprint(f)
	if a.liveSeen[fp] {
		a.liveMu.Unlock()
		return
	}
	if len(a.liveSeen) >= 8192 {
		a.liveSeen = map[string]bool{} // bounded: reset dedup memory under flood
	}
	a.liveSeen[fp] = true
	if a.liveCh == nil {
		a.liveCh = make(chan int64, 8)
	}
	if !a.liveWorkerStarted {
		a.liveWorkerStarted = true
		go a.liveScanWorker()
	}
	ch := a.liveCh
	a.liveMu.Unlock()
	select {
	case ch <- f.ID:
	default:
		// Queue full: drop rather than stall capture. The shape is marked
		// seen, so a later identical capture will not retry — deliberate
		// trade-off to keep proxying responsive under load.
	}
}

func (a *App) liveScanWorker() {
	for fid := range a.liveCh {
		fl, ok := a.store.Get(fid)
		if !ok {
			continue
		}
		a.liveMu.Lock()
		target, enabled := a.liveTargets[liveHostKey(fl.Host)]
		a.liveMu.Unlock()
		if !enabled {
			continue
		}
		cfg := activescan.Config{
			FlowIDs:        []int64{fid},
			Preset:         target.Preset,
			Checks:         target.Checks,
			PoolID:         target.PoolID,
			Concurrency:    target.Concurrency,
			RequestsPerSec: target.RequestsPerSec,
			Name:           "Live scan — " + fl.Host,
		}
		if _, err := a.StartActiveScan(cfg); err != nil {
			a.emit("scanner:progress", map[string]any{"error": err.Error(), "flowId": fid})
		}
	}
}
