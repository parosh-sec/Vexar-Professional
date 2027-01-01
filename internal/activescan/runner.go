package activescan

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// Runner executes scan tasks. Sender and Limiter are required; the limiter
// may be nil, in which case Concurrency/RPS from the config are applied
// ad-hoc. Callbacks may be nil.
type Runner struct {
	Sender     *proxy.Sender
	Limiter    *pool.Limiter
	OnFinding  func(scanner.Finding)
	OnProgress func(Task)
	// OnCanary registers a stored-XSS canary token with the passive
	// scanner so later flows reflecting it raise a finding.
	OnCanary func(token, sourceURL, param string)
	// OASTDomain / AttackerHost resolve {{OAST}} / {{ATTACKER_HOST}}
	// tokens in payloads. When GenerateOAST is set, every blind probe gets
	// its own unique correlated subdomain tied to (flowID, checkID:loc:param).
	// Payloads whose tokens cannot be resolved are skipped, never sent literally.
	OASTDomain   string
	AttackerHost string
	GenerateOAST func(flowID int64, contextTag string) string
	// OnBlindProbe fires after a resolved OAST-bearing probe is sent, so
	// the launcher can correlate later callbacks into findings.
	OnBlindProbe func(resolvedPayload string, pt InsertionPoint)
	// OnBlindProbeDetail receives full attribution metadata for each blind probe.
	OnBlindProbeDetail func(resolvedPayload, oastDomain string, seed SeedRequest, pt InsertionPoint, chk Check, txID int64)
	// BrowserVerifier runs a headless-browser navigation for Browser
	// checks. Nil disables browser checks entirely.
	BrowserVerifier func(ctx context.Context, url string) (*crawler.VerifyResult, error)
	// ScopeCheck, when set, enforces scope before any HTTP request is dispatched.
	ScopeCheck func(rawURL string) bool
	// CustomChecks supplies reusable declarative JSON checks merged with Config.CustomChecks.
	CustomChecks []CustomCheckTemplate
	// Observability callbacks for persistent task workspace & logger.
	OnTransaction func(ScanTransaction)
	OnEvent       func(ScanEvent)
	OnAuditLog    func(ScanAuditEntry)
	OnAuditItem   func(AuditItem)

	ctrlMu     sync.Mutex
	emitMu     sync.Mutex
	paused     bool
	resumeCh   chan struct{}
	activeMu   *sync.Mutex
	activeTask *Task

	limiterMu  sync.RWMutex
	activeLim  *pool.Limiter
	runStart   time.Time
	txSeq      atomic.Int64
	eventSeq   atomic.Int64
	auditSeq   atomic.Int64
	totalDurMs atomic.Int64

	wafMu            sync.Mutex
	wafTripped       bool
	wafReason        string
	wafCancel        context.CancelFunc
	consec429        int
	consec403        int
	last403Len       int
	waf403ByCheck    map[string]int
	wafLast403Len    map[string]int
	wafBlockedChecks map[string]bool
	authFailCount    int
	csrfWarned       bool
	csrfMu           sync.Mutex
	csrfStates       map[string]*csrfSeedState
	autoRefreshCSRF  bool
	seenOrigins      sync.Map
	scanSeeds        []SeedRequest
}

type txMeta struct {
	AuditItemID string
	CheckID     string
	CheckTitle  string
	PointID     string
	PointType   string
	PointName   string
	Phase       string
}

type seedPlan struct {
	auditItemID  string
	seed         SeedRequest
	points       []InsertionPoint
	base         *ProbeResult
	browserClean bool
}

// SetLimiter switches the active resource-pool limiter for future dispatches.
func (r *Runner) SetLimiter(lim *pool.Limiter) {
	if r == nil || lim == nil {
		return
	}
	r.limiterMu.Lock()
	r.activeLim = lim
	r.limiterMu.Unlock()
	r.ctrlMu.Lock()
	t := r.activeTask
	mu := r.activeMu
	r.ctrlMu.Unlock()
	if t != nil && mu != nil {
		spec := lim.Spec()
		mu.Lock()
		t.PoolID = spec.ID
		t.PoolName = spec.Name
		t.MaxConcurrency = lim.Cap()
		t.RequestsPerSec = spec.RequestsPerSec
		t.MinDelayMs = spec.MinDelayMs
		taskID := t.ID
		mu.Unlock()
		r.emitEvent(taskID, "pool_changed", "info", "Resource pool updated to "+spec.Name, "", "", "", 0)
		r.progress(t)
	}
}

func (r *Runner) currentLimiter() *pool.Limiter {
	r.limiterMu.RLock()
	lim := r.activeLim
	r.limiterMu.RUnlock()
	if lim != nil {
		return lim
	}
	return r.Limiter
}

func (r *Runner) emitEvent(taskID, kind, level, msg, detail, checkID, auditItemID string, txID int64) {
	if r.OnEvent == nil {
		return
	}
	ev := ScanEvent{
		ID:          r.eventSeq.Add(1),
		TaskID:      taskID,
		Timestamp:   time.Now().UnixMilli(),
		Kind:        kind,
		Level:       level,
		Message:     msg,
		Detail:      detail,
		CheckID:     checkID,
		AuditItemID: auditItemID,
		TxID:        txID,
	}
	r.OnEvent(ev)
}

// Run executes the scan to completion (or ctx cancellation), updating task
// progress and emitting findings. Safe for concurrent use across seeds and
// points; probes within one check run sequentially so analyzers can stop
// early on a confirmed finding.
func (r *Runner) Run(ctx context.Context, task *Task, cfg Config, seeds []SeedRequest) {
	preset := PresetByID(cfg.Preset)
	// Resolve JWT confusion keys (explicit PEM + optional JWKS fetch).
	if cfg.JWTPublicKeyPEM != "" {
		cfg.JWTPublicKeys = append(cfg.JWTPublicKeys, cfg.JWTPublicKeyPEM)
	}
	if cfg.JWKSURL != "" {
		if ks, err := fetchJWKSKeys(ctx, cfg.JWKSURL); err == nil {
			cfg.JWTPublicKeys = append(cfg.JWTPublicKeys, ks...)
		}
	}
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	r.seenOrigins = sync.Map{}

	var mu sync.Mutex
	r.wafMu.Lock()
	r.wafTripped = false
	r.wafReason = ""
	r.wafCancel = runCancel
	r.consec429 = 0
	r.consec403 = 0
	r.last403Len = -1
	r.waf403ByCheck = map[string]int{}
	r.wafLast403Len = map[string]int{}
	r.wafBlockedChecks = map[string]bool{}
	r.authFailCount = 0
	r.csrfWarned = false
	r.wafMu.Unlock()
	r.csrfMu.Lock()
	r.csrfStates = map[string]*csrfSeedState{}
	r.autoRefreshCSRF = !cfg.DisableAutoRefreshCSRF
	r.csrfMu.Unlock()

	r.ctrlMu.Lock()
	r.activeMu = &mu
	r.activeTask = task
	if r.paused {
		task.Status = "paused"
	} else {
		task.Status = "running"
	}
	r.ctrlMu.Unlock()
	defer func() {
		r.ctrlMu.Lock()
		r.activeMu = nil
		r.activeTask = nil
		r.ctrlMu.Unlock()
		r.wafMu.Lock()
		r.wafCancel = nil
		r.wafMu.Unlock()
	}()

	checks := ChecksFor(cfg)
	if len(r.CustomChecks) > 0 || len(cfg.CustomChecks) > 0 {
		merged := make([]CustomCheckTemplate, 0, len(r.CustomChecks)+len(cfg.CustomChecks))
		merged = append(merged, r.CustomChecks...)
		merged = append(merged, cfg.CustomChecks...)
		for _, tpl := range merged {
			chk, err := CompileCustomCheck(tpl)
			if err != nil {
				r.emitEvent(task.ID, "custom_check_error", "warn", fmt.Sprintf("Skipped invalid custom check %q: %v", tpl.ID, err), "", tpl.ID, "", 0)
				continue
			}
			checks = append(checks, chk)
		}
	}
	if r.BrowserVerifier == nil {
		filtered := checks[:0]
		for _, c := range checks {
			if !c.Browser {
				filtered = append(filtered, c)
			}
		}
		checks = filtered
	}
	if len(checks) == 0 {
		mu.Lock()
		task.Status = "done"
		mu.Unlock()
		r.progress(task)
		return
	}
	limiter := r.Limiter
	if limiter == nil {
		limiter = pool.NewLimiter(pool.Spec{
			Concurrency:    cfg.Concurrency,
			RequestsPerSec: cfg.RequestsPerSec,
			MinDelayMs:     cfg.MinDelayMs,
			JitterMs:       cfg.JitterMs,
		})
	}
	r.limiterMu.Lock()
	r.activeLim = limiter
	r.limiterMu.Unlock()
	r.runStart = time.Now()
	conc := limiter.Cap()
	if cfg.PoolID == "" && cfg.Concurrency > 0 {
		conc = cfg.Concurrency
	}
	if conc <= 0 {
		conc = 5
	}
	sem := make(chan struct{}, conc)

	spec := limiter.Spec()
	mu.Lock()
	task.Stage = StatusInitializing
	task.Preset = preset.ID
	task.PoolID = spec.ID
	task.PoolName = spec.Name
	task.MaxConcurrency = conc
	task.RequestsPerSec = spec.RequestsPerSec
	task.MinDelayMs = spec.MinDelayMs
	task.Counters.ChecksSelected = len(checks)
	task.Counters.ChecksApplicable = len(checks)
	mu.Unlock()
	r.emitEvent(task.ID, "task_started", "info", "Scan task started ("+preset.Label+")", fmt.Sprintf("checks=%d conc=%d rps=%d", len(checks), conc, spec.RequestsPerSec), "", "", 0)
	r.progress(task)

	// Deduplicate identical seeds (same capture replayed / consolidated
	// flows): probing the same request twice wastes budget and doubles
	// findings work.
	seenSeeds := map[string]struct{}{}
	uniqSeeds := make([]SeedRequest, 0, len(seeds))
	for _, seed := range seeds {
		key := seed.Scheme + "|" + seed.Host + "|" + string(seed.Raw)
		if _, dup := seenSeeds[key]; dup {
			continue
		}
		seenSeeds[key] = struct{}{}
		uniqSeeds = append(uniqSeeds, seed)
	}
	seeds = uniqSeeds
	r.scanSeeds = uniqSeeds
	defer func() { r.scanSeeds = nil }()

	plans := make([]seedPlan, 0, len(seeds))
	total := 0
	ptsDiscovered := 0
	ptsInScope := 0
	for si, seed := range seeds {
		auditID := fmt.Sprintf("ai-%d", si+1)
		pts := DiscoverPointsForSeed(seed.Raw, seed.FlowID, cfg)
		ptsDiscovered += len(pts)
		selectedPts := 0
		var appChecks []string
		var skippedChecks []SkippedCheckReason
		seenApp := map[string]bool{}
		for _, pt := range pts {
			if pt.Selected {
				selectedPts++
			}
			for _, chk := range checks {
				if chk.Browser || chk.Smuggling || chk.CachePoison || chk.ProtoPollution || chk.React2Shell || chk.WholeSeed || !pointSelectedForCheck(pt, chk, cfg) || !chk.Applies(pt.Context) || !locationAllowed(chk, pt) || (chk.PointFilter != nil && !chk.PointFilter(pt)) {
					continue
				}
				if !seenApp[chk.ID] {
					seenApp[chk.ID] = true
					appChecks = append(appChecks, chk.ID)
				}
				for _, g := range chk.Groups {
					if g.Level <= preset.MaxLevel {
						total += len(g.Payloads)
					}
				}
			}
		}
		for _, chk := range checks {
			if chk.Browser || chk.Smuggling || chk.CachePoison || chk.ProtoPollution || chk.React2Shell || chk.WholeSeed {
				appChecks = append(appChecks, chk.ID)
			} else if !seenApp[chk.ID] {
				skippedChecks = append(skippedChecks, SkippedCheckReason{
					CheckID: chk.ID, Title: chk.Title, Reason: "no matching selected insertion points",
				})
			}
		}
		ptsInScope += selectedPts
		plans = append(plans, seedPlan{auditItemID: auditID, seed: seed, points: pts})
		if r.OnAuditItem != nil {
			r.OnAuditItem(AuditItem{
				ID: auditID, TaskID: task.ID, FlowID: seed.FlowID,
				Method: seedMethod(seed.Raw), URL: seed.URL, Host: seed.Host, Scheme: seed.Scheme,
				RawRequest: string(seed.Raw), Points: pts,
				ApplicableChecks: appChecks, SkippedChecks: skippedChecks,
				Status: "pending", CreatedAt: time.Now().UnixMilli(),
			})
		}
		r.emitEvent(task.ID, "audit_item_created", "info", "Audit item "+auditID+" ("+seed.URL+")", fmt.Sprintf("%d/%d insertion points selected", selectedPts, len(pts)), "", auditID, 0)
		// Cache-poison, prototype-pollution and React2Shell checks run
		// once per seed (whole-request probes).
		for _, chk := range checks {
			if !chk.CachePoison && !chk.ProtoPollution && !chk.React2Shell {
				continue
			}
			for _, g := range chk.Groups {
				if g.Level <= preset.MaxLevel {
					total += len(g.Payloads)
				}
			}
		}
		// Browser checks run once per seed (fragment vector is
		// point-independent): count payloads × 2 URL variants.
		for _, chk := range checks {
			if !chk.Browser {
				continue
			}
			for _, g := range chk.Groups {
				if g.Level <= preset.MaxLevel {
					total += len(g.Payloads) * 2
				}
			}
		}
		// Smuggling checks run once per seed (whole-request probes).
		for _, chk := range checks {
			if !chk.Smuggling {
				continue
			}
			for _, g := range chk.Groups {
				if g.Level <= preset.MaxLevel {
					total += len(g.Payloads)
				}
			}
		}
	}
	mu.Lock()
	task.Total = total
	task.Stage = StatusRunningActive
	task.Counters.AuditItemsTotal = len(plans)
	task.Counters.PointsDiscovered = ptsDiscovered
	task.Counters.PointsInScope = ptsInScope
	task.Counters.PointsSkipped = ptsDiscovered - ptsInScope
	if r.isPaused() {
		task.Status = "paused"
	} else {
		task.Status = "running"
	}
	mu.Unlock()
	r.progress(task)

	var wg sync.WaitGroup
	for _, plan := range plans {
		if runCtx.Err() != nil {
			break
		}
		base := r.sendWithMeta(runCtx, limiter, plan.seed, plan.seed.Raw, "", txMeta{
			AuditItemID: plan.auditItemID, Phase: "baseline",
		})
		if base != nil && base.Err == "" && base.Flow != nil && runCtx.Err() == nil {
			for _, chk := range checks {
				if !chk.Browser && !chk.Smuggling && !chk.CachePoison && !chk.ProtoPollution && !chk.React2Shell && !chk.WholeSeed {
					base.Baseline2 = r.sendWithMeta(runCtx, limiter, plan.seed, plan.seed.Raw, "", txMeta{
						AuditItemID: plan.auditItemID, Phase: "baseline",
					})
					break
				}
			}
		}
		plan.base = base
		if r.OnAuditItem != nil {
			baseStatus := 0
			baseResp := ""
			if base != nil && base.Flow != nil {
				baseStatus = base.Flow.StatusCode
				baseResp = string(base.Flow.Response.Raw)
				if len(baseResp) > 256*1024 {
					baseResp = baseResp[:256*1024]
				}
			}
			r.OnAuditItem(AuditItem{
				ID: plan.auditItemID, TaskID: task.ID, FlowID: plan.seed.FlowID,
				Method: seedMethod(plan.seed.Raw), URL: plan.seed.URL, Host: plan.seed.Host, Scheme: plan.seed.Scheme,
				RawRequest: string(plan.seed.Raw), BaseStatus: baseStatus, BaseResponseRaw: baseResp,
				Points: plan.points, Status: "running",
			})
		}
		if runCtx.Err() != nil {
			break
		}
		// Browser control verdict once per seed (clean URL must not itself
		// produce dialogs/DOM findings, or no browser finding is trusted).
		hasBrowser := false
		for _, chk := range checks {
			if chk.Browser {
				hasBrowser = true
				break
			}
		}
		// Browser checks only make sense against HTML-ish pages; API
		// seeds skip the (expensive) browser control entirely. Content-Type
		// is the primary signal, with a body sniff fallback for servers
		// that omit it on HTML pages.
		if hasBrowser && r.BrowserVerifier != nil && base != nil && base.Flow != nil {
			ct := strings.ToLower(base.Flow.Response.Headers.Get("Content-Type"))
			htmlish := strings.Contains(ct, "html") || strings.Contains(ct, "javascript") || strings.Contains(ct, "xml")
			if !htmlish {
				head := strings.ToLower(bodyOf(base))
				if len(head) > 2048 {
					head = head[:2048]
				}
				htmlish = strings.Contains(head, "<html") || strings.Contains(head, "<!doctype")
			}
			if htmlish {
				plan.browserClean = r.browserControlClean(ctx, limiter, plan.seed)
			}
		}
		for _, pt := range plan.points {
			if pt.Selected {
				mu.Lock()
				task.Counters.PointsAudited++
				mu.Unlock()
			}
			for _, chk := range checks {
				if chk.Browser || chk.Smuggling || chk.CachePoison || chk.ProtoPollution || chk.React2Shell || chk.WholeSeed || !pointSelectedForCheck(pt, chk, cfg) || !chk.Applies(pt.Context) || !locationAllowed(chk, pt) || (chk.PointFilter != nil && !chk.PointFilter(pt)) {
					continue
				}
				wg.Add(1)
				go func(plan seedPlan, pt InsertionPoint, chk Check) {
					defer wg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-runCtx.Done():
						return
					}
					r.runCheck(runCtx, limiter, task, &mu, plan, pt, chk, preset.MaxLevel, cfg)
				}(plan, pt, chk)
			}
		}
		// Browser checks: once per seed, not per point (fragment vector).
		if hasBrowser && plan.browserClean {
			pt := InsertionPoint{Location: "fragment", Name: "location", Context: intruder.CtxRaw}
			if len(plan.points) > 0 {
				pt = plan.points[0]
			}
			for _, chk := range checks {
				if !chk.Browser {
					continue
				}
				wg.Add(1)
				go func(plan seedPlan, pt InsertionPoint, chk Check) {
					defer wg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-runCtx.Done():
						return
					}
					r.runBrowserCheck(runCtx, limiter, task, &mu, plan, pt, chk, preset.MaxLevel, cfg)
				}(plan, pt, chk)
			}
		}
		// Cache-poison checks: once per seed, two-step exchanges.
		for _, chk := range checks {
			if !chk.CachePoison {
				continue
			}
			wg.Add(1)
			go func(plan seedPlan, chk Check) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-runCtx.Done():
					return
				}
				r.runCachePoisonCheck(runCtx, limiter, task, &mu, plan, chk, preset.MaxLevel)
			}(plan, chk)
		}
		for _, chk := range checks {
			if !chk.ProtoPollution {
				continue
			}
			wg.Add(1)
			go func(plan seedPlan, chk Check) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-runCtx.Done():
					return
				}
				r.runPrototypePollutionCheck(runCtx, limiter, task, &mu, plan, chk, preset.MaxLevel)
			}(plan, chk)
		}
		for _, chk := range checks {
			if !chk.React2Shell {
				continue
			}
			wg.Add(1)
			go func(plan seedPlan, chk Check) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-runCtx.Done():
					return
				}
				r.runReact2ShellCheck(runCtx, limiter, task, &mu, plan, chk, preset.MaxLevel)
			}(plan, chk)
		}
		// Smuggling checks: once per seed on raw connections.
		for _, chk := range checks {
			if !chk.Smuggling {
				continue
			}
			wg.Add(1)
			go func(plan seedPlan, chk Check) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-runCtx.Done():
					return
				}
				r.runSmugglingCheck(runCtx, limiter, task, &mu, plan, chk, preset.MaxLevel)
			}(plan, chk)
		}
		// Whole-seed custom checks (HTTP methods, URL override, CORS, active discovery, CSD, BAC).
		for _, chk := range checks {
			if !chk.WholeSeed || chk.RunSeed == nil {
				continue
			}
			wg.Add(1)
			go func(plan seedPlan, chk Check) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-runCtx.Done():
					return
				}
				chk.RunSeed(runCtx, r, limiter, task, &mu, plan, chk, preset.MaxLevel, cfg)
			}(plan, chk)
		}
	}
	wg.Wait()

	for _, plan := range plans {
		mu.Lock()
		task.Counters.AuditItemsProcessed++
		mu.Unlock()
		if r.OnAuditItem != nil {
			st := "completed"
			if ctx.Err() != nil {
				st = "cancelled"
			}
			r.OnAuditItem(AuditItem{
				ID: plan.auditItemID, TaskID: task.ID, Status: st,
			})
		}
	}

	r.wafMu.Lock()
	wafReason := r.wafReason
	r.wafMu.Unlock()

	mu.Lock()
	task.CompletedAt = time.Now().UnixMilli()
	if wafReason != "" {
		task.Status = "failed"
		task.Stage = StatusFailed
		task.Error = wafReason
	} else if ctx.Err() != nil {
		task.Status = "stopped"
		task.Stage = StatusCancelled
	} else if task.Counters.NetworkFailures > 0 || task.Counters.Timeouts > 0 {
		task.Status = "done"
		task.Stage = StatusCompletedWithWarnings
	} else {
		task.Status = "done"
		task.Stage = StatusCompleted
	}
	finalStage := task.Stage
	finalErr := task.Error
	mu.Unlock()
	r.emitEvent(task.ID, "task_"+finalStage, "info", "Scan finished ("+finalStage+")", finalErr, "", "", 0)
	r.progress(task)
}

func (r *Runner) runCheck(ctx context.Context, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, pt InsertionPoint, chk Check, maxLevel int, cfg Config) {
	if r.isCheckWAFBlocked(chk.ID) {
		mu.Lock()
		task.Counters.ChecksSkipped++
		mu.Unlock()
		return
	}
	mu.Lock()
	task.Counters.ChecksStarted++
	mu.Unlock()
	r.emitEvent(task.ID, "check_started", "info", chk.Title+" started on "+pt.Location+" '"+pt.Name+"'", "", chk.ID, plan.auditItemID, 0)
	defer func() {
		mu.Lock()
		task.Counters.ChecksCompleted++
		task.Counters.PointsCompleted++
		mu.Unlock()
		r.emitEvent(task.ID, "check_completed", "info", chk.Title+" finished on "+pt.Location+" '"+pt.Name+"'", "", chk.ID, plan.auditItemID, 0)
	}()

	// Probes must be wire-safe for their context: payloads containing
	// spaces or quotes would otherwise corrupt the request line (query/
	// path) or break out of a JSON string. Auto-encoding preserves the
	// payload semantics after the server decodes it.
	enc := intruder.NewPayloadEncoder(intruder.EncoderAuto, pt.Context, 0)
	// groupResults aligns with chk.Groups by index; skipped levels stay nil
	// so analyzers can match on Role instead of position.
	groupResults := make([][]*ProbeResult, len(chk.Groups))
	for gi, g := range chk.Groups {
		if g.Level > maxLevel {
			continue
		}
		var results []*ProbeResult
		payloads := g.Payloads
		if g.Dynamic != nil {
			payloads = g.Dynamic(pt.BaseValue, cfg)
			if len(payloads) > 0 && len(g.Payloads) == 0 {
				mu.Lock()
				task.Total += len(payloads)
				mu.Unlock()
			}
		}
		for _, payload := range payloads {
			if ctx.Err() != nil || r.isCheckWAFBlocked(chk.ID) {
				return
			}
			resolved, probeOAST, blind, ok := r.resolveTokensForProbe(payload, plan.seed, chk, pt)
			if !ok {
				results = append(results, nil)
				continue
			}
			value := enc.Encode(resolved)
			if pt.RawObject || g.Raw {
				value = resolved
			} else {
				value = wireEscapeBraces(pt.Context, value)
			}
			if g.Append {
				value = pt.BaseValue + value
			}
			res := r.sendWithMeta(ctx, limiter, plan.seed, RenderPoint(plan.seed.Raw, pt, value), resolved, txMeta{
				AuditItemID: plan.auditItemID,
				CheckID:     chk.ID,
				CheckTitle:  chk.Title,
				PointID:     pt.ID,
				PointType:   pt.Location,
				PointName:   pt.Name,
				Phase:       "active",
			})
			if r.isCheckWAFBlocked(chk.ID) {
				return
			}
			if blind || strings.HasSuffix(g.Role, "blind") {
				if r.OnBlindProbeDetail != nil {
					var txID int64
					if res != nil {
						txID = res.TxID
					}
					r.OnBlindProbeDetail(resolved, probeOAST, plan.seed, pt, chk, txID)
				}
				if r.OnBlindProbe != nil {
					r.OnBlindProbe(resolved, pt)
				}
			}
			results = append(results, res)
			mu.Lock()
			task.Done++
			mu.Unlock()
			r.progress(task)
			// Early exit for time-based groups: require a clean control +
			// repeat sleep confirmation before emitting so transient network
			// jitter never produces a false-positive finding.
			if strings.HasSuffix(g.Role, "time") && chk.Analyze != nil {
				groupResults[gi] = results
				if a := chk.Analyze(plan.base, chk.Groups, cfg, groupResults, pt); a != nil && a.Found {
					if r.confirmTimingProbe(ctx, limiter, task, plan, pt, chk, value, resolved) {
						r.emit(task, mu, plan, pt, chk, a, groupResults)
						return
					}
					// Clear unconfirmed probe so later iterations do not re-trigger on it.
					if len(results) > 0 {
						results[len(results)-1] = nil
						groupResults[gi] = results
					}
				}
			}
			if r.OnCanary != nil {
				for _, tok := range chk.CanaryTokens {
					if tok != "" && strings.Contains(payload, tok) {
						r.OnCanary(tok, plan.seed.URL, pt.Name)
					}
				}
			}
		}
		groupResults[gi] = results
		if chk.Analyze == nil {
			continue
		}
		if a := chk.Analyze(plan.base, chk.Groups, cfg, groupResults, pt); a != nil && a.Found {
			r.emit(task, mu, plan, pt, chk, a, groupResults)
			return
		}
	}
}

// resolveTokens substitutes {{OAST}} / {{ATTACKER_HOST}} from runner
// config. ok=false means a token could not be resolved and the payload
// must be skipped. blind=true when an OAST domain was embedded.
func (r *Runner) resolveTokens(payload string) (resolved string, blind, ok bool) {
	res, _, b, ok := r.resolveTokensForProbe(payload, SeedRequest{}, Check{}, InsertionPoint{})
	return res, b, ok
}

// resolveTokensForProbe generates at most one unique correlated OAST domain
// per probe so callbacks map back to the exact seed, check, and insertion point.
func (r *Runner) resolveTokensForProbe(payload string, seed SeedRequest, chk Check, pt InsertionPoint) (resolved, oastUsed string, blind, ok bool) {
	resolved = payload
	probeOAST := func() string {
		if oastUsed != "" {
			return oastUsed
		}
		if r.GenerateOAST != nil {
			tag := chk.ID
			if pt.Name != "" {
				tag = chk.ID + ":" + pt.Location + ":" + pt.Name
			}
			if d := strings.TrimSpace(r.GenerateOAST(seed.FlowID, tag)); d != "" {
				oastUsed = d
				return oastUsed
			}
		}
		oastUsed = r.OASTDomain
		return oastUsed
	}
	if strings.Contains(resolved, "{{OAST}}") {
		d := probeOAST()
		if d == "" {
			return payload, "", false, false
		}
		resolved = strings.ReplaceAll(resolved, "{{OAST}}", d)
		blind = true
	}
	if strings.Contains(resolved, "{{ATTACKER_HOST}}") {
		host := r.AttackerHost
		if host == "" {
			host = probeOAST()
		}
		if host == "" {
			return payload, "", false, false
		}
		resolved = strings.ReplaceAll(resolved, "{{ATTACKER_HOST}}", host)
	}
	if hasRuntimePlaceholder(resolved) {
		return payload, "", false, false
	}
	return resolved, oastUsed, blind, true
}

// hasRuntimePlaceholder reports whether s carries an unresolved runtime
// token such as {{OAST}} or {{ATTACKER_HOST}}. Template payloads also use
// {{...}} (SSTI {{7*7}}, AngularJS), so only all-uppercase identifier
// tokens count as placeholders.
func hasRuntimePlaceholder(s string) bool {
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			return false
		}
		s = s[i+2:]
		j := strings.Index(s, "}}")
		if j < 0 {
			return false
		}
		tok := s[:j]
		if tok != "" && tok[0] >= 'A' && tok[0] <= 'Z' {
			ok := true
			for k := 0; k < len(tok); k++ {
				c := tok[k]
				if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		s = s[j+2:]
	}
}

// SetPaused pauses or resumes probe dispatch for this runner without
// discarding scan progress. Safe to call concurrently with Run.
func (r *Runner) SetPaused(paused bool) {
	r.ctrlMu.Lock()
	changed := false
	if paused && !r.paused {
		r.paused = true
		r.resumeCh = make(chan struct{})
		changed = true
	} else if !paused && r.paused {
		r.paused = false
		if r.resumeCh != nil {
			close(r.resumeCh)
			r.resumeCh = nil
		}
		changed = true
	}
	mu := r.activeMu
	task := r.activeTask
	r.ctrlMu.Unlock()
	if changed && mu != nil && task != nil {
		mu.Lock()
		if paused && (task.Status == "running" || task.Status == "queued") {
			task.Status = "paused"
		} else if !paused && task.Status == "paused" {
			task.Status = "running"
		}
		mu.Unlock()
		r.progress(task)
	}
}

func (r *Runner) isPaused() bool {
	r.ctrlMu.Lock()
	defer r.ctrlMu.Unlock()
	return r.paused
}

func (r *Runner) waitPaused(ctx context.Context) bool {
	for {
		r.ctrlMu.Lock()
		paused := r.paused
		ch := r.resumeCh
		r.ctrlMu.Unlock()
		if !paused || ch == nil {
			return ctx.Err() == nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

func absDiff(a, b int) int {
	if a >= b {
		return a - b
	}
	return b - a
}

func (r *Runner) isCheckWAFBlocked(checkID string) bool {
	if checkID == "" {
		return false
	}
	r.wafMu.Lock()
	blocked := r.wafBlockedChecks[checkID]
	r.wafMu.Unlock()
	return blocked
}

// confirmTimingProbe re-verifies a suspected time-based hit with a clean
// control request followed by a repeat of the winning delay probe. Single-shot
// latency spikes fail confirmation and are logged rather than reported.
func (r *Runner) confirmTimingProbe(ctx context.Context, limiter *pool.Limiter, task *Task, plan seedPlan, pt InsertionPoint, chk Check, value, resolved string) bool {
	secs := timingPayloadSeconds(chk.ID, resolved)
	if secs <= 0 {
		return false
	}
	ctrl := r.sendWithMeta(ctx, limiter, plan.seed, plan.seed.Raw, "", txMeta{
		AuditItemID: plan.auditItemID,
		CheckID:     chk.ID,
		CheckTitle:  chk.Title,
		PointID:     pt.ID,
		PointType:   pt.Location,
		PointName:   pt.Name,
		Phase:       "verify_control",
	})
	if ctrl == nil || ctrl.Err != "" || ctx.Err() != nil {
		r.emitEvent(task.ID, "timing_unconfirmed", "info", chk.Title+" timing probe could not be verified (control failed)", resolved, chk.ID, plan.auditItemID, 0)
		return false
	}
	want := time.Duration(secs) * time.Second
	if ctrl.Duration >= want-1500*time.Millisecond {
		r.emitEvent(task.ID, "timing_unconfirmed", "info", chk.Title+" timing probe rejected (control response was also slow: "+ctrl.Duration.String()+")", resolved, chk.ID, plan.auditItemID, ctrl.TxID)
		return false
	}
	rep := r.sendWithMeta(ctx, limiter, plan.seed, RenderPoint(plan.seed.Raw, pt, value), resolved, txMeta{
		AuditItemID: plan.auditItemID,
		CheckID:     chk.ID,
		CheckTitle:  chk.Title,
		PointID:     pt.ID,
		PointType:   pt.Location,
		PointName:   pt.Name,
		Phase:       "verify_timing",
	})
	if !timingMatches(ctrl, rep, secs) {
		var txID int64
		repDur := "none"
		if rep != nil {
			txID = rep.TxID
			repDur = rep.Duration.String()
		}
		r.emitEvent(task.ID, "timing_unconfirmed", "info", chk.Title+" timing probe rejected on repeat (control="+ctrl.Duration.String()+", repeat="+repDur+")", resolved, chk.ID, plan.auditItemID, txID)
		return false
	}
	return true
}

// recordWAFResponse keeps backward compatibility for global-only callers.
func (r *Runner) recordWAFResponse(f *proxy.Flow) {
	r.recordWAFResponseForCheck("", f)
}

// recordWAFResponseForCheck tracks HTTP 429 rate-limits globally and HTTP 403
// block walls per check. A single noisy check hitting 10 matching 403s is
// skipped so other checks keep running; only 3+ blocked checks cancel the scan.
func (r *Runner) recordWAFResponseForCheck(checkID string, f *proxy.Flow) {
	if f == nil || f.StatusCode == 0 {
		return
	}
	bodyLen := len(f.Response.Body)
	if bodyLen == 0 {
		bodyLen = len(f.Response.Raw)
	}
	r.wafMu.Lock()
	if r.wafTripped {
		r.wafMu.Unlock()
		return
	}
	if r.waf403ByCheck == nil {
		r.waf403ByCheck = map[string]int{}
		r.wafLast403Len = map[string]int{}
		r.wafBlockedChecks = map[string]bool{}
	}
	var reason string
	var blockedCheck string
	var csrfWarn bool
	if (f.StatusCode == 400 || f.StatusCode == 403) && !r.csrfWarned && isCSRFOrSessionInvalidResponse(f) {
		r.authFailCount++
		if r.authFailCount >= 5 {
			r.csrfWarned = true
			csrfWarn = true
		}
	}
	switch f.StatusCode {
	case 429, 503:
		retryAfter := 1500 * time.Millisecond
		if ra := strings.TrimSpace(f.Response.Headers.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
				retryAfter = time.Duration(secs) * time.Second
			}
		}
		if lim := r.currentLimiter(); lim != nil {
			lim.NotifyRateLimited(retryAfter)
		}
		if f.StatusCode == 429 {
			r.consec429++
			if r.consec429 >= 4 {
				reason = "WAF circuit breaker: 4 consecutive HTTP 429 Too Many Requests responses — reduce concurrency/RPS or choose a gentler resource pool."
			}
		}
	case 403:
		r.consec429 = 0
		if r.consec403 == 0 || (r.last403Len >= 0 && absDiff(bodyLen, r.last403Len) <= 16) {
			r.consec403++
		} else {
			r.consec403 = 1
		}
		r.last403Len = bodyLen
		if r.consec403 >= 12 {
			reason = fmt.Sprintf("WAF circuit breaker: %d consecutive HTTP 403 block responses (~%d B) — target WAF is blocking scan traffic.", r.consec403, bodyLen)
		}
		if checkID != "" && !r.wafBlockedChecks[checkID] {
			lastLen, hasLast := r.wafLast403Len[checkID]
			if !hasLast || absDiff(bodyLen, lastLen) <= 16 {
				r.waf403ByCheck[checkID]++
			} else {
				r.waf403ByCheck[checkID] = 1
			}
			r.wafLast403Len[checkID] = bodyLen
			if r.waf403ByCheck[checkID] >= 10 {
				r.wafBlockedChecks[checkID] = true
				blockedCheck = checkID
				if reason == "" && len(r.wafBlockedChecks) >= 3 {
					reason = fmt.Sprintf("WAF circuit breaker: %d distinct checks hit HTTP 403 block walls — target WAF is blocking scan traffic.", len(r.wafBlockedChecks))
				}
			}
		}
	default:
		r.consec429 = 0
		r.consec403 = 0
		r.last403Len = -1
		if checkID != "" {
			r.waf403ByCheck[checkID] = 0
			delete(r.wafLast403Len, checkID)
		}
	}
	cancel := r.wafCancel
	if reason != "" {
		r.wafTripped = true
		r.wafReason = reason
	}
	r.wafMu.Unlock()

	if blockedCheck != "" {
		r.ctrlMu.Lock()
		t := r.activeTask
		r.ctrlMu.Unlock()
		if t != nil {
			r.emitEvent(t.ID, "check_waf_blocked", "warn", fmt.Sprintf("Check %s skipped after 10 matching HTTP 403 responses (~%d B)", blockedCheck, bodyLen), "", blockedCheck, "", 0)
		}
	}
	if csrfWarn {
		const msg = "Repeated HTTP 400/403 responses report invalid/missing CSRF or expired session — configure a Session Handling Macro in Settings → Session & Cookies or exclude the state token parameter."
		r.ctrlMu.Lock()
		t := r.activeTask
		amu := r.activeMu
		r.ctrlMu.Unlock()
		if t != nil {
			if amu != nil {
				amu.Lock()
				t.Warnings = append(t.Warnings, msg)
				amu.Unlock()
			}
			r.emitEvent(t.ID, "csrf_session_invalid", "warn", msg, "", checkID, "", 0)
		}
	}
	if reason != "" && cancel != nil {
		cancel()
	}
}

func isCSRFOrSessionInvalidResponse(f *proxy.Flow) bool {
	body := f.Response.DecodedBody()
	if len(body) == 0 {
		body = f.Response.Body
	}
	if len(body) == 0 {
		body = f.Response.Raw
	}
	if len(body) > 4096 {
		body = body[:4096]
	}
	low := strings.ToLower(string(body))
	return strings.Contains(low, "invalid csrf") ||
		strings.Contains(low, "missing parameter 'csrf'") ||
		strings.Contains(low, "csrf token") ||
		strings.Contains(low, "invalid xsrf") ||
		strings.Contains(low, "session expired")
}

func (r *Runner) send(ctx context.Context, limiter *pool.Limiter, seed SeedRequest, raw []byte, payload string) *ProbeResult {
	return r.sendWithMeta(ctx, limiter, seed, raw, payload, txMeta{Phase: "active"})
}

func (r *Runner) sendWithMeta(ctx context.Context, fallbackLimiter *pool.Limiter, seed SeedRequest, raw []byte, payload string, meta txMeta) *ProbeResult {
	if r.ScopeCheck != nil && seed.URL != "" && !r.ScopeCheck(seed.URL) {
		r.ctrlMu.Lock()
		t := r.activeTask
		r.ctrlMu.Unlock()
		if t != nil {
			r.emitEvent(t.ID, "request_blocked_scope", "warn", "Blocked out-of-scope request to "+seed.URL, "", meta.CheckID, meta.AuditItemID, 0)
		}
		return &ProbeResult{Payload: payload, Err: "out of scope"}
	}
	if !r.waitPaused(ctx) {
		return &ProbeResult{Payload: payload, Err: "cancelled"}
	}
	limiter := r.currentLimiter()
	if limiter == nil {
		limiter = fallbackLimiter
	}
	if !limiter.Acquire(ctx) {
		return &ProbeResult{Payload: payload, Err: "cancelled"}
	}
	defer limiter.Release()

	r.ctrlMu.Lock()
	t := r.activeTask
	mu := r.activeMu
	r.ctrlMu.Unlock()

	txID := r.txSeq.Add(1)
	if t != nil && mu != nil {
		mu.Lock()
		t.Counters.RequestsDispatched++
		t.Counters.InFlight++
		if t.Counters.InFlight > t.Counters.MaxObservedConcurrency {
			t.Counters.MaxObservedConcurrency = t.Counters.InFlight
		}
		t.Counters.BytesSent += int64(len(raw))
		mu.Unlock()
	}

	start := time.Now()
	flow := r.Sender.Send(ctx, raw, seed.Scheme, seed.Host)
	if flow != nil && (flow.StatusCode == 400 || flow.StatusCode == 403) && isCSRFOrSessionInvalidResponse(flow) {
		r.csrfMu.Lock()
		autoRefresh := r.autoRefreshCSRF
		r.csrfMu.Unlock()
		if autoRefresh && meta.Phase != "csrf_refresh" {
			if patched, tokName, ok := r.tryRefreshCSRF(ctx, seed, raw); ok {
				if t != nil {
					r.emitEvent(t.ID, "csrf_token_refreshed", "info", fmt.Sprintf("Refreshed anti-CSRF token %q for %s and retried probe", tokName, seed.URL), "", meta.CheckID, meta.AuditItemID, txID)
				}
				raw = patched
				flow = r.Sender.Send(ctx, raw, seed.Scheme, seed.Host)
			}
		}
	}
	dur := time.Since(start)
	res := &ProbeResult{TxID: txID, Payload: payload, Flow: flow, Duration: dur}
	if flow != nil && flow.Error != "" {
		res.Err = flow.Error
	}
	r.recordWAFResponseForCheck(meta.CheckID, flow)

	const maxTxResp = 256 * 1024
	var rawResp string
	var trunc bool
	var status int
	var bytesRecv int
	state := "received"
	if flow != nil {
		status = flow.StatusCode
		bytesRecv = len(flow.Response.Raw)
		if bytesRecv > maxTxResp {
			rawResp = string(flow.Response.Raw[:maxTxResp])
			trunc = true
		} else {
			rawResp = string(flow.Response.Raw)
		}
	}
	if res.Err != "" {
		lowErr := strings.ToLower(res.Err)
		switch {
		case strings.Contains(lowErr, "timeout") || strings.Contains(lowErr, "deadline"):
			state = "timeout"
		case strings.Contains(lowErr, "cancel"):
			state = "cancelled"
		default:
			state = "failed"
		}
	} else if status == 0 {
		state = "failed"
	}

	if t != nil && mu != nil {
		durMs := dur.Milliseconds()
		totalMs := r.totalDurMs.Add(durMs)
		mu.Lock()
		if t.Counters.InFlight > 0 {
			t.Counters.InFlight--
		}
		switch state {
		case "received":
			t.Counters.ResponsesReceived++
		case "timeout":
			t.Counters.Timeouts++
		case "failed":
			t.Counters.NetworkFailures++
		}
		t.Counters.BytesReceived += int64(bytesRecv)
		completed := t.Counters.ResponsesReceived + t.Counters.Timeouts + t.Counters.NetworkFailures
		if completed > 0 {
			t.Counters.AvgResponseMs = float64(totalMs) / float64(completed)
		}
		if elapsed := time.Since(r.runStart).Seconds(); elapsed > 0.05 {
			t.Counters.CurrentRPS = float64(t.Counters.RequestsDispatched) / elapsed
		}
		taskID := t.ID
		mu.Unlock()

		if r.OnTransaction != nil {
			method := seedMethod(raw)
			r.OnTransaction(ScanTransaction{
				TxID:              txID,
				TaskID:            taskID,
				AuditItemID:       meta.AuditItemID,
				Timestamp:         start.UnixMilli(),
				Method:            method,
				URL:               seed.URL,
				Host:              seed.Host,
				CheckID:           meta.CheckID,
				CheckTitle:        meta.CheckTitle,
				PointID:           meta.PointID,
				PointType:         meta.PointType,
				PointName:         meta.PointName,
				Payload:           payload,
				Phase:             meta.Phase,
				RawRequest:        string(raw),
				RawResponse:       rawResp,
				ResponseTruncated: trunc,
				Status:            status,
				DurationMs:        durMs,
				Error:             res.Err,
				State:             state,
				BytesSent:         len(raw),
				BytesRecv:         bytesRecv,
			})
		}
		if state == "timeout" || state == "failed" {
			r.emitEvent(taskID, "request_failed", "warn", "Request "+state+": "+res.Err, seed.URL, meta.CheckID, meta.AuditItemID, txID)
		}
	}
	return res
}

func (r *Runner) emit(task *Task, mu *sync.Mutex, plan seedPlan, pt InsertionPoint, chk Check, a *Analysis, groups [][]*ProbeResult) {
	var evidenceID int64
	var evidenceTxID int64
	if a.Evidence >= 0 {
		n := 0
		for _, g := range groups {
			for _, res := range g {
				if n == a.Evidence && res != nil {
					evidenceTxID = res.TxID
					if res.Flow != nil {
						evidenceID = res.Flow.ID
					}
				}
				n++
			}
		}
	}
	evIDs := []int64{}
	if plan.seed.FlowID != 0 {
		evIDs = append(evIDs, plan.seed.FlowID)
	}
	if evidenceID != 0 && evidenceID != plan.seed.FlowID {
		evIDs = append(evIDs, evidenceID)
	}
	f := scanner.Finding{
		RuleID:           "active-" + chk.ID,
		Severity:         chk.Severity,
		Title:            chk.Title,
		Detail:           a.Detail,
		Host:             plan.seed.Host,
		URL:              plan.seed.URL,
		FlowID:           plan.seed.FlowID,
		ScanTrafficID:    evidenceTxID,
		ScanTaskID:       task.ID,
		EvidenceIDs:      evIDs,
		Confidence:       a.Confidence,
		ConfidenceReason: a.Detail,
		Kind:             "active",
	}
	if r.OnFinding != nil {
		r.emitMu.Lock()
		r.OnFinding(f)
		r.emitMu.Unlock()
	}
	r.emitEvent(task.ID, "finding_discovered", "info", chk.Title+" ("+a.Confidence+")", a.Detail, chk.ID, plan.auditItemID, evidenceTxID)
	if r.OnAuditLog != nil {
		r.OnAuditLog(ScanAuditEntry{
			ID:            r.auditSeq.Add(1),
			TaskID:        task.ID,
			Timestamp:     time.Now().UnixMilli(),
			Action:        "finding_created",
			FindingRuleID: f.RuleID,
			Title:         f.Title,
			Severity:      string(f.Severity),
			Confidence:    f.Confidence,
			Detail:        f.Detail,
			TxID:          evidenceTxID,
			AuditItemID:   plan.auditItemID,
		})
	}
	mu.Lock()
	task.Findings++
	mu.Unlock()
	r.progress(task)
}

func (r *Runner) progress(task *Task) {
	if r.OnProgress == nil {
		return
	}
	r.ctrlMu.Lock()
	mu := r.activeMu
	r.ctrlMu.Unlock()
	var cp Task
	if mu != nil {
		mu.Lock()
		cp = *task
		mu.Unlock()
	} else {
		cp = *task
	}
	r.OnProgress(cp)
}

// verify runs one browser navigation under the limiter.
func (r *Runner) verify(ctx context.Context, limiter *pool.Limiter, url string) (*crawler.VerifyResult, error) {
	if !r.waitPaused(ctx) {
		return nil, ctx.Err()
	}
	if !limiter.Acquire(ctx) {
		return nil, ctx.Err()
	}
	defer limiter.Release()
	return r.BrowserVerifier(ctx, url)
}

func browserEvidence(res *crawler.VerifyResult) string {
	return browserEvidenceForCheck("", res)
}

func browserEvidenceForCheck(chkID string, res *crawler.VerifyResult) string {
	if res == nil {
		return ""
	}
	wantKind := map[string]string{
		"xss_dom":                  "dom_xss",
		"js_injection_dom":         "dom_js_injection",
		"open_redirect_dom":        "dom_open_redirect",
		"websocket_poisoning_dom":  "dom_websocket",
		"local_file_path_dom":      "dom_local_path",
		"xpath_injection_dom":      "dom_xpath",
		"json_injection_dom":       "dom_json",
		"cookie_manipulation_dom":  "dom_cookie",
		"ajax_header_dom":          "dom_ajax_header",
		"dos_dom":                  "dom_dos",
		"web_message_dom":          "postmessage",
		"storage_manipulation_dom": "dom_storage",
		"link_manipulation_dom":    "dom_link",
		"document_domain_dom":      "dom_domain",
		"dom_data_manipulation":    "dom_data",
	}[chkID]

	if chkID == "" || chkID == "xss_dom" || chkID == "js_injection_dom" {
		for _, d := range res.Dialogs {
			return "browser dialog " + d.Type + " " + strconv.Quote(d.Message)
		}
	}
	if chkID == "open_redirect_dom" && strings.Contains(res.FinalURL, "vx-redir.invalid") {
		return "browser navigated to external URL " + res.FinalURL
	}
	for _, f := range res.DOMFindings {
		match := chkID == "" && strings.HasPrefix(f.Kind, "dom_")
		if !match && wantKind != "" && f.Kind == wantKind {
			match = true
		}
		if !match && chkID == "open_redirect_dom" && f.Kind == "dom_xss" && (strings.Contains(f.Sink, "location.") || strings.Contains(f.Sink, "window.open")) {
			match = true
		}
		if !match && chkID == "js_injection_dom" && f.Kind == "dom_xss" && (f.Sink == "eval" || f.Sink == "setTimeout" || f.Sink == "setInterval") {
			match = true
		}
		if match {
			detail := f.Title
			if f.Kind == "dom_xss" {
				detail = "DOM XSS finding: " + f.Title
			}
			if f.Source != "" || f.Sink != "" {
				detail += " (" + f.Source + " → " + f.Sink + ")"
			}
			if f.Detail != "" {
				detail += " — " + f.Detail
			}
			return detail
		}
	}
	return ""
}

// browserControlClean verifies the unmutated seed URL once. A page that
// already dialogs / trips DOM taint on its own suppresses browser findings
// for the seed (baseline discipline, same as HTTP checks).
func (r *Runner) browserControlClean(ctx context.Context, limiter *pool.Limiter, seed SeedRequest) bool {
	res, err := r.verify(ctx, limiter, seedBrowserURL(seed))
	if err != nil {
		return false
	}
	return browserEvidence(res) == ""
}

func seedBrowserURL(seed SeedRequest) string {
	if seed.URL != "" {
		return stripFragment(seed.URL)
	}
	target := requestTarget(seed.Raw)
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return stripFragment(target)
	}
	scheme := seed.Scheme
	if scheme == "" {
		scheme = "https"
	}
	return stripFragment(scheme + "://" + seed.Host + target)
}

func stripFragment(u string) string {
	if i := strings.IndexByte(u, '#'); i >= 0 {
		return u[:i]
	}
	return u
}

func requestTarget(raw []byte) string {
	line, _, _ := strings.Cut(string(raw), "\n")
	parts := strings.Fields(strings.TrimRight(line, "\r"))
	if len(parts) >= 2 {
		return parts[1]
	}
	return "/"
}

// mutatedURL renders the seed request with the point value replaced and
// returns the absolute URL the browser should navigate to.
func (r *Runner) mutatedURL(seed SeedRequest, pt InsertionPoint, encodedValue string) string {
	rendered := RenderPoint(seed.Raw, pt, encodedValue)
	target := requestTarget(rendered)
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return stripFragment(target)
	}
	scheme := seed.Scheme
	if scheme == "" {
		scheme = "https"
	}
	return stripFragment(scheme + "://" + seed.Host + target)
}

func (r *Runner) runBrowserCheck(ctx context.Context, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, pt InsertionPoint, chk Check, maxLevel int, cfg Config) {
	enc := intruder.NewPayloadEncoder(intruder.EncoderAuto, pt.Context, 0)
	baseURL := seedBrowserURL(plan.seed)
	for _, g := range chk.Groups {
		if g.Level > maxLevel {
			continue
		}
		payloads := g.Payloads
		if g.Dynamic != nil {
			payloads = g.Dynamic(pt.BaseValue, cfg)
		}
		for _, payload := range payloads {
			if ctx.Err() != nil {
				return
			}
			var urls []string
			seen := map[string]bool{}
			addURL := func(u string) {
				if u != "" && !seen[u] {
					seen[u] = true
					urls = append(urls, u)
				}
			}
			if pt.Location != "fragment" {
				addURL(r.mutatedURL(plan.seed, pt, wireEscapeBraces(pt.Context, enc.Encode(payload))))
			}
			fragBase := baseURL
			if len(urls) > 0 {
				fragBase = urls[0]
			}
			addURL(stripFragment(fragBase) + "#" + payload)
			for _, u := range urls {
				if ctx.Err() != nil {
					return
				}
				res, err := r.verify(ctx, limiter, u)
				mu.Lock()
				task.Done++
				mu.Unlock()
				r.progress(task)
				if err != nil {
					continue
				}
				if detail := browserEvidenceForCheck(chk.ID, res); detail != "" {
					r.emitSimple(task, mu, plan, pt, chk, detail+" (probe "+strconv.Quote(payload)+", URL "+u+")")
					return
				}
			}
		}
	}
}

// emitSimple records a finding with a pre-built detail string (browser and
// smuggling paths, which do not go through HTTP probe analyzers).
func (r *Runner) emitSimple(task *Task, mu *sync.Mutex, plan seedPlan, pt InsertionPoint, chk Check, detail string) {
	r.emitConfidence(task, mu, plan, pt, chk, detail, "certain")
}

func (r *Runner) emitConfidence(task *Task, mu *sync.Mutex, plan seedPlan, pt InsertionPoint, chk Check, detail, confidence string) {
	f := scanner.Finding{
		RuleID:           "active-" + chk.ID,
		Severity:         chk.Severity,
		Title:            chk.Title,
		Detail:           detail,
		Host:             plan.seed.Host,
		URL:              plan.seed.URL,
		FlowID:           plan.seed.FlowID,
		Confidence:       confidence,
		ConfidenceReason: detail,
		Kind:             "active",
	}
	if plan.seed.FlowID != 0 {
		f.EvidenceIDs = []int64{plan.seed.FlowID}
	}
	if r.OnFinding != nil {
		r.emitMu.Lock()
		r.OnFinding(f)
		r.emitMu.Unlock()
	}
	mu.Lock()
	task.Findings++
	mu.Unlock()
	r.progress(task)
}

func locationAllowed(chk Check, pt InsertionPoint) bool {
	if pt.Location == "forced" {
		return true // explicit manual pointing overrides location filters
	}
	if len(chk.Locations) == 0 {
		return true
	}
	for _, loc := range chk.Locations {
		if loc == pt.Location {
			return true
		}
	}
	return false
}

// wireEscapeBraces percent-encodes { } for URL-carried contexts. Raw
// braces in a request target are stripped or rejected by strict servers
// (e.g. Java's HTTP implementation drops them from the URI), which would
// silently neuter template payloads; percent-encoding is decoded back to
// the exact payload by any compliant server.
func wireEscapeBraces(ctx intruder.PayloadContext, v string) string {
	switch ctx {
	case intruder.CtxQuery, intruder.CtxForm, intruder.CtxPath, intruder.CtxGraphQL:
		v = strings.ReplaceAll(v, "{", "%7B")
		v = strings.ReplaceAll(v, "}", "%7D")
	}
	return v
}

// DescribePoint renders a point for finding details.
func DescribePoint(pt InsertionPoint) string {
	return fmt.Sprintf("%s '%s'", pt.Location, pt.Name)
}

func (r *Runner) markOriginOnce(key string) bool {
	_, loaded := r.seenOrigins.LoadOrStore(key, struct{}{})
	return !loaded
}

func (r *Runner) emitSeedFinding(task *Task, mu *sync.Mutex, plan seedPlan, chk Check, titleOverride string, sevOverride scanner.Severity, confidence, detail string, ev *ProbeResult) {
	evIDs := []int64{}
	if plan.seed.FlowID != 0 {
		evIDs = append(evIDs, plan.seed.FlowID)
	}
	if ev != nil && ev.Flow != nil && ev.Flow.ID != 0 && ev.Flow.ID != plan.seed.FlowID {
		evIDs = append(evIDs, ev.Flow.ID)
	}
	title := chk.Title
	if titleOverride != "" {
		title = titleOverride
	}
	sev := chk.Severity
	if sevOverride != "" {
		sev = sevOverride
	}
	var evidenceTxID int64
	if ev != nil {
		evidenceTxID = ev.TxID
	}
	f := scanner.Finding{
		RuleID:           "active-" + chk.ID,
		Severity:         sev,
		Title:            title,
		Detail:           detail,
		Host:             plan.seed.Host,
		URL:              plan.seed.URL,
		FlowID:           plan.seed.FlowID,
		ScanTrafficID:    evidenceTxID,
		ScanTaskID:       task.ID,
		EvidenceIDs:      evIDs,
		Confidence:       confidence,
		ConfidenceReason: detail,
		Kind:             "active",
	}
	if r.OnFinding != nil {
		r.emitMu.Lock()
		r.OnFinding(f)
		r.emitMu.Unlock()
	}
	r.emitEvent(task.ID, "finding_discovered", "info", title+" ("+confidence+")", detail, chk.ID, plan.auditItemID, evidenceTxID)
	if r.OnAuditLog != nil {
		r.OnAuditLog(ScanAuditEntry{
			ID:            r.auditSeq.Add(1),
			TaskID:        task.ID,
			Timestamp:     time.Now().UnixMilli(),
			Action:        "finding_created",
			FindingRuleID: f.RuleID,
			Title:         f.Title,
			Severity:      string(f.Severity),
			Confidence:    f.Confidence,
			Detail:        f.Detail,
			TxID:          evidenceTxID,
			AuditItemID:   plan.auditItemID,
		})
	}
	mu.Lock()
	task.Findings++
	mu.Unlock()
	r.progress(task)
}

func pointSelectedForCheck(pt InsertionPoint, chk Check, cfg Config) bool {
	if pt.Selected {
		return true
	}
	if chk.ID != "host_header_injection" || pt.Location != "header" || !strings.EqualFold(pt.Name, "Host") {
		return false
	}
	if len(cfg.SelectedPoints) > 0 {
		return false
	}
	if len(cfg.IncludePointTypes) > 0 {
		allowed := false
		for _, inc := range cfg.IncludePointTypes {
			if strings.EqualFold(strings.TrimSpace(inc), "header") {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	for _, ex := range cfg.ExcludeParams {
		if strings.EqualFold(strings.TrimSpace(ex), "host") {
			return false
		}
	}
	return true
}
