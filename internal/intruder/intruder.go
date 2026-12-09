package intruder

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
)

// AttackType selects how payloads are distributed across positions.
type AttackType string

const (
	// Sniper uses one payload set and injects into a single position at a
	// time, leaving the others at their base value.
	Sniper AttackType = "sniper"
	// BatteringRam injects the same payload into every position at once.
	BatteringRam AttackType = "battering_ram"
	// Pitchfork walks multiple payload sets in lockstep (one set per position).
	Pitchfork AttackType = "pitchfork"
	// ClusterBomb tries every combination across multiple payload sets.
	ClusterBomb AttackType = "cluster_bomb"
)

// ExtractRule defines a rule to extract values via regex or delimiter boundaries.
type ExtractRule struct {
	Name       string `json:"name"`
	Type       string `json:"type,omitempty"` // "regex" or "delim"
	Regex      string `json:"regex,omitempty"`
	StartDelim string `json:"startDelim,omitempty"`
	EndDelim   string `json:"endDelim,omitempty"`
}

// RecursiveChain defines sequential token extraction and payload injection chaining.
type RecursiveChain struct {
	Enabled      bool   `json:"enabled"`
	ExtractIndex int    `json:"extractIndex"` // 0-based index of extracted value to use
	TargetPos    int    `json:"targetPos"`    // 0-based position in template to inject into
	InitialValue string `json:"initialValue,omitempty"`
}

// Config describes an attack to run.
type Config struct {
	Type   AttackType
	Scheme string
	Host   string

	// Payloads holds one or more payload sets. Sniper and BatteringRam use
	// Payloads[0]; Pitchfork and ClusterBomb use one set per position.
	Payloads [][]string

	// Concurrency caps in-flight requests. Defaults to 10.
	Concurrency int

	// GrepMatch, when non-empty, is compiled as a regexp and each response is
	// flagged if the body matches — a quick way to spot interesting results.
	GrepMatch string

	// ExtractGrep, when non-empty, is compiled as a regexp and the first
	// match (or its first capture group) is copied into Result.Extracted.
	ExtractGrep string
	// ExtractGreps returns one captured value per expression, in order.
	ExtractGreps []string
	// ExtractRules defines multi-column extraction rules with regex or delimiter matching.
	ExtractRules []ExtractRule

	// Chaining, when enabled, feeds the extracted token from response N into payload position of request N+1.
	Chaining *RecursiveChain

	// DelayMs waits this long before every dispatch, including the first,
	// so rate-limited targets and WAFs are not hammered. Zero means full speed.
	DelayMs int

	// InsecureUpstream disables upstream TLS verification.
	InsecureUpstream bool

	// UpstreamProxy routes intruder traffic through an HTTP/SOCKS5 upstream proxy.
	UpstreamProxy string

	// FollowRedirects chases 3xx Location redirects during intruder runs.
	FollowRedirects bool

	// RedirectPolicy controls redirect behavior ("never", "same-site", "in-scope", "always").
	RedirectPolicy string

	// MaxRedirects caps hops when following redirects (defaults to 10).
	MaxRedirects int

	// ScopeCheck validates destination URLs when RedirectPolicy is "in-scope".
	ScopeCheck func(scheme, host, path string) bool

	// RetryOnRateLimit retries HTTP 429/503 responses with brief backoff.
	RetryOnRateLimit bool

	// Protocol selects wire mode: "", "auto", "http1", "http2", "raw", "single_packet".
	Protocol string

	// PreserveCL skips automatic Content-Length syncing when fuzzing smuggling payloads.
	PreserveCL bool

	// Pool applies named shared concurrency + RPS throttling when set.
	Pool *pool.Spec
	// PoolLimiter optionally supplies a pre-created shared Limiter (takes precedence over Pool).
	PoolLimiter *pool.Limiter

	// IncludeBaseline dispatches an unmodified baseline request at index 0 and computes LengthDelta/StatusChanged.
	IncludeBaseline bool

	// MaxRequests overrides MaxPlannedRequests; < 0 means unlimited streaming. Zero uses MaxPlannedRequests.
	MaxRequests int

	// Middleware intercepts outbound Intruder requests and responses.
	Middleware *proxy.SenderMiddleware

	// Encoder selects payload encoding: "" / "none" (default), "auto", "url",
	// "json", "xml", "html", "header", "cookie", "path", "base64", "hex".
	// "auto" derives the encoder from each position's insertion context.
	Encoder string

	// InsertionContext overrides automatic context detection for every
	// position when set to a concrete context (query, form, json, ...).
	InsertionContext PayloadContext

	// PayloadFlags aligns with Payloads and describes each set. The CRLF flag
	// disables CR/LF stripping in header and cookie encoders.
	PayloadFlags []PayloadFlag
}

// MaxPlannedRequests caps how many requests one attack may plan. Cluster-bomb
// combinations grow multiplicatively; without a cap a wide numeric range can
// exhaust memory before the first request is sent. PreviewIntruder reports the
// cap via IntruderPreview.Capped.
const MaxPlannedRequests = 20000

// Result is one dispatched request's outcome. Results are delivered in
// completion order, each tagged with the payload set index it came from.
type Result struct {
	Index      int         `json:"index"`
	Payloads   []string    `json:"payloads"`
	Flow       *proxy.Flow `json:"flow"`
	StatusCode int         `json:"statusCode"`
	Length     int         `json:"length"`
	DurationMs int64       `json:"durationMs"`
	Matched    bool        `json:"matched"`
	// Extracted holds the first ExtractGrep match (or its first capture
	// group), capped at maxExtractLen. Empty when nothing matched.
	Extracted       string            `json:"extracted,omitempty"`
	ExtractedValues []string          `json:"extractedValues,omitempty"`
	ExtractedMap    map[string]string `json:"extractedMap,omitempty"`
	LengthDelta     int               `json:"lengthDelta,omitempty"`
	StatusChanged   bool              `json:"statusChanged,omitempty"`
	IsBaseline      bool              `json:"isBaseline,omitempty"`
	Error           string            `json:"error,omitempty"`
	// Signals are response-derived observations that support or confirm a
	// finding. They are produced without sending extra traffic.
	Signals    []Signal `json:"signals,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Confirmed  bool     `json:"confirmed,omitempty"`
	// SentPayloads holds the wire form of Payloads after context encoding.
	// It is only set when an encoder changed the value.
	SentPayloads []string `json:"sentPayloads,omitempty"`
}

// maxExtractLen caps Result.Extracted so a greedy regexp cannot balloon a result.
const maxExtractLen = 200

type compiledExtractRule struct {
	name       string
	isDelim    bool
	regex      *regexp.Regexp
	startDelim []byte
	endDelim   []byte
}

// Attack is a runnable intruder job.
type Attack struct {
	tmpl         *Template
	cfg          Config
	sender       *proxy.Sender
	grep         *regexp.Regexp
	extractRules []compiledExtractRule
	// encoders holds one encoder per payload position. Nil means values are
	// sent exactly as supplied.
	encoders []*PayloadEncoder
	// mu guards truncated: plan() runs on the dispatch goroutine while
	// Count/Truncated may be read from the UI thread.
	mu sync.Mutex
	// truncated is true when plan() hit MaxPlannedRequests and dropped the
	// tail of the combination space. Read via Truncated().
	truncated bool
	// pauseMu guards paused/resumeCh. SetPaused flips the state; the Run
	// loop waits while paused (in-flight requests still finish).
	pauseMu  sync.Mutex
	paused   bool
	resumeCh chan struct{}
}

// NewAttack validates cfg against tmpl and prepares the job.
func NewAttack(tmpl *Template, cfg Config) (*Attack, error) {
	if tmpl.Positions() == 0 {
		return nil, errInvalid("template defines no payload positions")
	}
	if len(cfg.Payloads) == 0 {
		return nil, errInvalid("no payload sets provided")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 10
	}
	switch cfg.Type {
	case Sniper, BatteringRam:
		// single set used
	case Pitchfork, ClusterBomb:
		if len(cfg.Payloads) < tmpl.Positions() {
			return nil, errInvalid("need one payload set per position for this attack type")
		}
	default:
		return nil, errInvalid("unknown attack type: " + string(cfg.Type))
	}
	if cfg.DelayMs < 0 {
		return nil, errInvalid("delay must not be negative")
	}
	a := &Attack{
		tmpl: tmpl,
		cfg:  cfg,
		sender: proxy.NewSender(proxy.SenderConfig{
			InsecureUpstream: cfg.InsecureUpstream,
			UpstreamProxy:    cfg.UpstreamProxy,
			Tool:             "intruder",
			Middleware:       cfg.Middleware,
		}),
		resumeCh: make(chan struct{}),
	}
	if cfg.GrepMatch != "" {
		re, err := regexp.Compile(cfg.GrepMatch)
		if err != nil {
			return nil, errInvalid("invalid grep regexp: " + err.Error())
		}
		a.grep = re
	}

	rules := cfg.ExtractRules
	if len(rules) == 0 {
		patterns := cfg.ExtractGreps
		if len(patterns) == 0 && cfg.ExtractGrep != "" {
			patterns = []string{cfg.ExtractGrep}
		}
		for i, pattern := range patterns {
			rules = append(rules, ExtractRule{
				Name:  fmt.Sprintf("Extract %d", i+1),
				Type:  "regex",
				Regex: pattern,
			})
		}
	}
	if len(rules) > 20 {
		return nil, errInvalid("at most 20 extract rules are allowed")
	}
	for _, r := range rules {
		cRule := compiledExtractRule{name: r.Name}
		if r.Type == "delim" || (r.StartDelim != "" && r.Regex == "") {
			cRule.isDelim = true
			cRule.startDelim = []byte(r.StartDelim)
			cRule.endDelim = []byte(r.EndDelim)
		} else {
			re, err := regexp.Compile(r.Regex)
			if err != nil {
				return nil, errInvalid("invalid extract regexp: " + err.Error())
			}
			cRule.regex = re
		}
		a.extractRules = append(a.extractRules, cRule)
	}

	if mode := strings.TrimSpace(cfg.Encoder); mode != "" && !strings.EqualFold(mode, EncoderNone) {
		a.encoders = make([]*PayloadEncoder, tmpl.Positions())
		for i := range a.encoders {
			ctx := cfg.InsertionContext
			if ctx == "" || ctx == CtxAny {
				ctx = tmpl.PositionContext(i)
			}
			var flag PayloadFlag
			if i < len(cfg.PayloadFlags) {
				flag = cfg.PayloadFlags[i]
			} else if len(cfg.PayloadFlags) == 1 {
				flag = cfg.PayloadFlags[0]
			}
			a.encoders[i] = NewPayloadEncoder(mode, ctx, flag)
		}
	}

	return a, nil
}

// job is a single planned request: the concrete values for each position.
type job struct {
	index  int
	values []string
}

func (a *Attack) effectiveCap() int {
	if a.cfg.MaxRequests < 0 {
		return 0 // unlimited
	}
	if a.cfg.MaxRequests > 0 {
		return a.cfg.MaxRequests
	}
	return MaxPlannedRequests
}

// plan enumerates every request the attack will make (up to effectiveCap).
func (a *Attack) plan() []job {
	capN := a.effectiveCap()
	positions := a.tmpl.Positions()
	base := a.tmpl.BaseValues()
	var jobs []job
	idx := 0

	switch a.cfg.Type {
	case Sniper:
		set := a.cfg.Payloads[0]
		for pos := range positions {
			for _, pl := range set {
				vals := append([]string(nil), base...)
				vals[pos] = pl
				jobs = append(jobs, job{index: idx, values: vals})
				idx++
				if capN > 0 && len(jobs) >= capN {
					a.setTruncated(true)
					return jobs
				}
			}
		}
	case BatteringRam:
		set := a.cfg.Payloads[0]
		for _, pl := range set {
			vals := make([]string, positions)
			for i := range vals {
				vals[i] = pl
			}
			jobs = append(jobs, job{index: idx, values: vals})
			idx++
			if capN > 0 && len(jobs) >= capN {
				a.setTruncated(true)
				return jobs
			}
		}
	case Pitchfork:
		n := minLen(a.cfg.Payloads[:positions])
		for i := range n {
			vals := make([]string, positions)
			for pos := range positions {
				vals[pos] = a.cfg.Payloads[pos][i]
			}
			jobs = append(jobs, job{index: idx, values: vals})
			idx++
			if capN > 0 && len(jobs) >= capN {
				a.setTruncated(true)
				return jobs
			}
		}
	case ClusterBomb:
		combos, cut := cartesianCapped(a.cfg.Payloads[:positions], capN)
		if cut {
			a.setTruncated(true)
		}
		for _, vals := range combos {
			jobs = append(jobs, job{index: idx, values: vals})
			idx++
		}
	}
	if capN > 0 && len(jobs) > capN {
		jobs = jobs[:capN]
		a.setTruncated(true)
	}
	return jobs
}

func (a *Attack) setTruncated(v bool) {
	a.mu.Lock()
	a.truncated = v
	a.mu.Unlock()
}

// streamJobs yields planned jobs lazily onto ch so large attacks do not buffer every job upfront.
func (a *Attack) streamJobs(ctx context.Context, startIdx int) <-chan job {
	ch := make(chan job, 128)
	capN := a.effectiveCap()
	positions := a.tmpl.Positions()
	base := a.tmpl.BaseValues()
	go func() {
		defer close(ch)
		idx := startIdx
		emitted := 0
		emit := func(vals []string) bool {
			if capN > 0 && emitted >= capN {
				a.setTruncated(true)
				return false
			}
			select {
			case ch <- job{index: idx, values: vals}:
				idx++
				emitted++
				return true
			case <-ctx.Done():
				return false
			}
		}

		switch a.cfg.Type {
		case Sniper:
			set := a.cfg.Payloads[0]
			for pos := range positions {
				for _, pl := range set {
					vals := append([]string(nil), base...)
					vals[pos] = pl
					if !emit(vals) {
						return
					}
				}
			}
		case BatteringRam:
			set := a.cfg.Payloads[0]
			for _, pl := range set {
				vals := make([]string, positions)
				for i := range vals {
					vals[i] = pl
				}
				if !emit(vals) {
					return
				}
			}
		case Pitchfork:
			n := minLen(a.cfg.Payloads[:positions])
			for i := range n {
				vals := make([]string, positions)
				for pos := range positions {
					vals[pos] = a.cfg.Payloads[pos][i]
				}
				if !emit(vals) {
					return
				}
			}
		case ClusterBomb:
			sets := a.cfg.Payloads[:positions]
			for _, s := range sets {
				if len(s) == 0 {
					return
				}
			}
			indices := make([]int, len(sets))
			for {
				combo := make([]string, len(sets))
				for j, s := range sets {
					combo[j] = s[indices[j]]
				}
				if !emit(combo) {
					return
				}
				done := true
				for j := len(sets) - 1; j >= 0; j-- {
					indices[j]++
					if indices[j] < len(sets[j]) {
						done = false
						break
					}
					indices[j] = 0
				}
				if done {
					return
				}
			}
		}
	}()
	return ch
}

// Run executes the attack, streaming results on the returned channel until all
// requests finish or ctx is cancelled. The channel is closed when done.
func (a *Attack) Run(ctx context.Context) <-chan Result {
	out := make(chan Result)

	go func() {
		defer close(out)

		var hasBaseline bool
		var baseStatus, baseLen int
		startIdx := 0
		if a.cfg.IncludeBaseline {
			baseRes := a.dispatch(ctx, job{index: 0, values: a.tmpl.BaseValues()}, nil)
			baseRes.IsBaseline = true
			hasBaseline = true
			baseStatus = baseRes.StatusCode
			baseLen = baseRes.Length
			startIdx = 1
			select {
			case out <- baseRes:
			case <-ctx.Done():
				return
			}
		}

		jobsCh := a.streamJobs(ctx, startIdx)
		annotateBaseline := func(res *Result) {
			if hasBaseline {
				res.LengthDelta = res.Length - baseLen
				res.StatusChanged = res.StatusCode != baseStatus
			}
		}

		// Recursive chaining requires strictly sequential execution so that the
		// response from request N can feed into request N+1.
		if a.cfg.Chaining != nil && a.cfg.Chaining.Enabled {
			chain := a.cfg.Chaining
			chainedVal := chain.InitialValue
			for j := range jobsCh {
				if ctx.Err() != nil {
					return
				}
				if !a.sleepDelay(ctx) {
					return
				}
				vals := append([]string(nil), j.values...)
				if chainedVal != "" && chain.TargetPos >= 0 && chain.TargetPos < len(vals) {
					vals[chain.TargetPos] = chainedVal
				}
				j.values = vals
				res := a.dispatch(ctx, j, nil)
				annotateBaseline(&res)

				if chain.ExtractIndex >= 0 && chain.ExtractIndex < len(res.ExtractedValues) {
					if extracted := res.ExtractedValues[chain.ExtractIndex]; extracted != "" {
						chainedVal = extracted
					}
				}
				select {
				case out <- res:
				case <-ctx.Done():
					return
				}
			}
			return
		}

		if strings.EqualFold(a.cfg.Protocol, "single_packet") {
			raceEng := race.NewEngine(a.cfg.InsecureUpstream)
			raceEng.UpstreamProxy = a.cfg.UpstreamProxy
			policy := proxy.NormalizeRedirectPolicy(a.cfg.RedirectPolicy, a.cfg.FollowRedirects)
			batchCap := a.cfg.Concurrency
			if batchCap <= 0 || batchCap > 25 {
				batchCap = 15
			}
			var batch []job
			flushBurst := func() {
				if len(batch) == 0 {
					return
				}
				if !a.sleepDelay(ctx) {
					return
				}
				if a.cfg.PoolLimiter != nil && !a.cfg.PoolLimiter.Pace(ctx) {
					return
				}
				mw := a.cfg.Middleware
				var targets []race.Target
				batchToTarget := make([]int, len(batch))
				droppedIdx := make([]bool, len(batch))
				reqRaws := make([][]byte, len(batch))

				for i, bj := range batch {
					sent := a.sentValues(bj.values)
					raw := a.tmpl.Render(sent)
					if !a.cfg.PreserveCL {
						raw = proxy.SyncRawContentLength(raw)
					}
					if mw != nil {
						if mw.PrepareRequestCtx != nil {
							nextRaw, drop, err := mw.PrepareRequestCtx(ctx, "intruder", a.cfg.Scheme, a.cfg.Host, raw, false)
							if drop || err != nil {
								droppedIdx[i] = true
								batchToTarget[i] = -1
								continue
							}
							if len(nextRaw) > 0 {
								raw = nextRaw
							}
						} else if mw.PrepareRequest != nil {
							nextRaw, drop, err := mw.PrepareRequest("intruder", a.cfg.Scheme, a.cfg.Host, raw)
							if drop || err != nil {
								droppedIdx[i] = true
								batchToTarget[i] = -1
								continue
							}
							if len(nextRaw) > 0 {
								raw = nextRaw
							}
						}
					}
					reqRaws[i] = raw
					batchToTarget[i] = len(targets)
					targets = append(targets, race.Target{
						Scheme:          a.cfg.Scheme,
						Host:            a.cfg.Host,
						Raw:             raw,
						PreserveCL:      a.cfg.PreserveCL,
						FollowRedirects: policy != proxy.RedirectPolicyNever,
						RedirectPolicy:  policy,
						MaxRedirects:    proxy.EffectiveMaxRedirects(a.cfg.MaxRedirects),
						ScopeCheck:      a.cfg.ScopeCheck,
					})
				}

				var flows []*proxy.Flow
				var raceErr error
				if len(targets) > 0 {
					flows, raceErr = raceEng.SendRace(ctx, targets, "single_packet")
				}
				for i, bj := range batch {
					if droppedIdx[i] {
						fl := &proxy.Flow{Scheme: a.cfg.Scheme, Host: a.cfg.Host, Error: "request dropped by middleware"}
						res := a.resultFromFlow(bj, a.sentValues(bj.values), fl)
						annotateBaseline(&res)
						select {
						case out <- res:
						case <-ctx.Done():
							return
						}
						continue
					}
					var fl *proxy.Flow
					if ti := batchToTarget[i]; ti >= 0 && ti < len(flows) {
						fl = flows[ti]
					}
					if fl == nil {
						errMsg := "no response in burst"
						if raceErr != nil {
							errMsg = "single_packet burst failed: " + raceErr.Error()
						}
						fl = &proxy.Flow{Scheme: a.cfg.Scheme, Host: a.cfg.Host, Error: errMsg}
					} else if mw != nil {
						retryFn := func(nextRaw []byte) *proxy.Flow {
							return a.sender.SendWithOptions(ctx, nextRaw, a.cfg.Scheme, a.cfg.Host, proxy.SendOptions{
								FollowRedirects: policy != proxy.RedirectPolicyNever,
								RedirectPolicy:  policy,
								MaxRedirects:    proxy.EffectiveMaxRedirects(a.cfg.MaxRedirects),
								PreserveCL:      a.cfg.PreserveCL,
								ScopeCheck:      a.cfg.ScopeCheck,
							})
						}
						if mw.OnResponseCtx != nil {
							fl = mw.OnResponseCtx(ctx, "intruder", a.cfg.Scheme, a.cfg.Host, reqRaws[i], fl, retryFn, false)
						} else if mw.OnResponse != nil {
							fl = mw.OnResponse("intruder", a.cfg.Scheme, a.cfg.Host, reqRaws[i], fl, retryFn)
						}
					}
					res := a.resultFromFlow(bj, a.sentValues(bj.values), fl)
					annotateBaseline(&res)
					select {
					case out <- res:
					case <-ctx.Done():
						return
					}
				}
				batch = batch[:0]
			}
			for j := range jobsCh {
				if ctx.Err() != nil {
					break
				}
				if !a.waitIfPaused(ctx) {
					break
				}
				batch = append(batch, j)
				if len(batch) >= batchCap {
					flushBurst()
				}
			}
			if ctx.Err() == nil && len(batch) > 0 {
				flushBurst()
			}
			return
		}

		lim := a.cfg.PoolLimiter
		if lim == nil {
			poolSpec := pool.Spec{Concurrency: a.cfg.Concurrency}
			if a.cfg.Pool != nil {
				poolSpec = *a.cfg.Pool
			}
			lim = pool.NewLimiter(poolSpec)
		}
		var wg sync.WaitGroup
	loop:
		for j := range jobsCh {
			if ctx.Err() != nil {
				break loop
			}
			if !a.sleepDelay(ctx) {
				break loop
			}
			if !lim.Acquire(ctx) {
				break loop
			}
			wg.Add(1)
			go func(j job) {
				defer wg.Done()
				defer lim.Release()
				res := a.dispatch(ctx, j, lim)
				annotateBaseline(&res)
				select {
				case out <- res:
				case <-ctx.Done():
				}
			}(j)
		}
		wg.Wait()
	}()
	return out
}

// SetPaused freezes (true) or resumes (false) dispatching. In-flight requests
// still finish; the results channel stays open until resume or cancel.
func (a *Attack) SetPaused(p bool) {
	a.pauseMu.Lock()
	defer a.pauseMu.Unlock()
	if a.paused == p {
		return
	}
	a.paused = p
	if !p {
		close(a.resumeCh)
		a.resumeCh = make(chan struct{})
	}
}

// Paused reports the current pause state.
func (a *Attack) Paused() bool {
	a.pauseMu.Lock()
	defer a.pauseMu.Unlock()
	return a.paused
}

// waitIfPaused blocks while the attack is paused. It returns false when ctx
// was cancelled while waiting.
func (a *Attack) waitIfPaused(ctx context.Context) bool {
	for {
		a.pauseMu.Lock()
		paused, ch := a.paused, a.resumeCh
		a.pauseMu.Unlock()
		if !paused {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

// sleepDelay waits DelayMs before the next dispatch, honouring cancel and
// pause. It returns false when the wait was cut short by cancellation.
func (a *Attack) sleepDelay(ctx context.Context) bool {
	d := time.Duration(a.cfg.DelayMs) * time.Millisecond
	if d <= 0 {
		return a.waitIfPaused(ctx) && ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	if !a.waitIfPaused(ctx) {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
	}
	// The timer may have fired while paused; re-gate before dispatch.
	return a.waitIfPaused(ctx)
}

// Count reports how many requests the attack will issue without allocating every job.
func (a *Attack) Count() int {
	positions := a.tmpl.Positions()
	capN := a.effectiveCap()
	total := 0
	switch a.cfg.Type {
	case Sniper:
		total = positions * len(a.cfg.Payloads[0])
	case BatteringRam:
		total = len(a.cfg.Payloads[0])
	case Pitchfork:
		total = minLen(a.cfg.Payloads[:positions])
	case ClusterBomb:
		total = 1
		for _, s := range a.cfg.Payloads[:positions] {
			if len(s) == 0 {
				total = 0
				break
			}
			if capN > 0 && total > capN/len(s) {
				total = capN + 1
				break
			}
			total *= len(s)
		}
	}
	if a.cfg.IncludeBaseline {
		total++
	}
	if capN > 0 && total > capN {
		a.setTruncated(true)
		return capN
	}
	a.setTruncated(false)
	return total
}

// Truncated reports whether the plan was capped at MaxPlannedRequests.
// It is valid after the plan has been built (Count, Run, or PreviewIntruder
// all build it); a fresh Attack that never planned reports false.
func (a *Attack) Truncated() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.truncated
}

func (a *Attack) dispatch(ctx context.Context, j job, lim *pool.Limiter) Result {
	sent := a.sentValues(j.values)
	raw := a.tmpl.Render(sent)
	policy := proxy.NormalizeRedirectPolicy(a.cfg.RedirectPolicy, a.cfg.FollowRedirects)
	opts := proxy.SendOptions{
		Protocol:        a.cfg.Protocol,
		FollowRedirects: policy != proxy.RedirectPolicyNever,
		RedirectPolicy:  policy,
		MaxRedirects:    proxy.EffectiveMaxRedirects(a.cfg.MaxRedirects),
		PreserveCL:      a.cfg.PreserveCL,
		ScopeCheck:      a.cfg.ScopeCheck,
	}
	var f *proxy.Flow
retryLoop:
	for attempt := 0; ; attempt++ {
		f = a.sender.SendWithOptions(ctx, raw, a.cfg.Scheme, a.cfg.Host, opts)
		if !a.cfg.RetryOnRateLimit || attempt >= 2 || (f.StatusCode != 429 && f.StatusCode != 503) {
			break
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 150 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			break retryLoop
		case <-timer.C:
		}
		if lim != nil && !lim.Pace(ctx) {
			break retryLoop
		}
	}
	return a.resultFromFlow(j, sent, f)
}

// sentValues applies per-position encoders to the raw payload values. It
// returns the input slice unchanged when no encoder is configured, so the hot
// path avoids an allocation.
func (a *Attack) sentValues(values []string) []string {
	if len(a.encoders) == 0 {
		return values
	}
	sent := make([]string, len(values))
	for i, v := range values {
		if i < len(a.encoders) && a.encoders[i] != nil {
			sent[i] = a.encoders[i].Encode(v)
			continue
		}
		sent[i] = v
	}
	return sent
}

func (a *Attack) resultFromFlow(j job, sent []string, f *proxy.Flow) Result {
	res := Result{
		Index:      j.index,
		Payloads:   j.values,
		Flow:       f,
		StatusCode: f.StatusCode,
		Length:     len(f.Response.Body),
		DurationMs: f.Duration,
		Error:      f.Error,
	}
	if !sameStrings(sent, j.values) {
		res.SentPayloads = sent
	}
	if a.grep != nil && f.Error == "" {
		res.Matched = a.grep.Match(f.Response.DecodedBody())
	}
	if len(a.extractRules) > 0 && f.Error == "" {
		body := f.Response.DecodedBody()
		res.ExtractedMap = make(map[string]string, len(a.extractRules))
		for _, rule := range a.extractRules {
			var val string
			if rule.isDelim {
				val = extractDelim(body, rule.startDelim, rule.endDelim)
			} else if rule.regex != nil {
				val = extractFirst(rule.regex, body)
			}
			res.ExtractedValues = append(res.ExtractedValues, val)
			if rule.name != "" {
				res.ExtractedMap[rule.name] = val
			}
		}
		if len(res.ExtractedValues) > 0 {
			res.Extracted = res.ExtractedValues[0]
		}
	}
	if f.Error == "" {
		candidates := j.values
		if len(res.SentPayloads) > 0 {
			candidates = append(append([]string(nil), j.values...), res.SentPayloads...)
		}
		res.Signals = analyzeSignals(candidates, f)
		res.Confidence, res.Confirmed = summarizeConfidence(res.Signals)
	}
	return res
}

// sameStrings reports whether two payload slices are byte-identical.
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// extractDelim extracts the substring between startDelim and endDelim from body,
// capped at maxExtractLen.
func extractDelim(body, startDelim, endDelim []byte) string {
	idx := bytes.Index(body, startDelim)
	if idx == -1 {
		return ""
	}
	start := idx + len(startDelim)
	rest := body[start:]
	if len(endDelim) == 0 {
		lineEnd := bytes.IndexByte(rest, '\n')
		if lineEnd != -1 {
			rest = rest[:lineEnd]
		}
		if len(rest) > maxExtractLen {
			rest = rest[:maxExtractLen]
		}
		return strings.TrimRight(string(rest), "\r")
	}
	endIdx := bytes.Index(rest, endDelim)
	if endIdx == -1 {
		if len(rest) > maxExtractLen {
			rest = rest[:maxExtractLen]
		}
		return string(rest)
	}
	match := rest[:endIdx]
	if len(match) > maxExtractLen {
		match = match[:maxExtractLen]
	}
	return string(match)
}

// extractFirst returns the first match of re in body — the first capture
// group when the pattern defines one — capped at maxExtractLen.
func extractFirst(re *regexp.Regexp, body []byte) string {
	m := re.FindSubmatch(body)
	if m == nil {
		return ""
	}
	out := m[0]
	if len(m) > 1 {
		out = m[1]
	}
	if len(out) > maxExtractLen {
		out = out[:maxExtractLen]
	}
	return string(out)
}

// cartesianCapped is cartesian with an early stop: when capN > 0, at most
// capN combinations are produced, so a huge product cannot exhaust memory.
// Every returned combination has full arity (one value per set); only the
// tail of the product is dropped. It reports whether the space was truncated.
func cartesianCapped(sets [][]string, capN int) (out [][]string, truncated bool) {
	for _, s := range sets {
		if len(s) == 0 {
			return nil, false
		}
	}
	// Bound the product without materialising it (early exit on overflow).
	total := 1
	for _, s := range sets {
		if capN > 0 && total > capN/len(s) {
			total = capN + 1
			break
		}
		total *= len(s)
	}
	n := total
	if capN > 0 && n > capN {
		n, truncated = capN, true
	}
	out = make([][]string, 0, n)
	idx := make([]int, len(sets))
	for i := 0; i < n; i++ {
		combo := make([]string, len(sets))
		for j, s := range sets {
			combo[j] = s[idx[j]]
		}
		out = append(out, combo)
		for j := len(sets) - 1; j >= 0; j-- {
			idx[j]++
			if idx[j] < len(sets[j]) {
				break
			}
			idx[j] = 0
		}
	}
	return out, truncated
}

func minLen(sets [][]string) int {
	if len(sets) == 0 {
		return 0
	}
	m := len(sets[0])
	for _, s := range sets[1:] {
		if len(s) < m {
			m = len(s)
		}
	}
	return m
}

type invalidConfig struct{ msg string }

func (e invalidConfig) Error() string { return "intruder: " + e.msg }

func errInvalid(msg string) error { return invalidConfig{msg: strings.TrimSpace(msg)} }
