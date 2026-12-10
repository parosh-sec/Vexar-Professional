// Package activescan performs a bounded set of probes against a single
// operator-chosen request to flag common web issue classes: reflected input and
// reflected XSS, error-based SQL injection, path traversal, open redirect,
// server-side template injection and CRLF/header injection. With Aggressive
// enabled it also runs boolean- and time-based SQL injection and time-based OS
// command injection probes — techniques that make the target do observable work
// and so are off by default. Plus adds the checks ported from ActiveScan++
// (plus.go).
//
// Every check is detection-only: it compares a probe response against a baseline
// and reports a lead to verify by hand. It never attempts exploitation, never
// sends destructive payloads, and bounds the number of insertion points it
// touches. Use it strictly for authorised assessment of systems you own or have
// explicit permission to test, and only inside your defined scope.
package activescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// Config describes one active scan of a single base request.
type Config struct {
	Scheme string
	Host   string
	Raw    []byte // the base request, as raw HTTP/1.1 bytes

	// MaxParams caps how many insertion points are probed (default 20), so a
	// request with a huge query string or body cannot fan out without limit.
	MaxParams int
	// InsecureUpstream mirrors the proxy's interception posture.
	InsecureUpstream bool
	// Aggressive enables boolean/time-based SQLi and time-based command-injection
	// probes. These cause the target to do measurable work (e.g. a bounded sleep)
	// and are therefore opt-in.
	Aggressive bool
	// TimeDelay is the delay a time-based probe asks the target to incur
	// (default 3s). Lower values make tests fast; it also tunes the detection
	// threshold.
	TimeDelay time.Duration
	// Plus adds the checks ported from ActiveScan++: Host header poisoning,
	// Edge Side Includes, suspicious input transformations, XML and SAML
	// handling, exposed files and a few known CVEs. Basic auth credentials
	// become insertion points too.
	Plus bool
	// PlusHosts records the hosts whose host-level Plus checks have run, so a
	// site scan sends them once per host. Nil runs them on every scan.
	PlusHosts *HostSet
	// SkipQuery, SkipBody and SkipJSON restrict probing to a subset of
	// insertion points (query string, form body, JSON body). All false means
	// probe everywhere.
	SkipQuery bool
	SkipBody  bool
	SkipJSON  bool
	// EnabledChecks selects rule groups. Nil runs every group allowed by
	// Aggressive/Plus; an empty non-nil list runs none and is rejected.
	EnabledChecks []string
	// BeforeSend, if set, is called before every request the scan sends, the
	// baseline included; returning false skips that request. It lets callers
	// count requests against a budget.
	BeforeSend func() bool
	// OnProgress reports the current check to a UI or job logger.
	OnProgress func(done, total int, label string)
	// OnExchange reports each baseline and probe exchange, including failed sends.
	OnExchange func(check string, requestRaw []byte, flow *proxy.Flow) int64
	// FlowID correlates findings with the source flow.
	FlowID int64
	// OASTGenerator, when non-nil, generates correlated out-of-band test domains.
	OASTGenerator func(flowID int64, ruleID string) string
	// CanaryTracker, when non-nil, records unique reflection tokens to detect second-order stored XSS.
	CanaryTracker func(token, sourceURL, param string)
	// UpstreamProxy, when set, routes scanner traffic through an HTTP/SOCKS5 upstream proxy.
	UpstreamProxy string
	// Middleware intercepts scanner requests/responses (Cookie Jar, Session Rules, Tamper, Match & Replace).
	Middleware *proxy.SenderMiddleware
	// BChecks supplies custom declarative active checks for this scan (defaults to global registry).
	BChecks []BCheck
	// Pool configures worker concurrency and per-second rate limiting (default 8 workers).
	Pool pool.Spec
	// PoolLimiter optionally supplies a pre-created shared Limiter (takes precedence over Pool).
	PoolLimiter *pool.Limiter
	// TimeoutRetries is how many extra attempts a probe gets after a transport
	// timeout. Slow targets routinely exceed one deadline on a single probe and
	// would otherwise turn a real vulnerability into a missed check. 0 keeps the
	// default of one retry; -1 disables retrying.
	TimeoutRetries int
	// RequestTimeout is the overall per-request deadline (default 30s). The
	// phase timeouts below bound DNS/connect, TLS and waiting for response
	// headers independently, so a slow phase is diagnosable instead of looking
	// like a generic failure.
	RequestTimeout        time.Duration
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	// TransportFailureThreshold opens the per-scan circuit breaker after this
	// many consecutive failed probe outcomes. 0 keeps the default of 8; a
	// negative value disables the breaker.
	TransportFailureThreshold int
	// BaselineCache, when set, memoizes baseline exchanges so repeat scans
	// of an unchanged request skip the baseline round-trip.
	BaselineCache *BaselineCache
	// SkipTasks lists check labels completed by a previous scan of the same
	// request/options; those tasks are not re-run (resume support).
	SkipTasks map[string]bool
	// OnTaskDone reports each finished check label for checkpointing.
	OnTaskDone func(label string)
	// BrowserConfirm, when set, verifies a DOM-XSS candidate in a real
	// browser and reports whether script executed. Nil keeps the static lead.
	BrowserConfirm func(ctx context.Context, url string) (executed bool, detail string, err error)
	// ScopeCheck, when set, is consulted before the baseline and before every
	// probe dispatch. Returning false aborts/skips the send, so scope holds
	// for the scan's lifetime rather than only at launch time.
	ScopeCheck func(scheme, authority, path string) bool
	// PayloadLibrary supplies shared payload lists (Intruder catalog) by ID
	// for checks that merge catalog payloads with their bespoke probes.
	PayloadLibrary func(listID string) []string
}

var checkModes = map[string]string{
	"reflection": "standard", "sql_error": "standard", "nosqli": "standard", "traversal": "standard", "redirect": "standard", "ssti": "standard", "crlf": "standard", "cors": "standard", "jwt": "standard", "cache_poison": "standard", "cache_deception": "standard", "graphql": "standard", "oauth": "standard", "xxe": "standard", "bypass_403": "standard", "mass_assign": "standard", "ldap_xpath": "standard", "deserialize": "standard", "takeover": "standard", "client_side": "standard", "upload": "standard", "param_miner": "plus", "ws_cswsh": "standard", "sspp": "standard",
	"boolean_sql": "standard", "timing": "aggressive", "ssrf": "aggressive", "oast_blind": "aggressive", "smuggling": "aggressive",
	"plus_host": "plus", "plus_request": "plus", "plus_param": "plus",
}

func ValidateCheckSelection(selected []string, aggressive, plus bool) error {
	if selected == nil {
		return nil
	}
	active := false
	for _, key := range selected {
		mode, ok := checkModes[key]
		if !ok {
			return fmt.Errorf("activescan: unknown check %q", key)
		}
		if mode == "standard" || mode == "aggressive" && aggressive || mode == "plus" && plus {
			active = true
		}
	}
	if !active {
		return errors.New("activescan: select at least one check available in this mode")
	}
	return nil
}

// filterPoints drops insertion points the caller opted out of. The result is
// a fresh slice; the input is never modified.
func filterPoints(pts []insertionPoint, skipQuery, skipBody, skipJSON bool) []insertionPoint {
	if !skipQuery && !skipBody && !skipJSON {
		return pts
	}
	out := make([]insertionPoint, 0, len(pts))
	for _, p := range pts {
		switch p.where {
		case "query":
			if skipQuery {
				continue
			}
		case "body", "multipart", "xml":
			if skipBody {
				continue
			}
		case "json":
			if skipJSON {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// reflectionToken is a benign, unique marker injected to detect whether input
// is reflected verbatim into the response.
const reflectionToken = "vexarR3FL3CT0K"

// oobHost is a benign, non-routable marker authority used by the open-redirect
// probe; a Location pointing at it indicates the parameter controls redirects.
const oobHost = "vexar-oob.invalid"

// crlfHeader is the marker header name the CRLF probe tries to inject.
const crlfHeader = "X-VEXAR-Inject"

// sstiResult is 991*991; a distinctive product that appearing in the response
// (while the literal expression does not) indicates the expression was
// evaluated server-side.
const sstiResult = "982081"

// sqlErrorSignatures are substrings that commonly appear in database error
// messages. Their appearance after a single-quote probe (and absence from the
// baseline) is an error-based injection indicator — a lead to verify by hand.
var sqlErrorSignatures = []string{
	"you have an error in your sql syntax",
	"warning: mysql",
	"unclosed quotation mark after the character string",
	"quoted string not properly terminated",
	"pg_query()",
	"psql: error",
	"sqlite3.operationalerror",
	"sqlstate[",
	"ora-01756",
	"odbc sql server driver",
}

// lfiSignatures are substrings of well-known system files; seeing one (absent
// from the baseline) after a traversal probe indicates the parameter can reach
// the filesystem. Matching is done against a lower-cased body.
var lfiSignatures = []string{
	"root:x:0:0",
	"[extensions]",
	"[fonts]",
	"; for 16-bit app support",
}

// Run executes the probes and returns findings. It stops early on ctx
// cancellation.
func Run(ctx context.Context, cfg Config) ([]scanner.Finding, error) {
	findings, _, err := RunWithStats(ctx, cfg)
	return findings, err
}

// RunWithStats is Run plus transport/check outcome statistics. Timeouts and
// other transport failures are reported there and in the per-exchange traffic,
// never silently treated as completed negative checks.
func RunWithStats(ctx context.Context, cfg Config) ([]scanner.Finding, RunStats, error) {
	return run(ctx, cfg)
}

func run(ctx context.Context, cfg Config) ([]scanner.Finding, RunStats, error) {
	stats := &statsState{}
	health := newTransportHealth(8)
	snapshot := func() RunStats { return stats.snapshot(health.isOpen()) }
	if err := ValidateCheckSelection(cfg.EnabledChecks, cfg.Aggressive, cfg.Plus); err != nil {
		return nil, snapshot(), err
	}
	enabled := func(key string) bool {
		if cfg.EnabledChecks == nil {
			return true
		}
		return slices.Contains(cfg.EnabledChecks, key)
	}
	if cfg.MaxParams <= 0 {
		cfg.MaxParams = 20
	}
	if cfg.TimeDelay <= 0 {
		cfg.TimeDelay = 3 * time.Second
	}
	if cfg.TimeoutRetries == 0 {
		cfg.TimeoutRetries = 1
	}
	if cfg.TimeoutRetries < 0 {
		cfg.TimeoutRetries = 0
	}
	health = newTransportHealth(cfg.TransportFailureThreshold)
	if cfg.TransportFailureThreshold == 0 {
		health = newTransportHealth(8)
	}
	baseReq, err := proxy.ParseRawRequest(cfg.Raw, cfg.Scheme, cfg.Host)
	if err != nil {
		return nil, snapshot(), fmt.Errorf("activescan: parse base request: %w", err)
	}
	baseBody := readBody(baseReq)
	points := filterPoints(collectPoints(baseReq, baseBody, cfg.MaxParams), cfg.SkipQuery, cfg.SkipBody, cfg.SkipJSON)
	if cfg.Plus {
		points = append(points, basicAuthPoints(baseReq, baseBody)...)
		if rem := cfg.MaxParams - len(points); rem > 0 {
			points = append(points, collectExtendedPoints(baseReq, baseBody, rem)...)
		}
	}
	total := estimateRequests(cfg, len(points))
	var (
		beforeMu sync.Mutex
		exMu     sync.Mutex
		oastMu   sync.Mutex
		progMu   sync.Mutex
		canaryMu sync.Mutex
		doneMu   sync.Mutex
	)
	if orig := cfg.CanaryTracker; orig != nil {
		cfg.CanaryTracker = func(token, sourceURL, param string) {
			canaryMu.Lock()
			defer canaryMu.Unlock()
			orig(token, sourceURL, param)
		}
	}
	if orig := cfg.BeforeSend; orig != nil {
		cfg.BeforeSend = func() bool {
			beforeMu.Lock()
			defer beforeMu.Unlock()
			return orig()
		}
	}
	if orig := cfg.OnExchange; orig != nil {
		cfg.OnExchange = func(check string, raw []byte, flow *proxy.Flow) int64 {
			exMu.Lock()
			defer exMu.Unlock()
			return orig(check, raw, flow)
		}
	}
	if orig := cfg.OASTGenerator; orig != nil {
		cfg.OASTGenerator = func(flowID int64, ruleID string) string {
			oastMu.Lock()
			defer oastMu.Unlock()
			return orig(flowID, ruleID)
		}
	}
	if orig := cfg.OnTaskDone; orig != nil {
		cfg.OnTaskDone = func(label string) {
			doneMu.Lock()
			defer doneMu.Unlock()
			orig(label)
		}
	}
	if orig := cfg.OnProgress; orig != nil {
		cfg.OnProgress = func(done, tot int, label string) {
			progMu.Lock()
			defer progMu.Unlock()
			orig(done, tot, label)
		}
	}

	step := 0
	var mu sync.Mutex
	currentCheck := "Baseline request"
	var currentTrafficID int64
	progress := func(label string) {
		mu.Lock()
		step++
		s := step
		// Conditional escalations (working XSS payloads, control repeats) can
		// exceed the estimate; report an honest growing total instead of >100%.
		if s > total {
			total = s
		}
		t := total
		mu.Unlock()
		if cfg.OnProgress != nil {
			cfg.OnProgress(s, t, label)
		}
	}
	if cfg.OnProgress != nil {
		cfg.OnProgress(0, total, "Sending baseline request")
	}
	if cfg.ScopeCheck != nil && !cfg.ScopeCheck(cfg.Scheme, cfg.Host, baseReq.URL.RequestURI()) {
		return nil, snapshot(), fmt.Errorf("activescan: target %s%s is outside the configured scope", cfg.Scheme+"://"+cfg.Host, baseReq.URL.RequestURI())
	}
	sender := proxy.NewSender(proxy.SenderConfig{
		Timeout:               cfg.RequestTimeout,
		DialTimeout:           cfg.DialTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		InsecureUpstream:      cfg.InsecureUpstream,
		UpstreamProxy:         cfg.UpstreamProxy,
		Tool:                  "scanner",
		Middleware:            cfg.Middleware,
	})

	// Baseline response, used to avoid reporting signals that are always present
	// regardless of input, and as the reference for timing/differential checks.
	cacheKey := baselineCacheKey(cfg.Scheme, cfg.Host, cfg.Raw)
	var baseFlow *proxy.Flow
	baselineOutcome := ""
	forceHTTP1 := false
	cachedFlow, cachedB, hasCachedB := cfg.BaselineCache.get(cacheKey)
	if cached := cachedFlow; cached != nil {
		baseFlow = cached
		baselineOutcome = proxy.OutcomeResponse
		stats.setBaselineOutcome(baselineOutcome)
		if baseFlow.Proto == "HTTP/1.1" {
			forceHTTP1 = true
		}
		if cfg.OnExchange != nil {
			currentTrafficID = cfg.OnExchange(currentCheck+" (cached)", cfg.Raw, baseFlow)
		}
	} else {
		if cfg.BeforeSend != nil && !cfg.BeforeSend() {
			stats.recordSkippedAttempt()
			stats.setBaselineOutcome(proxy.OutcomeSkipped)
			return nil, snapshot(), errors.New("activescan: request budget exhausted")
		}
		baseFlow = sender.Send(ctx, cfg.Raw, cfg.Scheme, cfg.Host)
		baselineOutcome = stats.recordFlow(baseFlow)
		health.recordFailure(baselineOutcome)
		if cfg.OnExchange != nil {
			currentTrafficID = cfg.OnExchange(currentCheck, cfg.Raw, baseFlow)
		}
	}
	if (baseFlow == nil || baseFlow.Error != "") && ctx.Err() == nil {
		// Some origins break HTTP/2 negotiation ("unexpected EOF") while
		// serving HTTP/1.1 normally. Retry the baseline once over HTTP/1.1 and,
		// if it works, pin every probe to HTTP/1.1 instead of aborting.
		if cfg.BeforeSend == nil || cfg.BeforeSend() {
			retry := sender.SendWithOptions(ctx, cfg.Raw, cfg.Scheme, cfg.Host, proxy.SendOptions{Protocol: "http1", Tool: "scanner"})
			retryOutcome := stats.recordFlow(retry)
			health.recordFailure(retryOutcome)
			if cfg.OnExchange != nil {
				currentTrafficID = cfg.OnExchange(currentCheck+" (HTTP/1.1 fallback)", cfg.Raw, retry)
			}
			if retry != nil && retry.Error == "" {
				baseFlow = retry
				baselineOutcome = retryOutcome
				forceHTTP1 = true
			} else if retry != nil {
				// Report the fallback's failure: it is the more useful diagnosis
				// when both protocols fail.
				baseFlow = retry
				baselineOutcome = retryOutcome
			}
		} else {
			stats.recordSkippedAttempt()
		}
	}
	stats.setBaselineOutcome(baselineOutcome)
	if baseFlow == nil || baseFlow.Error != "" {
		msg := "no response"
		if baseFlow != nil && baseFlow.Error != "" {
			msg = baseFlow.Error
		}
		return nil, snapshot(), fmt.Errorf("activescan: baseline request failed (%s): %s", baselineOutcome, msg)
	}
	health.recordSuccess()
	if isWAFBlockedBaseline(baseFlow) {
		return nil, snapshot(), fmt.Errorf("activescan: baseline blocked by WAF/rate-limit (HTTP %d)", baseFlow.StatusCode)
	}
	if baseFlow.StatusCode == 502 || baseFlow.StatusCode == 503 || baseFlow.StatusCode == 504 {
		return nil, snapshot(), fmt.Errorf("activescan: baseline returned HTTP %d; the target looks unavailable, so nothing was scanned", baseFlow.StatusCode)
	}
	cfg.BaselineCache.put(cacheKey, baseFlow)
	r := &runner{
		ctx:        ctx,
		sender:     sender,
		cfg:        cfg,
		checkLabel: &currentCheck,
		evidenceID: &currentTrafficID,
		req:        baseReq,
		reqBody:    baseBody,
		base:       baseFlow,
		baseURL:    cfg.Scheme + "://" + cfg.Host + baseReq.URL.RequestURI(),
		baseBody:   baseFlow.Response.DecodedBodyString(),
		baseDur:    baseFlow.Duration,
		baselineID: currentTrafficID,
		forceHTTP1: forceHTTP1,
		stats:      stats,
		health:     health,
	}
	r.baseLower = strings.ToLower(r.baseBody)
	r.baseBBody = r.baseBody
	if enabled("boolean_sql") && hasCachedB {
		r.baseBBody = cachedB
	} else if enabled("boolean_sql") {
		if cfg.BeforeSend == nil || cfg.BeforeSend() {
			b2Opts := proxy.SendOptions{Tool: "scanner"}
			if forceHTTP1 {
				b2Opts.Protocol = "http1"
			}
			b2 := sender.SendWithOptions(ctx, cfg.Raw, cfg.Scheme, cfg.Host, b2Opts)
			stats.recordFlow(b2)
			if cfg.OnExchange != nil {
				cfg.OnExchange("Baseline stability check (boolean_sql)", cfg.Raw, b2)
			}
			if b2 != nil && b2.Error == "" {
				r.baseBBody = b2.Response.DecodedBodyString()
				cfg.BaselineCache.setBaseB(cacheKey, r.baseBBody)
			}
		} else {
			stats.recordSkippedAttempt()
		}
	}
	progress("Baseline response received")

	lim := cfg.PoolLimiter
	if lim == nil {
		poolSpec := cfg.Pool
		if poolSpec.Concurrency <= 0 {
			poolSpec.Concurrency = 8
		}
		lim = pool.NewLimiter(poolSpec)
	}

	type scanTask struct {
		label string
		fn    func(sub *runner)
	}
	var tasks []scanTask
	enqueue := func(label string, fn func(sub *runner)) {
		if cfg.SkipTasks[label] {
			stats.recordSkippedCheck()
			return
		}
		tasks = append(tasks, scanTask{label: label, fn: fn})
	}

	if enabled("cors") {
		enqueue("Checking CORS origin reflection", func(sub *runner) { sub.checkCORS() })
	}
	if enabled("jwt") {
		enqueue("Checking JWT signature verification", func(sub *runner) { sub.checkJWT() })
	}
	if enabled("cache_poison") {
		enqueue("Checking unkeyed header cache reflection", func(sub *runner) { sub.checkCachePoisoning() })
	}
	if enabled("cache_deception") {
		enqueue("Checking path-confusion cache deception", func(sub *runner) { sub.checkCacheDeception() })
	}
	if enabled("xxe") {
		enqueue("Checking XML external/internal entity handling", func(sub *runner) { sub.checkXXE() })
	}
	if enabled("ws_cswsh") {
		enqueue("Checking WebSocket handshake security", func(sub *runner) { sub.checkWSCSWSH() })
	}
	if enabled("sspp") {
		enqueue("Checking server-side prototype pollution", func(sub *runner) { sub.checkServerProtoPollution() })
	}
	if enabled("graphql") {
		enqueue("Checking GraphQL introspection, batching & hints", func(sub *runner) { sub.checkGraphQL() })
	}
	if enabled("oauth") {
		enqueue("Checking OAuth / OIDC parameters", func(sub *runner) { sub.checkOAuth() })
	}
	if enabled("bypass_403") {
		enqueue("Checking access-control bypasses (401/403)", func(sub *runner) { sub.checkBypass403() })
	}
	if enabled("mass_assign") {
		enqueue("Checking mass assignment on privilege fields", func(sub *runner) { sub.checkMassAssignment() })
	}
	if enabled("takeover") {
		enqueue("Checking subdomain-takeover fingerprints", func(sub *runner) { sub.checkTakeover() })
	}
	if enabled("client_side") {
		enqueue("Checking CSP and DOM-XSS sink patterns", func(sub *runner) { sub.checkClientSide() })
	}
	if enabled("upload") {
		enqueue("Checking file-upload handling", func(sub *runner) { sub.checkUpload() })
	}
	if cfg.Aggressive && enabled("smuggling") {
		enqueue("Checking HTTP request smuggling desync behavior", func(sub *runner) { sub.checkSmuggling() })
	}
	enqueue("Running custom BChecks", func(sub *runner) { sub.runBChecks() })
	if cfg.Plus && enabled("plus_host") {
		enqueue("Checking host-level ActiveScan++ rules", func(sub *runner) { sub.plusHost() })
	}
	if cfg.Plus && enabled("plus_request") {
		enqueue("Checking request-level ActiveScan++ rules", func(sub *runner) { sub.plusRequest() })
	}
	if cfg.Plus && enabled("param_miner") {
		enqueue("Mining hidden parameters", func(sub *runner) { sub.checkParamMiner() })
	}
	for _, point := range points {
		ip := point
		isCookie := ip.where == "cookie"
		if enabled("reflection") {
			enqueue("Checking reflection: "+ip.where+" "+ip.label, func(sub *runner) { sub.skipSession = isCookie; sub.checkReflection(ip) })
		}
		if enabled("sql_error") {
			enqueue("Checking SQL errors: "+ip.where+" "+ip.label, func(sub *runner) { sub.skipSession = isCookie; sub.checkSQLError(ip) })
		}
		if enabled("nosqli") {
			enqueue("Checking NoSQL injection: "+ip.where+" "+ip.label, func(sub *runner) { sub.skipSession = isCookie; sub.checkNoSQLi(ip) })
		}
		if enabled("traversal") {
			enqueue("Checking path traversal: "+ip.where+" "+ip.label, func(sub *runner) { sub.skipSession = isCookie; sub.checkTraversal(ip) })
		}
		if enabled("redirect") {
			enqueue("Checking redirects: "+ip.where+" "+ip.label, func(sub *runner) { sub.skipSession = isCookie; sub.checkOpenRedirect(ip) })
		}
		if enabled("ssti") {
			enqueue("Checking template injection: "+ip.where+" "+ip.label, func(sub *runner) { sub.skipSession = isCookie; sub.checkSSTI(ip) })
		}
		if enabled("crlf") {
			enqueue("Checking header injection: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkCRLF(ip) })
		}
		if enabled("ldap_xpath") {
			enqueue("Checking LDAP/XPath injection: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkLDAPXPath(ip) })
		}
		if enabled("deserialize") {
			enqueue("Checking deserialization markers: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkDeserialization(ip) })
		}
		if enabled("boolean_sql") {
			enqueue("Checking boolean SQL behavior: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkBooleanSQL(ip) })
		}
		if cfg.Aggressive {
			if enabled("timing") {
				enqueue("Checking timing behavior: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkTimeBased(ip) })
			}
			if enabled("ssrf") {
				enqueue("Checking SSRF behavior: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkSSRF(ip) })
			}
			if enabled("oast_blind") && cfg.OASTGenerator != nil {
				enqueue("Probing blind out-of-band interaction: "+ip.where+" "+ip.label, func(sub *runner) { sub.checkBlindOAST(ip) })
			}
		}
		if cfg.Plus && enabled("plus_param") {
			enqueue("Checking ActiveScan++ parameter rules: "+ip.where+" "+ip.label, func(sub *runner) { sub.plusParam(ip) })
		}
	}

	taskFindings := make([][]scanner.Finding, len(tasks))
	var wg sync.WaitGroup
	launched := 0
	for idx, t := range tasks {
		if ctx.Err() != nil {
			break
		}
		if !lim.Acquire(ctx) {
			break
		}
		launched++
		wg.Add(1)
		go func(i int, task scanTask) {
			defer lim.Release()
			defer wg.Done()
			if ctx.Err() != nil {
				stats.recordSkippedCheck()
				return
			}
			progress(task.label)
			sub := r.fork(task.label)
			task.fn(sub)
			stats.recordCheckOutcome(sub.taskResponses, sub.taskFailures, sub.taskSkipped)
			if cfg.OnTaskDone != nil {
				cfg.OnTaskDone(task.label)
			}
			taskFindings[i] = sub.findings
		}(idx, t)
	}
	wg.Wait()
	stats.addSkippedChecks(len(tasks) - launched)
	for _, list := range taskFindings {
		for _, f := range list {
			r.seq++
			f.ID = r.seq
			r.findings = append(r.findings, f)
		}
	}
	return dedupeFindings(r.findings), snapshot(), nil
}

func isWAFBlockedBaseline(f *proxy.Flow) bool {
	if f == nil || f.Error != "" {
		return false
	}
	if f.StatusCode == 429 {
		return true
	}
	if f.StatusCode != 403 && f.StatusCode != 503 {
		return false
	}
	if strings.EqualFold(f.Response.Headers.Get("Cf-Mitigated"), "challenge") {
		return true
	}
	srv := strings.ToLower(f.Response.Headers.Get("Server"))
	lower := strings.ToLower(f.Response.DecodedBodyString())
	if strings.Contains(srv, "cloudflare") && (f.StatusCode == 503 || strings.Contains(lower, "just a moment") || strings.Contains(lower, "attention required") || strings.Contains(lower, "cf-error") || strings.Contains(lower, "cf-browser-verification") || strings.Contains(lower, "_cf_chl_opt") || strings.Contains(lower, "you have been blocked")) {
		return true
	}
	for _, m := range []string{
		"just a moment...",
		"cf-browser-verification",
		"_cf_chl_opt",
		"attention required! | cloudflare",
		"sorry, you have been blocked",
		"access denied | cloudflare",
		"checking your browser before accessing",
		"request blocked by waf",
	} {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func (r *runner) fork(label string) *runner {
	l := label
	var ev int64
	return &runner{
		ctx:        r.ctx,
		sender:     r.sender,
		cfg:        r.cfg,
		checkLabel: &l,
		evidenceID: &ev,
		req:        r.req,
		reqBody:    r.reqBody,
		base:       r.base,
		baseURL:    r.baseURL,
		baseBody:   r.baseBody,
		baseBBody:  r.baseBBody,
		baseLower:  r.baseLower,
		baseDur:    r.baseDur,
		baselineID: r.baselineID,
		forceHTTP1: r.forceHTTP1,
		stats:      r.stats,
		health:     r.health,
	}
}

// runner carries per-scan state across the checks.
type runner struct {
	ctx        context.Context
	sender     *proxy.Sender
	cfg        Config
	checkLabel *string
	evidenceID *int64
	req        *http.Request // the parsed base request; clone it to change it
	reqBody    []byte
	base       *proxy.Flow // the baseline exchange
	baseURL    string
	baseBody   string
	baseBBody  string
	baseLower  string
	baseDur    int64 // baseline round-trip in milliseconds
	baselineID int64
	// forceHTTP1 is set when HTTP/2 negotiation failed at the baseline and
	// HTTP/1.1 worked, so every probe uses the protocol that actually serves.
	forceHTTP1 bool
	stats      *statsState
	health     *transportHealth

	seq           int64
	skipSession   bool
	findings      []scanner.Finding
	taskResponses int
	taskFailures  int
	taskSkipped   int
}

// dedupeFindings collapses identical findings (same severity, title, URL and
// kind) that several probes can raise more than once, keeping the first - and
// therefore the confirmed one, because confirmation upgrades in place.
func dedupeFindings(in []scanner.Finding) []scanner.Finding {
	seen := make(map[string]bool, len(in))
	out := make([]scanner.Finding, 0, len(in))
	for _, f := range in {
		key := fmt.Sprintf("%s|%s|%s|%s", f.Severity, f.Title, f.URL, f.Kind)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func (r *runner) add(sev scanner.Severity, title, detail string) {
	r.addAt(sev, title, detail, r.baseURL)
}

// addAt records a finding about url rather than the base request, e.g. a file
// found elsewhere on the host.
func (r *runner) addAt(sev scanner.Severity, title, detail, url string) {
	r.seq++
	r.findings = append(r.findings, scanner.Finding{
		ID: r.seq, Severity: sev, Title: title, Detail: detail,
		Host: r.cfg.Host, URL: url, Confidence: "tentative", Kind: "lead", ScanTrafficID: *r.evidenceID,
	})
}

func (r *runner) confirm(reason string, ids ...int64) {
	if len(r.findings) == 0 {
		return
	}
	finding := &r.findings[len(r.findings)-1]
	finding.Confidence = "firm"
	finding.Kind = "issue"
	finding.ConfidenceReason = reason
	seen := map[int64]bool{}
	for _, id := range append([]int64{r.baselineID}, ids...) {
		if id > 0 && !seen[id] {
			finding.EvidenceIDs = append(finding.EvidenceIDs, id)
			seen[id] = true
		}
	}
}

// send issues one probe against an insertion point and returns the flow, or nil
// on a transport error.
func (r *runner) send(ip insertionPoint, value string) *proxy.Flow {
	return r.dispatch(ip.build(value), false)
}

// dispatch sends raw to the scanned host, within the request budget, and
// returns the flow, or nil on a transport error. pinned keeps the connection on
// the scanned host whatever the Host header says. A timeout is retried (see
// TimeoutRetries) because one slow response must not silently drop a probe that
// the baseline already proved reachable.
func (r *runner) dispatch(raw []byte, pinned bool) *proxy.Flow {
	return r.dispatchWithOptions(raw, pinned, proxy.SendOptions{}, true)
}

// dispatchWithOptions is dispatch with explicit sender options. When
// retryTimeouts is false the probe is sent exactly once (timing-sensitive
// checks such as BChecks and smuggling rely on that).
func (r *runner) dispatchWithOptions(raw []byte, pinned bool, opts proxy.SendOptions, retryTimeouts bool) *proxy.Flow {
	if r.health != nil && r.health.isOpen() {
		r.recordSkippedAttempt()
		return nil
	}
	retries := 0
	if retryTimeouts {
		retries = r.cfg.TimeoutRetries
	}
	for attempt := 0; ; attempt++ {
		f, outcome := r.dispatchExchange(raw, pinned, opts)
		if f != nil && f.Error == "" {
			if r.health != nil {
				lbl := ""
				if r.checkLabel != nil {
					lbl = strings.ToLower(*r.checkLabel)
				}
				if !strings.Contains(lbl, "403") && (f.StatusCode == 429 || f.StatusCode == 403) {
					r.health.recordWAFBlock(f.StatusCode, len(f.Response.Raw))
				} else {
					r.health.recordSuccess()
				}
			}
			return f
		}
		if attempt < retries && outcome == proxy.OutcomeTimeout {
			continue
		}
		if r.health != nil {
			r.health.recordFailure(outcome)
		}
		return nil
	}
}

func (r *runner) recordSkippedAttempt() {
	r.taskSkipped++
	if r.stats != nil {
		r.stats.recordSkippedAttempt()
	}
}

// dispatchExchange sends exactly one attempt and returns the flow even when it
// carries a transport error, so timing probes can inspect the failure. It
// applies the budget gate, records stats and traffic, and tracks the outcome
// for the enclosing check. The caller owns circuit-breaker accounting.
func (r *runner) dispatchExchange(raw []byte, pinned bool, opts proxy.SendOptions) (*proxy.Flow, string) {
	_ = pinned // the sender always dials cfg.Host; the Host header still goes out unchanged
	if r.health != nil && r.health.isOpen() {
		r.recordSkippedAttempt()
		return nil, proxy.OutcomeSkipped
	}
	if r.cfg.ScopeCheck != nil && !r.cfg.ScopeCheck(r.cfg.Scheme, r.cfg.Host, r.req.URL.RequestURI()) {
		r.recordSkippedAttempt()
		return nil, proxy.OutcomeSkipped
	}
	if r.cfg.BeforeSend != nil && !r.cfg.BeforeSend() {
		r.recordSkippedAttempt()
		return nil, proxy.OutcomeSkipped
	}
	if opts.Protocol == "" && r.forceHTTP1 {
		opts.Protocol = "http1"
	}
	if opts.Tool == "" {
		opts.Tool = "scanner"
	}
	if r.skipSession {
		opts.SkipSession = true
	}
	f := r.sender.SendWithOptions(r.ctx, raw, r.cfg.Scheme, r.cfg.Host, opts)
	outcome := proxy.ClassifyFlowOutcome(f)
	if r.stats != nil {
		outcome = r.stats.recordFlow(f)
	}
	if r.cfg.OnExchange != nil {
		*r.evidenceID = r.cfg.OnExchange(*r.checkLabel, raw, f)
	}
	if f != nil && f.Error == "" {
		r.taskResponses++
	} else {
		r.taskFailures++
	}
	return f, outcome
}

// dispatchOnce is the single-attempt form kept for internal callers that only
// need a usable flow or nil.
func (r *runner) dispatchOnce(raw []byte, pinned bool) (*proxy.Flow, string) {
	f, outcome := r.dispatchExchange(raw, pinned, proxy.SendOptions{})
	if f == nil {
		return nil, outcome
	}
	if f.Error != "" {
		return nil, f.Error
	}
	return f, ""
}

// isTimeoutMessage recognizes the transport errors worth retrying.
func isTimeoutMessage(msg string) bool {
	return proxy.ClassifyErrorMessage(msg) == proxy.OutcomeTimeout
}

// sendRaw issues a probe where value is already URL-encoded and must be placed
// verbatim (used by the CRLF probe, which needs a literal %0d%0a the server will
// decode). Points that cannot carry a raw value (e.g. JSON) have build only.
func (r *runner) sendRaw(ip insertionPoint, encoded string) *proxy.Flow {
	if ip.buildRaw == nil {
		return nil
	}
	return r.dispatch(ip.buildRaw(encoded), false)
}

func classifyReflectionContext(body, token string) string {
	idx := strings.Index(body, token)
	if idx < 0 {
		return "unknown"
	}
	before := strings.ToLower(body[max(0, idx-256):idx])
	lastScriptOpen := strings.LastIndex(before, "<script")
	lastScriptClose := strings.LastIndex(before, "</script")
	if lastScriptOpen > lastScriptClose {
		return "script"
	}
	lastLT := strings.LastIndexByte(before, '<')
	lastGT := strings.LastIndexByte(before, '>')
	if lastLT > lastGT {
		return "attribute"
	}
	return "html"
}

func (r *runner) checkReflection(ip insertionPoint) {
	// A benign marker plus the characters that matter for HTML/JS contexts. This
	// is not a working script — we only observe whether the server encodes them.
	canary := ""
	if r.cfg.CanaryTracker != nil {
		canary = fmt.Sprintf("vxcan%d%x", r.cfg.FlowID, time.Now().UnixNano()&0xffff)
		r.cfg.CanaryTracker(canary, r.baseURL, ip.label)
	}
	marker := reflectionToken
	if canary != "" {
		marker = canary + reflectionToken
	}
	special := marker + `"'<>`
	f := r.send(ip, special)
	if f == nil {
		return
	}
	body := f.Response.DecodedBodyString()
	if !strings.Contains(body, marker) {
		return
	}
	r.add(scanner.Info, "Reflected input in "+ip.label,
		"The value of "+ip.where+" parameter '"+ip.label+"' appears in the response. Reflection alone is not a vulnerability; review its output context.")
	r.findings[len(r.findings)-1].Kind = "observation"
	contentType := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	if !strings.Contains(contentType, "text/html") || !strings.Contains(body, special) {
		return
	}

	ctxKind := classifyReflectionContext(body, marker)

	// Escalate the raw-character reflection into a real payload. Only the exact
	// payload echoed verbatim (not entity-encoded, not inside a comment) counts,
	// and the probe stops at the first one that survives.
	for _, cand := range xssBreakoutCandidates(ctxKind) {
		pf := r.send(ip, cand)
		if pf == nil {
			continue
		}
		if !payloadSurvivedVerbatim(pf.Response.DecodedBodyString(), cand) {
			continue
		}
		r.add(scanner.High, "Confirmed reflected XSS in "+ip.label+" ("+ctxKind+" context)",
			"A context-appropriate payload ("+cand+") injected via "+ip.where+" parameter '"+ip.label+"' was echoed verbatim without encoding; verify execution in a browser.")
		r.confirm("Working XSS payload reflected unencoded in the response.", r.baselineID, *r.evidenceID)
		return
	}

	switch ctxKind {
	case "script":
		r.add(scanner.High, "Possible reflected XSS in "+ip.label+" (script context)",
			"Unencoded quotes and angle brackets from "+ip.where+" parameter '"+ip.label+"' reflected inside a <script> block; verify execution risk.")
		r.confirm("Unescaped quotes/brackets reflected inside inline script context.", r.baselineID, *r.evidenceID)
	case "attribute":
		r.add(scanner.Medium, "Possible reflected XSS in "+ip.label+" (HTML attribute context)",
			"Unencoded attribute quote/tag delimiters from "+ip.where+" parameter '"+ip.label+"' reflected inside an HTML tag attribute.")
		r.confirm("Unescaped quote delimiters reflected inside an HTML tag attribute.", r.baselineID, *r.evidenceID)
	default:
		r.add(scanner.Low, "Possible reflected XSS in "+ip.label,
			"Characters < > \" ' injected via "+ip.where+" parameter '"+ip.label+"' appear unescaped in HTML. This is an unverified lead; inspect the output context and test execution.")
	}
}

func (r *runner) checkSQLError(ip insertionPoint) {
	f := r.send(ip, ip.orig+"'")
	if f == nil {
		return
	}
	lower := strings.ToLower(f.Response.DecodedBodyString())
	for _, sig := range sqlErrorSignatures {
		if strings.Contains(lower, sig) && !strings.Contains(r.baseLower, sig) {
			probeID := *r.evidenceID
			// A generic error page can contain database text unrelated to the
			// quote. Require a benign control and a repeat of the positive probe.
			control := r.send(ip, ip.orig+"x")
			if control == nil || strings.Contains(strings.ToLower(control.Response.DecodedBodyString()), sig) {
				return
			}
			controlID := *r.evidenceID
			repeat := r.send(ip, ip.orig+"'")
			if repeat == nil || !strings.Contains(strings.ToLower(repeat.Response.DecodedBodyString()), sig) {
				return
			}
			r.add(scanner.High, "Possible SQL injection in "+ip.label,
				"A single-quote in "+ip.where+" parameter '"+ip.label+"' repeatedly triggered a database error signature ("+sig+") absent from the baseline and benign control; verify manually.")
			r.confirm("Database error appeared on the quote probe twice and was absent from baseline and benign control.", probeID, controlID, *r.evidenceID)
			return
		}
	}
}

func (r *runner) checkTraversal(ip insertionPoint) {
	if r.cfg.OASTGenerator != nil {
		if d := r.cfg.OASTGenerator(r.cfg.FlowID, "rfi"); d != "" {
			r.send(ip, "http://"+d+"/vexar-rfi.txt")
		}
	}
	type travProbe struct {
		val  string
		raw  bool
		sigs []string
	}
	probes := []travProbe{
		{val: "../../../../../../etc/passwd", sigs: lfiSignatures},
		{val: "....//....//....//etc/passwd", sigs: lfiSignatures},
		{val: "..%2f..%2f..%2fetc%2fpasswd", raw: true, sigs: lfiSignatures},
		{val: "..\\..\\..\\..\\..\\..\\windows\\win.ini", sigs: lfiSignatures},
		{val: "/proc/self/environ", sigs: []string{"path=/", "home=/"}},
		{val: "php://filter/convert.base64-encode/resource=index.php", sigs: []string{"pd9wa", "pcfet0"}},
	}
	if r.cfg.PayloadLibrary != nil {
		have := map[string]bool{}
		for _, p := range probes {
			have[p.val] = true
		}
		for _, extra := range r.cfg.PayloadLibrary("path_traversal") {
			// Pre-encoded catalog entries would be double-encoded by send();
			// only plain forms merge safely here.
			if extra == "" || have[extra] || strings.Contains(extra, "%") {
				continue
			}
			have[extra] = true
			probes = append(probes, travProbe{val: extra, sigs: lfiSignatures})
			if len(probes) >= 14 {
				break
			}
		}
	}
	for _, p := range probes {
		var f *proxy.Flow
		if p.raw {
			f = r.sendRaw(ip, p.val)
		} else {
			f = r.send(ip, p.val)
		}
		if f == nil {
			continue
		}
		lower := strings.ToLower(f.Response.DecodedBodyString())
		for _, sig := range p.sigs {
			if strings.Contains(lower, sig) && !strings.Contains(r.baseLower, sig) {
				probeID := *r.evidenceID
				control := r.send(ip, ip.orig+"x")
				if control == nil || strings.Contains(strings.ToLower(control.Response.DecodedBodyString()), sig) {
					continue
				}
				controlID := *r.evidenceID
				var repeat *proxy.Flow
				if p.raw {
					repeat = r.sendRaw(ip, p.val)
				} else {
					repeat = r.send(ip, p.val)
				}
				if repeat == nil || !strings.Contains(strings.ToLower(repeat.Response.DecodedBodyString()), sig) {
					continue
				}
				titlePrefix := "Possible path traversal in "
				if strings.HasPrefix(p.val, "php://") || strings.HasPrefix(p.val, "/proc/") {
					titlePrefix = "Possible file inclusion (LFI) in "
				}
				r.add(scanner.High, titlePrefix+ip.label,
					"A traversal/LFI payload in "+ip.where+" parameter '"+ip.label+"' repeatedly returned a file signature ("+sig+") absent from the baseline and benign control; verify manually.")
				r.confirm("File inclusion signature appeared twice on probe and not on baseline or benign control.", probeID, controlID, *r.evidenceID)
				return
			}
		}
	}
}

func (r *runner) checkOpenRedirect(ip insertionPoint) {
	for _, probe := range []string{
		"https://" + oobHost + "/",
		"//" + oobHost + "/",
		"/\\" + oobHost + "/",
		"https://target.invalid@" + oobHost + "/",
	} {
		f := r.send(ip, probe)
		if f == nil {
			continue
		}
		if f.StatusCode >= 300 && f.StatusCode < 400 {
			if loc := f.Response.Headers.Get("Location"); redirectHost(loc) == oobHost {
				probeID := *r.evidenceID
				control := r.send(ip, ip.orig+"x")
				if control == nil || redirectHost(control.Response.Headers.Get("Location")) == oobHost {
					continue
				}
				controlID := *r.evidenceID
				repeat := r.send(ip, probe)
				if repeat == nil || repeat.StatusCode < 300 || repeat.StatusCode >= 400 || redirectHost(repeat.Response.Headers.Get("Location")) != oobHost {
					continue
				}
				r.add(scanner.High, "Possible open redirect in "+ip.label,
					"Setting "+ip.where+" parameter '"+ip.label+"' to an external URL repeatedly produced a redirect to it (Location: "+loc+"); verify manually.")
				r.confirm("External Location appeared on two probe responses, but not on a benign control.", probeID, controlID, *r.evidenceID)
				return
			}
		}
	}
}

func redirectHost(location string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(location), "\\", "/")
	parsed, err := url.Parse(norm)
	if err != nil || parsed.Host == "" {
		return ""
	}
	if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func (r *runner) checkSSTI(ip insertionPoint) {
	for _, probe := range []string{"${991*991}", "{{991*991}}", "#{991*991}", "<%= 991*991 %>", "*{991*991}", "@(991*991)"} {
		f := r.send(ip, probe)
		if f == nil {
			continue
		}
		body := f.Response.DecodedBodyString()
		// The product must appear while the literal expression does not: that
		// distinguishes evaluation from mere reflection.
		if strings.Contains(body, sstiResult) && !strings.Contains(r.baseLower, sstiResult) && !strings.Contains(body, probe) {
			probeID := *r.evidenceID
			control := r.send(ip, ip.orig+"x")
			if control == nil || strings.Contains(control.Response.DecodedBodyString(), sstiResult) {
				continue
			}
			controlID := *r.evidenceID
			repeat := r.send(ip, probe)
			if repeat == nil || !strings.Contains(repeat.Response.DecodedBodyString(), sstiResult) || strings.Contains(repeat.Response.DecodedBodyString(), probe) {
				continue
			}
			r.add(scanner.High, "Possible template injection in "+ip.label,
				"An arithmetic expression ("+probe+") injected via "+ip.where+" parameter '"+ip.label+"' repeatedly evaluated server-side; verify for SSTI.")
			r.confirm("Computed result appeared twice on expression probes and not on baseline or benign control.", probeID, controlID, *r.evidenceID)
			return
		}
	}
}

func (r *runner) checkCRLF(ip insertionPoint) {
	if ip.buildRaw == nil {
		return // can't carry a literal %0d%0a through this insertion point
	}
	encoded := url.QueryEscape(ip.orig) + "%0d%0a" + crlfHeader + ":1"
	f := r.sendRaw(ip, encoded)
	if f == nil {
		return
	}
	if f.Response.Headers.Get(crlfHeader) != "" {
		probeID := *r.evidenceID
		control := r.send(ip, ip.orig+"x")
		if control == nil || control.Response.Headers.Get(crlfHeader) != "" {
			return
		}
		controlID := *r.evidenceID
		repeat := r.sendRaw(ip, encoded)
		if repeat == nil || repeat.Response.Headers.Get(crlfHeader) == "" {
			return
		}
		r.add(scanner.High, "Possible CRLF/header injection in "+ip.label,
			"An encoded CRLF in "+ip.where+" parameter '"+ip.label+"' repeatedly appeared as a response header ("+crlfHeader+"); verify for response splitting.")
		r.confirm("Injected response header appeared on two CRLF probes, but not on baseline or benign control.", probeID, controlID, *r.evidenceID)
	}
}

func (r *runner) checkBooleanSQL(ip insertionPoint) {
	// Require dual baseline stability first so inherently non-deterministic endpoints don't trigger false positives.
	if !similarNormalized(r.baseBody, r.baseBBody) {
		return
	}
	tf := r.send(ip, ip.orig+"' AND '1'='1")
	ff := r.send(ip, ip.orig+"' AND '1'='2")
	if tf == nil || ff == nil {
		return
	}
	tb, fb := tf.Response.DecodedBodyString(), ff.Response.DecodedBodyString()
	// A boolean-injectable parameter makes the always-true response match both
	// normalized baselines while the always-false response differs.
	if similarNormalized(tb, r.baseBody) && similarNormalized(tb, r.baseBBody) && !similarNormalized(fb, r.baseBody) && !similarNormalized(tb, fb) {
		probeID := *r.evidenceID
		tf2 := r.send(ip, ip.orig+"' AND '1'='1")
		ff2 := r.send(ip, ip.orig+"' AND '1'='2")
		if tf2 == nil || ff2 == nil {
			return
		}
		tb2, fb2 := tf2.Response.DecodedBodyString(), ff2.Response.DecodedBodyString()
		if similarNormalized(tb2, r.baseBody) && !similarNormalized(fb2, r.baseBody) && !similarNormalized(tb2, fb2) {
			r.add(scanner.High, "Possible boolean-based SQL injection in "+ip.label,
				"True and false SQL conditions in "+ip.where+" parameter '"+ip.label+"' reproducibly produced materially different responses; verify manually.")
			r.confirm("Boolean true/false SQL conditions diverged repeatedly after dual-baseline noise filtering.", probeID, *r.evidenceID)
		}
	}
}

func (r *runner) checkTimeBased(ip insertionPoint) {
	// Fast inline command-evaluation check (non-time): does shell evaluate $((991*991))?
	for _, expr := range []string{ip.orig + "; echo $((991*991))", "$(echo $((991*991)))", "| echo $((991*991))"} {
		cf := r.send(ip, expr)
		if cf == nil {
			continue
		}
		body := cf.Response.DecodedBodyString()
		if strings.Contains(body, sstiResult) && !strings.Contains(r.baseLower, sstiResult) && !strings.Contains(body, "991*991") {
			probeID := *r.evidenceID
			ctrl := r.send(ip, ip.orig+"x")
			if ctrl != nil && !strings.Contains(ctrl.Response.DecodedBodyString(), sstiResult) {
				r.add(scanner.High, "Possible OS command injection in "+ip.label,
					"An inline shell arithmetic command in "+ip.where+" parameter '"+ip.label+"' evaluated and returned "+sstiResult+".")
				r.confirm("Inline shell expression evaluated to 982081 on probe and was absent on baseline and benign control.", probeID, *r.evidenceID)
				return
			}
		}
	}
	if r.cfg.OASTGenerator != nil {
		if d := r.cfg.OASTGenerator(r.cfg.FlowID, "cmdi"); d != "" {
			r.send(ip, ip.orig+"; nslookup "+d)
		}
	}

	// Only meaningful when the baseline is fast enough for a delay to stand out.
	if r.baseDur > 2000 {
		return
	}
	secs := max(int(r.cfg.TimeDelay.Round(time.Second).Seconds()), 1)
	thresholdMs := r.baseDur + r.cfg.TimeDelay.Milliseconds()*2/3

	sqlProbes := []string{
		fmt.Sprintf("%s' AND SLEEP(%d)-- -", ip.orig, secs),
		fmt.Sprintf("%s'; WAITFOR DELAY '0:0:%d'-- -", ip.orig, secs),
		fmt.Sprintf("%s' AND 1=(SELECT 1 FROM pg_sleep(%d))-- -", ip.orig, secs),
		fmt.Sprintf("%s' AND 1=(CASE WHEN randomblob(30000000) THEN 1 ELSE 1 END)-- -", ip.orig),
		fmt.Sprintf("%s' AND DBMS_PIPE.RECEIVE_MESSAGE('v',%d)=1-- -", ip.orig, secs),
	}
	if r.confirmDelay(ip, sqlProbes, thresholdMs) {
		r.add(scanner.High, "Possible time-based SQL injection in "+ip.label,
			"A time-delay SQL payload in "+ip.where+" parameter '"+ip.label+"' reproducibly delayed the response by ~"+fmt.Sprint(secs)+"s; verify manually.")
	}

	cmdProbes := []string{
		fmt.Sprintf("%s; sleep %d", ip.orig, secs),
		fmt.Sprintf("%s| sleep %d", ip.orig, secs),
		fmt.Sprintf("%s& ping -n %d 127.0.0.1", ip.orig, secs+1),
	}
	if r.confirmDelay(ip, cmdProbes, thresholdMs) {
		r.add(scanner.High, "Possible OS command injection in "+ip.label,
			"A time-delay shell payload in "+ip.where+" parameter '"+ip.label+"' reproducibly delayed the response by ~"+fmt.Sprint(secs)+"s; verify manually.")
	}
}

// confirmDelay returns true when a probe crosses the delay threshold twice in a
// row, which filters out one-off network jitter.
func (r *runner) confirmDelay(ip insertionPoint, probes []string, thresholdMs int64) bool {
	for _, p := range probes {
		if r.ctx.Err() != nil {
			return false
		}
		f := r.send(ip, p)
		if f == nil || f.Duration < thresholdMs {
			continue
		}
		f2 := r.send(ip, p)
		if f2 != nil && f2.Duration >= thresholdMs {
			return true
		}
	}
	return false
}

// ---- insertion points ------------------------------------------------------

// insertionPoint is one place a probe value can be substituted. build renders a
// request with value URL-encoded normally; buildRaw (when non-nil) places an
// already-encoded value verbatim, for probes that must carry literal metacharacters.
type insertionPoint struct {
	label    string // bare parameter name / JSON path, used in finding titles
	where    string // "query" | "body" | "json" | "header" | "cookie" | "path" | "multipart"
	orig     string // original value
	build    func(value string) []byte
	buildRaw func(encoded string) []byte
}

// skipHeader reports headers that must never be fuzzed: they control framing,
// routing or the WebSocket handshake, so mutating them breaks the request
// instead of testing the application.
func skipHeader(name string) bool {
	switch name {
	case "host", "content-length", "connection", "transfer-encoding", "upgrade",
		"keep-alive", "proxy-connection", "te", "trailer",
		"authorization", "content-type", "user-agent", "origin", "referer", "accept-encoding":
		return true
	}
	return strings.HasPrefix(name, "sec-websocket-")
}

// cookiePairs splits a Cookie header into ordered name=value pairs.
func cookiePairs(header string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(header, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(k) != "" {
			out = append(out, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
	return out
}

// setCookiePair rewrites one cookie in a Cookie header, preserving order and
// the other cookies.
func setCookiePair(header, name, value string) string {
	pairs := cookiePairs(header)
	parts := make([]string, 0, len(pairs))
	replaced := false
	for _, p := range pairs {
		if p[0] == name {
			parts = append(parts, p[0]+"="+value)
			replaced = true
			continue
		}
		parts = append(parts, p[0]+"="+p[1])
	}
	if !replaced {
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, "; ")
}

// collectPoints builds insertion points from the query string and, when the
// body is form-urlencoded or JSON, from its fields. It caps the total at max.
func collectPoints(baseReq *http.Request, baseBody []byte, max int) []insertionPoint {
	var pts []insertionPoint

	query := baseReq.URL.Query()
	for _, name := range sortedKeys(query) {
		name, orig := name, query.Get(name)
		pts = append(pts, insertionPoint{
			label: name, where: "query", orig: orig,
			build: func(value string) []byte {
				q := cloneValues(query)
				q.Set(name, value)
				c := baseReq.Clone(context.Background())
				c.URL.RawQuery = q.Encode()
				return proxy.SerializeRequest(c, baseBody)
			},
			buildRaw: func(encoded string) []byte {
				c := baseReq.Clone(context.Background())
				c.URL.RawQuery = rawQuery(query, name, encoded)
				return proxy.SerializeRequest(c, baseBody)
			},
		})
	}

	// Body insertion points (urlencoded, multipart, JSON) come before path, cookie, and header points
	// so MaxParams truncation never drops real request body parameters.
	ct := strings.ToLower(baseReq.Header.Get("Content-Type"))
	switch {
	case strings.HasPrefix(ct, "application/x-www-form-urlencoded") && len(baseBody) > 0:
		if form, err := url.ParseQuery(string(baseBody)); err == nil {
			for _, name := range sortedKeys(form) {
				name, orig := name, form.Get(name)
				pts = append(pts, insertionPoint{
					label: name, where: "body", orig: orig,
					build: func(value string) []byte {
						fm := cloneValues(form)
						fm.Set(name, value)
						return proxy.SerializeRequest(baseReq.Clone(context.Background()), []byte(fm.Encode()))
					},
					buildRaw: func(encoded string) []byte {
						return proxy.SerializeRequest(baseReq.Clone(context.Background()), []byte(rawQuery(form, name, encoded)))
					},
				})
			}
		}
	case strings.HasPrefix(ct, "multipart/form-data") && len(baseBody) > 0:
		if mediaType, params, err := mime.ParseMediaType(baseReq.Header.Get("Content-Type")); err == nil && strings.HasPrefix(mediaType, "multipart/form-data") && params["boundary"] != "" {
			type mpFile struct {
				field, filename, ct string
				data                []byte
			}
			var fields [][2]string
			var files []mpFile
			r := multipart.NewReader(bytes.NewReader(baseBody), params["boundary"])
			for {
				part, perr := r.NextPart()
				if perr != nil {
					break
				}
				data, _ := io.ReadAll(part)
				if part.FileName() == "" {
					fields = append(fields, [2]string{part.FormName(), string(data)})
				} else {
					files = append(files, mpFile{
						field:    part.FormName(),
						filename: part.FileName(),
						ct:       part.Header.Get("Content-Type"),
						data:     data,
					})
				}
				_ = part.Close()
			}
			for i := range fields {
				idx := i
				pts = append(pts, insertionPoint{
					label: fields[idx][0], where: "multipart", orig: fields[idx][1],
					build: func(value string) []byte {
						var buf bytes.Buffer
						w := multipart.NewWriter(&buf)
						for j, f := range fields {
							v := f[1]
							if j == idx {
								v = value
							}
							_ = w.WriteField(f[0], v)
						}
						for _, fp := range files {
							if fw, ferr := w.CreateFormFile(fp.field, fp.filename); ferr == nil {
								_, _ = fw.Write(fp.data)
							}
						}
						_ = w.Close()
						c := baseReq.Clone(context.Background())
						c.Header.Set("Content-Type", w.FormDataContentType())
						return proxy.SerializeRequest(c, buf.Bytes())
					},
				})
			}
		}
	case strings.Contains(ct, "application/json") && len(baseBody) > 0:
		var root any
		if json.Unmarshal(baseBody, &root) == nil {
			var paths [][]any
			collectJSONLeafPaths(root, nil, &paths)
			for _, p := range paths {
				orig := jsonScalarString(getJSONPath(root, p))
				pts = append(pts, insertionPoint{
					label: jsonPathLabel(p), where: "json", orig: orig,
					build: func(value string) []byte {
						var fresh any
						_ = json.Unmarshal(baseBody, &fresh)
						setJSONPath(fresh, p, value)
						nb, _ := json.Marshal(fresh)
						return proxy.SerializeRequest(baseReq.Clone(context.Background()), nb)
					},
				})
			}
		}
	case isXMLContentType(ct) && len(baseBody) > 0:
		pts = append(pts, collectXMLPoints(baseReq, baseBody)...)
	default:
		if len(baseBody) > 0 && !hasStructuredBody(ct) {
			pts = append(pts, rawBodyPoint(baseReq, baseBody))
		}
	}

	// Path segments.
	segs := strings.Split(strings.TrimPrefix(baseReq.URL.Path, "/"), "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		idx, segOrig := i, seg
		pts = append(pts, insertionPoint{
			label: segOrig, where: "path", orig: segOrig,
			build: func(value string) []byte {
				parts := append([]string(nil), segs...)
				parts[idx] = value
				c := baseReq.Clone(context.Background())
				c.URL.Path = "/" + strings.Join(parts, "/")
				c.URL.RawPath = ""
				return proxy.SerializeRequest(c, baseBody)
			},
		})
	}

	// Cookies & Headers last.
	headerNames := make([]string, 0, len(baseReq.Header))
	for name := range baseReq.Header {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	for _, name := range headerNames {
		lower := strings.ToLower(name)
		if skipHeader(lower) {
			continue
		}
		if lower == "cookie" {
			header := baseReq.Header.Get(name)
			for _, pair := range cookiePairs(header) {
				cname, corig := pair[0], pair[1]
				pts = append(pts, insertionPoint{
					label: cname, where: "cookie", orig: corig,
					build: func(value string) []byte {
						c := baseReq.Clone(context.Background())
						c.Header.Set("Cookie", setCookiePair(header, cname, value))
						return proxy.SerializeRequest(c, baseBody)
					},
				})
			}
			continue
		}
		values := baseReq.Header.Values(name)
		orig := ""
		if len(values) > 0 {
			orig = values[0]
		}
		hname := name
		pts = append(pts, insertionPoint{
			label: hname, where: "header", orig: orig,
			build: func(value string) []byte {
				c := baseReq.Clone(context.Background())
				c.Header.Set(hname, value)
				return proxy.SerializeRequest(c, baseBody)
			},
		})
	}

	if len(pts) > max {
		pts = pts[:max]
	}
	return pts
}

// rawQuery renders values into a query string, substituting target's value with
// an already-encoded literal and leaving the rest normally encoded.
func rawQuery(values url.Values, target, encoded string) string {
	parts := make([]string, 0, len(values))
	for _, k := range sortedKeys(values) {
		if k == target {
			parts = append(parts, url.QueryEscape(k)+"="+encoded)
		} else {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(values.Get(k)))
		}
	}
	return strings.Join(parts, "&")
}

// ---- JSON path helpers -----------------------------------------------------

// collectJSONLeafPaths records the path to every string, number, and boolean leaf,
// descending maps (keys sorted for determinism) and arrays.
func collectJSONLeafPaths(node any, prefix []any, out *[][]any) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectJSONLeafPaths(v[k], appendSeg(prefix, k), out)
		}
	case []any:
		for i, e := range v {
			collectJSONLeafPaths(e, appendSeg(prefix, i), out)
		}
	case string, float64, bool:
		*out = append(*out, appendSeg(prefix))
	}
}

func jsonScalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x))
		}
		return fmt.Sprintf("%v", x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func appendSeg(prefix []any, segs ...any) []any {
	out := make([]any, 0, len(prefix)+len(segs))
	out = append(out, prefix...)
	return append(out, segs...)
}

func getJSONPath(node any, path []any) any {
	cur := node
	for _, seg := range path {
		switch s := seg.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = m[s]
		case int:
			a, ok := cur.([]any)
			if !ok || s < 0 || s >= len(a) {
				return nil
			}
			cur = a[s]
		}
	}
	return cur
}

func setJSONPath(root any, path []any, value string) {
	if len(path) == 0 {
		return
	}
	cur := root
	for _, seg := range path[:len(path)-1] {
		switch s := seg.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return
			}
			cur = m[s]
		case int:
			a, ok := cur.([]any)
			if !ok || s < 0 || s >= len(a) {
				return
			}
			cur = a[s]
		}
	}
	switch s := path[len(path)-1].(type) {
	case string:
		if m, ok := cur.(map[string]any); ok {
			m[s] = value
		}
	case int:
		if a, ok := cur.([]any); ok && s >= 0 && s < len(a) {
			a[s] = value
		}
	}
}

func jsonPathLabel(path []any) string {
	var b strings.Builder
	for i, seg := range path {
		switch s := seg.(type) {
		case string:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s)
		case int:
			fmt.Fprintf(&b, "[%d]", s)
		}
	}
	return b.String()
}

// ---- misc helpers ----------------------------------------------------------

var (
	dynUUIDRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	dynISORe    = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?`)
	dynHexRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	dynDigitsRe = regexp.MustCompile(`\b\d{6,}\b`)
)

func normalizeDynamicBody(s string) string {
	s = dynUUIDRe.ReplaceAllString(s, "<UUID>")
	s = dynISORe.ReplaceAllString(s, "<TS>")
	s = dynHexRe.ReplaceAllString(s, "<HEX>")
	s = dynDigitsRe.ReplaceAllString(s, "<NUM>")
	return strings.Join(strings.Fields(s), " ")
}

func similarNormalized(a, b string) bool {
	na, nb := normalizeDynamicBody(a), normalizeDynamicBody(b)
	if na == nb {
		return true
	}
	la, lb := len(na), len(nb)
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	maxL := max(la, lb)
	tol := max(maxL/20, 4)
	if diff > tol {
		return false
	}
	fa, fb := strings.Fields(na), strings.Fields(nb)
	if len(fa) == 0 && len(fb) == 0 {
		return true
	}
	setA := make(map[string]struct{}, len(fa))
	for _, tok := range fa {
		setA[tok] = struct{}{}
	}
	shared := 0
	setB := make(map[string]struct{}, len(fb))
	for _, tok := range fb {
		setB[tok] = struct{}{}
		if _, ok := setA[tok]; ok {
			shared++
		}
	}
	union := len(setA) + len(setB) - shared
	if union == 0 {
		return true
	}
	return float64(shared)/float64(union) >= 0.85
}

// similarLen reports whether two bodies are close in size (within 5%, or 32
// bytes for small bodies) — a cheap stand-in for response equivalence.
func similarLen(a, b string) bool {
	la, lb := len(a), len(b)
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	max := la
	if lb > max {
		max = lb
	}
	tol := max / 20
	if tol < 32 {
		tol = 32
	}
	return diff <= tol
}

func readBody(req *http.Request) []byte {
	if req.Body == nil {
		return nil
	}
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil
	}
	return b
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func sortedKeys(v url.Values) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
