package activescan

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// Config controls one active scan task.
type Config struct {
	// Checks lists check IDs to run; empty means every registered check
	// allowed by the preset level.
	Checks []string `json:"checks,omitempty"`
	// Preset is lightweight|fast|balanced|deep (default balanced).
	Preset string `json:"preset,omitempty"`
	// PoolID names a configured resource pool; when empty, Concurrency and
	// RequestsPerSec describe an ad-hoc pool.
	PoolID         string `json:"poolId,omitempty"`
	Concurrency    int    `json:"concurrency,omitempty"`
	RequestsPerSec int    `json:"requestsPerSec,omitempty"`
	MinDelayMs     int    `json:"minDelayMs,omitempty"`
	JitterMs       int    `json:"jitterMs,omitempty"`
	ScanType       string `json:"scanType,omitempty"` // audit_messages|crawl_and_audit|passive_analysis|live_audit
	// FlowIDs seeds the scan with captured flows (desktop/MCP).
	FlowIDs []int64 `json:"flowIds,omitempty"`
	// RawRequest/Scheme/Host seed a single hand-built request.
	RawRequest string `json:"rawRequest,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Name       string `json:"name,omitempty"`
	// OASTDomain resolves {{OAST}} tokens (blind SSRF/OOB probes). Empty
	// means the launcher generates one when an OAST client is available;
	// unresolved-token payloads are skipped, never sent literally.
	OASTDomain string `json:"oastDomain,omitempty"`
	// AttackerHost resolves {{ATTACKER_HOST}} tokens (open-redirect probes).
	// Defaults to OASTDomain when empty.
	AttackerHost string `json:"attackerHost,omitempty"`
	// JWTPublicKeyPEM is an RSA public key used for RS256→HS256 confusion
	// probes (HMAC signed with the public key bytes).
	JWTPublicKeyPEM string `json:"jwtPublicKeyPem,omitempty"`
	// JWKSURL, when set, is fetched at scan start and its RSA keys are
	// added to the confusion key set.
	JWKSURL string `json:"jwksUrl,omitempty"`
	// JWTPublicKeys is the resolved key set (PEM strings) populated by the
	// runner from JWTPublicKeyPEM/JWKSURL before checks execute.
	JWTPublicKeys []string `json:"-"`
	// CrawlTaskID seeds the scan from a completed/in-progress crawl task's
	// captured requests ("Crawl & Audit"), resolved by the launcher.
	CrawlTaskID string `json:"crawlTaskId,omitempty"`
	// MaxSeeds caps crawl-derived seeds (default 100).
	MaxSeeds int `json:"maxSeeds,omitempty"`
	// ForcedPoints, when non-empty, restricts fuzzing to these exact
	// substrings of each seed request (manual insertion-point pointing).
	// Launchers validate presence and fail fast when a substring is absent.
	ForcedPoints []string `json:"forcedPoints,omitempty"`
	// AuthRoles supplies role credentials/headers for active broken-access-control
	// checks inside activescan.
	AuthRoles []authcompare.RoleSpec `json:"authRoles,omitempty"`
	// IDORProbe enables numeric/UUID ID perturbation checks when AuthRoles or
	// authenticated seeds are scanned.
	IDORProbe bool `json:"idorProbe,omitempty"`
	// FollowupURLs lists downstream URLs to re-fetch after write probes for
	// stored / second-order correlation checks.
	FollowupURLs []string `json:"followupUrls,omitempty"`
	// IncludePointTypes restricts auto-discovered points to these locations
	// (e.g. query, form, json, xml, cookie, header, path, multipart). Empty = default fuzzable set.
	IncludePointTypes []string `json:"includePointTypes,omitempty"`
	// ExcludeParams skips any insertion point whose Name matches (case-insensitive).
	ExcludeParams []string `json:"excludeParams,omitempty"`
	// IncludeStateTokens opts into fuzzing anti-CSRF and session tokens/cookies.
	// When false (default), DiscoverPointsForSeed leaves them unselected/immutable.
	IncludeStateTokens bool `json:"includeStateTokens,omitempty"`
	// DisableAutoRefreshCSRF disables automatic single-use anti-CSRF token
	// refresh + retry when a probe receives a CSRF-invalid 400/403 response.
	DisableAutoRefreshCSRF bool `json:"disableAutoRefreshCsrf,omitempty"`
	// CustomChecks supplies analyst-authored declarative JSON check templates
	// executed alongside built-in checks for this scan.
	CustomChecks []CustomCheckTemplate `json:"customChecks,omitempty"`
	// SelectedPoints specifies exact byte-offset insertion points marked in the UI.
	SelectedPoints []PointSelector `json:"selectedPoints,omitempty"`
}

// PointSelector identifies an exact user-selected insertion point span.
type PointSelector struct {
	FlowID   int64  `json:"flowId,omitempty"`
	Name     string `json:"name"`
	Location string `json:"location"`
	Start    int    `json:"start"`
	End      int    `json:"end"`
}

// Preset bundles check depth. Level gates probe groups: 1=detect,
// 2=confirm/deepen, 3=aggressive (time/OOB).
type Preset struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	MaxLevel    int    `json:"maxLevel"`
	// DefaultChecks restricts the check set (nil = all registered checks).
	DefaultChecks []string `json:"defaultChecks,omitempty"`
}

// Presets define scan depth and check-selection profiles.
func Presets() []Preset {
	return []Preset{
		{ID: "lightweight", Label: "Lightweight", Description: "Detection probes only; fast feedback, minimal load.", MaxLevel: 1},
		{ID: "fast", Label: "Fast", Description: "Detection + confirmation on core checks.", MaxLevel: 2, DefaultChecks: fastCheckIDs()},
		{ID: "balanced", Label: "Balanced", Description: "Detection + confirmation on every check.", MaxLevel: 2},
		{ID: "deep", Label: "Deep", Description: "Adds time-based and out-of-band probes. Slow; may trip WAFs.", MaxLevel: 3},
	}
}

func PresetByID(id string) Preset {
	norm := strings.ToLower(strings.TrimSpace(id))
	if norm == "thorough" {
		norm = "deep"
	}
	for _, p := range Presets() {
		if p.ID == norm {
			return p
		}
	}
	return Presets()[2] // balanced
}

func fastCheckIDs() []string {
	var out []string
	for _, c := range AllChecks() {
		if c.Severity == scanner.High || c.Severity == scanner.Critical {
			out = append(out, c.ID)
		}
	}
	return out
}

// InsertionPoint is one fuzzable span of a seed request.
type InsertionPoint struct {
	ID        string                  `json:"id,omitempty"`
	Name      string                  `json:"name"`
	Location  string                  `json:"location"` // query|path|form|json|xml|cookie|header|multipart|body|forced
	Start     int                     `json:"start"`
	End       int                     `json:"end"`
	BaseValue string                  `json:"baseValue"`
	Context   intruder.PayloadContext `json:"context"`
	Selected   bool                    `json:"selected"`
	Mutable    bool                    `json:"mutable"`
	SkipReason string                  `json:"skipReason,omitempty"`
	Encoding   string                  `json:"encoding,omitempty"`
	// RawObject marks a JSON string-token span (quotes included) that
	// payloads replace verbatim, without JSON encoding — required for
	// object-injection classes such as NoSQL operators, where the payload
	// must land as a JSON object, not as an escaped string.
	RawObject bool `json:"rawObject,omitempty"`
}

// SeedRequest is one request to scan.
type SeedRequest struct {
	FlowID int64
	Scheme string
	Host   string
	URL    string
	Raw    []byte
}

// ProbeGroup is an ordered batch of payloads at one depth level. Payloads
// replace the point's base value unless Append is set, in which case they
// are appended to it (SQLi boolean/time probes need the original value plus
// a suffix).
type ProbeGroup struct {
	Level    int
	Append   bool
	Payloads []string
	// Raw inserts payloads verbatim without context encoding (CRLF header
	// injection probes must reach the wire byte-for-byte).
	Raw bool
	// Role identifies the group's purpose to the analyzer (e.g. "error",
	// "boolPair", "time", "xss") so analyzers never depend on group indexes
	// when presets skip levels.
	Role string
	// Dynamic, when set, generates payloads from the point's current base
	// value and scan config (e.g. JWT alg-confusion mutations of the
	// captured token). Takes precedence over Payloads.
	Dynamic func(base string, cfg Config) []string
}

// ProbeResult is one sent probe.
type ProbeResult struct {
	TxID      int64
	Payload   string
	Flow      *proxy.Flow
	Duration  time.Duration
	Err       string
	Baseline2 *ProbeResult // Optional second baseline capture for volatile-line/key masking.
}

// Analysis is a check's verdict for one insertion point.
type Analysis struct {
	Found      bool
	Confidence string // observed|tentative|firm|certain (scanner ranks)
	Detail     string
	// Evidence is the index into the flattened group results (or -1).
	Evidence int
}

// Check is one vulnerability test. Analyze receives the baseline result and
// the results of every group sent so far (groupResults[i] aligns with
// Groups[i]); it returns non-nil Found as soon as the evidence is conclusive.
type Check struct {
	ID        string
	Title     string
	VulnClass string
	Severity  scanner.Severity
	// Contexts the check applies to; empty means all.
	Contexts []intruder.PayloadContext
	// Locations, when set, restricts insertion-point locations
	// (e.g. XXE only applies to whole-body points).
	Locations []string
	// PointFilter, when set, restricts which insertion points this check runs on.
	PointFilter func(pt InsertionPoint) bool
	Groups      []ProbeGroup
	// CanaryTokens, when set, are tracked with the passive scanner after
	// any probe containing them is sent (stored/second-order detection).
	CanaryTokens []string
	// Browser marks a headless-browser check: probes are verified by
	// navigating Chromium to mutated/fragment URLs instead of comparing
	// HTTP responses. Skipped entirely when no verifier is configured.
	Browser bool
	// Smuggling marks a raw-exchange check: ambiguous requests and a
	// follow-up are pipelined on one connection and response-queue
	// behaviour is analyzed. Groups' Payloads hold variant IDs.
	Smuggling bool
	// CachePoison marks a two-step cache check: poison with an unkeyed
	// input, then verify a clean follow-up request receives the poisoned
	// cached response. Groups' Payloads hold header names.
	CachePoison bool
	// ProtoPollution marks a two-step pollution check: merge attempts with
	// a unique token key, then verify a clean request observes it.
	// Groups' Payloads hold attempt IDs.
	ProtoPollution bool
	// React2Shell marks the CVE-2025-55182 flight-deserialization check:
	// whole-request multipart probes with side-channel and execution tiers.
	React2Shell bool
	// WholeSeed marks a custom once-per-seed check executed via RunSeed.
	WholeSeed bool
	RunSeed   func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config)
	// Analyze receives the check's own group definitions (aligned with
	// groupResults by index) so it can match on Role without referencing
	// the Check value itself.
	Analyze func(base *ProbeResult, defs []ProbeGroup, cfg Config, groupResults [][]*ProbeResult, pt InsertionPoint) *Analysis
}

func (c Check) Applies(ctx intruder.PayloadContext) bool {
	if len(c.Contexts) == 0 {
		return true
	}
	for _, x := range c.Contexts {
		if x == ctx || x == intruder.CtxAny {
			return true
		}
	}
	return false
}

// CheckMeta is the catalog shape exposed to UI/MCP.
type CheckMeta struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	VulnClass       string   `json:"vulnClass"`
	Severity        string   `json:"severity"`
	Groups          int      `json:"groups"`
	MaxLevel        int      `json:"maxLevel"`
	Contexts        []string `json:"contexts"`
	Locations       []string `json:"locations,omitempty"`
	RequiresBrowser bool     `json:"requiresBrowser,omitempty"`
	RequiresOAST    bool     `json:"requiresOast,omitempty"`
	Intrusive       bool     `json:"intrusive,omitempty"`
}

func MetaOf(c Check) CheckMeta {
	ctxs := make([]string, 0, len(c.Contexts))
	maxLevel := 1
	if len(c.Groups) > 0 {
		maxLevel = 0
	}
	requiresOAST := false
	for _, x := range c.Contexts {
		ctxs = append(ctxs, string(x))
	}
	for _, g := range c.Groups {
		if g.Level > maxLevel {
			maxLevel = g.Level
		}
		for _, p := range g.Payloads {
			if strings.Contains(p, "{{OAST}}") {
				requiresOAST = true
			}
		}
	}
	if c.ID == "jwt" {
		requiresOAST = true
	}
	intrusive := c.ID == "http_put_enabled" || c.ID == "sqli_second_order" || c.ID == "xss_stored_active" ||
		c.ID == "open_redirect_stored" || c.ID == "css_injection_stored" || c.ID == "link_manipulation_stored" ||
		c.ID == "form_action_hijacking_stored" || c.ID == "hpp_stored" || c.ID == "input_returned_stored" ||
		c.ID == "input_transformation_stored" || c.Smuggling || c.ID == "client_side_desync"
	return CheckMeta{
		ID: c.ID, Title: c.Title, VulnClass: c.VulnClass, Severity: string(c.Severity),
		Groups: len(c.Groups), MaxLevel: maxLevel, Contexts: ctxs,
		Locations:       append([]string(nil), c.Locations...),
		RequiresBrowser: c.Browser, RequiresOAST: requiresOAST, Intrusive: intrusive,
	}
}

// LiveScanTarget configures automatic active auditing of captured flows
// for one host. Host matching is exact, port-insensitive.
type LiveScanTarget struct {
	Host           string   `json:"host"`
	Preset         string   `json:"preset,omitempty"`
	Checks         []string `json:"checks,omitempty"`
	PoolID         string   `json:"poolId,omitempty"`
	Concurrency    int      `json:"concurrency,omitempty"`
	RequestsPerSec int      `json:"requestsPerSec,omitempty"`
}

// HostKey normalizes an authority or URL for live-target matching:
// scheme stripped, port dropped, lowercased.
func HostKey(hostport string) string {
	host := hostport
	if u, err := url.Parse(hostport); err == nil && u.Host != "" {
		host = u.Host
	}
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	return strings.ToLower(strings.TrimSpace(host))
}

// ScanFingerprint consolidates captures of the same request shape
// (method + host + path + parameter names) so identical shapes aren't scanned repeatedly.
func ScanFingerprint(method, host, path string, pts []InsertionPoint) string {
	names := make([]string, 0, len(pts))
	for _, p := range pts {
		names = append(names, p.Location+":"+p.Name)
	}
	sort.Strings(names)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return strings.ToUpper(method) + "|" + HostKey(host) + "|" + path + "|" + strings.Join(names, ",")
}

// Task is the progress snapshot of one scan.
type Task struct {
	ID             string       `json:"id"`
	ProjectID      string       `json:"projectId,omitempty"`
	Name           string       `json:"name"`
	Target         string       `json:"target,omitempty"`
	ScanType       string       `json:"scanType,omitempty"`
	Status         string       `json:"status"` // queued|initializing|analyzing_requests|discovering_points|running_passive|running_active|running_verification|completed|completed_with_warnings|paused|cancelling|cancelled|failed
	Stage          string       `json:"stage,omitempty"`
	Preset         string       `json:"preset"`
	PoolID         string       `json:"poolId,omitempty"`
	PoolName       string       `json:"poolName,omitempty"`
	MaxConcurrency int          `json:"maxConcurrency,omitempty"`
	RequestsPerSec int          `json:"requestsPerSec,omitempty"`
	MinDelayMs     int          `json:"minDelayMs,omitempty"`
	Total          int          `json:"total"`
	Done           int          `json:"done"`
	Findings       int          `json:"findings"`
	CreatedAt      int64        `json:"createdAt,omitempty"`
	StartedAt      int64        `json:"startedAt"`
	CompletedAt    int64        `json:"completedAt,omitempty"`
	Error          string       `json:"error,omitempty"`
	Warnings       []string     `json:"warnings,omitempty"`
	Counters       TaskCounters `json:"counters"`
}
