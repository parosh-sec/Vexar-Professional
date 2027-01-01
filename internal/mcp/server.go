// Package mcp lets AI assistants such as Claude work with VEXAR through the
// Model Context Protocol: read captured traffic, the site map and findings,
// send requests to and scan the user's targets, and record findings.
//
// The endpoint speaks MCP's Streamable HTTP transport (JSON responses, no
// server-initiated stream), listens on loopback only and requires a bearer
// token. RunStdioBridge exposes the same endpoint to stdio-only clients such
// as Claude Desktop. Only the standard library is used.
package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/sitemap"
)

// Access levels.
const (
	// LevelRead lets the client inspect captured state without changing it.
	LevelRead = "read"
	// LevelReadWrite also lets it send requests and run active scans against
	// in-scope hosts.
	LevelReadWrite = "readwrite"
)

// DefaultBudget caps how many requests an assistant may send per session.
const DefaultBudget = 500

// Deps connects the server to VEXAR's live state.
type Deps struct {
	Store        *history.Store
	SiteMapRoots func(filter func(scheme, host, path string) bool) []*sitemap.Node
	Scanner      *scanner.Scanner
	Repeater     *repeater.Repeater
	WebSockets   func() []WebSocketSession
	// Scope returns the matcher for the user's targets, or nil when none are set;
	// actions are refused without one.
	Scope    func() func(host string) bool
	URLScope func(scheme, authority, path string) bool
	// ScopeHosts lists the configured scope entries, for display.
	ScopeHosts func() []string
	// Send dispatches a raw request; nil uses a fresh proxy.Sender.
	Send               func(raw []byte, scheme, host string) *proxy.Flow
	SendCtx            func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow
	SendWithOptionsCtx func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow
	// InsecureUpstream reads the operator's current TLS setting.
	InsecureUpstream func() bool
	UpstreamProxy    func() string
	// Version is reported to clients.
	Version string
	// OnActivity, if set, is called after each tool call so the user can
	// follow what the assistant does.
	OnActivity        func(Activity)
	OnFlowChanged     func(int64)
	OnFindingChanged  func(int64)
	OnRepeaterChanged func(int64)
	RunSessionMacro   func(ctx context.Context, m session.Macro, targetRaw string) (vars map[string]string, updatedRaw string, err error)

	// OAST subsystems for out-of-band correlation
	OASTGeneratePayload func(flowID int64, ruleID string) (string, error)
	OASTGetInteractions func(correlationID string) []oast.Interaction
	OASTClear           func()

	// Race condition attack engine
	SendRaceGroup func(ctx context.Context, targets []race.Target, mode string) ([]*proxy.Flow, error)

	// JavaScript tamper scripting
	TamperGetScript     func() string
	TamperSetScript     func(code string) error
	NotifyTamperChanged func()

	// Pro UI parity callbacks (Session, Organizer, Rules, WebSocket live send)
	SendWSFrame         func(sessionID int64, opcode, dataBase64 string) error
	ListOrganizer       func() []organizer.Item
	AddOrganizer        func(flowID int64, title, priority, notes string) (organizer.Item, error)
	ListRules           func() []rules.Rule
	AddRule             func(rules.Rule) error
	ReplaceRules        func([]rules.Rule) error
	GetSessionState     func() (jarEnabled bool, cookies []session.StoredCookie, sessRules []session.Rule)
	SetCookieJarEnabled func(bool)
	SetSessionRules     func([]session.Rule) error

	// Proxy Intercept queue inspection & resolution
	InterceptList       func() (items []HeldInterceptItem, reqEnabled, respEnabled bool)
	InterceptResolve    func(id int64, decision string, editedRaw []byte) bool
	InterceptForwardAll func()
	InterceptSetEnabled func(reqEnabled, respEnabled *bool) error

	// Global scope, proxy settings & full Intruder control
	GetScopeConfig       func() scope.Config
	AddScopeRule         func(exclude bool, pattern string) error
	ManageScope          func(action string, exclude bool, pattern string) error
	GetProxyConfig       func() ProxyConfigState
	ConfigureProxy       func(ProxyConfigUpdate) (ProxyConfigState, error)
	StartIntruder        func(req IntruderAttackRequest) (int, error)
	StartIntruderRun     func(req IntruderAttackRequest) (runID string, total int, err error)
	StopIntruder         func()
	StopIntruderRun      func(runID string)
	ListIntruderRuns     func() []IntruderRunSummary
	GetIntruderResults   func(offset, limit int) (status string, total int, results []IntruderResultSummary)
	GetIntruderRunResult func(runID string, offset, limit int) (status string, total int, results []IntruderResultSummary)
	GetIntruderFlow      func(runID string, index int) (*proxy.Flow, error)
	VerifyBrowser        func(ctx context.Context, req crawler.VerifyRequest) (*crawler.VerifyResult, error)

	// Persistent interactive CDP browser session (shared human+AI workflow).
	BrowserNavigate   func(ctx context.Context, url string, visible bool) (*crawler.BrowserDelta, error)
	BrowserSnapshot   func(ctx context.Context) (*crawler.BrowserDelta, error)
	BrowserInteract   func(ctx context.Context, req crawler.InteractRequest) (*crawler.BrowserDelta, error)
	BrowserWait       func(ctx context.Context, req crawler.WaitRequest) (*crawler.BrowserDelta, error)
	BrowserEval       func(ctx context.Context, js string) (any, *crawler.BrowserDelta, error)
	BrowserState      func(ctx context.Context, req crawler.BrowserStateRequest) (*crawler.BrowserStateResult, error)
	BrowserScreenshot func(ctx context.Context, fullPage bool) (*crawler.BrowserScreenshotResult, error)

	// Active Scanner (insertion-point audit over seeds; findings land in the
	// shared Findings store).
	StartActiveScan      func(cfg activescan.Config) (runID string, err error)
	ListActiveScans      func() []activescan.Task
	PauseActiveScan      func(runID string, paused bool) error
	StopActiveScan       func(runID string) error
	SetLiveScanTarget    func(t activescan.LiveScanTarget) error
	RemoveLiveScanTarget func(host string) error
	ListLiveScanTargets  func() []activescan.LiveScanTarget
	SaveScanConfig       func(name string, cfg activescan.Config) (activescan.SavedConfig, error)
	ListScanConfigs      func() ([]activescan.SavedConfig, error)
	DeleteScanConfig     func(name string) error
	GetActiveScanDetail  func(runID string, txLimit int) (activescan.TaskSnapshot, []activescan.ScanTransaction, error)
	ExportFindingReport  func(findingID int64) (string, error)

	// Live AuthZ Watch (multi-account background BOLA/BAC replay)
	ConfigureAuthWatch  func(cfg authcompare.WatchConfig) (authcompare.WatchStatus, error)
	GetAuthWatchResults func() (authcompare.WatchStatus, []authcompare.Row)

	// Crawler & Content Discovery parity
	StartCrawlTask    func(taskID string, cfg crawler.Config) error
	PauseCrawlTask    func(taskID string, paused bool) crawler.Progress
	StopCrawlTask     func(taskID string)
	GetCrawlProgress  func(taskID string) crawler.Progress
	GetCrawlEntries   func(taskID string) []TaskFlowSummary
	GetCrawlEntry     func(taskID string, id int64) (TaskFlowDetail, error)
	ClearCrawlTaskLog func(taskID string)

	RunDiscoveryTask      func(taskID string, cfg DiscoveryTaskRequest) ([]DiscoveryHitItem, error)
	PauseDiscoveryTask    func(taskID string, paused bool) DiscoveryTaskProgress
	StopDiscoveryTask     func(taskID string)
	GetDiscoveryProgress  func(taskID string) DiscoveryTaskProgress
	GetDiscoveryEntries   func(taskID string) []TaskFlowSummary
	GetDiscoveryEntry     func(taskID string, id int64) (TaskFlowDetail, error)
	ClearDiscoveryTaskLog func(taskID string)
	GetDiscoveryPresets   func() map[string][]string
	AllowedWordlistRoots  func() []string
	SearchWordlists       func(root, category, query string) ([]WordlistEntry, int, int, error)

	// Passive Audit & Intruder/OAST/Tamper extensions
	RunPassiveAudit      func(seedOrHost string) (flowsInspected, newFindings int, err error)
	PauseIntruderRun     func(runID string, paused bool) error
	CloseIntruderRun     func(runID string) error
	FilterIntruderRun    func(runID string, filter IntruderFilterRequest) ([]IntruderResultSummary, error)
	OASTPoll             func() (int, error)
	OASTGetStatus        func() map[string]any
	OASTGetPayloads      func() []oast.PayloadRecord
	TamperSetEnabled     func(enabled bool)
	ExtractTargetSecrets func() []scanner.DiscoveryItem

	// Desktop parity: IDOR, JWT, CA/project, OAST local, sequencer live,
	// WebSocket batches and intercept arming.
	RunIDORProbe        func(flowIDs []int64) (int, error)
	JWTCrackHMAC        func(token string, candidates []string) (JWTCrackResult, error)
	ParseJWKSToPEM      func(input string) ([]string, error)
	SendWSBatch         func(sessionID int64, opcode string, payloads []string, delayMs int) (int, error)
	ConnectWebSocket    func(url string, headers map[string]string) (int64, error)
	DisconnectWebSocket func(id int64)
	SendWSBatchFuzz     func(sessionID int64, opcode, template string, payloads []string, delayMs int) (int, error)

	// File-backed workspace operations (HAR and project files).
	ExportHARToPath     func(path string) error
	ExportHARData       func() ([]byte, error)
	ImportHARFromPath   func(path string) error
	ImportHARData       func(data []byte) error
	SaveProjectToPath   func(path string) error
	LoadProjectFromPath func(path string) error

	// Settings, intercept, tamper and remaining workspace controls.
	GetCookieJar       func() []session.StoredCookie
	SetCookieJar       func(cookies []session.StoredCookie)
	GetWSFrame         func(sessionID int64, index int) (WebSocketFrame, bool)
	GetPendingWSFrames func() []HeldWSFrameView
	ForwardHeldWSFrame func(id int64, opcode, dataBase64 string) error
	DropHeldWSFrame    func(id int64)

	// Intercept arming and conditional rules (extend intercept_control).
	ArmInterceptForFlow   func(flowID int64) error
	GetArmedIntercepts    func() []ArmedInterceptView
	CancelArmedIntercept  func(host, path string)
	GetInterceptRules     func() json.RawMessage
	SetInterceptRules     func(json.RawMessage) error
	SetInterceptResponses func(bool)
	GetInterceptResponses func() bool

	// Proxy appliance: root CA, listeners, performance.
	GetCAInfo              func() CAInfo
	GetTrustStatus         func() TrustStatus
	InstallCA              func() (TrustStatus, error)
	ExportRootCA           func() (string, error)
	RegenerateCA           func() (CAInfo, error)
	GetNetworkSettings     func() NetworkSettings
	SetNetworkSettings     func(NetworkSettings) (NetworkSettings, error)
	GetExtraListeners      func() []ExtraListenerView
	StartExtraListener     func(addr string, invisible, enableHTTP2 bool) error
	StopExtraListener      func(addr string) error
	GetPerformanceSettings func() json.RawMessage
	SetPerformanceSettings func(json.RawMessage) (json.RawMessage, error)
	ApplyPerformancePreset func(preset string) (json.RawMessage, error)

	// Scripting: Bambda auto-tag rules and the JS tamper engine.
	GetBambdaRules   func() json.RawMessage
	SetBambdaRules   func(json.RawMessage) error
	ValidateBambda   func(filterExpr, colExpr string) string
	TamperGetState   func() json.RawMessage
	TamperGetLogs    func() json.RawMessage
	TamperClearLogs  func()
	TamperTestRun    func() (json.RawMessage, error)
	TamperGetLibrary func() json.RawMessage
	TamperSetLibrary func(json.RawMessage) error

	// Local OAST listener and responder.
	OASTLocalStatus  func() json.RawMessage
	OASTLocalStart   func(json.RawMessage) (json.RawMessage, error)
	OASTLocalStop    func()
	OASTResponderGet func() json.RawMessage
	OASTResponderSet func(json.RawMessage)
	OASTConfigure    func(serverURL, token string, autoPoll bool) error

	// Wordlist access.
	GetWordlistPresets    func() map[string][]string
	LoadWordlistLines     func(path string, maxLines int) ([]string, error)
	DetectWordlistFolders func() []string

	// Organizer lifecycle (beyond add/list).
	UpdateOrganizer func(item organizer.Item) (organizer.Item, error)
	DeleteOrganizer func(id int64) bool
	ClearOrganizer  func()

	// Repeater tab lifecycle (beyond create/get/update/send/list).
	RepeaterCloseTab  func(id int64)
	RepeaterAbortTab  func(id int64)
	RepeaterAbortAll  func()
	RepeaterSendGroup func(ids []int64, inParallel bool) (int, error)

	// Token sequencer live sampling and sample management.
	SeqStatus        func() json.RawMessage
	SeqStartLive     func(rawReq, protocol string, cfg json.RawMessage, count, concurrency int) error
	SeqStop          func()
	SeqClear         func() json.RawMessage
	SeqAnalyze       func() json.RawMessage
	SeqImport        func(samplesText string, appendExisting bool) (json.RawMessage, error)
	SeqExtractForJob func(flowIDs []int64, cfg json.RawMessage, appendExisting bool) (json.RawMessage, error)
	SeqExport        func(format string) (string, error)
}

type IntruderRunSummary struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Status    string `json:"status"`
	Completed int    `json:"completed"`
	Planned   int    `json:"planned"`
	StartedAt int64  `json:"started_at,omitempty"`
}

type TaskFlowSummary struct {
	ID          int64  `json:"id"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	StatusCode  int    `json:"status_code"`
	Length      int    `json:"length"`
	DurationMs  int64  `json:"duration_ms"`
	ContentType string `json:"content_type,omitempty"`
	LinksFound  int    `json:"links_found,omitempty"`
	FlowID      int64  `json:"flow_id,omitempty"`
	Error       string `json:"error,omitempty"`
}

type TaskFlowDetail struct {
	TaskFlowSummary
	RequestRaw  string `json:"request_raw"`
	ResponseRaw string `json:"response_raw"`
}

type DiscoveryTaskRequest struct {
	BaseURL         string   `json:"base_url"`
	Preset          string   `json:"preset"`
	WordlistPath    string   `json:"wordlist_path,omitempty"`
	CustomPaths     []string `json:"custom_paths,omitempty"`
	Extensions      []string `json:"extensions,omitempty"`
	HideStatuses    []int    `json:"hide_statuses,omitempty"`
	FollowRedirects bool     `json:"follow_redirects,omitempty"`
	Concurrency     int      `json:"concurrency,omitempty"`
	RateLimitMs     int      `json:"rate_limit_ms,omitempty"`
	AutoThrottle    bool     `json:"auto_throttle,omitempty"`
	MaxRequests     int      `json:"max_requests,omitempty"`
}

type DiscoveryTaskProgress struct {
	Running     bool   `json:"running"`
	Done        int    `json:"done"`
	Total       int    `json:"total"`
	Found       int    `json:"found"`
	RateLimited int    `json:"rate_limited"`
	Status      string `json:"status"`
}

type DiscoveryHitItem struct {
	FlowID      int64  `json:"flow_id,omitempty"`
	Path        string `json:"path"`
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	Length      int    `json:"length"`
	DurationMs  int64  `json:"duration_ms"`
	ContentType string `json:"content_type,omitempty"`
}

type WordlistEntry struct {
	Path      string `json:"path"`
	RelPath   string `json:"rel_path"`
	Category  string `json:"category"`
	SizeBytes int64  `json:"size_bytes"`
}

type IntruderFilterRequest struct {
	Query      string `json:"query"`
	Regex      bool   `json:"regex"`
	Scope      string `json:"scope"`
	MatchOnly  bool   `json:"match_only"`
	HasExtract bool   `json:"has_extract"`
	StatusExpr string `json:"status_expr"`
	Offset     int    `json:"offset"`
	Limit      int    `json:"limit"`
}

// HeldInterceptItem summarizes a request or response currently paused by Intercept.
type HeldInterceptItem struct {
	ID        int64  `json:"id"`
	Direction string `json:"direction"`
	Host      string `json:"host"`
	Method    string `json:"method"`
	URL       string `json:"url"`
	Raw       []byte `json:"-"`
}

type ProxyConfigState struct {
	Running            bool   `json:"running"`
	ListenerAddr       string `json:"listenerAddr"`
	UpstreamProxy      string `json:"upstreamProxy,omitempty"`
	InsecureUpstream   bool   `json:"insecureUpstream"`
	InterceptRequests  bool   `json:"interceptRequests"`
	InterceptResponses bool   `json:"interceptResponses"`
}

type ProxyConfigUpdate struct {
	UpstreamProxy      *string `json:"upstream_proxy,omitempty"`
	InsecureUpstream   *bool   `json:"insecure_upstream,omitempty"`
	InterceptRequests  *bool   `json:"intercept_requests,omitempty"`
	InterceptResponses *bool   `json:"intercept_responses,omitempty"`
}

// PayloadRef selects a catalog wordlist for an Intruder attack.
type PayloadRef struct {
	ID    string `json:"id"`
	Limit int    `json:"limit,omitempty"`
	// Offset skips the first Offset payloads of the list (paging).
	Offset int `json:"offset,omitempty"`
	// Processors ("url", "base64", "lower", ...) are applied to every
	// payload in the set, in order, after placeholder resolution.
	Processors []intruder.Processor `json:"processors,omitempty"`
	// ProcessorSteps are ordered parameterized transforms/skip rules.
	ProcessorSteps []intruder.ProcessorStep `json:"processor_steps,omitempty"`
}

// MatchReplaceRule is a per-attack Match & Replace rule. Unlike the global
// rules managed by add_rule, these apply only to this attack's traffic.
// Phase defaults to "request" and Part to "body" when omitted; Enabled
// defaults to true.
type MatchReplaceRule struct {
	Name    string `json:"name,omitempty"`
	Phase   string `json:"phase,omitempty"`
	Part    string `json:"part,omitempty"`
	Match   string `json:"match"`
	Replace string `json:"replace"`
	Host    string `json:"host,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// ToRule converts to a compiled-ready rules.Rule with MCP defaults applied.
func (r MatchReplaceRule) ToRule() rules.Rule {
	phase := r.Phase
	if phase == "" {
		phase = string(rules.PhaseRequest)
	}
	part := r.Part
	if part == "" {
		part = string(rules.PartBody)
	}
	enabled := true
	if r.Enabled != nil {
		enabled = *r.Enabled
	}
	return rules.Rule{
		Name:    r.Name,
		Enabled: enabled,
		Phase:   rules.Phase(phase),
		Part:    rules.Part(part),
		Match:   r.Match,
		Replace: r.Replace,
		Host:    r.Host,
	}
}

// MatchReplaceToRules converts a per-attack rule list for engine configs.
func MatchReplaceToRules(in []MatchReplaceRule) []rules.Rule {
	if len(in) == 0 {
		return nil
	}
	out := make([]rules.Rule, 0, len(in))
	for _, r := range in {
		out = append(out, r.ToRule())
	}
	return out
}

// BuildRuleSet compiles per-attack rules into a rules.Set ready to apply.
func BuildRuleSet(in []MatchReplaceRule) (*rules.Set, error) {
	rulesList := MatchReplaceToRules(in)
	if len(rulesList) == 0 {
		return nil, nil
	}
	set := rules.NewSet()
	if err := set.Replace(rulesList); err != nil {
		return nil, err
	}
	return set, nil
}

// IntruderVars supplies runtime values for {{TOKEN}} placeholder resolution.
type IntruderVars struct {
	OASTDomain   string            `json:"oast_domain,omitempty"`
	OASTURL      string            `json:"oast_url,omitempty"`
	AttackerHost string            `json:"attacker_host,omitempty"`
	TargetOrg    string            `json:"target_org,omitempty"`
	TargetEmail  string            `json:"target_email,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

type IntruderAttackRequest struct {
	FromFlowID       int64                    `json:"from_flow_id,omitempty"`
	Selections       []string                 `json:"selections,omitempty"`
	Type             string                   `json:"type"`
	Scheme           string                   `json:"scheme"`
	Host             string                   `json:"host"`
	Template         string                   `json:"template"`
	Marker           string                   `json:"marker,omitempty"`
	Payloads         [][]string               `json:"payloads,omitempty"`
	Specs            []intruder.PayloadSpec   `json:"specs,omitempty"`
	PayloadRefs      []PayloadRef             `json:"payload_refs,omitempty"`
	PayloadFlags     []intruder.PayloadFlag   `json:"payload_flags,omitempty"`
	Vars             *IntruderVars            `json:"vars,omitempty"`
	SafetyMax        string                   `json:"safety_max,omitempty"`
	AllowDestructive bool                     `json:"allow_destructive,omitempty"`
	AllowDOS         bool                     `json:"allow_dos,omitempty"`
	GrepMatch        string                   `json:"grep_match,omitempty"`
	ExtractGrep      string                   `json:"extract_grep,omitempty"`
	ExtractGreps     []string                 `json:"extract_greps,omitempty"`
	ExtractRules     []intruder.ExtractRule   `json:"extract_rules,omitempty"`
	Chaining         *intruder.RecursiveChain `json:"chaining,omitempty"`
	PoolID           string                   `json:"pool_id,omitempty"`
	PreserveCL       bool                     `json:"preserve_cl,omitempty"`
	Name             string                   `json:"name,omitempty"`
	MatchReplace     []MatchReplaceRule       `json:"match_replace,omitempty"`
	FollowRedirects  bool                     `json:"follow_redirects,omitempty"`
	RedirectPolicy   string                   `json:"redirect_policy,omitempty"`
	MaxRedirects     int                      `json:"max_redirects,omitempty"`
	RetryOnRateLimit bool                     `json:"retry_on_rate_limit,omitempty"`
	Protocol         string                   `json:"protocol,omitempty"`
	IncludeBaseline  bool                     `json:"include_baseline,omitempty"`
	MaxRequests      int                      `json:"max_requests,omitempty"`
	Threads          int                      `json:"threads,omitempty"`
	DelayMs          int                      `json:"delay_ms,omitempty"`
	Encoder          string                   `json:"encoder,omitempty"`
	InsertionContext string                   `json:"insertion_context,omitempty"`
}

type IntruderResultSummary struct {
	Index         int               `json:"index"`
	Payloads      []string          `json:"payloads"`
	StatusCode    int               `json:"statusCode"`
	Length        int               `json:"length"`
	DurationMs    int64             `json:"durationMs"`
	Matched       bool              `json:"matched"`
	Extracted     string            `json:"extracted,omitempty"`
	ExtractedVals []string          `json:"extractedValues,omitempty"`
	ExtractedMap  map[string]string `json:"extractedMap,omitempty"`
	LengthDelta   int               `json:"lengthDelta,omitempty"`
	StatusChanged bool              `json:"statusChanged,omitempty"`
	Error         string            `json:"error,omitempty"`
	Signals       []intruder.Signal `json:"signals,omitempty"`
	Confidence    string            `json:"confidence,omitempty"`
	Confirmed     bool              `json:"confirmed,omitempty"`
	SentPayloads  []string          `json:"sentPayloads,omitempty"`
}

// WebSocketSession is the captured frame data exposed to read-only MCP tools.
type WebSocketSession struct {
	ID     int64
	Host   string
	URL    string
	Open   bool
	Frames []WebSocketFrame
	// HandshakeRequest/Response are the upgrade exchange, if captured.
	HandshakeRequest  string
	HandshakeResponse string
}

// HeldWSFrameView mirrors one frame held by WebSocket Intercept.
type HeldWSFrameView struct {
	ID         int64  `json:"id"`
	SessionID  int64  `json:"sessionId"`
	Direction  string `json:"direction"`
	Host       string `json:"host"`
	URL        string `json:"url"`
	Opcode     string `json:"opcode"`
	Text       string `json:"text"`
	DataBase64 string `json:"dataBase64"`
}

type WebSocketFrame struct {
	Direction  string
	Opcode     string
	Text       string
	Length     int
	DataBase64 string
	Truncated  bool
	Compressed bool
}

// Activity records one tool call.
type Activity struct {
	FlowID int64     `json:"flowId,omitempty"`
	At     time.Time `json:"at"`
	Tool   string    `json:"tool"`
	Action string    `json:"action"`
	Result string    `json:"result"`
	Error  bool      `json:"error,omitempty"`
}

// maxActivity bounds the activity kept per session.
const maxActivity = 200

// Options are the user-controlled settings, read on every call so changes
// apply immediately.
type Options struct {
	Level              string
	Mask               bool
	FullRaw            bool
	Budget             int
	UnlimitedBudget    bool
	MaxBodyBytes       int
	AllowDelete        bool
	AllowAllScope      bool
	AllowScopeMutation bool
	ToolProfile        string
}

// Server handles MCP messages. Create it with NewServer.
type Server struct {
	deps    Deps
	opts    func() Options
	secrets *secretBox
	planOnce sync.Once
	testPlan *testPlanStore

	mu       sync.Mutex
	sent     int
	activity []Activity
}

// NewServer returns a server backed by deps; opts is consulted on each call.
func NewServer(deps Deps, opts func() Options) *Server {
	if deps.Send == nil {
		deps.Send = func(raw []byte, scheme, host string) *proxy.Flow {
			insecure := deps.InsecureUpstream != nil && deps.InsecureUpstream()
			sender := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: insecure})
			return sender.Send(context.Background(), raw, scheme, host)
		}
	}
	return &Server{deps: deps, opts: opts, secrets: newSecretBox()}
}

// Sent reports how many requests the assistant has sent this session.
func (s *Server) Sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent
}

// Activity returns this session's tool calls, oldest first.
func (s *Server) Activity() []Activity {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Activity(nil), s.activity...)
}

func (s *Server) record(a Activity) {
	s.mu.Lock()
	s.activity = append(s.activity, a)
	if len(s.activity) > maxActivity {
		s.activity = append([]Activity(nil), s.activity[len(s.activity)-maxActivity:]...)
	}
	s.mu.Unlock()
	if s.deps.OnActivity != nil {
		s.deps.OnActivity(a)
	}
}

// Handler serves the MCP endpoint, requiring "Authorization: Bearer <token>".
func (s *Server) Handler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A browser page must not reach this endpoint (DNS rebinding).
		if origin := r.Header.Get("Origin"); origin != "" && !loopbackOrigin(origin) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if !validBearer(r.Header.Get("Authorization"), token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="vexar"`)
			http.Error(w, "missing or invalid token", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			// No server-initiated SSE stream and no sessions to delete.
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if version := r.Header.Get("MCP-Protocol-Version"); version != "" && !supportsVersion(version) {
			http.Error(w, "unsupported MCP protocol version", http.StatusBadRequest)
			return
		}
		const maxMCPMessageBytes = 16 << 20
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMCPMessageBytes+1))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		if len(body) > maxMCPMessageBytes {
			http.Error(w, "MCP message exceeds 16 MiB", http.StatusRequestEntityTooLarge)
			return
		}
		resp, isRequest := s.HandleMessageCtx(r.Context(), body)
		if !isRequest {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	})
}

func validBearer(header, token string) bool {
	scheme, provided, ok := strings.Cut(strings.TrimSpace(header), " ")
	if token == "" || !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(provided)), []byte(token)) == 1
}

func loopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// ---- JSON-RPC ----------------------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// supportedVersions lists protocol revisions this server speaks, newest first.
var supportedVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

func supportsVersion(version string) bool {
	return slices.Contains(supportedVersions, version)
}

// HandleMessage processes one JSON-RPC message without an external context.
func (s *Server) HandleMessage(msg []byte) ([]byte, bool) {
	return s.HandleMessageCtx(context.Background(), msg)
}

// HandleMessageCtx processes one JSON-RPC message with request context propagation.
func (s *Server) HandleMessageCtx(ctx context.Context, msg []byte) ([]byte, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	var req rpcRequest
	if err := json.Unmarshal(msg, &req); err != nil {
		return encode(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}}), true
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return encode(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32600, "invalid request"}}), true
	}
	if len(req.ID) == 0 {
		return nil, false // notifications (initialized, cancelled...) need no reply
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = s.initialize(req.Params)
	case "ping":
		resp.Result = struct{}{}
	case "tools/list":
		resp.Result = map[string]any{"tools": listToolsForProfile(s.opts().ToolProfile)}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			resp.Error = &rpcError{-32602, "invalid params"}
			break
		}
		result, ok := s.callToolCtx(ctx, p.Name, p.Arguments)
		if !ok {
			resp.Error = &rpcError{-32602, "unknown tool: " + p.Name}
			break
		}
		resp.Result = result
	default:
		resp.Error = &rpcError{-32601, "method not found: " + req.Method}
	}
	return encode(resp), true
}

func encode(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (s *Server) initialize(params json.RawMessage) any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := supportedVersions[0]
	for _, v := range supportedVersions {
		if v == p.ProtocolVersion {
			version = v
		}
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "vexar", "title": "VEXAR intercepting proxy", "version": s.deps.Version},
		"instructions":    instructions,
	}
}

const instructions = `VEXAR is an intercepting proxy with live HTTP/WebSocket capture and a persistent CDP browser. Start every session by calling get_capabilities and get_scope.

Track your work as a living attack tree with manage_test_plan: create initial hypotheses (with priority and fallback approach), and whenever testing uncovers a new endpoint/parameter/defense or gets blocked, call update with spawn_items[] to branch new angles instead of repeating dead ends.

Choose tools automatically based on the task:
- SPAs, logins, OAuth, multi-step flows, DOM XSS, CSP, and client state: use browser_navigate, browser_snapshot (compact AX tree with numeric [ref]s), browser_interact, browser_wait, browser_eval, and browser_state (domain-filtered cookies, clear_cookies/delete_cookie, multi-tab). Use browser_screenshot only when visual layout matters.
- Single-use OAuth codes, CSRF tokens, or redirects you must not auto-consume: use intercept_control or send_request with follow_redirects:false.
- Surgical verification & proof: correlate the flow_ids returned by browser actions with get_flow, get_flow_bytes, send_request (protocol, preserve_cl, raw_base64, compare_to_flow_id), confirm_differential, create_repeater_tab, run_auth_compare, run_idor_probe, send_race_group, start_intruder_attack, wait_for_ws_frame, and oast_generate_payload/oast_poll. Record supported bugs with add_finding and concrete evidence (exact flow IDs and raw diffs).

Discipline: focus on high-impact exploitable issues (BOLA/IDOR, auth bypass, OAuth/CSRF chains, SSRF, SQLi, stored/DOM XSS, race conditions, RCE) and ignore low-value noise (missing headers, self-XSS). State a hypothesis before each test; never repeat the same failing request unchanged; pivot after 2 failed attempts. If you hit 2FA, SSO, or CAPTCHA, stop and ask the user to complete it in the visible VEXAR Browser window, then continue in that same session.

Only test the user's in-scope targets (see get_scope). Keep requests minimal and non-destructive. In read-only mode, report hypotheses without sending requests or changing VEXAR state. Values like [[VEXAR_SECRET_3]] are masked secrets: copy them unchanged into send_request and VEXAR substitutes the real value.`
