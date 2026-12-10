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

	// Active/Site Scan, Passive Audit, BChecks & Intruder/OAST/Tamper extensions
	StartActiveScan      func(flowID int64, opts ActiveScanRequest) error
	PauseActiveScan      func(flowID int64, paused bool) error
	StopActiveScan       func(flowID int64) error
	GetActiveScanJobs    func() []ScanJobSummary
	PlanSiteScan         func(host string, opts SiteScanRequest) (safe, unsafe int, err error)
	StartSiteScan        func(host string, opts SiteScanRequest) error
	PauseSiteScan        func(paused bool) error
	StopSiteScan         func() error
	GetSiteScanJob       func() *SiteScanJobSummary
	GetScanTraffic       func(limit, offset int) []ScanTrafficSummaryItem
	GetScanTrafficEntry  func(id int64) (ScanTrafficDetail, error)
	RunPassiveAudit      func(seedOrHost string) (flowsInspected, newFindings int, err error)
	GetBChecks           func() []BCheckRule
	SetBChecks           func([]BCheckRule) error
	ParseBCheckYAML      func(yamlSource string) ([]BCheckRule, error)
	PauseIntruderRun     func(runID string, paused bool) error
	CloseIntruderRun     func(runID string) error
	FilterIntruderRun    func(runID string, filter IntruderFilterRequest) ([]IntruderResultSummary, error)
	OASTPoll             func() (int, error)
	OASTGetStatus        func() map[string]any
	OASTGetPayloads      func() []oast.PayloadRecord
	TamperSetEnabled     func(enabled bool)
	ExtractTargetSecrets func() []scanner.DiscoveryItem

	// Desktop parity: crawl+audit, IDOR, JWT, CA/project, profiles, OAST local,
	// sequencer live, WebSocket batches and intercept arming.
	StartCrawlAudit     func(req CrawlAuditRequest) error
	PauseCrawlAudit     func(paused bool) CrawlAuditState
	StopCrawlAudit      func()
	GetCrawlAuditState  func() CrawlAuditState
	ProceedCrawlToAudit func() bool
	RunIDORProbe        func(flowIDs []int64) (int, error)
	JWTCrackHMAC        func(token string, candidates []string) (JWTCrackResult, error)
	ParseJWKSToPEM      func(input string) ([]string, error)
	SendWSBatch         func(sessionID int64, opcode string, payloads []string, delayMs int) (int, error)
	ConnectWebSocket    func(url string, headers map[string]string) (int64, error)
	DisconnectWebSocket func(id int64)
	SendWSBatchFuzz     func(sessionID int64, opcode, template string, payloads []string, delayMs int) (int, error)
	SiteScanFromSchema  func(schemaJSON string, isGraphQL bool, endpointURL string, opts json.RawMessage) (int, error)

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

	// Scan configuration: profiles, resource pools, custom rules, defaults.
	GetScanProfiles    func() json.RawMessage
	SaveScanProfile    func(json.RawMessage) (json.RawMessage, error)
	DeleteScanProfile  func(name string) json.RawMessage
	GetResourcePools   func() json.RawMessage
	SetResourcePools   func(json.RawMessage) error
	GetCustomScanRules func() json.RawMessage
	SetCustomScanRules func(json.RawMessage) error
	GetScanDefaults    func() json.RawMessage
	SetScanDefaults    func(json.RawMessage) (json.RawMessage, error)
	GetScanRetention   func() int
	SetScanRetention   func(int) int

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

	// Live audit tasks over captured traffic.
	LiveAuditList   func() json.RawMessage
	LiveAuditCreate func(json.RawMessage) (json.RawMessage, error)
	LiveAuditPause  func(id string, paused bool) error
	LiveAuditStop   func(id string) error
	LiveAuditDelete func(id string) error
	LiveAuditItems  func(id string) json.RawMessage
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

type ActiveScanRequest struct {
	Aggressive    bool     `json:"aggressive"`
	Plus          bool     `json:"plus"`
	SkipQuery     bool     `json:"skip_query"`
	SkipBody      bool     `json:"skip_body"`
	SkipJSON      bool     `json:"skip_json"`
	RateLimitMs   int      `json:"rate_limit_ms"`
	MaxRequests   int      `json:"max_requests"`
	EnabledChecks []string `json:"enabled_checks,omitempty"`
}

type SiteScanRequest struct {
	IncludeUnsafe bool     `json:"include_unsafe"`
	IncludeDelete bool     `json:"include_delete"`
	Aggressive    bool     `json:"aggressive"`
	Plus          bool     `json:"plus"`
	SkipQuery     bool     `json:"skip_query"`
	SkipBody      bool     `json:"skip_body"`
	SkipJSON      bool     `json:"skip_json"`
	RateLimitMs   int      `json:"rate_limit_ms"`
	MaxRequests   int      `json:"max_requests"`
	ExcludePaths  []string `json:"exclude_paths,omitempty"`
	EnabledChecks []string `json:"enabled_checks,omitempty"`
}

type ScanJobSummary struct {
	ID                 string `json:"id,omitempty"`
	FlowID             int64  `json:"flow_id"`
	URL                string `json:"url"`
	Status             string `json:"status"`
	Aggressive         bool   `json:"aggressive"`
	Plus               bool   `json:"plus"`
	Step               int    `json:"step"`
	TotalSteps         int    `json:"total_steps"`
	Requests           int    `json:"requests"`
	Found              int    `json:"found"`
	Responses          int    `json:"responses,omitempty"`
	CompletedChecks    int    `json:"completed_checks,omitempty"`
	Timeouts           int    `json:"timeouts,omitempty"`
	ConnectionErrors   int    `json:"connection_errors,omitempty"`
	TLSErrors          int    `json:"tls_errors,omitempty"`
	TransportErrors    int    `json:"transport_errors,omitempty"`
	InconclusiveChecks int    `json:"inconclusive_checks,omitempty"`
	SkippedChecks      int    `json:"skipped_checks,omitempty"`
	CircuitOpen        bool   `json:"circuit_open,omitempty"`
	Current            string `json:"current,omitempty"`
	Error              string `json:"error,omitempty"`
}

type SiteScanJobSummary struct {
	ID                 string `json:"id,omitempty"`
	Host               string `json:"host"`
	Status             string `json:"status"`
	Done               int    `json:"done"`
	Total              int    `json:"total"`
	Found              int    `json:"found"`
	Requests           int    `json:"requests"`
	Errors             int    `json:"errors"`
	Timeouts           int    `json:"timeouts,omitempty"`
	InconclusiveChecks int    `json:"inconclusive_checks,omitempty"`
	Current            string `json:"current,omitempty"`
}

type ScanTrafficSummaryItem struct {
	ID            int64  `json:"id"`
	Source        string `json:"source"`
	JobID         string `json:"job_id,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	FlowID        int64  `json:"flow_id"`
	Check         string `json:"check"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	StatusCode    int    `json:"status_code"`
	DurationMs    int64  `json:"duration_ms"`
	ResponseBytes int    `json:"response_bytes"`
	Error         string `json:"error,omitempty"`
}

type ScanTrafficDetail struct {
	ScanTrafficSummaryItem
	RequestRaw  string `json:"request_raw"`
	ResponseRaw string `json:"response_raw"`
}

type BCheckRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Severity    string `json:"severity"`
	Method      string `json:"method"`
	PathSuffix  string `json:"path_suffix"`
	MatchStatus int    `json:"match_status,omitempty"`
	MatchRegex  string `json:"match_regex,omitempty"`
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
	FromFlowID       int64                  `json:"from_flow_id,omitempty"`
	Selections       []string               `json:"selections,omitempty"`
	Type             string                 `json:"type"`
	Scheme           string                 `json:"scheme"`
	Host             string                 `json:"host"`
	Template         string                 `json:"template"`
	Marker           string                 `json:"marker,omitempty"`
	Payloads         [][]string             `json:"payloads,omitempty"`
	Specs            []intruder.PayloadSpec `json:"specs,omitempty"`
	PayloadRefs      []PayloadRef           `json:"payload_refs,omitempty"`
	PayloadFlags     []intruder.PayloadFlag `json:"payload_flags,omitempty"`
	Vars             *IntruderVars          `json:"vars,omitempty"`
	SafetyMax        string                 `json:"safety_max,omitempty"`
	AllowDestructive bool                   `json:"allow_destructive,omitempty"`
	AllowDOS         bool                   `json:"allow_dos,omitempty"`
	GrepMatch        string                 `json:"grep_match,omitempty"`
	ExtractGrep      string                 `json:"extract_grep,omitempty"`
	ExtractGreps     []string               `json:"extract_greps,omitempty"`
	FollowRedirects  bool                   `json:"follow_redirects,omitempty"`
	RedirectPolicy   string                 `json:"redirect_policy,omitempty"`
	MaxRedirects     int                    `json:"max_redirects,omitempty"`
	RetryOnRateLimit bool                   `json:"retry_on_rate_limit,omitempty"`
	Protocol         string                 `json:"protocol,omitempty"`
	IncludeBaseline  bool                   `json:"include_baseline,omitempty"`
	MaxRequests      int                    `json:"max_requests,omitempty"`
	Threads          int                    `json:"threads,omitempty"`
	DelayMs          int                    `json:"delay_ms,omitempty"`
	Encoder          string                 `json:"encoder,omitempty"`
	InsertionContext string                 `json:"insertion_context,omitempty"`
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
}

// Server handles MCP messages. Create it with NewServer.
type Server struct {
	deps    Deps
	opts    func() Options
	secrets *secretBox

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
		resp.Result = map[string]any{"tools": listTools()}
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

const instructions = `VEXAR is an intercepting proxy. The user browses a target through it; you can review what was captured and help find security issues.

Work like a careful tester: start with list_flows, search_history, grep_flows, extract_attack_surface, and get_sitemap to understand the application, read interesting requests with get_flow, and form concrete hypotheses (IDOR, injection, auth/session flaws, missing access control, business logic/race conditions, SSRF/OAST, HTTP request smuggling, JWT weaknesses, DOM/XSS/CSP issues, information leaks). Check get_scope for your permissions. If testing is enabled, verify hypotheses surgically with send_request (supporting protocol, preserve_cl, raw_base64, and compare_to_flow_id), Repeater tabs, run_auth_compare, send_race_group, browser_verify, oast_generate_payload, or targeted start_intruder_attack + get_intruder_flow payloads, and record supported issues with add_finding, including concrete evidence (flow IDs, what changed, what came back). You can also manage targets, Match & Replace rules, Session Handling rules, JS tamper scripts, Cookie Jar state, Proxy Intercept queue, and global proxy config, plus encode/decode payloads with transform_data. In read-only mode, report hypotheses to the operator without sending requests or changing VEXAR data.

Only the user's targets may be tested; get_scope lists them. You can read all captured traffic, but leave other sites alone. Keep requests minimal and non-destructive: never delete or modify real data, never brute-force credentials, and stop if something looks unsafe. Values like [[VEXAR_SECRET_3]] are masked secrets (cookies, tokens, passwords): copy them unchanged into send_request and VEXAR substitutes the real value.`
