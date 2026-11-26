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
	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/history"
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
	Send func(raw []byte, scheme, host string) *proxy.Flow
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
	// ScanJobs and CancelScan expose desktop-managed request scans to agents.
	ScanJobs           func() []ScanJob
	CancelScan         func(flowID int64)
	PauseScan          func(flowID int64, paused bool)
	ScanActivity       func() []ScanActivity
	ScanExchanges      func() []ScanExchange
	ScanExchange       func(id int64) (*ScanExchange, error)
	RecordScanExchange func(source string, flowID int64, check string, raw []byte, exchange *proxy.Flow) int64
	GetBChecks         func() []activescan.BCheck
	SetBChecks         func([]activescan.BCheck) error
	RunSessionMacro    func(ctx context.Context, m session.Macro, targetRaw string) (vars map[string]string, updatedRaw string, err error)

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
	GetSessionState     func() (jarEnabled bool, cookies []session.StoredCookie, sessRules []session.Rule)
	SetCookieJarEnabled func(bool)

	// Enterprise Pro scope, intruder, WS intercept & OAST responder bindings
	GetScopeConfig     func() scope.Config
	AddScopeRule       func(exclude bool, pattern string) error
	StartIntruder      func(attackType, scheme, host, template string, payloads [][]string, threads, delayMs int) (int, error)
	StopIntruder       func()
	GetIntruderResults func(offset, limit int) (status string, total int, results []IntruderResultSummary)
	StartLocalOAST     func(httpAddr, dnsAddr string, statusCode int, body string) (string, error)
	SendCtx            func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow
	SiteScan           func(ctx context.Context, host string, aggressive, plus, includeUnsafe, skipQuery, skipBody, skipJSON bool) (scanned int, found int, err error)
	SetWSIntercept     func(enabled bool)
	GetWSIntercept     func() bool
	GetPendingWSFrames func() []HeldWSFrame
	ResolveHeldWSFrame func(id int64, forward bool, opcode, dataBase64 string) error
	ProxyAddr          func() string
	CA                 *cert.Authority
}

type HeldWSFrame struct {
	ID        int64  `json:"id"`
	SessionID int64  `json:"sessionId"`
	Direction string `json:"direction"`
	Host      string `json:"host"`
	URL       string `json:"url"`
	Opcode    string `json:"opcode"`
	Text      string `json:"text"`
}

type IntruderResultSummary struct {
	Index      int      `json:"index"`
	Payloads   []string `json:"payloads"`
	StatusCode int      `json:"statusCode"`
	Length     int      `json:"length"`
	DurationMs int64    `json:"durationMs"`
	Matched    bool     `json:"matched"`
	Error      string   `json:"error,omitempty"`
}

type ScanActivity struct {
	ID      int64  `json:"id"`
	Time    int64  `json:"time"`
	Source  string `json:"source"`
	FlowID  int64  `json:"flowId"`
	Message string `json:"message"`
}
type ScanExchange struct {
	ID                int64  `json:"id"`
	Time              int64  `json:"time"`
	Source            string `json:"source"`
	FlowID            int64  `json:"flowId"`
	Check             string `json:"check"`
	Method            string `json:"method"`
	URL               string `json:"url"`
	StatusCode        int    `json:"statusCode"`
	DurationMs        int64  `json:"durationMs"`
	RequestBytes      int    `json:"requestBytes"`
	ResponseBytes     int    `json:"responseBytes"`
	Error             string `json:"error,omitempty"`
	RequestRaw        string `json:"requestRaw,omitempty"`
	ResponseRaw       string `json:"responseRaw,omitempty"`
	RequestTruncated  bool   `json:"requestTruncated,omitempty"`
	ResponseTruncated bool   `json:"responseTruncated,omitempty"`
}

// ScanJob is the bounded status projection returned by MCP scan tools.
type ScanJob struct {
	FlowID     int64  `json:"flowId"`
	URL        string `json:"url"`
	Status     string `json:"status"`
	Step       int    `json:"step"`
	TotalSteps int    `json:"totalSteps"`
	Requests   int    `json:"requests"`
	Found      int    `json:"found"`
	Current    string `json:"current"`
	Error      string `json:"error,omitempty"`
}

// WebSocketSession is the captured frame data exposed to read-only MCP tools.
type WebSocketSession struct {
	ID     int64
	Host   string
	URL    string
	Open   bool
	Frames []WebSocketFrame
}

type WebSocketFrame struct {
	Direction  string
	Opcode     string
	Text       string
	Length     int
	DataBase64 string
	Truncated  bool
}

// Activity records one tool call.
type Activity struct {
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
		resp.Result = map[string]any{"tools": toolDefs}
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

Work like a careful tester: start with list_flows and get_sitemap to understand the application, read interesting requests with get_flow, and form concrete hypotheses (IDOR, injection, auth/session flaws, missing access control, information leaks). Check get_scope for your permissions. If testing is enabled, verify hypotheses with send_request or active_scan and record supported issues with add_finding, including the evidence (flow IDs, what changed, what came back). In read-only mode, report hypotheses to the operator without sending requests or changing VEXAR data.

Only the user's targets may be tested; get_scope lists them. You can read all captured traffic, but leave other sites alone. Keep requests minimal and non-destructive: never delete or modify real data, never brute-force credentials, and stop if something looks unsafe. Values like [[VEXAR_SECRET_3]] are masked secrets (cookies, tokens, passwords): copy them unchanged into send_request and VEXAR substitutes the real value.`
