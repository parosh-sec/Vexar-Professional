package mcp

// fullFakeDeps provides a working fake for every dependency in Deps so the
// per-tool test can invoke each MCP tool one by one without touching the
// network, the filesystem outside t.TempDir(), or any real subsystem.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

var (
	fakeTargetOnce sync.Once
	fakeTargetURL  string
)

// fakeTarget starts one local HTTP server for the whole test binary so tools
// that really dispatch (Repeater sends) never touch the network.
func fakeTarget() string {
	fakeTargetOnce.Do(func() {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		fakeTargetURL = srv.URL
	})
	return fakeTargetURL
}

func rawJSON(v any) json.RawMessage {
	raw, _ := json.Marshal(v)
	return raw
}

func sampleFlow(id int64) *proxy.Flow {
	rawReq := []byte("GET /api/users?id=1 HTTP/1.1\r\nHost: app.target.com\r\nCookie: sid=abc\r\n\r\n")
	rawResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"name\":\"Test User\"}")
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	return &proxy.Flow{
		ID:         id,
		Scheme:     "https",
		Host:       "app.target.com",
		Method:     "GET",
		Path:       "/api/users?id=1",
		URL:        "https://app.target.com/api/users?id=1",
		StatusCode: 200,
		Duration:   12,
		Request: proxy.Message{
			Raw:     rawReq,
			Headers: http.Header{"Host": []string{"app.target.com"}},
			Body:    []byte{},
		},
		Response: proxy.Message{
			Raw:     rawResp,
			Headers: headers,
			Body:    []byte(`{"id":1,"name":"Test User"}`),
		},
	}
}

func sampleSummary(index int) IntruderResultSummary {
	return IntruderResultSummary{
		Index:      index,
		Payloads:   []string{"' OR 1=1--"},
		StatusCode: 500,
		Length:     42,
		DurationMs: 5,
		Matched:    true,
		Signals: []intruder.Signal{
			{Kind: "sqli_error", Severity: scanner.High, Confidence: "high", Detail: "SQL syntax"},
		},
		Confidence: "high",
	}
}

func fullFakeDeps() Deps {
	store := history.New(100)
	store.Add(sampleFlow(1))
	store.Add(sampleFlow(2))

	sc := scanner.New()
	sc.Add(scanner.Finding{
		Severity: scanner.High,
		Title:    "Reflected XSS",
		Host:     "app.target.com",
		URL:      "https://app.target.com/api/users?id=1",
		Detail:   "parameter q reflected",
	})

	rep := repeater.New(true)
	host := strings.TrimPrefix(fakeTarget(), "http://")
	rep.NewTab("seed", "http", host, []byte("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"))

	flow := sampleFlow(1)
	return Deps{
		Store: store,
		SiteMapRoots: func(filter func(scheme, host, path string) bool) []*sitemap.Node {
			return nil
		},
		Scanner:  sc,
		Repeater: rep,
		WebSockets: func() []WebSocketSession {
			return []WebSocketSession{{
				ID: 1, Host: "app.target.com", URL: "wss://app.target.com/socket", Open: true,
				HandshakeRequest:  "GET /socket HTTP/1.1\r\nHost: app.target.com\r\nUpgrade: websocket\r\n\r\n",
				HandshakeResponse: "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
				Frames: []WebSocketFrame{
					{Direction: "client->server", Opcode: "text", Text: "hello", Length: 5},
					{Direction: "server->client", Opcode: "text", Text: "world", Length: 5},
				},
			}}
		},
		Scope: func() func(string) bool {
			return func(host string) bool {
				return host == "app.target.com" || strings.HasPrefix(host, "127.0.0.1")
			}
		},
		URLScope: func(scheme, authority, path string) bool { return true },
		ScopeHosts: func() []string {
			return []string{"app.target.com", "127.0.0.1"}
		},
		Send: func(raw []byte, scheme, host string) *proxy.Flow { return flow },
		SendCtx: func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow {
			return flow
		},
		SendWithOptionsCtx: func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
			req := string(raw)
			if strings.HasPrefix(req, "GET /login") {
				f := sampleFlow(1)
				f.StatusCode = 200
				f.Response.Headers = http.Header{"Content-Type": []string{"text/html"}}
				f.Response.Body = []byte(`<html><body><form method="post" action="/login"><input type="hidden" name="csrf" value="tok123"><input type="text" name="username"><input type="password" name="password"><input type="submit" value="Login"></form></body></html>`)
				return f
			}
			if strings.HasPrefix(req, "POST /login") {
				f := sampleFlow(1)
				f.StatusCode = 302
				f.Response.Headers = http.Header{"Location": []string{"/my-account"}, "Set-Cookie": []string{"session=logged-in-session; Path=/; HttpOnly"}}
				f.Response.Body = []byte{}
				return f
			}
			if strings.HasPrefix(req, "GET /my-account") {
				f := sampleFlow(1)
				f.StatusCode = 200
				f.Response.Headers = http.Header{"Content-Type": []string{"text/html"}}
				f.Response.Body = []byte(`<html><body>My account <a href="/logout">Log out</a></body></html>`)
				return f
			}
			return flow
		},
		InsecureUpstream:  func() bool { return false },
		UpstreamProxy:     func() string { return "" },
		Version:           "test-1.0",
		OnActivity:        func(Activity) {},
		OnFlowChanged:     func(int64) {},
		OnFindingChanged:  func(int64) {},
		OnRepeaterChanged: func(int64) {},
		RunSessionMacro: func(ctx context.Context, m session.Macro, targetRaw string) (map[string]string, string, error) {
			return map[string]string{"csrf": "token123"}, targetRaw, nil
		},
		OASTGeneratePayload: func(flowID int64, ruleID string) (string, error) {
			return "abc123.oast.pro", nil
		},
		OASTGetInteractions: func(correlationID string) []oast.Interaction {
			return []oast.Interaction{{
				ID: "i1", CorrelationID: "abc123", Protocol: oast.ProtocolHTTP,
				RemoteAddr: "203.0.113.9:5000", QName: "abc123.oast.pro", Timestamp: time.Now(),
			}}
		},
		OASTClear: func() {},
		SendRaceGroup: func(ctx context.Context, targets []race.Target, mode string) ([]*proxy.Flow, error) {
			return []*proxy.Flow{sampleFlow(3)}, nil
		},
		TamperGetScript:     func() string { return "// tamper" },
		TamperSetScript:     func(code string) error { return nil },
		NotifyTamperChanged: func() {},
		SendWSFrame:         func(sessionID int64, opcode, dataBase64 string) error { return nil },
		ListOrganizer: func() []organizer.Item {
			return []organizer.Item{{ID: 1, Title: "Note", Priority: "medium"}}
		},
		AddOrganizer: func(flowID int64, title, priority, notes string) (organizer.Item, error) {
			return organizer.Item{ID: 2, FlowID: flowID, Title: title, Priority: priority, Notes: notes}, nil
		},
		ListRules: func() []rules.Rule {
			return []rules.Rule{{ID: 1, Name: "rule", Enabled: true}}
		},
		AddRule:      func(r rules.Rule) error { return nil },
		ReplaceRules: func(rs []rules.Rule) error { return nil },
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			return true, []session.StoredCookie{{Name: "sid", Value: "abc", Domain: "app.target.com", Path: "/"}}, nil
		},
		SetCookieJarEnabled: func(bool) {},
		SetSessionRules:     func([]session.Rule) error { return nil },
		InterceptList: func() ([]HeldInterceptItem, bool, bool) {
			return nil, false, false
		},
		InterceptResolve:    func(id int64, decision string, editedRaw []byte) bool { return true },
		InterceptForwardAll: func() {},
		InterceptSetEnabled: func(reqEnabled, respEnabled *bool) error { return nil },
		GetScopeConfig: func() scope.Config {
			return scope.Config{Enabled: true, Hosts: []string{"app.target.com", "127.0.0.1"}}
		},
		AddScopeRule: func(exclude bool, pattern string) error { return nil },
		ManageScope:  func(action string, exclude bool, pattern string) error { return nil },
		GetProxyConfig: func() ProxyConfigState {
			return ProxyConfigState{ListenerAddr: "127.0.0.1:8080", Running: true}
		},
		ConfigureProxy: func(u ProxyConfigUpdate) (ProxyConfigState, error) {
			return ProxyConfigState{ListenerAddr: "127.0.0.1:8080", Running: true}, nil
		},
		StartIntruder: func(req IntruderAttackRequest) (int, error) { return 1, nil },
		StartIntruderRun: func(req IntruderAttackRequest) (string, int, error) {
			return "1", 10, nil
		},
		StopIntruder:    func() {},
		StopIntruderRun: func(runID string) {},
		ListIntruderRuns: func() []IntruderRunSummary {
			return []IntruderRunSummary{{ID: "1", Name: "run", Status: "running", Planned: 10}}
		},
		GetIntruderResults: func(offset, limit int) (string, int, []IntruderResultSummary) {
			return "completed", 1, []IntruderResultSummary{sampleSummary(0)}
		},
		GetIntruderRunResult: func(runID string, offset, limit int) (string, int, []IntruderResultSummary) {
			return "completed", 1, []IntruderResultSummary{sampleSummary(0)}
		},
		GetIntruderFlow: func(runID string, index int) (*proxy.Flow, error) { return sampleFlow(1), nil },
		VerifyBrowser: func(ctx context.Context, req crawler.VerifyRequest) (*crawler.VerifyResult, error) {
			return &crawler.VerifyResult{
				InitialURL: req.URL, FinalURL: req.URL, Title: "verified",
				Dialogs: []crawler.VerifyDialog{{Type: "alert", Message: "1"}},
			}, nil
		},
		BrowserNavigate: func(ctx context.Context, url string, visible bool) (*crawler.BrowserDelta, error) {
			return &crawler.BrowserDelta{URL: url, Title: "demo", Snapshot: "[1] button \"OK\"", RefCount: 1}, nil
		},
		BrowserSnapshot: func(ctx context.Context) (*crawler.BrowserDelta, error) {
			return &crawler.BrowserDelta{URL: "https://app.target.com/", Title: "demo", Snapshot: "[1] button \"OK\"", RefCount: 1}, nil
		},
		BrowserInteract: func(ctx context.Context, req crawler.InteractRequest) (*crawler.BrowserDelta, error) {
			return &crawler.BrowserDelta{URL: "https://app.target.com/", Title: "demo", ActionNote: req.Action + " ok"}, nil
		},
		BrowserWait: func(ctx context.Context, req crawler.WaitRequest) (*crawler.BrowserDelta, error) {
			return &crawler.BrowserDelta{URL: "https://app.target.com/", Title: "demo", ActionNote: "idle"}, nil
		},
		BrowserEval: func(ctx context.Context, js string) (any, *crawler.BrowserDelta, error) {
			return 2, &crawler.BrowserDelta{URL: "https://app.target.com/", Title: "demo"}, nil
		},
		BrowserState: func(ctx context.Context, req crawler.BrowserStateRequest) (*crawler.BrowserStateResult, error) {
			return &crawler.BrowserStateResult{URL: "https://app.target.com/", Title: "demo"}, nil
		},
		BrowserScreenshot: func(ctx context.Context, fullPage bool) (*crawler.BrowserScreenshotResult, error) {
			return &crawler.BrowserScreenshotResult{URL: "https://app.target.com/", MimeType: "image/png", DataBase64: "iVBORw0KGgo=", Bytes: 8}, nil
		},
		StartCrawlTask: func(taskID string, cfg crawler.Config) error { return nil },
		PauseCrawlTask: func(taskID string, paused bool) crawler.Progress {
			return crawler.Progress{Visited: 2, Queued: 1, Status: "running"}
		},
		StopCrawlTask: func(taskID string) {},
		GetCrawlProgress: func(taskID string) crawler.Progress {
			return crawler.Progress{Visited: 2, Queued: 1, Status: "running"}
		},
		GetCrawlEntries: func(taskID string) []TaskFlowSummary {
			return []TaskFlowSummary{{ID: 1, URL: "https://app.target.com/", Method: "GET", Path: "/"}}
		},
		GetCrawlEntry:     func(taskID string, id int64) (TaskFlowDetail, error) { return TaskFlowDetail{}, nil },
		ClearCrawlTaskLog: func(taskID string) {},
		RunDiscoveryTask: func(taskID string, cfg DiscoveryTaskRequest) ([]DiscoveryHitItem, error) {
			return []DiscoveryHitItem{{Path: "/admin", URL: "https://app.target.com/admin", StatusCode: 200}}, nil
		},
		PauseDiscoveryTask: func(taskID string, paused bool) DiscoveryTaskProgress {
			return DiscoveryTaskProgress{Running: true, Done: 2, Total: 5, Status: "running"}
		},
		StopDiscoveryTask:    func(taskID string) {},
		GetDiscoveryProgress: func(taskID string) DiscoveryTaskProgress { return DiscoveryTaskProgress{} },
		GetDiscoveryEntries: func(taskID string) []TaskFlowSummary {
			return []TaskFlowSummary{{ID: 2, URL: "https://app.target.com/admin", Method: "GET", Path: "/admin"}}
		},
		GetDiscoveryEntry:     func(taskID string, id int64) (TaskFlowDetail, error) { return TaskFlowDetail{}, nil },
		ClearDiscoveryTaskLog: func(taskID string) {},
		GetDiscoveryPresets:   func() map[string][]string { return map[string][]string{"common": {"/admin"}} },
		AllowedWordlistRoots:  func() []string { return []string{"/tmp"} },
		SearchWordlists: func(root, category, query string) ([]WordlistEntry, int, int, error) {
			return []WordlistEntry{{Path: "/tmp/wordlist.txt", RelPath: "wordlist.txt", Category: "common"}}, 1, 1, nil
		},
		RunPassiveAudit: func(seedOrHost string) (int, int, error) {
			return 1, 1, nil
		},
		PauseIntruderRun: func(runID string, paused bool) error { return nil },
		CloseIntruderRun: func(runID string) error { return nil },
		FilterIntruderRun: func(runID string, filter IntruderFilterRequest) ([]IntruderResultSummary, error) {
			return []IntruderResultSummary{sampleSummary(0)}, nil
		},
		StartActiveScan: func(cfg activescan.Config) (string, error) { return "1", nil },
		ListActiveScans: func() []activescan.Task {
			return []activescan.Task{{ID: "1", Name: "scan", Status: "done", Findings: 1}}
		},
		GetActiveScanDetail: func(runID string, txLimit int) (activescan.TaskSnapshot, []activescan.ScanTransaction, error) {
			return activescan.TaskSnapshot{Task: activescan.Task{ID: runID, Status: "completed"}}, []activescan.ScanTransaction{{TaskID: runID, Method: "GET", URL: "https://app.target.com/"}}, nil
		},
		ExportFindingReport: func(findingID int64) (string, error) {
			return "# [HIGH] Example finding\n", nil
		},
		ConfigureAuthWatch: func(cfg authcompare.WatchConfig) (authcompare.WatchStatus, error) {
			return authcompare.WatchStatus{Enabled: cfg.Enabled, InScopeOnly: cfg.InScopeOnly, SkipStatic: cfg.SkipStatic, RoleCount: len(cfg.Roles)}, nil
		},
		GetAuthWatchResults: func() (authcompare.WatchStatus, []authcompare.Row) {
			return authcompare.WatchStatus{Enabled: true, TotalRows: 1}, []authcompare.Row{{FlowID: 1, Method: "GET", URL: "https://app.target.com/api"}}
		},
		StopActiveScan:       func(runID string) error { return nil },
		PauseActiveScan:      func(runID string, paused bool) error { return nil },
		SetLiveScanTarget:    func(t activescan.LiveScanTarget) error { return nil },
		RemoveLiveScanTarget: func(host string) error { return nil },
		ListLiveScanTargets: func() []activescan.LiveScanTarget {
			return []activescan.LiveScanTarget{{Host: "app.target.com", Preset: "balanced"}}
		},
		SaveScanConfig: func(name string, cfg activescan.Config) (activescan.SavedConfig, error) {
			return activescan.SavedConfig{Name: name, Config: cfg}, nil
		},
		ListScanConfigs: func() ([]activescan.SavedConfig, error) {
			return []activescan.SavedConfig{{Name: "nightly"}}, nil
		},
		DeleteScanConfig: func(name string) error { return nil },
		OASTPoll:         func() (int, error) { return 1, nil },
		OASTGetStatus: func() map[string]any {
			return map[string]any{"running": true, "server_url": "oast.live", "count": 1}
		},
		OASTGetPayloads: func() []oast.PayloadRecord {
			return []oast.PayloadRecord{{Domain: "abc123.oast.pro", RuleID: "manual"}}
		},
		TamperSetEnabled:     func(enabled bool) {},
		ExtractTargetSecrets: func() []scanner.DiscoveryItem { return []scanner.DiscoveryItem{{Kind: "endpoint", Value: "/api"}} },
		RunIDORProbe:         func(flowIDs []int64) (int, error) { return 2, nil },
		JWTCrackHMAC: func(token string, candidates []string) (JWTCrackResult, error) {
			return JWTCrackResult{Found: true, Secret: "secret"}, nil
		},
		ParseJWKSToPEM: func(input string) ([]string, error) {
			return []string{"-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----"}, nil
		},
		ConnectWebSocket:    func(url string, headers map[string]string) (int64, error) { return 5, nil },
		DisconnectWebSocket: func(id int64) {},
		SendWSBatch: func(sessionID int64, opcode string, payloads []string, delayMs int) (int, error) {
			return len(payloads), nil
		},
		SendWSBatchFuzz: func(sessionID int64, opcode, template string, payloads []string, delayMs int) (int, error) {
			return len(payloads), nil
		},
		GetWSFrame: func(sessionID int64, index int) (WebSocketFrame, bool) {
			if index != 0 {
				return WebSocketFrame{}, false
			}
			return WebSocketFrame{Direction: "client->server", Opcode: "text", Text: "READY", Length: 5, DataBase64: "UkVBRFk="}, true
		},
		GetPendingWSFrames: func() []HeldWSFrameView {
			return []HeldWSFrameView{{ID: 7, SessionID: 1, Direction: "client->server", Opcode: "text", Text: "held", DataBase64: "aGVsbG8="}}
		},
		ForwardHeldWSFrame: func(id int64, opcode, dataBase64 string) error { return nil },
		DropHeldWSFrame:    func(id int64) {},
		GetCookieJar: func() []session.StoredCookie {
			return []session.StoredCookie{{Name: "sid", Value: "abc", Domain: "app.target.com", Path: "/"}}
		},
		SetCookieJar:    func(cookies []session.StoredCookie) {},
		ExportHARToPath: func(path string) error { return nil },
		ExportHARData: func() ([]byte, error) {
			return []byte(`{"log":{"version":"1.2","entries":[]}}`), nil
		},
		ImportHARFromPath:   func(path string) error { return nil },
		ImportHARData:       func(data []byte) error { return nil },
		SaveProjectToPath:   func(path string) error { return nil },
		LoadProjectFromPath: func(path string) error { return nil },

		ArmInterceptForFlow: func(flowID int64) error { return nil },
		GetArmedIntercepts: func() []ArmedInterceptView {
			return []ArmedInterceptView{{Host: "app.target.com", Path: "/admin", Count: 1}}
		},
		CancelArmedIntercept:  func(host, path string) {},
		GetInterceptRules:     func() json.RawMessage { return json.RawMessage(`[{"id":"r1","enabled":true}]`) },
		SetInterceptRules:     func(json.RawMessage) error { return nil },
		SetInterceptResponses: func(bool) {},
		GetInterceptResponses: func() bool { return false },

		GetCAInfo: func() CAInfo {
			return CAInfo{CommonName: "VEXAR Root CA", Path: "/tmp/ca.pem"}
		},
		GetTrustStatus: func() TrustStatus {
			return TrustStatus{Supported: true, Trusted: true, Platform: "linux"}
		},
		InstallCA: func() (TrustStatus, error) {
			return TrustStatus{Supported: true, Trusted: true, Platform: "linux"}, nil
		},
		ExportRootCA: func() (string, error) { return "/tmp/vexar-ca.pem", nil },
		RegenerateCA: func() (CAInfo, error) { return CAInfo{CommonName: "VEXAR Root CA"}, nil },
		GetNetworkSettings: func() NetworkSettings {
			return NetworkSettings{ListenerAddr: "127.0.0.1:8080"}
		},
		SetNetworkSettings: func(in NetworkSettings) (NetworkSettings, error) { return in, nil },
		GetExtraListeners: func() []ExtraListenerView {
			return []ExtraListenerView{{Addr: "127.0.0.1:8081"}}
		},
		StartExtraListener: func(addr string, invisible, enableHTTP2 bool) error { return nil },
		StopExtraListener:  func(addr string) error { return nil },
		GetPerformanceSettings: func() json.RawMessage {
			return json.RawMessage(`{"preset":"balanced"}`)
		},
		SetPerformanceSettings: func(raw json.RawMessage) (json.RawMessage, error) { return raw, nil },
		ApplyPerformancePreset: func(preset string) (json.RawMessage, error) {
			return json.RawMessage(`{"preset":"` + preset + `"}`), nil
		},

		GetBambdaRules: func() json.RawMessage { return json.RawMessage(`[]`) },
		SetBambdaRules: func(json.RawMessage) error { return nil },
		ValidateBambda: func(filterExpr, colExpr string) string { return "" },
		TamperGetState: func() json.RawMessage {
			return json.RawMessage(`{"script":"// tamper","enabled":true}`)
		},
		TamperGetLogs:    func() json.RawMessage { return json.RawMessage(`[]`) },
		TamperClearLogs:  func() {},
		TamperTestRun:    func() (json.RawMessage, error) { return json.RawMessage(`[]`), nil },
		TamperGetLibrary: func() json.RawMessage { return json.RawMessage(`[]`) },
		TamperSetLibrary: func(json.RawMessage) error { return nil },

		OASTLocalStatus: func() json.RawMessage {
			return json.RawMessage(`{"running":true,"httpAddr":"127.0.0.1:9999"}`)
		},
		OASTLocalStart: func(raw json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"running":true}`), nil
		},
		OASTLocalStop:    func() {},
		OASTResponderGet: func() json.RawMessage { return json.RawMessage(`{"statusCode":200}`) },
		OASTResponderSet: func(json.RawMessage) {},
		OASTConfigure:    func(serverURL, token string, autoPoll bool) error { return nil },

		GetWordlistPresets: func() map[string][]string { return map[string][]string{"xss": {"<script>"}} },
		UpdateOrganizer:    func(item organizer.Item) (organizer.Item, error) { return item, nil },
		DeleteOrganizer:    func(id int64) bool { return true },
		ClearOrganizer:     func() {},
		RepeaterCloseTab:   func(id int64) {},
		RepeaterAbortTab:   func(id int64) {},
		RepeaterAbortAll:   func() {},
		RepeaterSendGroup:  func(ids []int64, inParallel bool) (int, error) { return len(ids), nil },
		SeqStatus:          func() json.RawMessage { return json.RawMessage(`{"running":false,"collected":2}`) },
		SeqStartLive:       func(rawReq, protocol string, cfg json.RawMessage, count, concurrency int) error { return nil },
		SeqStop:            func() {},
		SeqClear:           func() json.RawMessage { return json.RawMessage(`{"collected":0}`) },
		SeqAnalyze:         func() json.RawMessage { return json.RawMessage(`{"collected":2}`) },
		SeqImport: func(samplesText string, appendExisting bool) (json.RawMessage, error) {
			return json.RawMessage(`{"collected":2}`), nil
		},
		SeqExtractForJob: func(flowIDs []int64, cfg json.RawMessage, appendExisting bool) (json.RawMessage, error) {
			return json.RawMessage(`{"collected":1}`), nil
		},
		SeqExport:             func(format string) (string, error) { return `{"samples":[]}`, nil },
		LoadWordlistLines:     func(path string, maxLines int) ([]string, error) { return []string{"admin", "login"}, nil },
		DetectWordlistFolders: func() []string { return []string{"/tmp/SecLists"} },
	}
}
