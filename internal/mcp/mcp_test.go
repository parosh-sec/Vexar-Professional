package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
)

// fixture is a Server over a real history store and scanner, with a backend
// that echoes what it receives and reflects ?q= (an XSS-style sink).
type fixture struct {
	srv      *Server
	store    *history.Store
	scanner  *scanner.Scanner
	repeater *repeater.Repeater
	backend  *httptest.Server
	host     string // backend host:port
	opts     Options
	scope    []string
	got      chan *http.Request
	gotBody  chan string
	ws       []WebSocketSession
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	fx := &fixture{
		store:    history.New(0),
		scanner:  scanner.New(),
		repeater: repeater.New(false),
		opts:     Options{Level: LevelReadWrite, Mask: true},
		got:      make(chan *http.Request, 16),
		gotBody:  make(chan string, 16),
	}
	fx.backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fx.got <- r
		fx.gotBody <- string(b)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "s3cr3t-session", HttpOnly: true})
		fmt.Fprintf(w, "<p>hello %s</p>", r.URL.Query().Get("q"))
	}))
	t.Cleanup(fx.backend.Close)
	fx.host = strings.TrimPrefix(fx.backend.URL, "http://")
	fx.scope = []string{"127.0.0.1"}
	fx.srv = NewServer(Deps{
		Store:      fx.store,
		Scanner:    fx.scanner,
		Repeater:   fx.repeater,
		Scope:      func() func(string) bool { return scope.Matcher(fx.scope) },
		ScopeHosts: func() []string { return fx.scope },
		WebSockets: func() []WebSocketSession { return fx.ws },
		Version:    "test",
	}, func() Options { return fx.opts })
	return fx
}

// capture sends a request to the backend and records it like the proxy would.
func (fx *fixture) capture(t *testing.T, raw string) *proxy.Flow {
	t.Helper()
	f := proxy.NewSender(proxy.SenderConfig{}).Send(context.Background(), []byte(raw), "http", fx.host)
	if f.Error != "" {
		t.Fatalf("capture: %s", f.Error)
	}
	fx.store.Add(f)
	<-fx.got
	<-fx.gotBody
	return f
}

func (fx *fixture) call(t *testing.T, tool string, args any) (string, bool) {
	t.Helper()
	a, _ := json.Marshal(args)
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": json.RawMessage(a)}})
	out, ok := fx.srv.HandleMessage(msg)
	if !ok {
		t.Fatal("tools/call treated as a notification")
	}
	var resp struct {
		Result toolResult `json:"result"`
		Error  *rpcError  `json:"error"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if resp.Error != nil {
		t.Fatalf("%s: rpc error %d %s", tool, resp.Error.Code, resp.Error.Message)
	}
	return resp.Result.Content[0]["text"], resp.Result.IsError
}

func rpc(t *testing.T, s *Server, method string, params any) map[string]any {
	t.Helper()
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
	out, ok := s.HandleMessage(msg)
	if !ok {
		t.Fatalf("%s treated as a notification", method)
	}
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	return m
}

func TestInitializeNegotiatesVersionAndListsTools(t *testing.T) {
	fx := newFixture(t)
	res := rpc(t, fx.srv, "initialize", map[string]any{"protocolVersion": "2025-06-18"})["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocolVersion = %v", res["protocolVersion"])
	}
	if !strings.Contains(res["instructions"].(string), "targets") {
		t.Fatal("instructions should explain scope")
	}
	res = rpc(t, fx.srv, "initialize", map[string]any{"protocolVersion": "1999-01-01"})["result"].(map[string]any)
	if res["protocolVersion"] != supportedVersions[0] {
		t.Fatalf("unknown version should fall back to latest, got %v", res["protocolVersion"])
	}
	tools := rpc(t, fx.srv, "tools/list", nil)["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 59 {
		t.Fatalf("tools = %d, want 59", len(tools))
	}
	if errObj := rpc(t, fx.srv, "nope", nil)["error"].(map[string]any); errObj["code"].(float64) != -32601 {
		t.Fatalf("unknown method error = %v", errObj)
	}
	if _, isRequest := fx.srv.HandleMessage([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); isRequest {
		t.Fatal("a notification must not get a reply")
	}
}

func TestScanWorkflowToolsExposeEvidenceAndControls(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "GET /api/items.json?q=one HTTP/1.1\r\nHost: "+fx.host+"\r\n\r\n")
	f.Listener, f.Edited, f.Comment = "127.0.0.1:8080", true, "reviewed"
	result := rpc(t, fx.srv, "tools/call", map[string]any{"name": "search_history", "arguments": map[string]any{"extension": "json", "has_parameters": true, "annotated": true, "edited": true, "listener": "8080"}})["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	if structured["total"].(float64) != 1 {
		t.Fatalf("structured history: %v", structured)
	}
	job := ScanJob{FlowID: f.ID, URL: f.URL, Status: "running"}
	fx.srv.deps.ScanJobs = func() []ScanJob { return []ScanJob{job} }
	fx.srv.deps.PauseScan = func(_ int64, paused bool) {
		if paused {
			job.Status = "paused"
		} else {
			job.Status = "running"
		}
	}
	fx.srv.deps.CancelScan = func(_ int64) { job.Status = "stopped" }
	fx.srv.deps.ScanActivity = func() []ScanActivity {
		return []ScanActivity{{ID: 1, Source: "request", FlowID: f.ID, Message: "probe sent"}}
	}
	fx.srv.deps.ScanExchanges = func() []ScanExchange {
		return []ScanExchange{{ID: 7, FlowID: f.ID, Check: "SQL errors", StatusCode: 200}}
	}
	fx.srv.deps.ScanExchange = func(id int64) (*ScanExchange, error) {
		return &ScanExchange{ID: id, FlowID: f.ID, Check: "SQL errors", RequestRaw: "GET / HTTP/1.1\r\n\r\n", ResponseRaw: "HTTP/1.1 200 OK\r\n\r\n"}, nil
	}
	if _, bad := fx.call(t, "pause_scan_job", map[string]any{"flow_id": f.ID, "paused": true}); bad || job.Status != "paused" {
		t.Fatalf("pause failed: %q", job.Status)
	}
	if _, bad := fx.call(t, "cancel_scan_job", map[string]any{"flow_id": f.ID}); bad || job.Status != "stopped" {
		t.Fatalf("cancel failed: %q", job.Status)
	}
	fx.opts.Mask = false
	result = rpc(t, fx.srv, "tools/call", map[string]any{"name": "get_scan_exchange", "arguments": map[string]any{"id": 7}})["result"].(map[string]any)
	structured = result["structuredContent"].(map[string]any)
	data, err := base64.StdEncoding.DecodeString(structured["request_base64"].(string))
	if err != nil || string(data) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("raw evidence changed: %q, %v", data, err)
	}
	fx.opts.Mask = true
	result = rpc(t, fx.srv, "tools/call", map[string]any{"name": "get_scan_exchange", "arguments": map[string]any{"id": 7}})["result"].(map[string]any)
	if _, ok := result["structuredContent"].(map[string]any)["request_base64"]; ok {
		t.Fatal("raw evidence leaked while masking enabled")
	}
}

func TestListFindingsDefaultsToIssuesAndPaginates(t *testing.T) {
	fx := newFixture(t)
	fx.scanner.Add(scanner.Finding{Severity: scanner.Low, Kind: "observation", Title: "Missing HSTS", Host: "example.com"})
	fx.scanner.Add(scanner.Finding{Severity: scanner.High, Title: "Issue one", Host: "example.com"})
	fx.scanner.Add(scanner.Finding{Severity: scanner.Medium, Title: "Issue two", Host: "example.com"})
	out, bad := fx.call(t, "list_findings", map[string]any{"limit": 1})
	if bad || !strings.Contains(out, "Issue one") || strings.Contains(out, "Missing HSTS") || strings.Contains(out, "Issue two") {
		t.Fatalf("default issue page: %q, error=%v", out, bad)
	}
	out, bad = fx.call(t, "list_findings", map[string]any{"kind": "observation"})
	if bad || !strings.Contains(out, "Missing HSTS") || strings.Contains(out, "Issue one") {
		t.Fatalf("observation page: %q, error=%v", out, bad)
	}
	result := rpc(t, fx.srv, "tools/call", map[string]any{"name": "list_findings", "arguments": map[string]any{"kind": "all"}})["result"].(map[string]any)
	structured := result["structuredContent"].(map[string]any)
	if structured["total"].(float64) != 3 || len(structured["findings"].([]any)) != 3 {
		t.Fatalf("structured findings: %v", structured)
	}
}

func TestGetFlowBytesPaginatesExactRequestAndRespectsMask(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "GET /?q=raw HTTP/1.1\r\nHost: "+fx.host+"\r\nCookie: session=secret\r\n\r\n")
	if out, bad := fx.call(t, "get_flow_bytes", map[string]any{"id": f.ID, "part": "request"}); !bad || !strings.Contains(out, "masking") {
		t.Fatalf("masked raw bytes should be refused: %q, error=%v", out, bad)
	}
	fx.opts.Mask = false
	result := rpc(t, fx.srv, "tools/call", map[string]any{"name": "get_flow_bytes", "arguments": map[string]any{
		"id": f.ID, "part": "request", "offset": 0, "limit": 12,
	}})["result"].(map[string]any)["structuredContent"].(map[string]any)
	chunk, err := base64.StdEncoding.DecodeString(result["data_base64"].(string))
	if err != nil || string(chunk) != string(f.Request.Raw[:12]) {
		t.Fatalf("byte chunk = %q, error=%v", chunk, err)
	}
}

func TestRepeaterAndTriageTools(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "GET /?q=before HTTP/1.1\r\nHost: "+fx.host+"\r\n\r\n")
	if out, bad := fx.call(t, "create_repeater_tab", map[string]any{"from_flow_id": f.ID, "name": "MCP check"}); bad || !strings.Contains(out, "tab #1") {
		t.Fatalf("create tab: %q error=%v", out, bad)
	}
	if out, bad := fx.call(t, "list_repeater_tabs", map[string]any{}); bad || !strings.Contains(out, "MCP check") {
		t.Fatalf("list tabs: %q error=%v", out, bad)
	}
	raw := "GET /?q=after HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n"
	if out, bad := fx.call(t, "update_repeater_request", map[string]any{"id": 1, "raw": raw}); bad {
		t.Fatalf("update tab: %q", out)
	}
	if out, bad := fx.call(t, "send_repeater_tab", map[string]any{"id": 1}); bad || !strings.Contains(out, "hello after") {
		t.Fatalf("send tab: %q error=%v", out, bad)
	}
	if tabs := fx.repeater.Tabs(); len(tabs) != 1 || len(tabs[0].History) != 1 {
		t.Fatalf("tab history: %+v", tabs)
	}
	if out, bad := fx.call(t, "get_repeater_tab", map[string]any{"id": 1}); bad || !strings.Contains(out, "hello after") || strings.Contains(out, "s3cr3t-session") {
		t.Fatalf("read tab: %q error=%v", out, bad)
	}
	if out, bad := fx.call(t, "annotate_flow", map[string]any{"id": f.ID, "comment": "reviewed", "highlight": "blue"}); bad {
		t.Fatalf("annotate: %q", out)
	}
	if got, _ := fx.store.Get(f.ID); got.Comment != "reviewed" || got.Highlight != "blue" {
		t.Fatalf("annotation missing: %+v", got)
	}
	fx.scanner.Add(scanner.Finding{Severity: scanner.Low, Title: "Check", Host: fx.host, Detail: "test"})
	findingID := fx.scanner.Findings()[0].ID
	if out, bad := fx.call(t, "set_finding_status", map[string]any{"id": findingID, "status": "confirmed"}); bad {
		t.Fatalf("triage: %q", out)
	}
	if fx.scanner.Findings()[0].Status != scanner.StatusConfirmed {
		t.Fatal("finding status not updated")
	}
	fx.opts.Level = LevelRead
	for _, tc := range []struct {
		name string
		args any
	}{
		{"create_repeater_tab", map[string]any{"from_flow_id": f.ID}},
		{"update_repeater_request", map[string]any{"id": 1, "raw": raw}},
		{"send_repeater_tab", map[string]any{"id": 1}},
		{"annotate_flow", map[string]any{"id": f.ID, "comment": "blocked"}},
		{"set_finding_status", map[string]any{"id": findingID, "status": "resolved"}},
		{"add_finding", map[string]any{"severity": "low", "title": "blocked", "detail": "blocked", "flow_id": f.ID}},
	} {
		if out, bad := fx.call(t, tc.name, tc.args); !bad {
			t.Errorf("%s allowed in read-only mode: %q", tc.name, out)
		}
	}
}

func TestWebSocketReadTools(t *testing.T) {
	fx := newFixture(t)
	fx.ws = []WebSocketSession{{ID: 9, Host: fx.host, URL: "ws://" + fx.host + "/chat", Open: true,
		Frames: []WebSocketFrame{{Direction: "client->server", Opcode: "text", Text: `{"token":"secret-123","message":"hello"}`, Length: 40},
			{Direction: "server->client", Opcode: "binary", Length: 12}}}}
	if out, bad := fx.call(t, "list_websocket_sessions", map[string]any{}); bad || !strings.Contains(out, "#9") {
		t.Fatalf("list sessions: %q error=%v", out, bad)
	}
	if out, bad := fx.call(t, "get_websocket_frames", map[string]any{"session_id": 9, "limit": 1}); bad || !strings.Contains(out, "hello") || strings.Contains(out, "binary") {
		t.Fatalf("frames page: %q error=%v", out, bad)
	}
	if out, _ := fx.call(t, "get_websocket_frames", map[string]any{"session_id": 9, "limit": 1}); strings.Contains(out, "secret-123") || !strings.Contains(out, "[[VEXAR_SECRET_") {
		t.Fatalf("WebSocket secret was not masked: %q", out)
	}
	if out, bad := fx.call(t, "get_websocket_frames", map[string]any{"session_id": 9, "filter": "hello"}); bad || !strings.Contains(out, "1 matching frame") {
		t.Fatalf("frames filter: %q error=%v", out, bad)
	}
}

func TestHandlerRequiresTokenAndLoopbackOrigin(t *testing.T) {
	fx := newFixture(t)
	ts := httptest.NewServer(fx.srv.Handler("tok"))
	defer ts.Close()
	post := func(auth, origin, body string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for name, tc := range map[string]struct {
		auth, origin, body string
		want               int
	}{
		"no token":         {"", "", ping, 401},
		"wrong token":      {"Bearer nope", "", ping, 401},
		"foreign origin":   {"Bearer tok", "https://evil.example", ping, 403},
		"ok":               {"Bearer tok", "", ping, 200},
		"lowercase bearer": {"bearer tok", "", ping, 200},
		"local origin ok":  {"Bearer tok", "http://localhost:6274", ping, 200},
		"notification":     {"Bearer tok", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202},
	} {
		if got := post(tc.auth, tc.origin, tc.body); got != tc.want {
			t.Errorf("%s: status %d, want %d", name, got, tc.want)
		}
	}
	resp, _ := http.Get(ts.URL)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status %d", resp.StatusCode)
	}
}

func TestHandlerRejectsUnsupportedVersionAndOversizeMessage(t *testing.T) {
	fx := newFixture(t)
	handler := fx.srv.Handler("tok")
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("MCP-Protocol-Version", "2099-01-01")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unsupported version: HTTP %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:1/mcp", strings.NewReader(strings.Repeat("x", (16<<20)+1)))
	req.Header.Set("Authorization", "Bearer tok")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize message: HTTP %d", w.Code)
	}
}

func TestJSONRPCValidation(t *testing.T) {
	s := NewServer(Deps{Version: "test"}, func() Options { return Options{Level: LevelRead} })
	for _, tc := range []struct {
		raw  string
		code int
	}{
		{`{`, -32700},
		{`{"jsonrpc":"1.0","id":1,"method":"ping"}`, -32600},
		{`{"jsonrpc":"2.0","id":1}`, -32600},
	} {
		out, ok := s.HandleMessage([]byte(tc.raw))
		if !ok {
			t.Fatalf("no response for %s", tc.raw)
		}
		var response struct {
			Error rpcError `json:"error"`
		}
		if err := json.Unmarshal(out, &response); err != nil || response.Error.Code != tc.code {
			t.Fatalf("request %s: %s, %v", tc.raw, out, err)
		}
	}
	if out, ok := s.HandleMessage([]byte(`{"jsonrpc":"2.0","id":null,"method":"ping"}`)); !ok || !strings.Contains(string(out), `"result"`) {
		t.Fatalf("null id request not answered: %s", out)
	}
}

func TestReadToolsMaskSecrets(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "POST /login?q=x HTTP/1.1\r\nHost: "+fx.host+"\r\nCookie: PHPSESSID=abc123\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\n\r\nusername=ayse&password=hunter2")

	list, isErr := fx.call(t, "list_flows", map[string]any{})
	if isErr || !strings.Contains(list, fmt.Sprintf("#%d POST", f.ID)) {
		t.Fatalf("list_flows:\n%s", list)
	}

	text, _ := fx.call(t, "get_flow", map[string]any{"id": f.ID})
	for _, secret := range []string{"abc123", "hunter2", "s3cr3t-session"} {
		if strings.Contains(text, secret) {
			t.Errorf("get_flow leaked %q:\n%s", secret, text)
		}
	}
	for _, kept := range []string{"username=ayse", "HttpOnly", "PHPSESSID=[[VEXAR_SECRET_"} {
		if !strings.Contains(text, kept) {
			t.Errorf("get_flow lost %q:\n%s", kept, text)
		}
	}

	fx.opts.Mask = false
	if text, _ := fx.call(t, "get_flow", map[string]any{"id": f.ID}); !strings.Contains(text, "hunter2") {
		t.Errorf("with masking off the raw value should show:\n%s", text)
	}
}

func TestSendRequestRestoresSecretsAndRecordsFlow(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "GET /?q=hi HTTP/1.1\r\nHost: "+fx.host+"\r\nCookie: PHPSESSID=abc123\r\n\r\n")
	shown, _ := fx.call(t, "get_flow", map[string]any{"id": f.ID})
	placeholder := shown[strings.Index(shown, "[[VEXAR_SECRET_"):]
	placeholder = placeholder[:strings.Index(placeholder, "]]")+2]

	// Bare-LF lines and a body without Content-Length, as a model might write.
	raw := "POST /?q=again HTTP/1.1\nHost: " + fx.host + "\nCookie: PHPSESSID=" + placeholder + "\n\nhello=world"
	text, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "from_flow_id": f.ID})
	if isErr {
		t.Fatalf("send_request failed: %s", text)
	}
	got := <-fx.got
	if c, _ := got.Cookie("PHPSESSID"); c == nil || c.Value != "abc123" {
		t.Fatalf("backend got cookie %v, want the real value", got.Header.Get("Cookie"))
	}
	if body := <-fx.gotBody; body != "hello=world" {
		t.Fatalf("backend got body %q", body)
	}
	if !strings.Contains(text, "hello again") {
		t.Fatalf("response not returned:\n%s", text)
	}
	var sent *proxy.Flow
	for _, fl := range fx.store.Snapshot() {
		if fl.Highlight == aiHighlight {
			sent = fl
		}
	}
	if sent == nil || sent.Comment != aiComment {
		t.Fatal("the request should be recorded in history and marked as sent by AI")
	}
}

func TestActivityRecordsEachToolCall(t *testing.T) {
	fx := newFixture(t)
	var seen []Activity
	fx.srv.deps.OnActivity = func(a Activity) { seen = append(seen, a) }
	f := fx.capture(t, "GET /?q=hi HTTP/1.1\r\nHost: "+fx.host+"\r\n\r\n")

	fx.call(t, "get_flow", map[string]any{"id": f.ID})
	fx.call(t, "send_request", map[string]any{"raw": "GET /?q=two HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n", "scheme": "http"})
	<-fx.got
	<-fx.gotBody
	fx.opts.Level = LevelRead
	fx.call(t, "send_request", map[string]any{"raw": "GET / HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n", "scheme": "http"})

	log := fx.srv.Activity()
	if len(log) != 3 || len(seen) != 3 {
		t.Fatalf("want 3 activities (log %d, callbacks %d)", len(log), len(seen))
	}
	if log[0].Action != fmt.Sprintf("Read flow #%d", f.ID) || log[0].Error {
		t.Errorf("get_flow activity: %+v", log[0])
	}
	if log[1].Action != "Sent GET /?q=two to "+fx.host || !strings.HasPrefix(log[1].Result, "Recorded as flow #") {
		t.Errorf("send_request activity: %+v", log[1])
	}
	if !log[2].Error || !strings.Contains(log[2].Result, "read-only") {
		t.Errorf("refused call should be logged as an error: %+v", log[2])
	}
	if got := clip("ağaç", 2); got != "a…" {
		t.Errorf("clip split a rune: %q", got)
	}
}

func TestSendRequestGuards(t *testing.T) {
	fx := newFixture(t)
	raw := "GET / HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n"

	fx.opts.Level = LevelRead
	if text, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"}); !isErr || !strings.Contains(text, "read-only") {
		t.Fatalf("read-only should refuse: %s", text)
	}
	fx.opts.Level = LevelReadWrite

	fx.scope = nil
	if text, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"}); !isErr || !strings.Contains(text, "No targets are set") {
		t.Fatalf("no scope should refuse: %s", text)
	}
	fx.scope = []string{"example.com"}
	if text, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"}); !isErr || !strings.Contains(text, "not one of the user's targets") {
		t.Fatalf("out-of-scope should refuse: %s", text)
	}
	select {
	case r := <-fx.got:
		t.Fatalf("a refused request reached the backend: %s", r.URL)
	default:
	}

	fx.scope = []string{"127.0.0.1"}
	fx.opts.Budget = 1
	if _, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"}); isErr {
		t.Fatal("first request within budget should succeed")
	}
	<-fx.got
	<-fx.gotBody
	if text, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"}); !isErr || !strings.Contains(text, "budget") {
		t.Fatalf("over budget should refuse: %s", text)
	}
}

func TestSendRequestDeleteRequiresUserSetting(t *testing.T) {
	fx := newFixture(t)
	raw := "DELETE /item/1 HTTP/1.1\r\nHost: " + fx.host + "\r\n\r\n"

	text, isErr := fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"})
	if !isErr || !strings.Contains(text, "DELETE requests are disabled") {
		t.Fatalf("DELETE should be refused by default: %s", text)
	}
	select {
	case r := <-fx.got:
		t.Fatalf("a refused DELETE reached the backend: %s", r.Method)
	default:
	}

	fx.opts.AllowDelete = true
	text, isErr = fx.call(t, "send_request", map[string]any{"raw": raw, "scheme": "http"})
	if isErr {
		t.Fatalf("DELETE should work once allowed: %s", text)
	}
	<-fx.got
	<-fx.gotBody
}

func TestActiveScanDeleteRequiresUserSetting(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "DELETE /item?q=x HTTP/1.1\r\nHost: "+fx.host+"\r\n\r\n")

	text, isErr := fx.call(t, "active_scan", map[string]any{"flow_id": f.ID})
	if !isErr || !strings.Contains(text, "DELETE requests are disabled") {
		t.Fatalf("DELETE scan should be refused by default: %s", text)
	}

	fx.opts.AllowDelete = true
	go func() { // drain the scan's probes
		for range fx.got {
			<-fx.gotBody
		}
	}()
	text, isErr = fx.call(t, "active_scan", map[string]any{"flow_id": f.ID})
	if isErr {
		t.Fatalf("DELETE scan should work once allowed: %s", text)
	}
}

func TestActiveScanPlus(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "GET /?q=hi HTTP/1.1\r\nHost: "+fx.host+"\r\n\r\n")
	paths := make(chan string, 1024)
	go func() {
		for r := range fx.got {
			paths <- r.URL.Path
			<-fx.gotBody
		}
	}()

	if text, isErr := fx.call(t, "active_scan", map[string]any{"flow_id": f.ID, "plus": true}); isErr {
		t.Fatalf("active_scan with plus:\n%s", text)
	}
	for len(paths) > 0 {
		if <-paths == "/.git/config" {
			return
		}
	}
	t.Fatal("plus should run the ActiveScan++ checks, e.g. look for /.git/config")
}

func TestActiveScanAndFindings(t *testing.T) {
	fx := newFixture(t)
	f := fx.capture(t, "GET /?q=hi HTTP/1.1\r\nHost: "+fx.host+"\r\n\r\n")
	go func() { // drain probes
		for range fx.got {
			<-fx.gotBody
		}
	}()

	text, isErr := fx.call(t, "active_scan", map[string]any{"flow_id": f.ID})
	if isErr || !strings.Contains(text, "Reflected input in q") {
		t.Fatalf("active_scan:\n%s", text)
	}
	// Probes are charged to the request budget.
	if fx.srv.Sent() < 2 || !strings.Contains(text, fmt.Sprintf("%d requests; %d left", fx.srv.Sent(), DefaultBudget-fx.srv.Sent())) {
		t.Fatalf("scan used %d requests but reported:\n%s", fx.srv.Sent(), text)
	}
	fx.opts.Budget = fx.srv.Sent() + 1
	if text, _ := fx.call(t, "active_scan", map[string]any{"flow_id": f.ID}); !strings.Contains(text, "stopped early") {
		t.Fatalf("a scan that runs out of budget should say so:\n%s", text)
	}
	if text, isErr := fx.call(t, "active_scan", map[string]any{"flow_id": f.ID}); !isErr || !strings.Contains(text, "used up") {
		t.Fatalf("a scan with no budget left should be refused:\n%s", text)
	}

	text, isErr = fx.call(t, "add_finding", map[string]any{"severity": "high", "title": "IDOR in id", "detail": "flow 1 vs 2", "flow_id": f.ID})
	if isErr {
		t.Fatalf("add_finding: %s", text)
	}
	if text, _ := fx.call(t, "add_finding", map[string]any{"severity": "high", "title": "IDOR in id", "detail": "again", "flow_id": f.ID}); !strings.Contains(text, "already exists") {
		t.Fatalf("duplicate finding: %s", text)
	}
	if _, isErr := fx.call(t, "add_finding", map[string]any{"severity": "critical", "title": "x", "detail": "y", "flow_id": f.ID}); !isErr {
		t.Fatal("unknown severity should be rejected")
	}
	var ai bool
	for _, fnd := range fx.scanner.Findings() {
		if fnd.Source == "ai" && fnd.FlowID == f.ID {
			ai = true
		}
	}
	if !ai {
		t.Fatal("AI finding not recorded with source ai")
	}
	if list, _ := fx.call(t, "list_findings", map[string]any{}); !strings.Contains(list, "IDOR in id") || !strings.Contains(list, "[AI]") {
		t.Fatalf("list_findings:\n%s", list)
	}
}

func TestSecretBoxMasksAndRestores(t *testing.T) {
	b := newSecretBox()
	raw := "POST /api?token=abc&page=2 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig\r\nX-Api-Key: k-1\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"name\":\"a\",\"password\":\"p@ss\"}}"
	masked := b.maskMessage(raw)
	for _, secret := range []string{"token=abc", "eyJhbGci", "k-1", "p@ss"} {
		if strings.Contains(masked, secret) {
			t.Errorf("leaked %q in:\n%s", secret, masked)
		}
	}
	for _, kept := range []string{"page=2", "Authorization: Bearer [[VEXAR_SECRET_", `"name":"a"`} {
		if !strings.Contains(masked, kept) {
			t.Errorf("lost %q in:\n%s", kept, masked)
		}
	}
	if again := b.maskMessage(raw); again != masked {
		t.Error("the same secret must always get the same placeholder")
	}
	if !strings.Contains(b.unmask(masked), "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig") {
		t.Error("unmask should restore the original token")
	}
	if got := b.unmask("[[VEXAR_SECRET_999]]"); got != "[[VEXAR_SECRET_999]]" {
		t.Errorf("unknown placeholder changed to %q", got)
	}
}

func TestNormalizeRaw(t *testing.T) {
	got := string(normalizeRaw("POST /x HTTP/1.1\nHost: a\nContent-Length: 99\n\nab"))
	if got != "POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nab" {
		t.Fatalf("normalizeRaw = %q", got)
	}
	if got := string(normalizeRaw("GET / HTTP/1.1\r\nHost: a")); got != "GET / HTTP/1.1\r\nHost: a\r\n\r\n" {
		t.Fatalf("GET without blank line = %q", got)
	}
}

func TestConfigDefaultsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled || c.Level != LevelRead || c.Mask || c.Addr != DefaultAddr || len(c.Token) != 64 {
		t.Fatalf("defaults = %+v", c)
	}
	c.Mask = true
	c.Enabled = true
	if err := SaveConfig(dir, c); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "mcp.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %v, want 0600 (it holds the token)", st.Mode().Perm())
	}
	again, _ := LoadConfig(dir)
	if again != c {
		t.Fatalf("reloaded %+v, want %+v", again, c)
	}
}

func TestServiceOnlyListensOnLoopback(t *testing.T) {
	svc := &Service{Server: newFixture(t).srv}
	if err := svc.Start("0.0.0.0:0", "t"); err == nil {
		t.Fatal("must refuse a non-loopback address")
	}
	if err := svc.Start("127.0.0.1:0", "t"); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if svc.Addr() == "" {
		t.Fatal("no address after Start")
	}
}

func TestStdioBridgeForwardsToEndpoint(t *testing.T) {
	fx := newFixture(t)
	svc := &Service{Server: fx.srv}
	if err := svc.Start("127.0.0.1:0", "tok"); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	dir := t.TempDir()
	cfg := Config{Enabled: true, Level: LevelReadWrite, Mask: true, Addr: svc.Addr(), Token: "tok"}
	if err := SaveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}

	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
`)
	var out bytes.Buffer
	if err := RunStdioBridge(dir, in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"protocolVersion":"2025-06-18"`) || !strings.Contains(lines[1], "send_request") {
		t.Fatalf("bridge output:\n%s", out.String())
	}

	_ = svc.Stop()
	out.Reset()
	_ = RunStdioBridge(dir, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"ping"}`+"\n"), &out)
	if !strings.Contains(out.String(), "isn't reachable") || !strings.Contains(out.String(), `"id":3`) {
		t.Fatalf("with VEXAR down the bridge should answer the request with an explanation, got %s", out.String())
	}
}

func TestMCPOASTPayloadAndInteractions(t *testing.T) {
	fx := newFixture(t)
	var generated []string
	interactions := []oast.Interaction{
		{
			ID:            "int-1",
			CorrelationID: "test-ssrf",
			Protocol:      oast.ProtocolHTTP,
			ClientIP:      "10.0.0.1",
			RawRequest:    "GET /probe HTTP/1.1\r\nHost: test.oast.live\r\n\r\n",
		},
	}
	fx.srv.deps.OASTGeneratePayload = func(flowID int64, ruleID string) (string, error) {
		p := fmt.Sprintf("%s-%d.oast.live", ruleID, flowID)
		generated = append(generated, p)
		return p, nil
	}
	fx.srv.deps.OASTGetInteractions = func(correlationID string) []oast.Interaction {
		if correlationID == "" {
			return interactions
		}
		var out []oast.Interaction
		for _, i := range interactions {
			if i.CorrelationID == correlationID {
				out = append(out, i)
			}
		}
		return out
	}
	cleared := false
	fx.srv.deps.OASTClear = func() {
		cleared = true
		interactions = nil
	}

	// 1. Generate payload
	out, isErr := fx.call(t, "oast_generate_payload", map[string]any{
		"flow_id": 42,
		"rule_id": "blind-ssrf",
	})
	if isErr || !strings.Contains(out, "blind-ssrf-42.oast.live") {
		t.Fatalf("oast_generate_payload failed: %s", out)
	}

	// 2. Query interactions
	out, isErr = fx.call(t, "oast_get_interactions", map[string]any{
		"correlation_id": "test-ssrf",
	})
	if isErr || !strings.Contains(out, "test-ssrf") || !strings.Contains(out, "10.0.0.1") {
		t.Fatalf("oast_get_interactions failed: %s", out)
	}

	// 3. Clear interactions
	out, isErr = fx.call(t, "oast_clear_interactions", map[string]any{})
	if isErr || !cleared || !strings.Contains(out, "Cleared") {
		t.Fatalf("oast_clear_interactions failed: %s", out)
	}
}

func TestMCPSendRaceGroup(t *testing.T) {
	fx := newFixture(t)
	raceCalled := false
	fx.srv.deps.SendRaceGroup = func(ctx context.Context, targets []race.Target, mode string) ([]*proxy.Flow, error) {
		raceCalled = true
		flows := make([]*proxy.Flow, len(targets))
		for i, trg := range targets {
			flows[i] = &proxy.Flow{
				ID:         int64(100 + i),
				Host:       trg.Host,
				Scheme:     trg.Scheme,
				Method:     "POST",
				URL:        fmt.Sprintf("%s://%s/transfer", trg.Scheme, trg.Host),
				StatusCode: 200,
				Duration:   12,
				Response:   proxy.Message{Body: []byte(`{"status":"ok"}`)},
			}
		}
		return flows, nil
	}

	out, isErr := fx.call(t, "send_race_group", map[string]any{
		"targets": []map[string]any{
			{"raw": "POST /transfer HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\namount=10", "host": "127.0.0.1", "scheme": "http"},
			{"raw": "POST /transfer HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\namount=10", "host": "127.0.0.1", "scheme": "http"},
		},
		"mode": "single_packet",
	})
	if isErr || !raceCalled || !strings.Contains(out, "Dispatched race attack with 2 requests") {
		t.Fatalf("send_race_group failed: %s", out)
	}
}

func TestMCPTamperScript(t *testing.T) {
	fx := newFixture(t)
	currentScript := ""
	fx.srv.deps.TamperGetScript = func() string {
		return currentScript
	}
	fx.srv.deps.TamperSetScript = func(code string) error {
		if strings.Contains(code, "syntax error") {
			return fmt.Errorf("invalid js")
		}
		currentScript = code
		return nil
	}

	// 1. Get empty script
	out, isErr := fx.call(t, "get_tamper_script", map[string]any{})
	if isErr || !strings.Contains(out, "No active tamper script") {
		t.Fatalf("get_tamper_script empty check failed: %s", out)
	}

	// 2. Set script error
	out, isErr = fx.call(t, "set_tamper_script", map[string]any{
		"script": "syntax error here",
	})
	if !isErr || !strings.Contains(out, "invalid js") {
		t.Fatalf("set_tamper_script syntax error should fail, got: %s", out)
	}

	// 3. Set valid script
	validCode := "function onRequest(req) { req.setHeader('X-Custom', 'true'); }"
	out, isErr = fx.call(t, "set_tamper_script", map[string]any{
		"script": validCode,
	})
	if isErr || !strings.Contains(out, "successfully validated") {
		t.Fatalf("set_tamper_script valid failed: %s", out)
	}

	// 4. Get updated script
	out, isErr = fx.call(t, "get_tamper_script", map[string]any{})
	if isErr || !strings.Contains(out, "X-Custom") {
		t.Fatalf("get_tamper_script read back failed: %s", out)
	}
}
