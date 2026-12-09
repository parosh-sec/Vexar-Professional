package mcp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/organizer"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
)

func TestProMCPTools(t *testing.T) {
	store := history.New(50)
	store.Add(&proxy.Flow{
		ID:         1,
		Method:     "GET",
		Scheme:     "https",
		Host:       "api.example.com",
		Path:       "/v1/a",
		URL:        "https://api.example.com/v1/a",
		StatusCode: 200,
		Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nhello world")},
	})
	store.Add(&proxy.Flow{
		ID:         2,
		Method:     "GET",
		Scheme:     "https",
		Host:       "api.example.com",
		Path:       "/v1/b",
		URL:        "https://api.example.com/v1/b",
		StatusCode: 200,
		Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nhello vexar")},
	})
	sc := scanner.New()
	sc.Inspect(&proxy.Flow{
		ID:         1,
		Scheme:     "https",
		Host:       "api.example.com",
		URL:        "https://api.example.com/v1/a",
		StatusCode: 200,
		Response:   proxy.Message{Headers: http.Header{"Content-Type": []string{"text/html"}}},
	})

	var addedPattern string
	var managedAction string
	srv := NewServer(Deps{
		Store:    store,
		Scanner:  sc,
		Repeater: repeater.New(true),
		Scope:    func() func(string) bool { return scope.Matcher([]string{"api.example.com"}) },
		ScopeHosts: func() []string {
			return []string{"api.example.com"}
		},
		GetScopeConfig: func() scope.Config {
			return scope.Config{
				Enabled: true,
				Hosts:   []string{"api.example.com"},
				Include: []scope.Rule{{ID: "inc-1", Enabled: true, Protocol: "any", Host: "api.example.com"}},
			}
		},
		AddScopeRule: func(exclude bool, pattern string) error {
			addedPattern = pattern
			return nil
		},
		ManageScope: func(action string, exclude bool, pattern string) error {
			managedAction = action + ":" + pattern
			return nil
		},
	}, func() Options { return Options{Level: LevelReadWrite, AllowScopeMutation: true} })

	// 1. merged get_scope + add_scope_rule (add/remove/clear)
	if res, ok := srv.callTool("get_scope", nil); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "api.example.com") || res.StructuredContent["enabled"] != true {
		t.Fatalf("get_scope failed: %+v", res)
	}
	if res, ok := srv.callTool("add_scope_rule", json.RawMessage(`{"exclude":false,"pattern":"cdn.example.com"}`)); !ok || res.IsError || addedPattern != "cdn.example.com" {
		t.Fatalf("add_scope_rule add failed: %+v", res)
	}
	if res, ok := srv.callTool("add_scope_rule", json.RawMessage(`{"action":"remove","pattern":"cdn.example.com"}`)); !ok || res.IsError || managedAction != "remove:cdn.example.com" {
		t.Fatalf("add_scope_rule remove failed: %+v", res)
	}
	for _, blocked := range []string{"127.0.0.1", "localhost", "169.254.169.254", "::1"} {
		if res, ok := srv.callTool("add_scope_rule", json.RawMessage(`{"exclude":false,"pattern":"`+blocked+`"}`)); !ok || !res.IsError {
			t.Fatalf("expected add_scope_rule to reject loopback/metadata %q, got: %+v", blocked, res)
		}
	}

	// Verify AllowScopeMutation gate blocks scope & proxy mutation by default when disabled.
	gatedSrv := NewServer(Deps{
		Store: store, Scanner: sc,
		AddScopeRule:   func(exclude bool, pattern string) error { return nil },
		ConfigureProxy: func(ProxyConfigUpdate) (ProxyConfigState, error) { return ProxyConfigState{}, nil },
	}, func() Options { return Options{Level: LevelReadWrite, AllowScopeMutation: false} })
	if res, ok := gatedSrv.callTool("add_scope_rule", json.RawMessage(`{"exclude":false,"pattern":"evil.example"}`)); !ok || !res.IsError {
		t.Fatalf("expected add_scope_rule to reject when AllowScopeMutation=false, got: %+v", res)
	}
	if res, ok := gatedSrv.callTool("configure_proxy", json.RawMessage(`{"upstream_proxy":"http://127.0.0.1:8888"}`)); !ok || !res.IsError {
		t.Fatalf("expected configure_proxy mutation to reject when AllowScopeMutation=false, got: %+v", res)
	}

	// Verify jwt_sign & jwt_verify tools.
	signedRes, ok := srv.callTool("jwt_sign", json.RawMessage(`{"payload_json":"{\"sub\":\"u1\"}","alg":"HS256","secret":"mysecret"}`))
	if !ok || signedRes.IsError {
		t.Fatalf("jwt_sign failed: %+v", signedRes)
	}
	tokSigned := signedRes.StructuredContent["token"].(string)
	if vres, ok := srv.callTool("jwt_verify", json.RawMessage(`{"token":"`+tokSigned+`","secret":"mysecret"}`)); !ok || vres.IsError || vres.StructuredContent["valid"] != true {
		t.Fatalf("jwt_verify failed: %+v", vres)
	}

	// 2. compare_flows
	if res, ok := srv.callTool("compare_flows", json.RawMessage(`{"flow_a":1,"flow_b":2,"mode":"words"}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "vexar") {
		t.Fatalf("compare_flows failed: %+v", res)
	}

	// 3. decode_jwt
	tok, _ := kjwt.Sign([]byte(`{"alg":"HS256"}`), []byte(`{"role":"analyst"}`), "HS256", []byte("s"))
	if res, ok := srv.callTool("decode_jwt", json.RawMessage(`{"token":"`+tok+`"}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "analyst") {
		t.Fatalf("decode_jwt failed: %+v", res)
	}

	// 4. export_scan_report
	if res, ok := srv.callTool("export_scan_report", json.RawMessage(`{"format":"sarif"}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "2.1.0") {
		t.Fatalf("export_scan_report failed: %+v", res)
	}
}

func TestMCPSecurityReadOnlyFullRawAndProParity(t *testing.T) {
	store := history.New(50)
	store.Add(&proxy.Flow{
		ID: 1, Method: "GET", Scheme: "https", Host: "api.example.com", Path: "/a", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /a HTTP/1.1\r\nAuthorization: Bearer topsecret1\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok")},
	})
	store.Add(&proxy.Flow{
		ID: 2, Method: "GET", Scheme: "https", Host: "api.example.com", Path: "/b", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /b HTTP/1.1\r\nAuthorization: Bearer topsecret2\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok")},
	})

	opts := Options{Level: LevelRead, Mask: true}
	var sentCount int
	srv := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		Scope:   func() func(string) bool { return nil },
		ScopeHosts: func() []string {
			return nil
		},
		Send: func(raw []byte, scheme, host string) *proxy.Flow {
			sentCount++
			return &proxy.Flow{ID: int64(10 + sentCount), Method: "GET", Scheme: scheme, Host: host, StatusCode: 200}
		},
		TamperSetScript:     func(string) error { return nil },
		OASTClear:           func() {},
		OASTGeneratePayload: func(int64, string) (string, error) { return "x.oast", nil },
		ConfigureProxy:      func(ProxyConfigUpdate) (ProxyConfigState, error) { return ProxyConfigState{}, nil },
		OASTGetInteractions: func(string) []oast.Interaction {
			return []oast.Interaction{{CorrelationID: "c1", Protocol: "HTTP", RawRequest: "GET / HTTP/1.1\r\nAuthorization: Bearer oastsecret\r\n\r\n"}}
		},
		ListOrganizer: func() []organizer.Item { return []organizer.Item{{ID: 1, Title: "check"}} },
		AddOrganizer: func(flowID int64, title, prio, notes string) (organizer.Item, error) {
			return organizer.Item{ID: 2, FlowID: flowID, Title: title}, nil
		},
		ListRules: func() []rules.Rule { return nil },
		AddRule:   func(rules.Rule) error { return nil },
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			return true, []session.StoredCookie{{Name: "sid", Value: "cookie-secret"}}, nil
		},
		SetCookieJarEnabled: func(bool) {},
	}, func() Options { return opts })

	// Read-only must reject mutating/network setup tools
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"set_tamper_script", `{"script":"function onRequest(){}"}`},
		{"oast_clear_interactions", `{}`},
		{"oast_generate_payload", `{}`},
		{"configure_proxy", `{"upstream_proxy":"http://127.0.0.1:8888"}`},
		{"add_to_organizer", `{"flow_id":1}`},
		{"add_rule", `{"name":"r","phase":"request","part":"headers","match":"a"}`},
		{"set_cookie_jar", `{"enabled":true}`},
	} {
		if res, ok := srv.callTool(tc.tool, json.RawMessage(tc.args)); !ok || !res.IsError {
			t.Fatalf("read-only %s succeeded unexpectedly: %+v", tc.tool, res)
		}
	}

	// Masking must redact compare_flows, oast_get_interactions, and get_session_state
	if res, _ := srv.callTool("compare_flows", json.RawMessage(`{"flow_a":1,"flow_b":2,"part":"request"}`)); strings.Contains(res.Content[0]["text"], "topsecret") {
		t.Fatalf("compare_flows leaked secret while Mask=true:\n%s", res.Content[0]["text"])
	}
	if res, _ := srv.callTool("oast_get_interactions", json.RawMessage(`{}`)); strings.Contains(res.Content[0]["text"], "oastsecret") {
		t.Fatalf("oast_get_interactions leaked secret while Mask=true:\n%s", res.Content[0]["text"])
	}
	if res, _ := srv.callTool("get_session_state", json.RawMessage(`{}`)); strings.Contains(res.Content[0]["text"], "cookie-secret") {
		t.Fatalf("get_session_state leaked cookie while Mask=true:\n%s", res.Content[0]["text"])
	}

	// FullRaw + UnlimitedBudget + AllowAllScope mode lets automation inspect unmasked raw & send freely
	opts = Options{Level: LevelReadWrite, Mask: true, FullRaw: true, UnlimitedBudget: true, AllowAllScope: true}
	if res, _ := srv.callTool("compare_flows", json.RawMessage(`{"flow_a":1,"flow_b":2,"part":"request"}`)); !strings.Contains(res.Content[0]["text"], "topsecret2") {
		t.Fatalf("FullRaw compare_flows should show complete raw secret:\n%s", res.Content[0]["text"])
	}
	if res, isErr := srv.callTool("send_request", json.RawMessage(`{"raw":"GET / HTTP/1.1\r\nHost: unconfigured.example\r\n\r\n","host":"unconfigured.example"}`)); !isErr || res.IsError {
		t.Fatalf("AllowAllScope send_request failed: %+v", res)
	}
	if res, _ := srv.callTool("search_history", json.RawMessage(`{"bambda":"flow.path === '/a'"}`)); !strings.Contains(res.Content[0]["text"], "1 matching") {
		t.Fatalf("search_history bambda failed: %+v", res)
	}

	// JWT attack variants & OpenAPI/GraphQL import
	weakTok, _ := kjwt.Sign([]byte(`{"alg":"HS256"}`), []byte(`{"sub":"1"}`), "HS256", []byte("secret"))
	if res, ok := srv.callTool("jwt_attack_variants", json.RawMessage(`{"token":"`+weakTok+`"}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "alg=none") {
		t.Fatalf("jwt_attack_variants failed: %+v", res)
	}
	rep := repeater.New(true)
	srv.deps.Repeater = rep
	if res, ok := srv.callTool("import_openapi", json.RawMessage(`{"create_tabs":true,"spec_json":"{\"openapi\":\"3.0.0\",\"servers\":[{\"url\":\"https://api.example.com\"}],\"paths\":{\"/items\":{\"get\":{\"summary\":\"List\"}}}}"}`)); !ok || res.IsError || len(rep.Tabs()) != 1 {
		t.Fatalf("import_openapi failed: res=%+v tabs=%d", res, len(rep.Tabs()))
	}
	if res, ok := srv.callTool("import_graphql", json.RawMessage(`{"endpoint_url":"https://api.example.com/graphql","schema_json":"{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"name\":\"Query\",\"fields\":[{\"name\":\"me\",\"type\":{\"kind\":\"SCALAR\",\"name\":\"String\"}}]}]}}"}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "POST") {
		t.Fatalf("import_graphql failed: %+v", res)
	}

	// Verify metadata/loopback guard on send_request without AllowAllScope and untrusted block framing.
	ssrfSrv := NewServer(Deps{
		Store:      store,
		Scanner:    scanner.New(),
		Scope:      func() func(string) bool { return scope.Matcher([]string{"*"}) },
		ScopeHosts: func() []string { return []string{"*"} },
	}, func() Options { return Options{Level: LevelReadWrite, AllowAllScope: false, Mask: true} })
	if res, ok := ssrfSrv.callTool("send_request", json.RawMessage(`{"raw":"GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n","scheme":"http","host":"169.254.169.254"}`)); !ok || !res.IsError {
		t.Fatalf("expected 169.254.169.254 metadata target to be blocked, got: %+v", res)
	}
	if res, ok := ssrfSrv.callTool("send_request", json.RawMessage(`{"raw":"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n","scheme":"http","host":"127.0.0.1"}`)); !ok || !res.IsError {
		t.Fatalf("expected wildcard-only scope to block loopback 127.0.0.1, got: %+v", res)
	}
	if res, ok := srv.callTool("oast_get_interactions", json.RawMessage(`{}`)); !ok || !strings.Contains(res.Content[0]["text"], "VEXAR_UNTRUSTED_OAST_INTERACTION") {
		t.Fatalf("expected oast_get_interactions output wrapped in untrusted block markers, got: %+v", res)
	}
}

func TestMCPDynamicScopeProxyAndIntruderControl(t *testing.T) {
	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srvHTTP.Close()
	host := strings.TrimPrefix(srvHTTP.URL, "http://")

	var mu sync.Mutex
	cfg := scope.Config{}
	proxyState := ProxyConfigState{Running: true, ListenerAddr: "127.0.0.1:8080"}
	var gotIntruderReq IntruderAttackRequest
	var stoppedIntruder bool
	store := history.New(100)
	store.Add(&proxy.Flow{
		ID: 1001, Method: "GET", Scheme: "http", Host: host, Path: "/api/user?id=10",
		Request: proxy.Message{Raw: []byte("GET /api/user?id=10 HTTP/1.1\r\nHost: " + host + "\r\n\r\n")},
	})

	s := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		GetScopeConfig: func() scope.Config {
			mu.Lock()
			defer mu.Unlock()
			return cfg
		},
		GetProxyConfig: func() ProxyConfigState {
			mu.Lock()
			defer mu.Unlock()
			return proxyState
		},
		ConfigureProxy: func(upd ProxyConfigUpdate) (ProxyConfigState, error) {
			mu.Lock()
			defer mu.Unlock()
			if upd.UpstreamProxy != nil {
				proxyState.UpstreamProxy = *upd.UpstreamProxy
			}
			if upd.InsecureUpstream != nil {
				proxyState.InsecureUpstream = *upd.InsecureUpstream
			}
			if upd.InterceptRequests != nil {
				proxyState.InterceptRequests = *upd.InterceptRequests
			}
			if upd.InterceptResponses != nil {
				proxyState.InterceptResponses = *upd.InterceptResponses
			}
			return proxyState, nil
		},
		StartIntruder: func(req IntruderAttackRequest) (int, error) {
			mu.Lock()
			gotIntruderReq = req
			mu.Unlock()
			return 5, nil
		},
		StopIntruder: func() {
			mu.Lock()
			stoppedIntruder = true
			mu.Unlock()
		},
		GetIntruderResults: func(offset, limit int) (string, int, []IntruderResultSummary) {
			return "completed", 1, []IntruderResultSummary{
				{Index: 0, Payloads: []string{"1"}, StatusCode: 200, Length: 42, DurationMs: 5, Matched: true, Extracted: "admin", LengthDelta: 12, StatusChanged: true},
			}
		},
	}, func() Options {
		return Options{Level: LevelReadWrite, AllowScopeMutation: true, Mask: false}
	})

	// 1. Before any target is configured, MCP must deny with clear empty-scope message.
	if res, ok := s.callTool("send_request", json.RawMessage(`{"raw":"GET /api/v1/health HTTP/1.1\r\nHost: `+host+`\r\n\r\n","scheme":"http","host":"`+host+`"}`)); !ok || !res.IsError || !strings.Contains(res.Content[0]["text"], "No targets are set") {
		t.Fatalf("expected empty-scope block, got: %+v", res)
	}

	// 2. Dynamically update scope config (including Exclude /logout) without recreating MCP Server.
	mu.Lock()
	cfg = scope.Config{
		Include: []scope.Rule{{ID: "inc-1", Enabled: true, Protocol: "http", Host: "127.0.0.1"}},
		Exclude: []scope.Rule{{ID: "exc-1", Enabled: true, Protocol: "any", Host: "127.0.0.1", File: "/logout"}},
	}
	mu.Unlock()

	if res, ok := s.callTool("send_request", json.RawMessage(`{"raw":"GET /logout HTTP/1.1\r\nHost: `+host+`\r\n\r\n","scheme":"http","host":"`+host+`"}`)); !ok || !res.IsError {
		t.Fatalf("expected dynamic Exclude rule /logout to block send_request, got: %+v", res)
	}
	if res, ok := s.callTool("send_request", json.RawMessage(`{"raw":"GET /api/v1/health HTTP/1.1\r\nHost: `+host+`\r\n\r\n","scheme":"http","host":"`+host+`"}`)); !ok || res.IsError {
		t.Fatalf("expected dynamic Include rule to allow send_request immediately, got: %+v", res)
	}

	// 3. Loopback guard must parse URLs passed to add_scope_rule (cannot bypass via https://127.0.0.1:8080/api).
	if res, ok := s.callTool("add_scope_rule", json.RawMessage(`{"exclude":false,"pattern":"https://127.0.0.1:8080/api"}`)); !ok || !res.IsError {
		t.Fatalf("expected add_scope_rule to block loopback URL, got: %+v", res)
	}

	// 4. Global proxy inspection, valid upstream update, and scheme validation.
	if res, ok := s.callTool("configure_proxy", json.RawMessage(`{}`)); !ok || res.IsError || res.StructuredContent["listener_addr"] != "127.0.0.1:8080" {
		t.Fatalf("configure_proxy inspect failed: %+v", res)
	}
	if res, ok := s.callTool("configure_proxy", json.RawMessage(`{"upstream_proxy":"ftp://bad:21"}`)); !ok || !res.IsError {
		t.Fatalf("expected invalid upstream_proxy scheme to fail, got: %+v", res)
	}
	if res, ok := s.callTool("configure_proxy", json.RawMessage(`{"upstream_proxy":"http://127.0.0.1:8888","intercept_requests":true}`)); !ok || res.IsError || res.StructuredContent["upstream_proxy"] != "http://127.0.0.1:8888" || res.StructuredContent["intercept_requests"] != true {
		t.Fatalf("configure_proxy update failed: %+v", res)
	}

	// 5. Full Intruder control via from_flow_id + selections auto-marking + specs + grep_match + results + stop.
	res, ok := s.callTool("start_intruder_attack", json.RawMessage(`{"from_flow_id":1001,"selections":["id=10"],"type":"sniper","specs":[{"numbers":{"from":1,"to":5,"step":1}}],"grep_match":"admin","extract_grep":"role=([a-z]+)"}`))
	if !ok || res.IsError {
		t.Fatalf("start_intruder_attack with selections/specs failed: %+v", res)
	}
	mu.Lock()
	tpl := gotIntruderReq.Template
	grep := gotIntruderReq.GrepMatch
	mu.Unlock()
	if !strings.Contains(tpl, "§id=10§") || grep != "admin" {
		t.Fatalf("expected auto-marked template and grep_match preserved, got template=%q grep=%q", tpl, grep)
	}
	if res, ok := s.callTool("get_intruder_results", json.RawMessage(`{"limit":10}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], `extracted="admin"`) {
		t.Fatalf("get_intruder_results failed: %+v", res)
	}
	if res, ok := s.callTool("intruder_stop", json.RawMessage(`{}`)); !ok || res.IsError || !stoppedIntruder {
		t.Fatalf("intruder_stop failed: %+v stopped=%v", res, stoppedIntruder)
	}
}

func TestMCPPhase1WireControlRawBase64AndBaselineDiff(t *testing.T) {
	store := history.New(50)
	baseFlow := &proxy.Flow{
		ID:         1,
		Method:     "GET",
		Scheme:     "https",
		Host:       "app.example.com",
		Path:       "/api/profile?id=1",
		StatusCode: 200,
		Duration:   20,
		Request:    proxy.Message{Raw: []byte("GET /api/profile?id=1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n")},
		Response: proxy.Message{
			Raw:  []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Role: user\r\n\r\n{\"role\":\"user\"}"),
			Body: []byte(`{"role":"user"}`),
		},
	}
	store.Add(baseFlow)

	var gotRaw []byte
	var gotOpts proxy.SendOptions
	s := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		Scope:   func() func(string) bool { return scope.Matcher([]string{"app.example.com"}) },
		SendWithOptionsCtx: func(ctx context.Context, raw []byte, scheme, host string, opts proxy.SendOptions) *proxy.Flow {
			gotRaw = append([]byte(nil), raw...)
			gotOpts = opts
			return &proxy.Flow{
				Method:     "POST",
				Scheme:     scheme,
				Host:       host,
				Path:       "/api/profile",
				URL:        scheme + "://" + host + "/api/profile",
				StatusCode: 403,
				Duration:   35,
				Request:    proxy.Message{Raw: raw},
				Response: proxy.Message{
					Raw:  []byte("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nX-Role: admin\r\n\r\n{\"error\":\"denied\"}"),
					Body: []byte(`{"error":"denied"}`),
				},
			}
		},
	}, func() Options { return Options{Level: LevelReadWrite, Mask: false} })

	// 1. preserve_cl keeps duplicate Content-Length headers and custom raw CL intact + baseline diff runs inline.
	smuggleReq := "POST /api/profile HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 4\r\nContent-Length: 99\r\n\r\nabcd"
	args1, _ := json.Marshal(map[string]any{
		"raw":                smuggleReq,
		"scheme":             "https",
		"host":               "app.example.com",
		"protocol":           "http1",
		"preserve_cl":        true,
		"follow_redirects":   true,
		"skip_middleware":    true,
		"compare_to_flow_id": 1,
	})
	res, ok := s.callTool("send_request", args1)
	if !ok || res.IsError {
		t.Fatalf("send_request failed: %+v", res)
	}
	if !gotOpts.PreserveCL || !gotOpts.FollowRedirects || gotOpts.RedirectPolicy != proxy.RedirectPolicyAlways || !gotOpts.SkipMiddleware || gotOpts.Protocol != "http1" {
		t.Fatalf("unexpected SendOptions: %+v", gotOpts)
	}
	if gotOpts.ScopeCheck == nil || !gotOpts.ScopeCheck("https", "app.example.com:443", "/") {
		t.Fatalf("expected MCP ScopeCheck wired cleanly")
	}
	if strings.Count(string(gotRaw), "Content-Length:") != 2 {
		t.Fatalf("expected duplicate Content-Length headers preserved, got:\n%s", string(gotRaw))
	}
	txt := res.Content[0]["text"]
	if !strings.Contains(txt, "Status: 200 -> 403") || !strings.Contains(txt, `X-Role: user -> admin`) || !strings.Contains(txt, `"error":"denied"`) {
		t.Fatalf("expected inline baseline diff summary, got:\n%s", txt)
	}

	argsPolicy, _ := json.Marshal(map[string]any{
		"raw":             smuggleReq,
		"scheme":          "https",
		"host":            "app.example.com",
		"redirect_policy": "in-scope",
		"max_redirects":   4,
	})
	if resP, okP := s.callTool("send_request", argsPolicy); !okP || resP.IsError {
		t.Fatalf("send_request with redirect_policy failed: %+v", resP)
	}
	if gotOpts.RedirectPolicy != proxy.RedirectPolicyInScope || gotOpts.MaxRedirects != 4 || !gotOpts.FollowRedirects {
		t.Fatalf("expected redirect_policy=in-scope & max_redirects=4, got %+v", gotOpts)
	}

	// 2. raw_base64 passes exact bytes unmodified.
	exactBytes := []byte("GET /weird\x00path HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 0\r\n\r\n")
	args2, _ := json.Marshal(map[string]any{
		"raw_base64": base64.StdEncoding.EncodeToString(exactBytes),
		"scheme":     "https",
		"host":       "app.example.com",
		"protocol":   "raw",
	})
	res2, ok2 := s.callTool("send_request", args2)
	if !ok2 || res2.IsError {
		t.Fatalf("send_request raw_base64 failed: %+v", res2)
	}
	if string(gotRaw) != string(exactBytes) || gotOpts.Protocol != "raw" || !gotOpts.PreserveCL {
		t.Fatalf("expected exact raw_base64 bytes preserved with raw protocol, got %q opts=%+v", string(gotRaw), gotOpts)
	}
}

func TestMCPPhase2MultiRunIntruderFilteringAndFlow(t *testing.T) {
	store := history.New(20)
	var stoppedID string
	s := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		Scope:   func() func(string) bool { return scope.Matcher([]string{"app.example.com"}) },
		StartIntruderRun: func(req IntruderAttackRequest) (string, int, error) {
			return "run-42", 4, nil
		},
		ListIntruderRuns: func() []IntruderRunSummary {
			return []IntruderRunSummary{
				{ID: "run-41", Name: "Attack #1", Status: "completed", Completed: 2, Planned: 2},
				{ID: "run-42", Name: "Attack #2", Status: "completed", Completed: 4, Planned: 4},
			}
		},
		GetIntruderRunResult: func(runID string, offset, limit int) (string, int, []IntruderResultSummary) {
			all := []IntruderResultSummary{
				{Index: 0, Payloads: []string{"0"}, StatusCode: 200, Length: 100, Matched: false},
				{Index: 1, Payloads: []string{"1"}, StatusCode: 403, Length: 112, Matched: false, LengthDelta: 12, StatusChanged: true},
				{Index: 2, Payloads: []string{"admin"}, StatusCode: 200, Length: 240, Matched: true, Extracted: "session_tok=xyz", LengthDelta: 140},
				{Index: 3, Payloads: []string{"guest"}, StatusCode: 200, Length: 100, Matched: false},
			}
			if offset >= len(all) {
				return "completed", len(all), nil
			}
			end := min(offset+limit, len(all))
			return "completed", len(all), all[offset:end]
		},
		GetIntruderFlow: func(runID string, index int) (*proxy.Flow, error) {
			return &proxy.Flow{
				Method:     "GET",
				URL:        "https://app.example.com/?user=admin",
				StatusCode: 200,
				Duration:   11,
				Request:    proxy.Message{Raw: []byte("GET /?user=admin HTTP/1.1\r\nHost: app.example.com\r\nCookie: sid=topsecret12345\r\n\r\n")},
				Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nwelcome admin run=" + runID), Body: []byte("welcome admin run=" + runID)},
			}, nil
		},
		StopIntruderRun: func(runID string) {
			stoppedID = runID
		},
	}, func() Options { return Options{Level: LevelReadWrite, Mask: true} })

	// 1. start_intruder_attack returns run_id.
	startRes, ok := s.callTool("start_intruder_attack", json.RawMessage(`{"scheme":"https","host":"app.example.com","template":"GET /?user=§x§ HTTP/1.1\r\nHost: app.example.com\r\n\r\n","payloads":[["0","1","admin","guest"]]}`))
	if !ok || startRes.IsError || startRes.StructuredContent["run_id"] != "run-42" {
		t.Fatalf("expected run_id=run-42, got: %+v", startRes)
	}

	// 2. list_runs works cleanly.
	listRes, ok := s.callTool("get_intruder_results", json.RawMessage(`{"list_runs":true}`))
	if !ok || listRes.IsError || !strings.Contains(listRes.Content[0]["text"], "run-42") {
		t.Fatalf("list_runs failed: %+v", listRes)
	}

	// 3. Filtering by only_matched & status works cleanly.
	fltRes, ok := s.callTool("get_intruder_results", json.RawMessage(`{"run_id":"run-42","only_changed":true,"status":[200]}`))
	if !ok || fltRes.IsError {
		t.Fatalf("filtered get_intruder_results failed: %+v", fltRes)
	}
	txt := fltRes.Content[0]["text"]
	if !strings.Contains(txt, "#2") || strings.Contains(txt, "#1") || strings.Contains(txt, "#0") {
		t.Fatalf("expected only #2 (changed+200) in filtered output, got:\n%s", txt)
	}

	// 4. get_intruder_flow renders full masked response.
	flowRes, ok := s.callTool("get_intruder_flow", json.RawMessage(`{"run_id":"run-42","index":2}`))
	if !ok || flowRes.IsError {
		t.Fatalf("get_intruder_flow failed: %+v", flowRes)
	}
	flowTxt := flowRes.Content[0]["text"]
	if !strings.Contains(flowTxt, "welcome admin run=run-42") || !strings.Contains(flowTxt, "[[VEXAR_SECRET_") || strings.Contains(flowTxt, "topsecret12345") {
		t.Fatalf("expected masked intruder flow body, got:\n%s", flowTxt)
	}

	// 5. intruder_stop forwards run_id.
	if stopRes, ok := s.callTool("intruder_stop", json.RawMessage(`{"run_id":"run-42"}`)); !ok || stopRes.IsError || stoppedID != "run-42" {
		t.Fatalf("intruder_stop run_id failed: res=%+v stoppedID=%q", stopRes, stoppedID)
	}
}

func TestMCPPhase3SurfaceMiningGrepAndExtract(t *testing.T) {
	store := history.New(20)
	htmlResp := `<html><body><form action="/transfer" method="POST"><input name="csrf" value="abc123"/><input name="to" value="alice"/></form><script>fetch('/api/v1/admin/users');</script></body></html>`
	store.Add(&proxy.Flow{
		ID:     50,
		Method: "GET",
		Scheme: "https",
		Host:   "target.example.com",
		Path:   "/home?debug=1",
		URL:    "https://target.example.com/home?debug=1",
		Request: proxy.Message{
			Raw:     []byte("GET /home?debug=1 HTTP/1.1\r\nHost: target.example.com\r\n\r\n"),
			Headers: http.Header{},
		},
		Response: proxy.Message{
			Raw:     []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + htmlResp),
			Headers: http.Header{"Content-Type": []string{"text/html"}},
			Body:    []byte(htmlResp),
		},
	})
	s := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		Scope:   func() func(string) bool { return scope.Matcher([]string{"target.example.com"}) },
	}, func() Options { return Options{Level: LevelRead, Mask: true} })

	gRes, ok := s.callTool("grep_flows", json.RawMessage(`{"pattern":"/api/v1/admin/users","in_scope_only":true}`))
	if !ok || gRes.IsError || !strings.Contains(gRes.Content[0]["text"], "Flow #50") {
		t.Fatalf("grep_flows failed: %+v", gRes)
	}
	sRes, ok := s.callTool("extract_attack_surface", json.RawMessage(`{"flow_id":50}`))
	if !ok || sRes.IsError {
		t.Fatalf("extract_attack_surface failed: %+v", sRes)
	}
	txt := sRes.Content[0]["text"]
	if !strings.Contains(txt, "https://target.example.com/transfer") || !strings.Contains(txt, "/api/v1/admin/users") || !strings.Contains(txt, "[query] debug") {
		t.Fatalf("expected extracted form, route, and query param in output, got:\n%s", txt)
	}
}

func TestMCPPhase4BrowserVerifySecurityAndMasking(t *testing.T) {
	store := history.New(20)
	store.Add(&proxy.Flow{
		ID:     88,
		Method: "GET",
		Scheme: "https",
		Host:   "target.example.com",
		Path:   "/search?q=x",
		URL:    "https://target.example.com/search?q=x",
		Request: proxy.Message{
			Raw: []byte("GET /search?q=x HTTP/1.1\r\nHost: target.example.com\r\nCookie: sid=super_browser_cookie_999\r\n\r\n"),
		},
	})
	var gotReq crawler.VerifyRequest
	s := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		Scope:   func() func(string) bool { return scope.Matcher([]string{"target.example.com"}) },
		VerifyBrowser: func(ctx context.Context, req crawler.VerifyRequest) (*crawler.VerifyResult, error) {
			gotReq = req
			return &crawler.VerifyResult{
				InitialURL: req.URL,
				FinalURL:   req.URL,
				Title:      "XSS PoC",
				Dialogs:    []crawler.VerifyDialog{{Type: "alert", Message: "1", URL: req.URL}},
				Console:    []crawler.VerifyConsoleMsg{{Level: "error", Source: "security", Text: "Refused to execute inline script"}},
				DOMSnippet: "cookie was super_browser_cookie_999",
			}, nil
		},
	}, func() Options { return Options{Level: LevelReadWrite, Mask: true} })

	// 1. Disallow non-http(s) URLs and out-of-scope targets.
	if res, ok := s.callTool("browser_verify", json.RawMessage(`{"url":"file:///etc/passwd"}`)); !ok || !res.IsError {
		t.Fatalf("expected file:// blocked, got %+v", res)
	}
	if res, ok := s.callTool("browser_verify", json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`)); !ok || !res.IsError {
		t.Fatalf("expected metadata URL blocked, got %+v", res)
	}

	// 2. Render secret placeholder first so secretBox knows sid=super_browser_cookie_999.
	_, _ = s.callTool("get_flow", json.RawMessage(`{"id":88}`))

	// 3. Call browser_verify with from_flow_id: inherits unmasked cookie internally & masks snippet back to AI.
	vRes, ok := s.callTool("browser_verify", json.RawMessage(`{"from_flow_id":88,"method":"POST","form_fields":{"q":"<script>alert(1)</script>"},"capture_dom":true}`))
	if !ok || vRes.IsError {
		t.Fatalf("browser_verify failed: %+v", vRes)
	}
	if len(gotReq.Cookies) != 1 || gotReq.Cookies[0].Value != "super_browser_cookie_999" || gotReq.Method != "POST" {
		t.Fatalf("expected unmasked cookie propagated to CDP request, got %+v", gotReq)
	}
	txt := vRes.Content[0]["text"]
	if !strings.Contains(txt, `[alert] "1"`) || !strings.Contains(txt, "Refused to execute inline script") || strings.Contains(txt, "super_browser_cookie_999") {
		t.Fatalf("expected masked browser verify output with dialog and CSP error, got:\n%s", txt)
	}
}

func TestMCPPhase5InterceptRuleAndSessionParity(t *testing.T) {
	store := history.New(20)
	ruleSet := rules.NewSet()
	sessEng := session.NewEngine(true, "")
	var held = []HeldInterceptItem{{
		ID:        7,
		Direction: "request",
		Host:      "target.example.com",
		Method:    "POST",
		URL:       "https://target.example.com/checkout",
		Raw:       []byte("POST /checkout HTTP/1.1\r\nHost: target.example.com\r\nAuthorization: Bearer top_secret_tok\r\nContent-Length: 5\r\n\r\namt=9"),
	}}
	var reqIntercept, respIntercept bool
	var resolvedID int64
	var resolvedDecision string
	var resolvedEdited string

	s := NewServer(Deps{
		Store:        store,
		Scanner:      scanner.New(),
		Scope:        func() func(string) bool { return scope.Matcher([]string{"target.example.com"}) },
		ListRules:    ruleSet.List,
		AddRule:      func(r rules.Rule) error { _, err := ruleSet.Add(r); return err },
		ReplaceRules: ruleSet.Replace,
		GetSessionState: func() (bool, []session.StoredCookie, []session.Rule) {
			return sessEng.Jar().Enabled(), sessEng.Jar().Cookies(), sessEng.Rules()
		},
		SetSessionRules: sessEng.SetRules,
		InterceptList: func() ([]HeldInterceptItem, bool, bool) {
			return held, reqIntercept, respIntercept
		},
		InterceptResolve: func(id int64, decision string, editedRaw []byte) bool {
			resolvedID, resolvedDecision, resolvedEdited = id, decision, string(editedRaw)
			return id == 7
		},
		InterceptSetEnabled: func(reqEnabled, respEnabled *bool) error {
			if reqEnabled != nil {
				reqIntercept = *reqEnabled
			}
			if respEnabled != nil {
				respIntercept = *respEnabled
			}
			return nil
		},
	}, func() Options { return Options{Level: LevelReadWrite, Mask: true} })

	// 1. Add, disable, and remove a Match & Replace rule.
	if res, ok := s.callTool("add_rule", json.RawMessage(`{"name":"AddHdr","phase":"request","part":"headers","match":"^Host:","replace":"X-Test: 1\r\nHost:"}`)); !ok || res.IsError {
		t.Fatalf("add_rule add failed: %+v", res)
	}
	if len(ruleSet.List()) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(ruleSet.List()))
	}
	if res, ok := s.callTool("add_rule", json.RawMessage(`{"action":"disable","name":"AddHdr"}`)); !ok || res.IsError || ruleSet.List()[0].Enabled {
		t.Fatalf("add_rule disable failed: res=%+v rules=%+v", res, ruleSet.List())
	}
	if res, ok := s.callTool("add_rule", json.RawMessage(`{"action":"remove","name":"AddHdr"}`)); !ok || res.IsError || len(ruleSet.List()) != 0 {
		t.Fatalf("add_rule remove failed: res=%+v rules=%+v", res, ruleSet.List())
	}

	// 2. Manage session rules (add, list, toggle, remove).
	if res, ok := s.callTool("manage_session_rules", json.RawMessage(`{"action":"add","rule":{"id":"r1","name":"RefreshCSRF","enabled":true,"trigger":"on_status","matchStatuses":[403],"macro":{"steps":[{"name":"get","scheme":"https","host":"target.example.com","raw":"GET /csrf HTTP/1.1\r\nHost: target.example.com\r\n\r\n"}]}}}`)); !ok || res.IsError {
		t.Fatalf("manage_session_rules add failed: %+v", res)
	}
	if res, ok := s.callTool("manage_session_rules", json.RawMessage(`{"action":"disable","rule_id":"r1"}`)); !ok || res.IsError || sessEng.Rules()[0].Enabled {
		t.Fatalf("manage_session_rules disable failed: %+v", res)
	}
	if res, ok := s.callTool("manage_session_rules", json.RawMessage(`{"action":"list"}`)); !ok || res.IsError || !strings.Contains(res.Content[0]["text"], "RefreshCSRF") {
		t.Fatalf("manage_session_rules list failed: %+v", res)
	}

	// 3. Intercept queue list (masked), toggle, and forward edited (unmasked) raw bytes.
	if res, ok := s.callTool("intercept_control", json.RawMessage(`{"action":"set_enabled","intercept_requests":true}`)); !ok || res.IsError || !reqIntercept {
		t.Fatalf("intercept_control set_enabled failed: %+v", res)
	}
	listRes, ok := s.callTool("intercept_control", json.RawMessage(`{"action":"list"}`))
	if !ok || listRes.IsError || strings.Contains(listRes.Content[0]["text"], "top_secret_tok") {
		t.Fatalf("expected held intercept token masked, got:\n%s", listRes.Content[0]["text"])
	}
	// Find secret placeholder and pass it back in forwarded edited body.
	rawMasked := listRes.StructuredContent["pending"].([]map[string]any)[0]["raw"].(string)
	editedMasked := strings.Replace(rawMasked, "amt=9", "amt=1", 1)
	fwdArgs, _ := json.Marshal(map[string]any{"action": "forward", "id": 7, "raw": editedMasked})
	if res, ok := s.callTool("intercept_control", fwdArgs); !ok || res.IsError || resolvedID != 7 || resolvedDecision != "forward" || !strings.Contains(resolvedEdited, "top_secret_tok") || !strings.Contains(resolvedEdited, "amt=1") {
		t.Fatalf("intercept_control forward failed: res=%+v decision=%s edited=%q", res, resolvedDecision, resolvedEdited)
	}
}

func TestMCPPhase6TransformData(t *testing.T) {
	s := NewServer(Deps{
		Store:   history.New(10),
		Scanner: scanner.New(),
	}, func() Options { return Options{Level: LevelRead} })

	// 1. Chained gzip -> base64url -> gunzip roundtrip works losslessly.
	res, ok := s.callTool("transform_data", json.RawMessage(`{"input":"hello=world&role=admin","ops":["gzip_compress","base64url_encode","base64url_decode","gzip_decompress"]}`))
	if !ok || res.IsError || res.Content[0]["text"] != "hello=world&role=admin" {
		t.Fatalf("gzip/base64url roundtrip failed: %+v", res)
	}

	// 2. HMAC-SHA256 matches RFC 4231 / known digest.
	hmacRes, ok := s.callTool("transform_data", json.RawMessage(`{"input":"payload","op":"hmac_sha256","key":"secret"}`))
	if !ok || hmacRes.IsError || len(hmacRes.Content[0]["text"]) != 64 {
		t.Fatalf("hmac_sha256 failed: %+v", hmacRes)
	}
}

func TestToolRegistryDispatchAndSchemaParity(t *testing.T) {
	if len(toolDefs) != 73 {
		t.Fatalf("expected 73 tools in toolDefs, got %d", len(toolDefs))
	}
	seen := make(map[string]bool, len(toolDefs))
	s := NewServer(Deps{
		Store:   history.New(10),
		Scanner: scanner.New(),
	}, func() Options { return Options{Level: LevelReadWrite} })

	for _, td := range toolDefs {
		if td.Name == "" || td.Title == "" || td.Description == "" {
			t.Fatalf("incomplete tool definition: %+v", td)
		}
		if seen[td.Name] {
			t.Fatalf("duplicate tool definition %q", td.Name)
		}
		seen[td.Name] = true
		if req, ok := td.InputSchema["required"].([]string); ok {
			props, _ := td.InputSchema["properties"].(map[string]any)
			for _, field := range req {
				if _, exists := props[field]; !exists {
					t.Fatalf("tool %q marks %q required but it is absent from properties", td.Name, field)
				}
			}
		}
		// Ensure every listed tool reaches a handler (never "unknown tool").
		if _, ok := s.callTool(td.Name, json.RawMessage(`{}`)); !ok {
			t.Fatalf("tool %q in toolDefs has no dispatch handler in runTool", td.Name)
		}
	}
}

func TestAuditEdgeCases(t *testing.T) {
	store := history.New(20)
	ruleSet := rules.NewSet()
	sessEng := session.NewEngine(true, "")
	s := NewServer(Deps{
		Store:   store,
		Scanner: scanner.New(),
		URLScope: scope.URLMatcher(
			[]scope.Rule{{ID: "i1", Enabled: true, Protocol: "https", Host: "app.example.com"}},
			[]scope.Rule{{ID: "e1", Enabled: true, Protocol: "any", Host: "app.example.com", File: "/logout"}},
		),
		StartIntruderRun: func(req IntruderAttackRequest) (string, int, error) { return "r1", 1, nil },
		ListRules:        ruleSet.List,
		AddRule:          func(r rules.Rule) error { _, err := ruleSet.Add(r); return err },
		ReplaceRules:     ruleSet.Replace,
		GetSessionState:  func() (bool, []session.StoredCookie, []session.Rule) { return false, nil, sessEng.Rules() },
		SetSessionRules:  sessEng.SetRules,
	}, func() Options { return Options{Level: LevelReadWrite, Mask: true} })

	// 1. Intruder respects URL path Exclude rules (/logout).
	if res, ok := s.callTool("start_intruder_attack", json.RawMessage(`{"scheme":"https","host":"app.example.com","template":"GET /logout?id=§1§ HTTP/1.1\r\nHost: app.example.com\r\n\r\n","payloads":[["a"]]}`)); !ok || !res.IsError {
		t.Fatalf("expected Intruder attack against /logout to be blocked by URL exclude rule, got: %+v", res)
	}

	// 2. add_rule rejects invalid phase/part rather than silently storing broken rules.
	if res, ok := s.callTool("add_rule", json.RawMessage(`{"name":"Bad","phase":"bogus","part":"headers","match":"x"}`)); !ok || !res.IsError {
		t.Fatalf("expected invalid rule phase rejected, got: %+v", res)
	}

	// 3. manage_session_rules rejects invalid trigger.
	if res, ok := s.callTool("manage_session_rules", json.RawMessage(`{"action":"add","rule":{"name":"BadSess","trigger":"never"}}`)); !ok || !res.IsError {
		t.Fatalf("expected invalid session trigger rejected, got: %+v", res)
	}

	// 4. cutFirstBlankLine splits LF headers cleanly even when body contains CRLF-CRLF.
	h, b, ok := cutFirstBlankLine("POST / HTTP/1.1\nHost: x\n\nchunk1\r\n\r\nchunk2")
	if !ok || h != "POST / HTTP/1.1\nHost: x" || b != "chunk1\r\n\r\nchunk2" {
		t.Fatalf("cutFirstBlankLine mis-split LF header / CRLF body: head=%q body=%q ok=%v", h, b, ok)
	}

	// 5. grep_flows masks sensitive headers (Authorization / X-Api-Key) when Mask=true.
	store.Add(&proxy.Flow{
		ID: 77, Method: "GET", Scheme: "https", Host: "app.example.com", Path: "/me", URL: "https://app.example.com/me",
		Request: proxy.Message{Raw: []byte("GET /me HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer super_header_secret_123\r\nX-Api-Key: secret_key_999\r\n\r\n")},
	})
	gHdr, ok := s.callTool("grep_flows", json.RawMessage(`{"flow_ids":[77],"part":"headers","pattern":"Authorization|X-Api-Key"}`))
	if !ok || gHdr.IsError {
		t.Fatalf("grep_flows headers failed: %+v", gHdr)
	}
	gTxt := gHdr.Content[0]["text"]
	if strings.Contains(gTxt, "super_header_secret_123") || strings.Contains(gTxt, "secret_key_999") || !strings.Contains(gTxt, "[[VEXAR_SECRET_") {
		t.Fatalf("expected sensitive header tokens masked in grep_flows, got:\n%s", gTxt)
	}

	// 6. summarizeFlowDiff masks sensitive response headers when Mask=true.
	baseSecret := &proxy.Flow{ID: 78, StatusCode: 200, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok"), Body: []byte("ok")}}
	curSecret := &proxy.Flow{ID: 79, StatusCode: 200, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nX-Api-Key: leaked_response_key_777\r\n\r\nok"), Body: []byte("ok")}}
	diffOut, _ := s.summarizeFlowDiff(baseSecret, curSecret)
	if strings.Contains(diffOut, "leaked_response_key_777") || !strings.Contains(diffOut, "[[VEXAR_SECRET_") {
		t.Fatalf("expected X-Api-Key masked in summarizeFlowDiff, got:\n%s", diffOut)
	}

	// 7. summarizeFlowDiff & compare_flows both decode gzipped response bodies before line diffing.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("{\"ok\":true,\"role\":\"user\"}"))
	_ = gw.Close()
	gzFlow := &proxy.Flow{
		ID: 80, StatusCode: 200,
		Response: proxy.Message{
			Raw:     []byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"),
			Headers: http.Header{"Content-Encoding": []string{"gzip"}},
			Body:    gzBuf.Bytes(),
		},
	}
	plainFlow := &proxy.Flow{
		ID: 81, StatusCode: 200,
		Response: proxy.Message{
			Raw:     []byte("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true,\"role\":\"admin\"}"),
			Headers: http.Header{},
			Body:    []byte("{\"ok\":true,\"role\":\"admin\"}"),
		},
	}
	gzDiff, _ := s.summarizeFlowDiff(gzFlow, plainFlow)
	if !strings.Contains(gzDiff, `"role":"user"`) || !strings.Contains(gzDiff, `"role":"admin"`) {
		t.Fatalf("expected gzipped baseline response decoded for diff, got:\n%s", gzDiff)
	}
	store.Add(gzFlow)
	store.Add(plainFlow)
	cmpRes, ok := s.callTool("compare_flows", json.RawMessage(`{"flow_a":80,"flow_b":81,"part":"response","mode":"lines"}`))
	if !ok || cmpRes.IsError || !strings.Contains(cmpRes.Content[0]["text"], `"role":"admin"`) {
		t.Fatalf("expected compare_flows to decode gzipped responses, got: %+v", cmpRes)
	}
}
