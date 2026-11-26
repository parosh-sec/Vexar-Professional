package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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
		ID: 1, Method: "GET", Scheme: "http", Host: host, Path: "/api/user?id=10",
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
	res, ok := s.callTool("start_intruder_attack", json.RawMessage(`{"from_flow_id":1,"selections":["id=10"],"type":"sniper","specs":[{"numbers":{"from":1,"to":5,"step":1}}],"grep_match":"admin","extract_grep":"role=([a-z]+)"}`))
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
