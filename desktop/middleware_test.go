package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

func TestOutboundMiddlewareSharedAcrossToolsAndProjectRoundTrip(t *testing.T) {
	var seenCookie, seenTamper, seenRule string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookie = r.Header.Get("Cookie")
		seenTamper = r.Header.Get("X-Repeater-Tamper")
		seenRule = r.Header.Get("X-Global-Rule")
		w.Header().Add("Set-Cookie", "sid=from-server; Path=/")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	a.SetCookieJarEnabled(true)
	a.SetCookieJar([]session.StoredCookie{{Name: "jar_tok", Value: "v1", Domain: strings.Split(host, ":")[0], Path: "/"}})
	if err := a.SetRules([]rules.Rule{{Name: "Add header", Enabled: true, Phase: rules.PhaseRequest, Part: rules.PartHeaders, Match: `(?m)^Host:[^\r\n]+`, Replace: "$0\r\nX-Global-Rule: yes"}}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	if err := a.TamperSetLibrary([]tamper.ScriptItem{{
		ID: "t1", Name: "RepOnly", Enabled: true, Tools: []string{"repeater"},
		Code: `function onRequest(req) { req.setHeader("X-Repeater-Tamper", "applied"); }`,
	}}); err != nil {
		t.Fatalf("TamperSetLibrary: %v", err)
	}
	a.TamperSetEnabled(true)

	tab := a.RepeaterNewTab("http", host, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	sent, err := a.RepeaterSend(tab.ID)
	if err != nil {
		t.Fatalf("RepeaterSend: %v", err)
	}
	if sent.StatusCode != 200 || !strings.Contains(seenCookie, "jar_tok=v1") || seenTamper != "applied" || seenRule != "yes" {
		t.Fatalf("middleware mismatch: status=%d err=%q cookie=%q tamper=%q rule=%q rawReq=%q", sent.StatusCode, sent.Error, seenCookie, seenTamper, seenRule, sent.RequestRaw)
	}
	if err := a.SetInterceptRules([]proxy.InterceptRule{{ID: "r1", Name: "API", Enabled: true, Direction: "request", Field: "path", Operator: "contains", Value: "/api", Action: "intercept"}}); err != nil {
		t.Fatalf("SetInterceptRules: %v", err)
	}
	if err := a.SetCustomScanRules([]scanner.CustomRule{{ID: "c1", Name: "Leak", Enabled: true, Severity: "low", BodyRegex: "secret", Detail: "Found secret"}}); err != nil {
		t.Fatalf("SetCustomScanRules: %v", err)
	}

	projPath := filepath.Join(t.TempDir(), "test.json")
	if err := a.saveProjectTo(projPath); err != nil {
		t.Fatalf("saveProjectTo: %v", err)
	}

	a2, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp 2: %v", err)
	}
	if err := a2.loadProjectFrom(projPath); err != nil {
		t.Fatalf("loadProjectFrom: %v", err)
	}
	if !a2.GetCookieJarEnabled() || len(a2.GetCookieJar()) == 0 {
		t.Fatalf("cookie jar not persisted")
	}
	if len(a2.GetInterceptRules()) != 1 || len(a2.GetCustomScanRules()) != 1 || len(a2.TamperGetLibrary()) != 1 {
		t.Fatalf("project pro state not restored: ir=%d cr=%d tl=%d", len(a2.GetInterceptRules()), len(a2.GetCustomScanRules()), len(a2.TamperGetLibrary()))
	}
}

func TestResponseTamperDropIsHonoredInRepeater(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret-body"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a, err := NewApp()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.TamperSetScript(`function onResponse(res) { res.drop(); }`); err != nil {
		t.Fatal(err)
	}
	a.TamperSetEnabled(true)

	tab := a.RepeaterNewTab("http", host, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	sent, err := a.RepeaterSend(tab.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sent.StatusCode != 0 || !strings.Contains(sent.Error, "dropped") || strings.Contains(sent.ResponseRaw, "secret-body") {
		t.Fatalf("expected dropped response in Repeater, got status=%d err=%q raw=%q", sent.StatusCode, sent.Error, sent.ResponseRaw)
	}
}

func TestRunIDORProbeValidationScopeAndDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/orders/10":
			_, _ = w.Write([]byte(`{"id":10,"owner":"alice"}`))
		case "/api/orders/11", "/api/orders/9":
			_, _ = w.Write([]byte(`{"id":11,"owner":"bob"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if _, err := a.RunIDORProbe(nil); err == nil {
		t.Fatal("expected error for empty flowIDs")
	}

	flowID := int64(1)
	a.store.Add(&proxy.Flow{
		ID:         flowID,
		Method:     "GET",
		Scheme:     "http",
		Host:       host,
		Path:       "/api/orders/10",
		URL:        srv.URL + "/api/orders/10",
		StatusCode: 200,
		Request:    proxy.Message{Raw: []byte("GET /api/orders/10 HTTP/1.1\r\nHost: " + host + "\r\n\r\n")},
		Response:   proxy.Message{Body: []byte(`{"id":10,"owner":"alice"}`)},
	})

	// Out-of-scope target must be rejected when scope is enabled on a different host.
	a.SetScope(ScopeConfig{Enabled: true, Hosts: []string{"other.example.com"}})
	if _, err := a.RunIDORProbe([]int64{flowID}); err == nil {
		t.Fatal("expected out-of-scope error from RunIDORProbe")
	}

	// In-scope target detects IDOR lead and records it in Scanner.
	a.SetScope(ScopeConfig{Enabled: true, Hosts: []string{strings.Split(host, ":")[0]}})
	added, err := a.RunIDORProbe([]int64{flowID})
	if err != nil {
		t.Fatalf("RunIDORProbe: %v", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}
	if got := len(a.scanner.Findings()); got == 0 {
		t.Fatal("expected IDOR finding recorded in scanner")
	}
}

func TestSchemaPreviewSeedAndClientCertValidation(t *testing.T) {
	a, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	spec := `{"openapi":"3.0.0","servers":[{"url":"https://api.example.com"}],"paths":{"/v1/users":{"get":{"summary":"List users"}}}}`
	seeds, err := a.PreviewAPISchema(spec, false, "")
	if err != nil || len(seeds) != 1 {
		t.Fatalf("PreviewAPISchema = (%d, %v)", len(seeds), err)
	}
	a.SetScope(ScopeConfig{Enabled: true, Hosts: []string{"other.example.com"}})
	if _, err := a.SeedSiteMapFromSchema(spec, false, ""); err == nil {
		t.Fatal("expected out-of-scope rejection in SeedSiteMapFromSchema")
	}
	a.SetScope(ScopeConfig{Enabled: true, Hosts: []string{"api.example.com"}})
	n, err := a.SeedSiteMapFromSchema(spec, false, "")
	if err != nil || n != 1 {
		t.Fatalf("SeedSiteMapFromSchema = (%d, %v)", n, err)
	}
	// Invalid client cert PEM must be rejected by SetNetworkSettings.
	cur := a.GetNetworkSettings()
	cur.ClientCerts = []proxy.ClientCertConfig{{HostPattern: "*.example.com", CertPEM: "bad", KeyPEM: "bad"}}
	if _, err := a.SetNetworkSettings(cur); err == nil {
		t.Fatal("expected SetNetworkSettings to reject invalid mTLS PEM")
	}
}
