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
