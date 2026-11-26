package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

func TestCLIProjectSaveLoadAndOneShotCIScan(t *testing.T) {
	dir := t.TempDir()
	projPath := filepath.Join(dir, "session.vexar.gz")

	st := history.New(100)
	sc := scanner.New()
	rep := repeater.New(true)
	rs := rules.NewSet()
	se := session.NewEngine(true, "")
	te := tamper.NewEngine()
	var sm sync.RWMutex
	scfg := scope.Config{Enabled: true, Hosts: []string{"example.com"}}

	st.Add(&proxy.Flow{ID: 1, Method: "GET", Scheme: "https", Host: "example.com", Path: "/v1", URL: "https://example.com/v1", StatusCode: 200})
	if err := st.SetAutoTagRules([]history.BambdaRule{{ID: "b1", Name: "v1", Enabled: true, Script: "flow.path === '/v1'", Highlight: "blue"}}); err != nil {
		t.Fatal(err)
	}
	if err := saveCLIProject(projPath, st, sc, rep, rs, se, te, &sm, &scfg); err != nil {
		t.Fatalf("saveCLIProject: %v", err)
	}

	st2 := history.New(100)
	sc2 := scanner.New()
	rep2 := repeater.New(true)
	rs2 := rules.NewSet()
	se2 := session.NewEngine(true, "")
	te2 := tamper.NewEngine()
	var sm2 sync.RWMutex
	var scfg2 scope.Config
	if err := loadCLIProject(projPath, st2, sc2, rep2, rs2, se2, te2, &sm2, &scfg2); err != nil {
		t.Fatalf("loadCLIProject: %v", err)
	}
	if st2.Len() != 1 || len(st2.AutoTagRules()) != 1 || len(scfg2.Hosts) != 1 {
		t.Fatalf("restored CLI state incomplete: flows=%d bambda=%d hosts=%v", st2.Len(), len(st2.AutoTagRules()), scfg2.Hosts)
	}

	// One-shot CI scan with SARIF output and fail-on gate
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("echo=" + r.URL.Query().Get("q")))
	}))
	defer srv.Close()

	outReport := filepath.Join(dir, "report.sarif")
	code, err := runOneShotCIScan(context.Background(), ciScanConfig{
		TargetURL: srv.URL + "/?q=test",
		Export:    "sarif",
		OutPath:   outReport,
		FailOn:    "low",
		Insecure:  true,
	})
	if err != nil {
		t.Fatalf("runOneShotCIScan err: %v", err)
	}
	if code != 2 {
		t.Fatalf("expected exit code 2 when fail-on low matches reflection/missing headers, got %d", code)
	}
	raw, err := os.ReadFile(outReport)
	if err != nil || !strings.Contains(string(raw), "2.1.0") {
		t.Fatalf("expected SARIF 2.1.0 report file, err=%v raw=%q", err, string(raw))
	}
}
