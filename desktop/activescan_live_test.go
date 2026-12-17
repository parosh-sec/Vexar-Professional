package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func sqliTestServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(q, "'"):
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
		default:
			fmt.Fprint(w, "<html>results for you: 3 items found</html>")
		}
	})
	return httptest.NewServer(mux)
}

func waitScanDone(t *testing.T, a *App, timeout time.Duration) activescan.Task {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		runs := a.ListActiveScans()
		if len(runs) > 0 && runs[0].Status == "done" {
			return runs[0]
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("scan did not finish within %v; runs=%+v", timeout, a.ListActiveScans())
	return activescan.Task{}
}

func TestStartActiveScanFromCrawlTask(t *testing.T) {
	srv := sqliTestServer()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a := &App{store: history.New(10), scanner: scanner.New()}
	a.crawlTasks = map[string]*crawlTaskState{
		"t1": {
			log: []*TaskFlowRecord{{
				Summary: TaskFlowSummary{
					ID: 1, Method: "GET", URL: srv.URL + "/search?q=hello", FlowID: 0,
				},
				RequestRaw: "GET /search?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n",
			}},
		},
	}

	if _, err := a.StartActiveScan(activescan.Config{Preset: "balanced", CrawlTaskID: "nope"}); err == nil {
		t.Fatal("expected error for unknown crawl task")
	}
	id, err := a.StartActiveScan(activescan.Config{Preset: "balanced", CrawlTaskID: "t1"})
	if err != nil {
		t.Fatalf("StartActiveScan(crawl): %v", err)
	}
	final := waitScanDone(t, a, 30*time.Second)
	if final.ID != id {
		t.Errorf("run id = %q, want %q", final.ID, id)
	}
	found := false
	for _, f := range a.scanner.Findings() {
		if f.Title == "SQL injection" && f.Kind == "active" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected active SQLi finding from crawl-seeded audit, got %+v", a.scanner.Findings())
	}
}

func TestLiveScanDeduplicatesByShape(t *testing.T) {
	srv := sqliTestServer()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	t.Setenv("VEXAR_LIVE_SCAN_FILE", filepath.Join(t.TempDir(), "live.json"))
	a := &App{store: history.New(10), scanner: scanner.New()}

	// Disabled by default: a flow for an untargeted host enqueues nothing.
	mkFlow := func(id int64) *proxy.Flow {
		raw := "GET /search?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
		return &proxy.Flow{
			ID: id, Scheme: "http", Method: "GET", Host: host,
			Path: "/search?q=hello", URL: srv.URL + "/search?q=hello",
			Request: proxy.Message{Raw: []byte(raw)},
		}
	}
	f1 := mkFlow(4242)
	a.store.Add(f1)
	a.maybeLiveScan(f1)
	time.Sleep(300 * time.Millisecond)
	if runs := a.ListActiveScans(); len(runs) != 0 {
		t.Fatalf("live scan ran without a configured target: %+v", runs)
	}

	if err := a.SetLiveScanTarget(LiveScanTarget{Host: host, Preset: "balanced", Checks: []string{"sqli"}}); err != nil {
		t.Fatalf("SetLiveScanTarget: %v", err)
	}
	if got := a.ListLiveScanTargets(); len(got) != 1 {
		t.Fatalf("expected 1 live target, got %+v", got)
	}

	// Same shape twice (different flow ids/values) -> exactly one audit.
	f2 := mkFlow(4243)
	a.store.Add(f2)
	a.maybeLiveScan(f2)
	f3 := mkFlow(4244)
	f3.Path = "/search?q=other"
	f3.Request.Raw = []byte(strings.ReplaceAll(string(f2.Request.Raw), "q=hello", "q=other"))
	a.store.Add(f3)
	a.maybeLiveScan(f3)
	time.Sleep(300 * time.Millisecond)
	if runs := a.ListActiveScans(); len(runs) != 1 {
		t.Fatalf("expected exactly 1 live scan after duplicate shapes, got %+v", runs)
	}

	final := waitScanDone(t, a, 30*time.Second)
	if final.Findings == 0 {
		t.Errorf("live scan produced no findings: %+v", final)
	}
	found := false
	for _, f := range a.scanner.Findings() {
		if f.Title == "SQL injection" && f.Kind == "active" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected active SQLi finding from live scan, got %+v", a.scanner.Findings())
	}

	// Persistence: targets survive via the JSON file (new App reads it).
	b := &App{store: history.New(10), scanner: scanner.New()}
	if got := b.ListLiveScanTargets(); len(got) != 1 {
		t.Errorf("live targets not persisted/reloaded: %+v", got)
	}
}

func TestScanFingerprintShape(t *testing.T) {
	mk := func(id int64, path string) *proxy.Flow {
		raw := "GET " + path + " HTTP/1.1\r\nHost: example.com\r\n\r\n"
		return &proxy.Flow{ID: id, Method: "GET", Host: "example.com", Path: path, Request: proxy.Message{Raw: []byte(raw)}}
	}
	a1 := scanFingerprint(mk(1, "/s?q=hello&page=1"))
	a2 := scanFingerprint(mk(2, "/s?q=other&page=99"))
	if a1 != a2 {
		t.Errorf("same shape should fingerprint equal: %q vs %q", a1, a2)
	}
	b := scanFingerprint(mk(3, "/s?q=hello"))
	if a1 == b {
		t.Error("different parameter shapes must fingerprint differently")
	}
}
