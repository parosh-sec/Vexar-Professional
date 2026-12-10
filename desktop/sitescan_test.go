package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestScanSiteProbesTargetGETsOnly(t *testing.T) {
	var posts atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		fmt.Fprintf(w, "<p>results for %s</p>", r.URL.Query().Get("q"))
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a := &App{store: history.New(0), scanner: scanner.New()}
	send := proxy.NewSender(proxy.SenderConfig{})
	for _, raw := range []string{
		"GET /search?q=socks HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"POST /contact HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nmsg=hey",
	} {
		a.store.Add(send.Send(context.Background(), []byte(raw), "http", host))
	}
	posts.Store(0)

	if _, err := a.PlanSiteScan(host, SiteScanOptions{}); err == nil {
		t.Fatal("a host that isn't a target must not be scanned")
	}
	if _, err := a.PlanSiteScan("", SiteScanOptions{}); err == nil {
		t.Fatal("scanning all targets needs targets")
	}
	a.AddTarget(host)
	plan, err := a.PlanSiteScan(host, SiteScanOptions{})
	if err != nil || plan.Safe != 1 || plan.Unsafe != 1 {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	if all, err := a.PlanSiteScan("", SiteScanOptions{}); err != nil || all.Safe != 1 || all.Unsafe != 1 {
		t.Fatalf("plan for all targets = %+v, %v", all, err)
	}

	if err := a.ScanSite("", SiteScanOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.ScanSite(host, SiteScanOptions{}); err == nil {
		t.Fatal("a second scan should wait for the first")
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		a.siteScanMu.Lock()
		running := a.siteScanCancel != nil
		a.siteScanMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site scan did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}

	var reflected bool
	for _, f := range a.scanner.Findings() {
		reflected = reflected || strings.Contains(f.Title, "Reflected input in q")
	}
	if !reflected {
		t.Fatalf("site scan should find the reflection, got %+v", a.scanner.Findings())
	}
	if n := posts.Load(); n != 0 {
		t.Fatalf("the contact form was submitted %d times without asking", n)
	}
}

func TestScanSiteUnsafeSubmitsOnce(t *testing.T) {
	var posts atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		fmt.Fprintf(w, "<p>hi %s</p>", r.URL.Query().Get("q"))
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")

	a := &App{store: history.New(0), scanner: scanner.New()}
	send := proxy.NewSender(proxy.SenderConfig{})
	for _, raw := range []string{
		"GET /search?q=socks HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"POST /contact HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nmsg=hey",
	} {
		a.store.Add(send.Send(context.Background(), []byte(raw), "http", host))
	}
	a.AddTarget(host)

	// POST-only scratch returns 12 only because it counts the seed request
	// too; the scan itself is baseline + 10 probes = 11. Pinned
	// per-fixture: the double-plan bug would submit 22.
	before := posts.Load()
	if err := a.ScanSite(host, SiteScanOptions{IncludeUnsafe: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		a.siteScanMu.Lock()
		running := a.siteScanCancel != nil
		a.siteScanMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site scan did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// One form field plus the flow's header and path insertion points, times
	// N probes: each probe submits exactly once. The count pins "each unsafe
	// flow is planned exactly once" - the double-plan bug would submit twice
	// as many. If activescan gains or loses a check or an insertion point,
	// update this number deliberately. (86 = 81 + standard boolean-SQL
	// true/false probes.)
	if n := posts.Load() - before; n != 86 {
		t.Fatalf("unsafe submissions = %d, want 86 (one plan, one pass)", n)
	}
}

func TestScanSiteRespectsExcludePaths(t *testing.T) {
	a := &App{store: history.New(0), scanner: scanner.New()}
	host := "app.local"
	a.AddTarget(host)
	a.store.Add(&proxy.Flow{ID: 1, Scheme: "http", Host: host, Method: "GET", StatusCode: 200, Path: "/search?q=1", URL: "http://app.local/search?q=1", Request: proxy.Message{Raw: []byte("GET /search?q=1 HTTP/1.1\r\nHost: app.local\r\n\r\n")}})
	a.store.Add(&proxy.Flow{ID: 2, Scheme: "http", Host: host, Method: "GET", StatusCode: 200, Path: "/logout?next=/", URL: "http://app.local/logout?next=/", Request: proxy.Message{Raw: []byte("GET /logout?next=/ HTTP/1.1\r\nHost: app.local\r\n\r\n")}})

	allPlan, err := a.PlanSiteScan(host, SiteScanOptions{})
	if err != nil || allPlan.Safe != 2 {
		t.Fatalf("expected 2 safe flows without excludePaths, got %+v err=%v", allPlan, err)
	}
	plan, err := a.PlanSiteScan(host, SiteScanOptions{ExcludePaths: []string{"/logout"}})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Safe != 1 {
		t.Fatalf("expected /logout excluded from plan, got Safe=%d", plan.Safe)
	}
}

func TestRunPassiveAuditInspectsCapturedFlows(t *testing.T) {
	a := &App{store: history.New(0), scanner: scanner.New()}
	a.store.Add(&proxy.Flow{
		Scheme: "http",
		Host:   "vuln.local",
		Method: "GET",
		Path:   "/login",
		URL:    "http://vuln.local/login",
		Response: proxy.Message{
			Headers: http.Header{"Access-Control-Allow-Origin": []string{"*"}},
			Body:    []byte("ok"),
		},
		StatusCode: 200,
	})
	res, err := a.RunPassiveAudit("https://vuln.local/")
	if err != nil {
		t.Fatal(err)
	}
	if res.FlowsInspected != 1 || res.FindingsAfter == 0 {
		t.Fatalf("expected passive audit to inspect 1 flow and find headers/CORS issues, got %+v", res)
	}
	if entries := a.GetCrawlTaskEntries("scanner-passive"); len(entries) != 1 || entries[0].Kind != "passive" {
		t.Fatalf("expected passive audit to record 1 inspectable passive entry, got %+v", entries)
	}
}

func TestCrawlToScanSiteRetainsAllFlowsAndScansWWW(t *testing.T) {
	a := testApp()
	if !sameScanHost("www.example.com", "example.com") {
		t.Fatal("sameScanHost should match apex domain with www subdomain")
	}
	if !sameScanHost("example.com:443", "www.example.com:443") {
		t.Fatal("sameScanHost should match matching explicit ports across www")
	}
	if sameScanHost("api.example.com", "example.com") {
		t.Fatal("sameScanHost must not conflate non-www subdomains")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><a href="/search?q=1">Search</a><a href="/about">About</a></html>`)
		case "/search":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<p>hit %s</p>", r.URL.Query().Get("q"))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, "<p>about page</p>")
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	a.AddTarget(host)

	if err := a.StartCrawlTask("crawl-audit", crawler.Config{
		SeedURL:     srv.URL + "/",
		MaxDepth:    2,
		MaxPages:    10,
		Concurrency: 2,
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		p := a.GetCrawlTaskProgress("crawl-audit")
		if p.Status == "completed" {
			break
		}
		if p.Status == "error" {
			t.Fatalf("crawl errored: %s", p.Error)
		}
		if time.Now().After(deadline) {
			t.Fatalf("crawl did not finish: %+v", p)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(a.store.Snapshot()) < 3 {
		t.Fatalf("expected all >=3 crawled pages in store with unique IDs, got %d", len(a.store.Snapshot()))
	}
	if err := a.ScanSite(host, SiteScanOptions{Plus: true}); err != nil {
		t.Fatalf("ScanSite failed after crawl: %v", err)
	}
	for {
		a.siteScanMu.Lock()
		running := a.siteScanCancel != nil
		a.siteScanMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site scan timed out")
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(a.scanner.Findings()) == 0 {
		t.Fatal("expected findings after crawl + site scan")
	}
	items := a.GetSiteScanItems()
	if len(items) == 0 {
		t.Fatal("expected populated SiteAuditItems after ScanSite")
	}
}

func TestStartCrawlAuditEndToEndAndQueue(t *testing.T) {
	a := &App{store: history.New(0), scanner: scanner.New()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.WriteHeader(403)
			_, _ = w.Write([]byte("blocked"))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><a href="/search?q=hello">Search</a><a href="/about">About</a></html>`)
		case "/search":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<div>result %s</div>", r.URL.Query().Get("q"))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, "<div>about</div>")
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	a.AddTarget(host)

	if err := a.StartCrawlAudit(CrawlAuditConfig{
		TaskID:      "wf-test",
		SeedURL:     srv.URL + "/",
		MaxDepth:    2,
		MaxPages:    10,
		Concurrency: 2,
		ParseRobots: true,
		SiteOpts:    SiteScanOptions{Plus: true},
	}); err != nil {
		t.Fatalf("StartCrawlAudit: %v", err)
	}

	deadline := time.Now().Add(12 * time.Second)
	for {
		st := a.GetCrawlAuditState()
		if st.Stage == "completed" {
			break
		}
		if st.Stage == "error" || st.Stage == "stopped" {
			t.Fatalf("unexpected workflow terminal phase: %+v", st)
		}
		if time.Now().After(deadline) {
			t.Fatalf("StartCrawlAudit timed out in phase %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	items := a.GetSiteScanItems()
	if len(items) == 0 {
		t.Fatal("expected Audit Queue items from StartCrawlAudit")
	}
	for _, it := range items {
		if strings.Contains(it.URL, "/robots.txt") {
			t.Fatalf("403 /robots.txt should not enter Audit Queue: %+v", it)
		}
	}
}
