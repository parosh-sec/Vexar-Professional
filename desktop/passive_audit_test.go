package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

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
	finding := a.GetFindings()[0]
	if err := a.SetFindingStatus(finding.ID, "confirmed"); err != nil {
		t.Fatal(err)
	}
	if got := a.GetFindings()[0].Status; got != "confirmed" {
		t.Fatalf("triaged finding status = %q, want confirmed", got)
	}
}

func TestCrawlRetainsAllFlowsAndMatchesWWW(t *testing.T) {
	a := testApp()
	if !sameAuditHost("www.example.com", "example.com") {
		t.Fatal("sameAuditHost should match apex domain with www subdomain")
	}
	if !sameAuditHost("example.com:443", "www.example.com:443") {
		t.Fatal("sameAuditHost should match matching explicit ports across www")
	}
	if sameAuditHost("api.example.com", "example.com") {
		t.Fatal("sameAuditHost must not conflate non-www subdomains")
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
}
