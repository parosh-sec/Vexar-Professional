package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
)

func TestDiscoveryTaskLogsRemainIsolatedAcrossTasks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, "hit-a")
		case "/b":
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, "hit-b")
		default:
			w.WriteHeader(404)
			_, _ = fmt.Fprint(w, "not found")
		}
	}))
	defer srv.Close()

	a := testApp()
	if _, err := a.RunContentDiscoveryTask("task-1", discovery.Config{
		BaseURL:     srv.URL,
		CustomPaths: []string{"a"},
		Concurrency: 1,
		MaxRequests: 10,
	}); err != nil {
		t.Fatalf("task-1 discovery failed: %v", err)
	}
	if _, err := a.RunContentDiscoveryTask("task-2", discovery.Config{
		BaseURL:     srv.URL,
		CustomPaths: []string{"b"},
		Concurrency: 1,
		MaxRequests: 10,
	}); err != nil {
		t.Fatalf("task-2 discovery failed: %v", err)
	}

	e1 := a.GetDiscoveryTaskEntries("task-1")
	e2 := a.GetDiscoveryTaskEntries("task-2")
	if len(e1) == 0 || len(e2) == 0 {
		t.Fatalf("expected isolated non-empty entries for both tasks, got e1=%d e2=%d", len(e1), len(e2))
	}

	a.ClearDiscoveryTaskLog("task-1")
	if len(a.GetDiscoveryTaskEntries("task-1")) != 0 {
		t.Fatal("expected task-1 log to be cleared")
	}
	if len(a.GetDiscoveryTaskEntries("task-2")) == 0 {
		t.Fatal("clearing task-1 must not wipe task-2 entries")
	}
}

func TestPauseResumeCrawlerAndDiscoveryTasks(t *testing.T) {
	var discHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		discHits.Add(1)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a><a href="/p4">4</a>`)
		default:
			w.WriteHeader(200)
			_, _ = fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()

	a := testApp()
	if err := a.StartCrawlTask("c-pause", crawler.Config{
		SeedURL:     srv.URL + "/",
		MaxDepth:    2,
		MaxPages:    10,
		Concurrency: 1,
		RateLimitMs: 40,
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	p := a.PauseCrawlTask("c-pause", true)
	if p.Status != "paused" {
		t.Fatalf("expected crawl paused status, got %+v", p)
	}
	snapshotCount := a.GetCrawlTaskProgress("c-pause").Visited
	time.Sleep(120 * time.Millisecond)
	if afterPause := a.GetCrawlTaskProgress("c-pause").Visited; afterPause > snapshotCount+1 {
		t.Fatalf("crawler dispatched too much while paused: %d -> %d", snapshotCount, afterPause)
	}
	resumed := a.PauseCrawlTask("c-pause", false)
	if resumed.Status != "running" {
		t.Fatalf("expected resumed status running, got %+v", resumed)
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		cp := a.GetCrawlTaskProgress("c-pause")
		if cp.Status == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("crawler did not finish after resume: %+v", cp)
		}
		time.Sleep(15 * time.Millisecond)
	}

	var paths []string
	for i := 0; i < 12; i++ {
		paths = append(paths, fmt.Sprintf("item-%d", i))
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = a.RunContentDiscoveryTask("d-pause", discovery.Config{
			BaseURL:     srv.URL,
			CustomPaths: paths,
			Concurrency: 1,
			RateLimitMs: 40,
			MaxRequests: 20,
		})
	}()
	time.Sleep(30 * time.Millisecond)
	dp := a.PauseContentDiscoveryTask("d-pause", true)
	if dp.Status != "paused" {
		t.Fatalf("expected discovery paused status, got %+v", dp)
	}
	dBefore := discHits.Load()
	time.Sleep(120 * time.Millisecond)
	if dDuring := discHits.Load(); dDuring > dBefore+1 {
		t.Fatalf("discovery probed while paused: %d -> %d", dBefore, dDuring)
	}
	dResumed := a.PauseContentDiscoveryTask("d-pause", false)
	if dResumed.Status != "running" {
		t.Fatalf("expected discovery running status after resume, got %+v", dResumed)
	}
	wg.Wait()
	if fin := a.GetDiscoveryTaskProgress("d-pause"); fin.Status != "completed" {
		t.Fatalf("expected discovery completed after resume, got %+v", fin)
	}
}
