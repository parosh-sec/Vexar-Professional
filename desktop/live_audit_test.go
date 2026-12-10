package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestLiveAuditTaskAuditsCapturedFlowAndDedupes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><p>%s</p></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	a := testApp()
	a.SetScope(ScopeConfig{Hosts: []string{u.Hostname()}})
	a.poolMgr = nil // scannerHostLimiter must degrade gracefully

	task, err := a.CreateLiveAuditTask(LiveAuditConfig{
		Name:         "test-live",
		ToolsScope:   []string{"proxy"},
		URLScopeMode: "everything",
		Dedup:        true,
		Options:      SiteScanOptions{MaxRequests: 60},
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.ID == "" || !task.Capturing {
		t.Fatalf("task not capturing: %+v", task)
	}
	defer a.DeleteLiveAuditTask(task.ID)

	f := &proxy.Flow{ID: 55, Scheme: "http", Host: u.Host, URL: srv.URL + "/?q=hello", Method: "GET", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><p>hello</p></html>")}}
	a.liveAuditOnFlow(f)
	a.liveAuditOnFlow(f) // duplicate must be deduped

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		items := a.GetLiveAuditItems(task.ID)
		if len(items) == 1 && (items[0].Status == "completed" || items[0].Status == "partial") {
			if items[0].Requests == 0 {
				t.Fatalf("item completed with no requests: %+v", items[0])
			}
			return
		}
		if len(items) > 1 {
			t.Fatalf("dedup failed, items=%+v", items)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("live item did not complete: %+v", a.GetLiveAuditItems(task.ID))
}

func TestLiveTaskProjectRoundTripRestoresStopped(t *testing.T) {
	a := testApp()
	a.liveTasks = map[string]*liveTaskState{
		"live-9": {
			id: "live-9", cfg: LiveAuditConfig{Name: "persisted", Dedup: true},
			status: "running", capturing: true, createdAt: 123,
			gate: &scanGate{}, queue: make(chan *proxy.Flow, 4), seen: map[string]bool{},
			items: []*LiveAuditItem{{FlowID: 5, Method: "GET", URL: "http://x.test/?q=1", Status: "queued"}},
		},
	}
	snaps := a.snapshotLiveTasks()
	if len(snaps) != 1 || snaps[0].ID != "live-9" {
		t.Fatalf("snapshot = %+v", snaps)
	}
	b := testApp()
	b.restoreLiveTasks(snaps)
	tasks := b.GetLiveAuditTasks()
	if len(tasks) != 1 || tasks[0].ID != "live-9" || tasks[0].Status != "stopped" || tasks[0].Capturing {
		t.Fatalf("restored tasks = %+v", tasks)
	}
	items := b.GetLiveAuditItems("live-9")
	if len(items) != 1 || items[0].Status != "skipped" {
		t.Fatalf("restored items = %+v", items)
	}
}
