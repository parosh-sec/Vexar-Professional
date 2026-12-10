package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestRequestScanJobAppearsAndCompletes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ordinary response"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	a := testApp()
	a.SetScope(ScopeConfig{Hosts: []string{u.Hostname()}})
	a.store.Add(&proxy.Flow{ID: 42, Scheme: "http", Host: u.Host, URL: srv.URL + "/?q=hello",
		Request: proxy.Message{Raw: []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")}})
	if err := a.ActiveScanWithOptions(42, SingleScanOptions{MaxRequests: 40}); err != nil {
		t.Fatal(err)
	}
	jobs := a.GetActiveScanJobs()
	if len(jobs) != 1 || jobs[0].FlowID != 42 || jobs[0].Status != "running" {
		t.Fatalf("job not visible immediately: %+v", jobs)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job := a.GetActiveScanJobs()[0]
		if job.Status != "running" && job.Status != "stopping" {
			if job.TotalSteps == 0 || job.Requests == 0 || len(a.GetScanActivity()) == 0 || a.GetScanActivity()[0].ID == 0 {
				t.Fatalf("missing progress or activity: %+v", job)
			}
			if len(a.GetScanTraffic()) != job.Requests {
				t.Fatalf("logged %d exchanges for %d requests", len(a.GetScanTraffic()), job.Requests)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan did not finish")
}

func TestTwoScansOfSameFlowRunIndependently(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ordinary response"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	a := testApp()
	a.SetScope(ScopeConfig{Hosts: []string{u.Hostname()}})
	a.store.Add(&proxy.Flow{ID: 77, Scheme: "http", Host: u.Host, URL: srv.URL + "/?q=hello",
		Request: proxy.Message{Raw: []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")}})

	if err := a.ActiveScanWithOptions(77, SingleScanOptions{MaxRequests: 40}); err != nil {
		t.Fatal(err)
	}
	if err := a.ActiveScanWithOptions(77, SingleScanOptions{MaxRequests: 40}); err != nil {
		t.Fatal(err)
	}
	jobs := a.GetActiveScanJobs()
	if len(jobs) != 2 {
		t.Fatalf("expected 2 independent jobs for one flow, got %+v", jobs)
	}
	if jobs[0].ID == "" || jobs[0].ID == jobs[1].ID {
		t.Fatalf("job ids collide or empty: %+v", jobs)
	}
	// Traffic must be attributable per job.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		jobs = a.GetActiveScanJobs()
		done := true
		for _, j := range jobs {
			if j.Status == "running" || j.Status == "stopping" {
				done = false
			}
		}
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	perJob := map[string]int{}
	for _, e := range a.GetScanTraffic() {
		perJob[e.JobID]++
	}
	for _, j := range jobs {
		if perJob[j.ID] == 0 {
			t.Fatalf("job %s has no attributed traffic; counts=%v jobs=%+v", j.ID, perJob, jobs)
		}
	}
}
