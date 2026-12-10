package main

import (
	"path/filepath"
	"testing"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
)

func TestScanStateProjectRoundTrip(t *testing.T) {
	a := testApp()
	a.activeScanJobs = map[string]*ActiveScanJob{"scan-7": {ID: "scan-7", FlowID: 7, Status: "running", URL: "http://target.test/", StartedAt: 10}}
	a.logScan("request", 7, "probe started")
	a.intruderConfig = IntruderConfig{Type: "sniper", Host: "target.test", Template: "GET /?q=§x§ HTTP/1.1\r\nHost: target.test\r\n\r\n"}
	a.intruderStatus = "completed"
	a.siteScanJob = &SiteScanJob{Host: "target.test", Status: "running", Done: 2, Total: 5, Requests: 14}
	a.intruderResults = []intruder.Result{{Index: 0, Payloads: []string{"admin"}, StatusCode: 200, Length: 12}}
	id := a.recordScanTraffic("request", 7, "Reflection", []byte("GET / HTTP/1.1\r\n\r\n"), &proxy.Flow{StatusCode: 200, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n")}})
	state, err := a.snapshotScanState()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "session.vexar.json")
	if err := project.Save(path, project.File{ScanState: state}); err != nil {
		t.Fatal(err)
	}
	loaded, err := project.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	b := testApp()
	if err := b.restoreScanState(loaded.ScanState); err != nil {
		t.Fatal(err)
	}
	jobs := b.GetActiveScanJobs()
	if len(jobs) != 1 || jobs[0].Status != "stopped" {
		t.Fatalf("restored jobs: %+v", jobs)
	}
	if len(b.GetScanActivity()) != 1 || b.GetScanActivity()[0].Message != "probe started" {
		t.Fatal("activity missing after restore")
	}
	if got := b.GetIntruderResultsPage(0, 10); got.Total != 1 || len(got.Results) != 1 || got.Results[0].Payloads[0] != "admin" {
		t.Fatalf("intruder results missing: %+v", got)
	}
	if b.GetIntruderSession().Config.Host != "target.test" {
		t.Fatal("intruder config missing")
	}
	if site := b.GetSiteScanJob(); site == nil || site.Status != "stopped" || site.Requests != 14 {
		t.Fatalf("site audit job missing: %+v", site)
	}
	entry, err := b.GetScanTrafficEntry(id)
	if err != nil || entry.StatusCode != 200 || entry.RequestRaw == "" {
		t.Fatalf("traffic missing after restore: %+v, %v", entry, err)
	}
	if err := b.restoreScanState([]byte("invalid gzip")); err == nil {
		t.Fatal("accepted corrupt scan state")
	}
	if _, err := b.GetScanTrafficEntry(id); err != nil {
		t.Fatal("corrupt restore modified existing state")
	}
}
