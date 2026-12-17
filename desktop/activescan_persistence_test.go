package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/storage"
)

func TestDesktopActiveScanServiceAndPersistence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VEXAR_DATA_DIR", dir)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; MySQL"))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	dbPath := filepath.Join(dir, "project.db")
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app.store.AttachBackend(db)

	rawReq := fmt.Sprintf("GET /item?id=1 HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer secret-token-1234\r\n\r\n", u.Host)
	f1 := &proxy.Flow{
		Scheme: "http", Host: u.Host, Method: "GET", Path: "/item?id=1", URL: srv.URL + "/item?id=1",
		Request: proxy.Message{Raw: []byte(rawReq)},
	}
	app.store.Add(f1)
	f2 := &proxy.Flow{
		Scheme: "http", Host: u.Host, Method: "GET", Path: "/item?id=2", URL: srv.URL + "/item?id=2",
		Request: proxy.Message{Raw: []byte(strings.Replace(rawReq, "id=1", "id=2", 1))},
	}
	app.store.Add(f2)

	// ConsolidateScanFlows collapses f1 and f2 (same method, host, path, query key).
	dedup := app.ConsolidateScanFlows([]int64{f1.ID, f2.ID})
	if len(dedup) != 1 || dedup[0] != f1.ID {
		t.Fatalf("ConsolidateScanFlows: got %v, want [%d]", dedup, f1.ID)
	}

	// PreviewScanPoints returns discovered query point and in_scope status.
	prev, err := app.PreviewScanPoints("", []int64{f1.ID}, activescan.Config{})
	if err != nil || len(prev) != 1 || len(prev[0].Points) == 0 {
		t.Fatalf("PreviewScanPoints: len=%d err=%v", len(prev), err)
	}

	scanID, err := app.StartActiveScan(activescan.Config{
		FlowIDs: []int64{f1.ID},
		Preset:  "lightweight",
		Checks:  []string{"sqli"},
		PoolID:  "standard",
	})
	if err != nil {
		t.Fatalf("StartActiveScan: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	var snap activescan.TaskSnapshot
	for time.Now().Before(deadline) {
		snap, err = app.GetActiveScanDetail(scanID)
		if err == nil && activescan.IsTerminalStatus(snap.Task.Status) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !activescan.IsTerminalStatus(snap.Task.Status) {
		t.Fatalf("scan did not complete in time; status=%s stage=%s", snap.Task.Status, snap.Task.Stage)
	}
	if snap.Task.Counters.RequestsDispatched == 0 {
		t.Fatalf("expected RequestsDispatched > 0, got %+v", snap.Task.Counters)
	}

	page, err := app.ListScanTransactions(scanID, "", "", "", "", "", "", 0, 50, 0)
	if err != nil || page.Total == 0 || len(page.Items) == 0 {
		t.Fatalf("ListScanTransactions: total=%d len=%d err=%v", page.Total, len(page.Items), err)
	}

	// Verify sensitive header masking vs unmasking.
	maskedTx, err := app.GetScanTransaction(scanID, page.Items[0].TxID, false)
	if err != nil {
		t.Fatalf("GetScanTransaction masked: %v", err)
	}
	if strings.Contains(maskedTx.RawRequest, "secret-token-1234") {
		t.Fatalf("expected Authorization token masked when unmask=false")
	}
	unmaskedTx, err := app.GetScanTransaction(scanID, page.Items[0].TxID, true)
	if err != nil {
		t.Fatalf("GetScanTransaction unmasked: %v", err)
	}
	if !strings.Contains(unmaskedTx.RawRequest, "secret-token-1234") {
		t.Fatalf("expected Authorization token visible when unmask=true")
	}

	// AddFlowsToScan starts a child task inheriting configuration.
	childID, err := app.AddFlowsToScan(scanID, []int64{f2.ID})
	if err != nil || childID == "" || childID == scanID {
		t.Fatalf("AddFlowsToScan: childID=%q err=%v", childID, err)
	}

	childDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(childDeadline) {
		cs, err := app.GetActiveScanDetail(childID)
		if err == nil && activescan.IsTerminalStatus(cs.Task.Status) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	_ = db.Close()

	db2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen DB: %v", err)
	}
	defer db2.Close()

	app2, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp2: %v", err)
	}
	app2.store.AttachBackend(db2)

	restored := app2.ListActiveScans()
	if len(restored) < 2 {
		t.Fatalf("expected >= 2 persisted scans after restart, got %d", len(restored))
	}
	restoredDetail, err := app2.GetActiveScanDetail(scanID)
	if err != nil || restoredDetail.Task.ID != scanID || len(restoredDetail.AuditItems) == 0 {
		t.Fatalf("GetActiveScanDetail after restart failed: err=%v detail=%+v", err, restoredDetail.Task)
	}
	restoredPage, err := app2.ListScanTransactions(scanID, "", "", "", "", "", "", 0, 50, 0)
	if err != nil || restoredPage.Total == 0 {
		t.Fatalf("ListScanTransactions after restart failed: total=%d err=%v", restoredPage.Total, err)
	}
}
