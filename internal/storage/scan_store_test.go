package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/activescan"
)

func TestScanPersistenceAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "scan_persist.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	now := time.Now().UnixMilli()
	task := activescan.Task{
		ID:       "scan-42",
		Name:     "SQLi Audit",
		Target:   "app.local",
		ScanType: "audit_messages",
		Status:   activescan.StatusCompleted,
		Stage:    activescan.StatusCompleted,
		Preset:   "balanced",
		Counters: activescan.TaskCounters{
			ChecksSelected:     1,
			RequestsDispatched: 2,
			ResponsesReceived:  2,
		},
		CreatedAt: now,
		StartedAt: now,
	}
	cfg := activescan.Config{
		Preset: "balanced",
		Checks: []string{"sqli"},
		PoolID: "standard",
	}
	if err := db.SaveScanTask(task, cfg); err != nil {
		t.Fatalf("SaveScanTask: %v", err)
	}

	item := activescan.AuditItem{
		ID:         "item-1",
		TaskID:     task.ID,
		FlowID:     7,
		Method:     "GET",
		URL:        "http://app.local/items?id=1",
		Host:       "app.local",
		Scheme:     "http",
		RawRequest: "GET /items?id=1 HTTP/1.1\r\nHost: app.local\r\n\r\n",
		BaseStatus: 200,
		Status:     "completed",
		Points: []activescan.InsertionPoint{
			{ID: "pt-1", Location: "query", Name: "id", BaseValue: "1", Selected: true, Mutable: true},
		},
		CreatedAt: now,
	}
	if err := db.SaveScanAuditItem(item); err != nil {
		t.Fatalf("SaveScanAuditItem: %v", err)
	}

	tx1 := activescan.ScanTransaction{
		TxID:        1,
		TaskID:      task.ID,
		AuditItemID: item.ID,
		Timestamp:   now,
		Method:      "GET",
		URL:         "http://app.local/items?id=1%27",
		Host:        "app.local",
		CheckID:     "sqli",
		CheckTitle:  "SQL Injection",
		PointID:     "pt-1",
		PointType:   "query",
		PointName:   "id",
		Payload:     "'",
		Phase:       "active",
		RawRequest:  "GET /items?id=1%27 HTTP/1.1\r\nHost: app.local\r\n\r\n",
		RawResponse: "HTTP/1.1 500 Internal Server Error\r\n\r\nSQL syntax error",
		Status:      500,
		DurationMs:  12,
		State:       "received",
		BytesSent:   48,
		BytesRecv:   54,
	}
	tx2 := activescan.ScanTransaction{
		TxID:       2,
		TaskID:     task.ID,
		Timestamp:  now + 5,
		Method:     "POST",
		URL:        "http://app.local/login",
		Host:       "app.local",
		CheckID:    "xss",
		CheckTitle: "XSS",
		Phase:      "baseline",
		RawRequest: "POST /login HTTP/1.1\r\nHost: app.local\r\n\r\n",
		Status:     200,
		DurationMs: 4,
		State:      "timeout",
		Error:      "context deadline exceeded",
	}
	if err := db.InsertScanTransaction(tx1); err != nil {
		t.Fatalf("InsertScanTransaction tx1: %v", err)
	}
	if err := db.InsertScanTransaction(tx2); err != nil {
		t.Fatalf("InsertScanTransaction tx2: %v", err)
	}

	if err := db.InsertScanEvent(activescan.ScanEvent{
		ID: 1, TaskID: task.ID, Timestamp: now, Kind: "task_completed", Level: "info", Message: "Completed",
	}); err != nil {
		t.Fatalf("InsertScanEvent: %v", err)
	}
	if err := db.InsertScanAuditEntry(activescan.ScanAuditEntry{
		ID: 1, TaskID: task.ID, Timestamp: now, Action: "finding_created", FindingRuleID: "active-sqli",
		Title: "SQL Injection", Severity: "high", Confidence: "firm", TxID: 1,
	}); err != nil {
		t.Fatalf("InsertScanAuditEntry: %v", err)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen DB to verify persistence across restart
	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	snaps, err := reopened.ListScanTasks(10)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("ListScanTasks: len=%d err=%v", len(snaps), err)
	}
	if snaps[0].Task.ID != "scan-42" || snaps[0].Config.Preset != "balanced" || snaps[0].Task.Counters.RequestsDispatched != 2 {
		t.Fatalf("unexpected task snapshot: %+v", snaps[0])
	}

	items, err := reopened.ListScanAuditItems(task.ID)
	if err != nil || len(items) != 1 || len(items[0].Points) != 1 {
		t.Fatalf("ListScanAuditItems: %+v err=%v", items, err)
	}

	txs, total, err := reopened.ListScanTransactions(task.ID, "SQL", "app.local", "GET", "sqli", "active", "received", 500, 50, 0)
	if err != nil || total != 1 || len(txs) != 1 || txs[0].TxID != 1 {
		t.Fatalf("filtered ListScanTransactions: total=%d len=%d err=%v", total, len(txs), err)
	}
	gotTx, ok, err := reopened.GetScanTransaction(task.ID, 1)
	if err != nil || !ok || gotTx.Payload != "'" {
		t.Fatalf("GetScanTransaction: ok=%v err=%v tx=%+v", ok, err, gotTx)
	}

	evs, err := reopened.ListScanEvents(task.ID, 10)
	if err != nil || len(evs) != 1 || evs[0].Kind != "task_completed" {
		t.Fatalf("ListScanEvents: %+v err=%v", evs, err)
	}
	logs, err := reopened.ListScanAuditLog(task.ID, 10)
	if err != nil || len(logs) != 1 || logs[0].TxID != 1 {
		t.Fatalf("ListScanAuditLog: %+v err=%v", logs, err)
	}
}
