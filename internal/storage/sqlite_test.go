package storage

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
)

func TestSQLiteWorkspacePersistenceFTSAndPruning(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "workspace.vexar.db")

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := 1; i <= 5; i++ {
		body := `{"status":"ok"}`
		if i == 3 {
			body = `{"secretToken":"vexar_fts_needle_991"}`
		}
		db.EnqueueFlow(&proxy.Flow{
			ID:         int64(i),
			Started:    time.Now(),
			Scheme:     "https",
			Method:     "POST",
			Host:       "api.example.com",
			Path:       "/v1/items",
			URL:        "https://api.example.com/v1/items",
			StatusCode: 200,
			Request: proxy.Message{
				Raw:     []byte("POST /v1/items HTTP/1.1\r\nHost: api.example.com\r\n\r\n{\"a\":1}"),
				Headers: http.Header{"Content-Type": []string{"application/json"}},
				Body:    []byte(`{"a":1}`),
			},
			Response: proxy.Message{
				Raw:     []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body),
				Headers: http.Header{"Content-Type": []string{"application/json"}},
				Body:    []byte(body),
			},
		})
	}
	db.Flush()

	if n, err := db.CountFlows(); err != nil || n != 5 {
		t.Fatalf("CountFlows = %d, err=%v", n, err)
	}
	ids, err := db.SearchFlowIDsFTS("vexar_fts_needle_991", 10)
	if err != nil || len(ids) != 1 || ids[0] != 3 {
		t.Fatalf("SearchFlowIDsFTS = %v, err=%v", ids, err)
	}
	db.UpdateAnnotation(3, "checked token", "red")
	got, ok := db.GetFlow(3)
	if !ok || got.Comment != "checked token" || got.Highlight != "red" || !strings.Contains(string(got.Response.Body), "vexar_fts_needle_991") {
		t.Fatalf("GetFlow(3) mismatch: ok=%v got=%+v", ok, got)
	}

	if err := db.PruneOldest(3); err != nil {
		t.Fatalf("PruneOldest: %v", err)
	}
	if n, err := db.CountFlows(); err != nil || n != 3 {
		t.Fatalf("after PruneOldest count=%d err=%v", n, err)
	}

	// Stream 200 Intruder results cleanly
	var iRows []IntruderResultRow
	for i := range 200 {
		iRows = append(iRows, IntruderResultRow{
			RunID: 7, Idx: i, Payloads: []string{"p"}, StatusCode: 200, Length: 42,
		})
	}
	if err := db.AppendIntruderResults(iRows); err != nil {
		t.Fatalf("AppendIntruderResults: %v", err)
	}
	page, total, err := db.ListIntruderResultsPage(7, 50, 25)
	if err != nil || total != 200 || len(page) != 25 || page[0].Idx != 50 {
		t.Fatalf("ListIntruderResultsPage total=%d len=%d err=%v", total, len(page), err)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen and verify WAL durability
	db2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer db2.Close()
	if _, ok := db2.GetFlow(5); !ok {
		t.Fatal("expected flow 5 to survive close & reopen")
	}
}

func TestLegacyMigrationCreatesBackupAndPreservesData(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "legacy.vexar.gz")
	dbPath := filepath.Join(dir, "migrated.vexar.db")

	if err := project.Save(legacy, project.File{
		Version: "2.0.0",
		Flows: []project.FlowDTO{
			project.FromFlow(&proxy.Flow{
				ID: 11, Method: "GET", Scheme: "https", Host: "a.test", Path: "/hello",
				URL: "https://a.test/hello", StatusCode: 200,
				Request:  proxy.Message{Raw: []byte("GET /hello HTTP/1.1\r\nHost: a.test\r\n\r\n")},
				Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nhi"), Body: []byte("hi")},
			}),
		},
		ScopeHosts: []string{"a.test"},
	}); err != nil {
		t.Fatal(err)
	}

	f, backup, err := MigrateLegacyProject(legacy, dbPath)
	if err != nil {
		t.Fatalf("MigrateLegacyProject: %v", err)
	}
	if _, err := os.Stat(backup); err != nil {
		t.Fatalf("expected backup file at %s: %v", backup, err)
	}
	if len(f.Flows) != 1 {
		t.Fatalf("unexpected flows len: %d", len(f.Flows))
	}
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open migrated db: %v", err)
	}
	defer db.Close()
	fl, ok := db.GetFlow(11)
	if !ok || string(fl.Response.Body) != "hi" {
		t.Fatalf("migrated flow missing/corrupt: ok=%v fl=%+v", ok, fl)
	}
	var meta project.File
	foundMeta, err := db.LoadWorkspaceJSON("project_meta", &meta)
	if err != nil || !foundMeta || len(meta.ScopeHosts) != 1 || meta.ScopeHosts[0] != "a.test" {
		t.Fatalf("project_meta restore failed: found=%v err=%v meta=%+v", foundMeta, err, meta)
	}
}

func TestSQLiteCorruptionQuarantineWALCheckpointDiskGuardAndSorting(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "corrupt.vexar.db")
	staleMigrating := dbPath + ".migrating-999"
	if err := os.WriteFile(dbPath, []byte("NOT A SQLITE DATABASE AT ALL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleMigrating, []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(dbPath); err == nil {
		t.Fatal("expected corrupted sqlite file to fail integrity check and quarantine")
	}
	quarantined, _ := filepath.Glob(dbPath + ".corrupt-*")
	if len(quarantined) != 1 {
		t.Fatalf("expected 1 quarantined file, got %v", quarantined)
	}
	if _, err := os.Stat(staleMigrating); !os.IsNotExist(err) {
		t.Fatalf("expected stale migrating file cleaned up, stat err=%v", err)
	}

	cleanPath := filepath.Join(dir, "clean.vexar.db")
	if err := checkDiskSpace(cleanPath, math.MaxUint64); err == nil {
		t.Fatal("expected checkDiskSpace with MaxUint64 threshold to reject")
	}

	db, err := Open(cleanPath)
	if err != nil {
		t.Fatalf("Open clean: %v", err)
	}
	defer db.Close()
	for i := 1; i <= 5; i++ {
		db.EnqueueFlow(&proxy.Flow{
			ID: int64(i), Started: time.Now(), Scheme: "https", Method: "GET",
			Host: fmt.Sprintf("h%d.test", 6-i), Path: "/", URL: "https://test/",
			StatusCode: 200 + i*10,
			Request:    proxy.Message{Raw: []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")},
			Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("x", i*100)), Body: []byte(strings.Repeat("x", i*100))},
		})
	}
	db.Flush()

	checkpointed, err := db.CheckpointWALIfOver(1)
	if err != nil {
		t.Fatalf("CheckpointWALIfOver: %v", err)
	}
	_ = checkpointed

	sorted, err := db.ListFlowsPageSorted(0, 10, "status", "asc")
	if err != nil || len(sorted) != 5 || sorted[0].StatusCode != 210 || sorted[4].StatusCode != 250 {
		t.Fatalf("ListFlowsPageSorted asc failed: len=%d err=%v", len(sorted), err)
	}
}

func TestSQLiteSubprocessSIGKILLCrashRecovery(t *testing.T) {
	if target := os.Getenv("VEXAR_SQLITE_CRASH_TEST_DB"); target != "" {
		db, err := Open(target)
		if err != nil {
			os.Exit(2)
		}
		for i := int64(1); i <= 150; i++ {
			db.EnqueueFlow(&proxy.Flow{
				ID: i, Started: time.Now(), Scheme: "https", Method: "GET",
				Host: "crash.test", Path: "/p", URL: "https://crash.test/p", StatusCode: 200,
				Request:  proxy.Message{Raw: []byte("GET /p HTTP/1.1\r\nHost: crash.test\r\n\r\n")},
				Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok"), Body: []byte("ok")},
			})
		}
		db.Flush()
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		return
	}

	dbPath := filepath.Join(t.TempDir(), "sigkill.vexar.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestSQLiteSubprocessSIGKILLCrashRecovery$")
	cmd.Env = append(os.Environ(), "VEXAR_SQLITE_CRASH_TEST_DB="+dbPath)
	_ = cmd.Run() // Expected SIGKILL non-zero exit

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen after SIGKILL failed: %v", err)
	}
	defer db.Close()
	cnt, err := db.CountFlows()
	if err != nil || cnt != 150 {
		t.Fatalf("expected 150 flushed flows to survive SIGKILL WAL recovery, got cnt=%d err=%v", cnt, err)
	}
}

func BenchmarkFTS5LargeHistory(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "bench.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()

	const total = 100000
	batch := make([]*proxy.Flow, 0, 1000)
	for i := 1; i <= total; i++ {
		body := `{"status":"ok","item":"standard"}`
		if i == 77777 {
			body = `{"token":"vexar_fts_100k_target_needle"}`
		}
		batch = append(batch, &proxy.Flow{
			ID: int64(i), Started: time.Now(), Scheme: "https", Method: "GET",
			Host: "bench.example", Path: "/api/items", URL: "https://bench.example/api/items", StatusCode: 200,
			Request:  proxy.Message{Raw: []byte("GET /api/items HTTP/1.1\r\nHost: bench.example\r\n\r\n")},
			Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n" + body), Body: []byte(body)},
		})
		if len(batch) == 1000 {
			if err := db.insertFlowsBatch(batch); err != nil {
				b.Fatal(err)
			}
			batch = batch[:0]
		}
	}

	for b.Loop() {
		ids, err := db.SearchFlowIDsFTS("vexar_fts_100k_target_needle", 50)
		if err != nil || len(ids) != 1 || ids[0] != 77777 {
			b.Fatalf("SearchFlowIDsFTS(100k) = %v, err=%v", ids, err)
		}
	}
}
