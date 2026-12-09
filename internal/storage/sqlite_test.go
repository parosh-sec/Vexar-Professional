package storage

import (
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/history"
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
	if err := db.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	checkpointed, err := db.CheckpointWALIfOver(1)
	if err != nil {
		t.Fatalf("CheckpointWALIfOver: %v", err)
	}
	_ = checkpointed

	summaries, err := db.ListFlowSummaries(2)
	if err != nil || len(summaries) != 5 {
		t.Fatalf("ListFlowSummaries failed: len=%d err=%v", len(summaries), err)
	}
	if len(summaries[0].Response.Raw) != 0 || len(summaries[4].Response.Raw) == 0 {
		t.Fatalf("expected lazy summaries for older rows and full payloads for recent 2 rows: oldLen=%d newLen=%d", len(summaries[0].Response.Raw), len(summaries[4].Response.Raw))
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
		if p, err := os.FindProcess(os.Getpid()); err == nil {
			_ = p.Kill()
		}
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

func TestSQLiteBusyDoesNotQuarantineHealthyDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "locked.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	db.EnqueueFlow(&proxy.Flow{
		ID: 1, Started: time.Now(), Scheme: "https", Method: "GET", Host: "lock.test", Path: "/", URL: "https://lock.test/",
		StatusCode: 200,
		Request:    proxy.Message{Raw: []byte("GET / HTTP/1.1\r\nHost: lock.test\r\n\r\n")},
		Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok"), Body: []byte("ok")},
	})
	if err := db.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Simulate an exclusive external SQLite lock held by another connection/process.
	ext, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()
	if _, err := ext.Exec("BEGIN EXCLUSIVE;"); err != nil {
		t.Fatalf("BEGIN EXCLUSIVE: %v", err)
	}

	// Second Open under contention MUST return busy/locked error and MUST NOT rename/quarantine dbPath!
	if db2, err2 := Open(dbPath); err2 == nil {
		_ = db2.Close()
		t.Fatal("expected second Open under exclusive lock to fail with busy error")
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected original database file to remain untouched on busy lock, got: %v", err)
	}
	if corrupts, _ := filepath.Glob(dbPath + ".corrupt-*"); len(corrupts) > 0 {
		t.Fatalf("busy contention must never quarantine healthy database: %v", corrupts)
	}
	_, _ = ext.Exec("ROLLBACK;")
	_ = db.Close()

	// Reopening original file works cleanly with data preserved.
	dbReopen, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen after contention: %v", err)
	}
	defer dbReopen.Close()
	if cnt, err := dbReopen.CountFlows(); err != nil || cnt != 1 {
		t.Fatalf("expected 1 preserved flow, got cnt=%d err=%v", cnt, err)
	}
}

func TestSQLiteWriteFailurePropagatesAndRetainsBatch(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "write_err.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	var errNotified atomic.Int32
	db.SetOnWriteError(func(err error) {
		if err != nil {
			errNotified.Add(1)
		}
	})
	if _, err := db.sql.Exec(`CREATE TRIGGER deny_flows BEFORE INSERT ON flows BEGIN SELECT RAISE(ABORT, 'disk write rejected'); END;`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	db.EnqueueFlow(&proxy.Flow{
		ID: 42, Started: time.Now(), Scheme: "https", Method: "GET", Host: "err.test", Path: "/", URL: "https://err.test/",
		StatusCode: 200,
		Request:    proxy.Message{Raw: []byte("GET / HTTP/1.1\r\nHost: err.test\r\n\r\n")},
		Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok"), Body: []byte("ok")},
	})
	if err := db.Flush(); err == nil {
		t.Fatal("expected Flush to return write failure triggered on INSERT")
	}
	if db.LastWriteError() == nil || errNotified.Load() == 0 {
		t.Fatalf("expected recorded write error + callback, got err=%v callbacks=%d", db.LastWriteError(), errNotified.Load())
	}

	// Remove trigger; retained failed batch must recover and flush on next Flush!
	if _, err := db.sql.Exec(`DROP TRIGGER deny_flows;`); err != nil {
		t.Fatal(err)
	}
	if err := db.Flush(); err != nil {
		t.Fatalf("expected retry Flush to succeed after trigger dropped, got: %v", err)
	}
	if cnt, err := db.CountFlows(); err != nil || cnt != 1 {
		t.Fatalf("expected retained flow 42 to flush once recovered, got cnt=%d err=%v", cnt, err)
	}
}

func TestSQLiteLargeBodyTailSearchCompleteness(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "large_tail.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	store := history.New(0)
	store.AttachBackend(db)

	tailBody := strings.Repeat("A", 530000) + "VEXAR_TAIL_MARKER_991"
	store.Add(&proxy.Flow{
		ID: 1, Started: time.Now(), Scheme: "https", Method: "GET", Host: "tail.test", Path: "/big", URL: "https://tail.test/big",
		StatusCode: 200,
		Request:    proxy.Message{Raw: []byte("GET /big HTTP/1.1\r\nHost: tail.test\r\n\r\n")},
		Response:   proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n" + tailBody), Body: []byte(tailBody)},
	})
	page := store.ListPage(history.Filter{Text: "VEXAR_TAIL_MARKER_991", SearchBodies: true}, 0, 50)
	if page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].ID != 1 {
		t.Fatalf("expected tail search past 512 KiB to match with SQLite attached, got %+v", page)
	}
}

func TestSQLitePersistsEmptyAndErrorFlowsWithoutNullConstraintError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "empty_resp.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// Failed/aborted flow (no response bytes received) and completely empty flow.
	db.EnqueueFlow(&proxy.Flow{
		ID: 101, Started: time.Now(), Scheme: "https", Method: "GET",
		Host: "down.test:443", Path: "/fail", URL: "https://down.test:443/fail",
		StatusCode: 0, Error: "dial tcp: connection refused",
		Request:  proxy.Message{Raw: []byte("GET /fail HTTP/1.1\r\nHost: down.test\r\n\r\n")},
		Response: proxy.Message{}, // nil RespRaw, RespHeaders, RespBody
	})
	db.EnqueueFlow(&proxy.Flow{
		ID: 102, Started: time.Now(), Scheme: "http", Method: "GET",
		Host: "empty.test:80", Path: "/", URL: "http://empty.test:80/",
		Request:  proxy.Message{},
		Response: proxy.Message{},
	})
	if err := db.Flush(); err != nil {
		t.Fatalf("Flush failed with constraint/SQL error on empty response flow: %v", err)
	}
	if res := gzipBytes(nil); res == nil {
		t.Fatal("gzipBytes(nil) must return non-nil empty slice for NOT NULL BLOB columns")
	}
	if err := db.SaveWorkspaceJSON("empty_slice", []string{}); err != nil {
		t.Fatalf("SaveWorkspaceJSON failed: %v", err)
	}

	got, ok := db.GetFlow(101)
	if !ok || got.Error != "dial tcp: connection refused" || len(got.Response.Raw) != 0 {
		t.Fatalf("unexpected GetFlow(101): ok=%v flow=%+v", ok, got)
	}
	all, err := db.ListFlows()
	if err != nil || len(all) != 2 {
		t.Fatalf("ListFlows = (%d, %v), want 2", len(all), err)
	}
}

func TestSQLiteIsolatesBatchPoisonConstraintFromHealthyFlows(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "poison.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// Simulate a constraint failure specifically for flow ID 666 (leaving other IDs healthy).
	if _, err := db.sql.Exec(`CREATE TRIGGER deny_poison BEFORE INSERT ON flows WHEN NEW.id = 666 BEGIN SELECT RAISE(ABORT, 'SQLITE_CONSTRAINT test poison row'); END;`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	db.EnqueueFlow(&proxy.Flow{
		ID: 1, Started: time.Now(), Scheme: "https", Method: "GET", Host: "ok1.test", Path: "/", URL: "https://ok1.test/",
		StatusCode: 200, Request: proxy.Message{Raw: []byte("GET / HTTP/1.1\r\n\r\n")}, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n1")},
	})
	db.EnqueueFlow(&proxy.Flow{
		ID: 666, Started: time.Now(), Scheme: "https", Method: "GET", Host: "bad.test", Path: "/", URL: "https://bad.test/",
		StatusCode: 200, Request: proxy.Message{Raw: []byte("GET / HTTP/1.1\r\n\r\n")}, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nbad")},
	})
	db.EnqueueFlow(&proxy.Flow{
		ID: 2, Started: time.Now(), Scheme: "https", Method: "GET", Host: "ok2.test", Path: "/", URL: "https://ok2.test/",
		StatusCode: 200, Request: proxy.Message{Raw: []byte("GET / HTTP/1.1\r\n\r\n")}, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n2")},
	})

	// Flush returns the poison error on attempt 1, yet both healthy flows 1 and 2 must be persisted cleanly.
	if err := db.Flush(); err == nil {
		t.Fatal("expected poison error reported on Flush")
	}
	// After 5 retries poison row 666 is evicted, so enqueueing healthy flow 3 flushes cleanly.
	for range 5 {
		_ = db.Flush()
	}
	db.EnqueueFlow(&proxy.Flow{
		ID: 3, Started: time.Now(), Scheme: "https", Method: "GET", Host: "ok3.test", Path: "/", URL: "https://ok3.test/",
		StatusCode: 200, Request: proxy.Message{Raw: []byte("GET / HTTP/1.1\r\n\r\n")}, Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n3")},
	})
	if err := db.Flush(); err != nil {
		t.Fatalf("expected subsequent healthy Flush to succeed cleanly, got: %v", err)
	}
	cnt, err := db.CountFlows()
	if err != nil || cnt != 3 {
		t.Fatalf("expected all 3 healthy flows persisted despite poison row 666, got cnt=%d err=%v", cnt, err)
	}
}

func TestEnqueueFlowCloseRaceAndPrivateFilePerms(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "race-perms.vexar.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(dbPath)
		if err != nil {
			t.Fatalf("stat db: %v", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("expected private 0600 db perms, got %o", info.Mode().Perm())
		}
	}

	snapPath := filepath.Join(dir, "snap.vexar.db")
	if err := db.ExportSnapshot(snapPath); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(snapPath)
		if err != nil {
			t.Fatalf("stat snapshot: %v", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("expected private 0600 snapshot perms, got %o", info.Mode().Perm())
		}
	}

	// Concurrent writers racing Close must never panic with send on closed channel.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 200 {
				id := int64(worker*1000 + i + 1)
				db.EnqueueFlow(&proxy.Flow{
					ID: id, Started: time.Now(), Scheme: "https", Method: "GET", Host: "race.test", Path: "/",
					URL: "https://race.test/", StatusCode: 200,
					Request:  proxy.Message{Raw: []byte("GET / HTTP/1.1\r\n\r\n")},
					Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nok")},
				})
			}
		}(g)
	}
	time.Sleep(5 * time.Millisecond)
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()
}

func TestSQLiteFTSIndexesMethodHostPathAndGetFlowsBatch(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "batch.vexar.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	for i := int64(1); i <= 3; i++ {
		db.EnqueueFlow(&proxy.Flow{
			ID: i, Started: time.Now(), Scheme: "https", Method: "POST", Host: "api.example.com", Path: fmt.Sprintf("/v%d/pay", i),
			URL: fmt.Sprintf("https://api.example.com/v%d/pay", i), StatusCode: 201,
			Request:  proxy.Message{Raw: []byte("POST /pay HTTP/1.1\r\n\r\n")},
			Response: proxy.Message{Raw: []byte("HTTP/1.1 201 Created\r\n\r\nok")},
		})
	}
	ids, err := db.SearchFlowIDsFTS("POST api.example.com", 0)
	if err != nil {
		t.Fatalf("SearchFlowIDsFTS: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("expected all 3 flows indexed for Method+Host+Path search, got %v", ids)
	}
	batch := db.GetFlows([]int64{1, 3})
	if len(batch) != 2 || batch[1].Path != "/v1/pay" || batch[3].Path != "/v3/pay" {
		t.Fatalf("unexpected GetFlows batch result: %+v", batch)
	}
}
