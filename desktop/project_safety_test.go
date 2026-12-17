package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vexar/vexar/internal/har"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
)

func reviewFixture(t testing.TB, n int) *App {
	t.Helper()
	a := &App{store: history.New(n + 100), rep: repeater.New(false), rules: rules.NewSet(), scanner: scanner.New()}
	t.Cleanup(a.closeWorkspaceDB)
	for i := 1; i <= n; i++ {
		a.store.Add(&proxy.Flow{ID: int64(i), Method: "GET", Scheme: "https", Host: "example.invalid", URL: fmt.Sprintf("https://example.invalid/local/%d", i), Path: "/local", StatusCode: 200})
	}
	return a
}

func TestReviewFileSafety(t *testing.T) {
	for _, kind := range []string{"HAR", "JSON", "trailing JSON"} {
		t.Run(kind, func(t *testing.T) {
			a := reviewFixture(t, 1)
			var err error
			if kind == "HAR" {
				err = a.importHARData([]byte("{}"))
			} else {
				p := filepath.Join(t.TempDir(), "example.json")
				data := "{}"
				if kind == "trailing JSON" {
					data = `{"version":"2","flows":[]} trailing`
				}
				if e := os.WriteFile(p, []byte(data), 0600); e != nil {
					t.Fatal(e)
				}
				err = a.loadProjectFrom(p)
			}
			t.Logf("error=%v, before=1, after=%d", err, a.store.Len())
			if err == nil || a.store.Len() != 1 {
				t.Error("expected wrong file to be rejected and current work preserved")
			}
		})
	}
	t.Run("unrelated SQLite", func(t *testing.T) {
		a := reviewFixture(t, 1)
		p := filepath.Join(t.TempDir(), "other.db")
		db, err := sql.Open("sqlite", p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec("CREATE TABLE unrelated (n INTEGER); PRAGMA user_version=77;"); err != nil {
			t.Fatal(err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
		err = a.loadProjectFrom(p)
		db, err2 := sql.Open("sqlite", "file:"+p+"?mode=ro")
		if err2 != nil {
			t.Fatal(err2)
		}
		defer db.Close()
		var v, added int
		if e := db.QueryRow("PRAGMA user_version").Scan(&v); e != nil {
			t.Fatal(e)
		}
		if e := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='flows'").Scan(&added); e != nil {
			t.Fatal(e)
		}
		t.Logf("error=%v, before=1, after=%d, original user_version 77 -> %d, original has flows table=%d", err, a.store.Len(), v, added)
		if err == nil || v != 77 || added != 0 || a.store.Len() != 1 {
			t.Error("expected unrelated database untouched and current work preserved")
		}
	})
}

func BenchmarkReviewFingerprint(b *testing.B) {
	for _, n := range []int{10000, 100000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			a := reviewFixture(b, n)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := a.projectFingerprint(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestProjectRejectedMetadataAndConcurrentChanges(t *testing.T) {
	a := reviewFixture(t, 1)
	a.markProjectClean()
	before, err := a.projectFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "session.json")
	if err = os.WriteFile(path, []byte(`{"version":"2","flows":[],"sessionRules":[{"name":""}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err = a.loadProjectFrom(path); err == nil {
		t.Fatal("invalid metadata was accepted")
	}
	if dirty, e := a.HasUnsavedProjectChanges(nil); e != nil || dirty || a.store.Len() != 1 {
		t.Fatal("rejected project changed workspace")
	}
	if err = os.WriteFile(path, []byte(`{"flows":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	a.store.Annotate(1, "unsaved", "")
	if dirty, e := a.HasUnsavedProjectChanges(nil); e != nil || !dirty {
		t.Fatal("annotation did not mark workspace dirty")
	}
	if err = a.openProjectFrom(path, &before); err == nil || a.store.Len() != 1 {
		t.Fatal("overwrote concurrent edits")
	}
	if err = a.loadProjectFrom(path); err != nil || a.store.Len() != 0 {
		t.Fatalf("valid empty legacy file: %v", err)
	}
}

func TestProjectCopiedFromReadOnlySource(t *testing.T) {
	root := t.TempDir()
	t.Setenv("VEXAR_DATA_DIR", root)
	a := reviewFixture(t, 1)
	path := filepath.Join(root, "example #1?.vexar.db")
	// The path for initial writes is deliberately ordinary. Then exercise
	// URI escaping in the read-only opener.
	original := filepath.Join(root, "original.db")
	if err := a.saveProjectTo(original); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		path = filepath.Join(root, "example #1.vexar.db")
	}
	if err := os.Rename(original, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0600)
	snapshot, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.loadProjectFrom(path); err != nil {
		t.Fatal(err)
	}
	a.store.Clear()
	a.closeWorkspaceDB()
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Errorf("source sidecar created: %s", suffix)
		}
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(snapshot, current) {
		t.Fatal("original content changed")
	}
}

func TestProjectHARReplacementIsIsolated(t *testing.T) {
	a := reviewFixture(t, 1)
	a.AddTarget("old.example")
	a.markProjectClean()
	if err := a.importHARData([]byte(`{"log":{"version":"1.2","entries":[]}}`)); err != nil {
		t.Fatal(err)
	}
	if len(a.GetScope().Hosts) != 0 || a.store.Len() != 0 {
		t.Fatal("old project carried over to HAR")
	}
	if dirty, err := a.HasUnsavedProjectChanges(nil); err != nil || !dirty {
		t.Fatal("import must prompt for save")
	}
}

func TestProjectAtomicExport(t *testing.T) {
	a := reviewFixture(t, 2)
	root := t.TempDir()
	path := filepath.Join(root, "output")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.exportHistoryAt(path, []int64{1, 99}, 0); err == nil {
		t.Fatal("missing record was silently skipped")
	}
	if err := a.exportHistoryAt(path, []int64{1}, 1); err == nil {
		t.Fatal("accepted a different workspace generation")
	}
	f, err := newExportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a.historyExport.file = f
	a.historyExport.token = "temporary"
	if err = a.AppendHistoryFile("invalid", "invalid"); err == nil {
		t.Fatal("accepted stale token")
	}
	if err = a.AppendHistoryFile("temporary", "partial"); err != nil {
		t.Fatal(err)
	}
	if _, err = a.FinishHistoryFile("temporary", false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "original" {
		t.Fatal("incomplete export replaced destination")
	}
	if list, err := os.ReadDir(root); err != nil || len(list) != 1 {
		t.Fatal("temporary file remained")
	}
	if err := a.exportHistoryAt(path, []int64{2, 1}, 0); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flows, err := har.Unmarshal(b)
	if err != nil || len(flows) != 2 || flows[0].URL != "https://example.invalid/local/2" {
		t.Fatalf("bad export: %v", err)
	}
}

func TestProjectRecoveryCopiesOnlyHistory(t *testing.T) {
	t.Setenv("VEXAR_DATA_DIR", t.TempDir())
	source := reviewFixture(t, 0)
	source.initWorkspaceDB()
	db := source.getWorkspaceDB()
	if db == nil {
		t.Fatal("no session database")
	}
	source.store.Add(&proxy.Flow{ID: 1, Method: "GET", URL: "https://example.invalid"})
	if err := db.Flush(); err != nil {
		t.Fatal(err)
	}
	path := db.Path()
	if err := source.openSQLiteWorkspace(path, nil, true); err == nil {
		t.Fatal("allowed recovery of current workspace")
	}
	a := reviewFixture(t, 2)
	a.AddTarget("old.example")
	if err := a.openSQLiteWorkspace(path, nil, false); err == nil {
		t.Fatal("accepted incomplete session as project")
	}
	if err := a.openSQLiteWorkspace(path, nil, true); err != nil {
		t.Fatal(err)
	}
	if a.store.Len() != 1 || len(a.GetScope().Hosts) != 0 {
		t.Fatal("history not isolated")
	}
	if dirty, err := a.HasUnsavedProjectChanges(nil); !dirty || err != nil {
		t.Fatal("must save recovered history")
	}
	a.closeWorkspaceDB()
	if _, err := os.Stat(path); err != nil {
		t.Fatal("original removed")
	}
}

func TestProjectRowValidationPreservesCurrentWork(t *testing.T) {
	a := reviewFixture(t, 1)
	a.markProjectClean()
	path := filepath.Join(t.TempDir(), "workspace.json")
	for _, rows := range []string{`[{"id":1},{"id":1}]`, `[{"id":0}]`, `[{"id":9007199254740992}]`, `[null]`} {
		if err := os.WriteFile(path, []byte(`{"flows":`+rows+`}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := a.loadProjectFrom(path); err == nil {
			t.Fatalf("accepted %s", rows)
		}
		if dirty, err := a.HasUnsavedProjectChanges(nil); err != nil || dirty || a.store.Len() != 1 {
			t.Fatal("original workspace changed")
		}
	}
}
