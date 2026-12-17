package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/storage"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) getWorkspaceDB() *storage.DB {
	a.dbMu.Lock()
	defer a.dbMu.Unlock()
	return a.db
}

func (a *App) setWorkspaceDB(db *storage.DB) {
	a.dbMu.Lock()
	old := a.db
	a.db = db
	a.dbMu.Unlock()
	if a.store != nil {
		if db != nil {
			var errMu sync.Mutex
			var lastMsg string
			var lastEmit time.Time
			db.SetOnWriteError(func(err error) {
				if a.ctx == nil || err == nil {
					return
				}
				msg := err.Error()
				now := time.Now()
				errMu.Lock()
				suppressed := (msg == lastMsg && now.Sub(lastEmit) < 10*time.Second)
				if !suppressed {
					lastMsg = msg
					lastEmit = now
				}
				errMu.Unlock()
				if !suppressed {
					wruntime.EventsEmit(a.ctx, "storage:error", msg)
				}
			})
			a.store.AttachBackend(db)
		} else {
			a.store.AttachBackend(nil)
		}
	}
	if old != nil && old != db {
		closeSessionDB(old)
	}
}

func newSessionDBPath() (string, error) {
	root := filepath.Join(configDir(), "workspaces")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(root, "working-")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "session.vexar.db"), nil
}

func closeSessionDB(db *storage.DB) {
	path := db.Path()
	_ = db.Close()
	dir := filepath.Dir(path)
	if filepath.Clean(filepath.Dir(dir)) == filepath.Clean(filepath.Join(configDir(), "workspaces")) &&
		strings.HasPrefix(filepath.Base(dir), "working-") {
		_ = os.RemoveAll(dir)
	}
}

func (a *App) initWorkspaceDB() {
	history.CleanupOrphanSpools(filepath.Join(configDir(), "spool"), 0)
	path, err := newSessionDBPath()
	if err != nil {
		log.Printf("workspace: %v", err)
		return
	}
	db, err := storage.Open(path)
	if err != nil {
		_ = os.RemoveAll(filepath.Dir(path))
		log.Printf("workspace: %v", err)
		return
	}
	a.setWorkspaceDB(db)
}

func (a *App) closeWorkspaceDB() {
	a.dbMu.Lock()
	db := a.db
	a.db = nil
	a.dbMu.Unlock()
	if a.store != nil {
		a.store.AttachBackend(nil)
	}
	if db != nil {
		closeSessionDB(db)
	}
}

func isSQLiteProjectPath(path string) bool {
	lower := strings.ToLower(strings.TrimSpace(path))
	return strings.HasSuffix(lower, ".vexar.db") || strings.HasSuffix(lower, ".db")
}

func (a *App) saveSQLiteWorkspace(path string) error {
	metaProj, err := a.buildProjectFile(false)
	if err != nil {
		return err
	}
	live := a.getWorkspaceDB()
	if live != nil {
		if err := live.Flush(); err != nil {
			return fmt.Errorf("flush live workspace db: %w", err)
		}
		if cnt, err := live.CountFlows(); err == nil && cnt == a.store.Len() {
			if err := live.SaveWorkspaceJSON("project_meta", metaProj); err != nil {
				return err
			}
			if filepath.Clean(live.Path()) == filepath.Clean(path) {
				if err := live.Checkpoint(); err != nil {
					return fmt.Errorf("checkpoint workspace db: %w", err)
				}
				return nil
			}
			return live.ExportSnapshot(path)
		}
	}

	tmp := fmt.Sprintf("%s.tmp-%d", path, time.Now().UnixNano())
	defer func() { _ = os.Remove(tmp) }()
	db, err := storage.Open(tmp)
	if err != nil {
		return err
	}
	for _, f := range a.store.Snapshot() {
		db.EnqueueFlow(f)
	}
	if err := db.Flush(); err != nil {
		_ = db.Close()
		return fmt.Errorf("flush workspace db snapshot: %w", err)
	}
	if err := db.SaveWorkspaceJSON("project_meta", metaProj); err != nil {
		_ = db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	return storage.ReplaceSnapshot(tmp, path)
}

func (a *App) loadSQLiteWorkspace(path string) error {
	return a.openSQLiteWorkspace(path, nil, false)
}

// RecoverWorkspace reads a copy of a manually selected session. Never
// attach, modify or remove the original, which may belong to another instance.
func (a *App) RecoverWorkspace() (bool, error) {
	before, err := a.projectFingerprint()
	if err != nil {
		return false, err
	}
	path, err := wruntime.OpenFileDialog(a.ctx, wruntime.OpenDialogOptions{
		Title:            "Recover history from a previous session",
		DefaultDirectory: filepath.Join(configDir(), "workspaces"),
		Filters:          []wruntime.FileFilter{{DisplayName: "Session history", Pattern: "session.vexar.db"}},
	})
	if err != nil || path == "" {
		return false, err
	}
	if err = a.openSQLiteWorkspace(path, &before, true); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) checkRecoveryPath(path string) error {
	root, err := filepath.Abs(filepath.Join(configDir(), "workspaces"))
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if filepath.Dir(dir) != root || !strings.HasPrefix(filepath.Base(dir), "working-") || filepath.Base(path) != "session.vexar.db" {
		return fmt.Errorf("choose a session file from the workspaces folder")
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("invalid recovery directory")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("invalid recovery file")
	}
	if live := a.getWorkspaceDB(); live != nil {
		current, err := os.Stat(live.Path())
		if err != nil {
			return err
		}
		if os.SameFile(current, info) {
			return fmt.Errorf("choose a previous session instead of the current workspace")
		}
	}
	return nil
}

func (a *App) openSQLiteWorkspace(path string, before *[32]byte, recovery bool) error {
	a.workspaceFiles.Lock()
	defer a.workspaceFiles.Unlock()
	if recovery {
		if err := a.checkRecoveryPath(path); err != nil {
			return err
		}
	}
	workingPath, err := newSessionDBPath()
	if err != nil {
		return err
	}
	attached := false
	defer func() {
		if !attached {
			_ = os.RemoveAll(filepath.Dir(workingPath))
		}
	}()
	if err := storage.CopyWorkspace(path, workingPath); err != nil {
		return fmt.Errorf("copy project for editing: %w", err)
	}
	db, err := storage.Open(workingPath)
	if err != nil {
		return err
	}
	var metaProj project.File
	if !recovery {
		hasMeta, err := db.LoadWorkspaceJSON("project_meta", &metaProj)
		if err != nil {
			_ = db.Close()
			return fmt.Errorf("load workspace metadata: %w", err)
		}
		if !hasMeta {
			_ = db.Close()
			return fmt.Errorf("workspace has no project metadata")
		}
	}
	if err := validateProject(metaProj); err != nil {
		_ = db.Close()
		return err
	}
	flows, err := db.ListFlowSummaries(500)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("load workspace flows: %w", err)
	}

	if recovery && len(flows) == 0 {
		_ = db.Close()
		return fmt.Errorf("this session has no history to recover")
	}
	if err := a.checkTransition(before, len(flows)); err != nil {
		_ = db.Close()
		return err
	}
	for _, fl := range flows {
		if fl.ID <= 0 || fl.ID > proxy.MaxSafeFlowID {
			_ = db.Close()
			return fmt.Errorf("unsupported history ID in project. No rows were loaded")
		}
	}
	if err := a.applyProjectMetadata(metaProj); err != nil {
		_ = db.Close()
		return err
	}
	// Detach current DB before Clear() so the workspace's own flows are never deleted.
	if a.store != nil {
		a.store.AttachBackend(nil)
	}
	a.suppressEvents.Store(true)
	a.store.Clear()
	if a.siteMap != nil {
		a.siteMap.Clear()
	}
	for _, fl := range flows {
		a.store.AddBacked(fl)
		if a.siteMap != nil {
			a.siteMap.Add(fl)
		}
	}
	a.suppressEvents.Store(false)
	a.setWorkspaceDB(db)
	attached = true
	if recovery {
		a.projectBaselineMu.Lock()
		a.projectBaseline = [32]byte{}
		a.projectBaselineMu.Unlock()
	} else {
		a.markProjectClean()
	}
	if a.ctx != nil {
		wruntime.EventsEmit(a.ctx, "project:loaded", len(flows))
	}
	return nil
}

// MigrateLegacyProjectToSQLite safely migrates a .vexar.gz/.vexar/.json project
// to a crash-safe .vexar.db SQLite workspace (with .v2-backup preserved) and opens it.
func (a *App) MigrateLegacyProjectToSQLite(legacyPath string) (string, error) {
	base := strings.TrimSpace(legacyPath)
	for _, ext := range []string{".vexar.gz", ".vexar", ".json"} {
		if strings.HasSuffix(strings.ToLower(base), ext) {
			base = base[:len(base)-len(ext)]
			break
		}
	}
	dbPath := base + ".vexar.db"
	if _, _, err := storage.MigrateLegacyProject(legacyPath, dbPath); err != nil {
		return "", err
	}
	if err := a.loadSQLiteWorkspace(dbPath); err != nil {
		return "", err
	}
	return dbPath, nil
}

func toIntruderResult(r storage.IntruderResultRow) intruder.Result {
	var sigs []intruder.Signal
	if r.SignalsJSON != "" && r.SignalsJSON != "[]" {
		_ = json.Unmarshal([]byte(r.SignalsJSON), &sigs)
	}
	return intruder.Result{
		Index:           r.Idx,
		Payloads:        r.Payloads,
		SentPayloads:    r.SentPayloads,
		StatusCode:      r.StatusCode,
		Length:          r.Length,
		DurationMs:      r.DurationMs,
		Matched:         r.Matched,
		Extracted:       r.Extracted,
		ExtractedValues: r.ExtractedM,
		Signals:         sigs,
		Confidence:      r.Confidence,
		Confirmed:       r.Confirmed,
		Error:           r.Error,
	}
}
