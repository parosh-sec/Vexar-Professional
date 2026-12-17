package storage

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// CopyWorkspace reads a user-selected file without running writable startup,
// migrations or corruption quarantine against the original. SQLite takes the
// snapshot so committed WAL records are included. dst must be private and new.
func CopyWorkspace(src, dst string) error {
	path, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	} else if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("not a SQLite workspace")
	}
	name := filepath.ToSlash(path)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	uri := url.URL{Scheme: "file", Path: name, RawQuery: "mode=ro"}
	// Even mode=ro can create -wal and -shm in a writable directory.
	// Use immutable only for standalone files. A live WAL needs SQLite's
	// locking and snapshot logic. Never ignore a journal to make an open work.
	standalone, err := standaloneWorkspace(path)
	if err != nil {
		return err
	}
	if standalone {
		uri.RawQuery += "&immutable=1"
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version, tables int
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read project version: %w", err)
	}
	if version != SchemaVersion {
		return fmt.Errorf("unsupported SQLite workspace version %d", version)
	}
	if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('flows','flow_payloads','workspace_blobs')").Scan(&tables); err != nil {
		return err
	}
	if tables != 3 {
		return fmt.Errorf("not a VEXAR workspace")
	}
	if _, err = db.Exec("VACUUM INTO ?", dst); err != nil {
		return fmt.Errorf("copy workspace: %w", err)
	}
	if standalone {
		current, err := os.Stat(path)
		closed, checkErr := standaloneWorkspace(path)
		if err != nil || checkErr != nil || !closed || !os.SameFile(info, current) || info.Size() != current.Size() || !info.ModTime().Equal(current.ModTime()) {
			return fmt.Errorf("workspace changed while copying. Close other instances and try again")
		}
	}
	return os.Chmod(dst, 0600)
}

func standaloneWorkspace(path string) (bool, error) {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return false, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	return true, nil
}

// Never delete a previous database's journal while replacing a file.
func ReplaceSnapshot(tmp, dst string) error {
	closed, err := standaloneWorkspace(dst)
	if err != nil {
		return err
	}
	if !closed {
		return fmt.Errorf("close the destination database or save to a new file")
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
