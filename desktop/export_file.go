package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// An export is written beside the destination. Only a completed, synced
// file replaces it. Never accept a destination path from the webview.
type exportFile struct {
	target string
	file   *os.File
}

func newExportFile(path string) (*exportFile, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".vexar-export-*.tmp")
	if err != nil {
		return nil, err
	}
	return &exportFile{target: path, file: f}, nil
}
func (f *exportFile) finish(commit bool) error {
	name := f.file.Name()
	defer os.Remove(name)
	var err error
	if commit {
		err = f.file.Sync()
	}
	err = errors.Join(err, f.file.Close())
	if !commit || err != nil {
		return err
	}
	return os.Rename(name, f.target)
}

func writeExport(path string, write func(*os.File) error) error {
	f, err := newExportFile(path)
	if err != nil {
		return err
	}
	if err := write(f.file); err != nil {
		return errors.Join(err, f.finish(false))
	}
	return f.finish(true)
}

type pendingExport struct {
	mu    sync.Mutex
	token string
	file  *exportFile
}

func (p *pendingExport) abort() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file != nil {
		_ = p.file.finish(false)
		p.file = nil
	}
}

func (a *App) BeginHistoryFile(format string) (string, error) {
	generation := a.workspaceGeneration.Load()
	ext, ok := map[string]string{"csv": "csv", "csv-full": "csv", "summary": "csv", "json": "json", "raw": "txt", "curl": "sh"}[format]
	if !ok || a.ctx == nil {
		return "", fmt.Errorf("invalid export format or missing desktop")
	}
	path, err := wruntime.SaveFileDialog(a.ctx, wruntime.SaveDialogOptions{
		Title: "Export history", DefaultFilename: "vexar-history." + ext,
		Filters: []wruntime.FileFilter{{DisplayName: "History (*." + ext + ")", Pattern: "*." + ext}},
	})
	if err != nil || path == "" {
		return "", err
	}
	p := &a.historyExport
	p.mu.Lock()
	defer p.mu.Unlock()
	if generation != a.workspaceGeneration.Load() {
		return "", fmt.Errorf("workspace changed during export")
	}
	if p.file != nil {
		return "", fmt.Errorf("another export is in progress")
	}
	p.file, err = newExportFile(path)
	if err != nil {
		return "", err
	}
	p.token = rand.Text()
	return p.token, nil
}

func (a *App) AppendHistoryFile(token, chunk string) error {
	p := &a.historyExport
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil || token != p.token {
		return fmt.Errorf("export no longer active")
	}
	if _, err := p.file.file.WriteString(chunk); err != nil {
		_ = p.file.finish(false)
		p.file = nil
		return err
	}
	return nil
}

func (a *App) FinishHistoryFile(token string, commit bool) (string, error) {
	p := &a.historyExport
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil || token != p.token {
		return "", fmt.Errorf("export no longer active")
	}
	f := p.file
	p.file = nil
	if err := f.finish(commit); err != nil || !commit {
		return "", err
	}
	return f.target, nil
}
