package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/vexar/vexar/internal/history"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) projectFingerprint() ([32]byte, error) {
	meta, err := a.buildProjectFile(false)
	if err != nil {
		return [32]byte{}, err
	}
	// Include history metadata without loading every captured body from disk.
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode(meta); err != nil {
		return [32]byte{}, err
	}
	if err := enc.Encode(a.store.List(history.Filter{})); err != nil {
		return [32]byte{}, err
	}
	var fingerprint [32]byte
	copy(fingerprint[:], h.Sum(nil))
	return fingerprint, nil
}

func (a *App) markProjectClean() {
	fingerprint, err := a.projectFingerprint()
	if err == nil {
		a.projectBaselineMu.Lock()
		a.projectBaseline = fingerprint
		a.projectBaselineMu.Unlock()
	}
}

// HasUnsavedProjectChanges considers pending Repeater edits as well as captured workspace data.
func (a *App) HasUnsavedProjectChanges(workspace []RepeaterTabView) (bool, error) {
	a.syncRepeaterWorkspace(workspace)
	fingerprint, err := a.projectFingerprint()
	a.projectBaselineMu.Lock()
	defer a.projectBaselineMu.Unlock()
	return fingerprint != a.projectBaseline, err
}

func (a *App) beforeClose(ctx context.Context) bool {
	if a.allowWindowClose.Load() {
		return false
	}
	wruntime.EventsEmit(ctx, "project:close-requested")
	return true
}

// ConfirmWindowClose completes a close after the UI has checked the workspace.
func (a *App) ConfirmWindowClose() {
	if a.ctx != nil && a.allowWindowClose.CompareAndSwap(false, true) {
		wruntime.Quit(a.ctx)
	}
}
