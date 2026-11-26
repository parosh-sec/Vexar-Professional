package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
)

// PerformanceSettings controls memory/disk retention across Proxy History,
// Scanner traffic, Intruder cache, and WebSocket logs so both 16GB workstations
// and low-RAM systems run without lag.
type PerformanceSettings struct {
	Preset            string `json:"preset"`            // low-end | balanced | heavy | custom
	MaxHistoryFlows   int    `json:"maxHistoryFlows"`   // 25,000 .. 500,000
	HotHistoryFlows   int    `json:"hotHistoryFlows"`   // 500 .. 20,000
	MaxCaptureMB      int    `json:"maxCaptureMb"`      // 2 .. 64 MiB per side
	DiskSpool         bool   `json:"diskSpool"`         // spool cold compressed bodies to ~/.vexar/spool
	ScanRetention     int    `json:"scanRetention"`     // 500 .. 25,000 probe exchanges
	ScanActivityLimit int    `json:"scanActivityLimit"` // 400 .. 5,000 activity entries
	IntruderFlowLimit int    `json:"intruderFlowLimit"` // 100 .. 5,000 raw Intruder flows
	WSFrameLimit      int    `json:"wsFrameLimit"`      // 1,000 .. 20,000 frames/session
}

func presetPerformanceSettings(preset string) PerformanceSettings {
	switch preset {
	case "low-end":
		return PerformanceSettings{
			Preset:            "low-end",
			MaxHistoryFlows:   50000,
			HotHistoryFlows:   500,
			MaxCaptureMB:      4,
			DiskSpool:         true,
			ScanRetention:     1000,
			ScanActivityLimit: 1000,
			IntruderFlowLimit: 500,
			WSFrameLimit:      2000,
		}
	case "heavy":
		return PerformanceSettings{
			Preset:            "heavy",
			MaxHistoryFlows:   250000,
			HotHistoryFlows:   4000,
			MaxCaptureMB:      32,
			DiskSpool:         true,
			ScanRetention:     10000,
			ScanActivityLimit: 5000,
			IntruderFlowLimit: 3000,
			WSFrameLimit:      15000,
		}
	default:
		// Balanced default tuned for 16 GB RAM / modern multi-core laptops.
		return PerformanceSettings{
			Preset:            "balanced",
			MaxHistoryFlows:   100000,
			HotHistoryFlows:   2000,
			MaxCaptureMB:      8,
			DiskSpool:         true,
			ScanRetention:     2500,
			ScanActivityLimit: 2000,
			IntruderFlowLimit: 1000,
			WSFrameLimit:      5000,
		}
	}
}

func defaultPerformanceSettings() PerformanceSettings {
	return presetPerformanceSettings("balanced")
}

func clampInt(v, minV, maxV, fallback int) int {
	if v <= 0 {
		return fallback
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func normalizePerformanceSettings(s PerformanceSettings) PerformanceSettings {
	def := defaultPerformanceSettings()
	switch s.Preset {
	case "low-end", "balanced", "heavy", "custom":
	default:
		s.Preset = "balanced"
	}
	s.MaxHistoryFlows = clampInt(s.MaxHistoryFlows, 10000, 500000, def.MaxHistoryFlows)
	s.HotHistoryFlows = min(clampInt(s.HotHistoryFlows, 200, 20000, def.HotHistoryFlows), s.MaxHistoryFlows)
	s.MaxCaptureMB = clampInt(s.MaxCaptureMB, 1, 64, def.MaxCaptureMB)
	s.ScanRetention = clampInt(s.ScanRetention, 50, scanTrafficMaxLimit, def.ScanRetention)
	s.ScanActivityLimit = clampInt(s.ScanActivityLimit, 200, 5000, def.ScanActivityLimit)
	s.IntruderFlowLimit = clampInt(s.IntruderFlowLimit, 100, 5000, def.IntruderFlowLimit)
	s.WSFrameLimit = clampInt(s.WSFrameLimit, 500, 20000, def.WSFrameLimit)
	return s
}

func performanceSettingsPath() string {
	return filepath.Join(configDir(), "performance-settings.json")
}

func loadPerformanceSettings(path string) PerformanceSettings {
	def := defaultPerformanceSettings()
	data, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	var loaded PerformanceSettings
	if err := json.Unmarshal(data, &loaded); err != nil {
		return def
	}
	return normalizePerformanceSettings(loaded)
}

func savePerformanceSettings(path string, s PerformanceSettings) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func (a *App) applyPerformanceSettings(s PerformanceSettings) {
	s = normalizePerformanceSettings(s)
	spoolDir := ""
	if s.DiskSpool {
		spoolDir = filepath.Join(configDir(), "spool")
	}
	if a.store != nil {
		a.store.Configure(s.MaxHistoryFlows, s.HotHistoryFlows, spoolDir)
	}
	proxy.SetMaxCaptureBytes(s.MaxCaptureMB << 20)
	if a.ws != nil {
		a.ws.SetMaxFrames(s.WSFrameLimit)
	}
	a.activeScanMu.Lock()
	a.scanRetention = s.ScanRetention
	a.scanActivityLimit = s.ScanActivityLimit
	if len(a.scanTraffic) > s.ScanRetention {
		a.scanTraffic = append([]ScanTraffic(nil), a.scanTraffic[len(a.scanTraffic)-s.ScanRetention:]...)
	}
	if len(a.scanActivity) > s.ScanActivityLimit {
		a.scanActivity = append([]ScanActivity(nil), a.scanActivity[len(a.scanActivity)-s.ScanActivityLimit:]...)
	}
	a.activeScanMu.Unlock()

	a.intruderResultMu.Lock()
	a.intruderFlowLimit = s.IntruderFlowLimit
	for len(a.intruderOrder) > s.IntruderFlowLimit {
		oldest := a.intruderOrder[0]
		a.intruderOrder = a.intruderOrder[1:]
		delete(a.intruderFlows, oldest)
	}
	a.intruderResultMu.Unlock()

	a.perfMu.Lock()
	a.perfSettings = s
	a.perfMu.Unlock()
}

// GetPerformanceSettings returns active memory, spooling, and retention limits.
func (a *App) GetPerformanceSettings() PerformanceSettings {
	a.perfMu.Lock()
	s := a.perfSettings
	a.perfMu.Unlock()
	if s.MaxHistoryFlows == 0 {
		return defaultPerformanceSettings()
	}
	return s
}

// ApplyPerformancePreset loads and persists a built-in hardware profile ("low-end", "balanced", "heavy").
func (a *App) ApplyPerformancePreset(preset string) (PerformanceSettings, error) {
	s := presetPerformanceSettings(preset)
	a.applyPerformanceSettings(s)
	if err := savePerformanceSettings(performanceSettingsPath(), s); err != nil {
		return s, err
	}
	return s, nil
}

// SetPerformanceSettings updates and persists custom retention & performance limits.
func (a *App) SetPerformanceSettings(s PerformanceSettings) (PerformanceSettings, error) {
	s = normalizePerformanceSettings(s)
	a.applyPerformanceSettings(s)
	if err := savePerformanceSettings(performanceSettingsPath(), s); err != nil {
		return s, err
	}
	return s, nil
}

// GetHistoryStats reports live Proxy History memory, compression, and disk spool metrics.
func (a *App) GetHistoryStats() history.StoreStats {
	if a.store == nil {
		return history.StoreStats{}
	}
	return a.store.Stats()
}
