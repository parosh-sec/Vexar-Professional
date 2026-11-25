package main

import (
	"errors"
	"strings"
)

// ScanProfile stores reusable request-scan settings inside a project.
type ScanProfile struct {
	Name    string            `json:"name"`
	Options SingleScanOptions `json:"options"`
}

func normalizeScanOptions(o SingleScanOptions) SingleScanOptions {
	if o.MaxParams <= 0 {
		o.MaxParams = 20
	}
	if o.MaxParams > 100 {
		o.MaxParams = 100
	}
	if o.MaxRequests <= 0 {
		o.MaxRequests = 200
	}
	if o.MaxRequests > 1000 {
		o.MaxRequests = 1000
	}
	if o.TimeDelayMs <= 0 {
		o.TimeDelayMs = 3000
	}
	if o.TimeDelayMs < 500 {
		o.TimeDelayMs = 500
	}
	if o.TimeDelayMs > 10000 {
		o.TimeDelayMs = 10000
	}
	if o.RateLimitMs < 0 {
		o.RateLimitMs = 0
	}
	if o.RateLimitMs > 5000 {
		o.RateLimitMs = 5000
	}
	return o
}

func (a *App) GetScanDefaults() SingleScanOptions {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	return normalizeScanOptions(a.scanDefaults)
}

func (a *App) SetScanDefaults(options SingleScanOptions) SingleScanOptions {
	normalized := normalizeScanOptions(options)
	a.activeScanMu.Lock()
	a.scanDefaults = normalized
	a.activeScanMu.Unlock()
	return normalized
}

func (a *App) GetScanProfiles() []ScanProfile {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	return append([]ScanProfile{}, a.scanProfiles...)
}

func (a *App) SaveScanProfile(profile ScanProfile) ([]ScanProfile, error) {
	profile.Name = strings.TrimSpace(profile.Name)
	if profile.Name == "" || len(profile.Name) > 60 {
		return nil, errors.New("profile name must be 1–60 characters")
	}
	profile.Options = normalizeScanOptions(profile.Options)
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	for i := range a.scanProfiles {
		if strings.EqualFold(a.scanProfiles[i].Name, profile.Name) {
			a.scanProfiles[i] = profile
			return append([]ScanProfile{}, a.scanProfiles...), nil
		}
	}
	if len(a.scanProfiles) >= 30 {
		return nil, errors.New("project already has 30 scan profiles")
	}
	a.scanProfiles = append(a.scanProfiles, profile)
	return append([]ScanProfile{}, a.scanProfiles...), nil
}

func (a *App) DeleteScanProfile(name string) []ScanProfile {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	for i, profile := range a.scanProfiles {
		if strings.EqualFold(profile.Name, name) {
			a.scanProfiles = append(a.scanProfiles[:i], a.scanProfiles[i+1:]...)
			break
		}
	}
	return append([]ScanProfile{}, a.scanProfiles...)
}

func normalizeScanRetention(value int) int {
	if value <= 0 {
		return scanTrafficLimit
	}
	if value < 50 {
		return 50
	}
	if value > scanTrafficMaxLimit {
		return scanTrafficMaxLimit
	}
	return value
}

func (a *App) GetScanRetention() int {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	return normalizeScanRetention(a.scanRetention)
}

func (a *App) SetScanRetention(value int) int {
	value = normalizeScanRetention(value)
	a.activeScanMu.Lock()
	a.scanRetention = value
	if len(a.scanTraffic) > value {
		a.scanTraffic = append([]ScanTraffic(nil), a.scanTraffic[len(a.scanTraffic)-value:]...)
	}
	a.activeScanMu.Unlock()
	return value
}
