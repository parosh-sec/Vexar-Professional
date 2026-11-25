package main

import (
	"sort"
	"time"
)

// ActiveScanJob is a session-local view of one request audit. Status is
// queued, running, stopping, completed, stopped, or error.
type ActiveScanJob struct {
	FlowID     int64  `json:"flowId"`
	URL        string `json:"url"`
	Aggressive bool   `json:"aggressive"`
	Plus       bool   `json:"plus"`
	Status     string `json:"status"`
	StartedAt  int64  `json:"startedAt"`
	FinishedAt int64  `json:"finishedAt,omitempty"`
	Step       int    `json:"step"`
	TotalSteps int    `json:"totalSteps"`
	Current    string `json:"current"`
	Requests   int    `json:"requests"`
	Found      int    `json:"found"`
	Error      string `json:"error,omitempty"`
}

type ScanActivity struct {
	ID      int64  `json:"id"`
	Time    int64  `json:"time"`
	Source  string `json:"source"`
	FlowID  int64  `json:"flowId,omitempty"`
	Message string `json:"message"`
}

func (a *App) GetActiveScanJobs() []ActiveScanJob {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	out := make([]ActiveScanJob, 0, len(a.activeScanJobs))
	for _, job := range a.activeScanJobs {
		out = append(out, *job)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	return out
}

func (a *App) isScanGeneration(generation int64) bool {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	return a.scanGeneration == generation
}

func (a *App) GetScanActivity() []ScanActivity {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	return append(make([]ScanActivity, 0, len(a.scanActivity)), a.scanActivity...)
}

func (a *App) updateScanJob(job *ActiveScanJob, change func(*ActiveScanJob)) {
	a.activeScanMu.Lock()
	if a.activeScanJobs[job.FlowID] != job {
		a.activeScanMu.Unlock()
		return
	}
	change(job)
	snapshot := *job
	a.activeScanMu.Unlock()
	a.emit("activescan:job", snapshot)
}

func (a *App) logScan(source string, flowID int64, message string) {
	entry := ScanActivity{Time: time.Now().UnixMilli(), Source: source, FlowID: flowID, Message: message}
	a.activeScanMu.Lock()
	a.scanActivitySeq++
	entry.ID = a.scanActivitySeq
	a.scanActivity = append(a.scanActivity, entry)
	limit := a.scanActivityLimit
	if limit <= 0 {
		limit = 2000
	}
	if len(a.scanActivity) > limit {
		a.scanActivity = append([]ScanActivity(nil), a.scanActivity[len(a.scanActivity)-limit:]...)
	}
	a.activeScanMu.Unlock()
	a.emit("scan:activity", entry)
}
