package main

import (
	"fmt"
	"sort"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/proxy"
)

// ActiveScanJob is a session-local view of one request audit. Status is
// queued, running, stopping, completed, stopped, or error.
type ActiveScanJob struct {
	ID         string `json:"id,omitempty"`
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
	// Transport/check outcomes. These are operational results, kept separate
	// from findings so a timeout is never mistaken for a negative check.
	Responses          int    `json:"responses"`
	Timeouts           int    `json:"timeouts"`
	ConnectionErrors   int    `json:"connectionErrors"`
	TLSErrors          int    `json:"tlsErrors"`
	TransportErrors    int    `json:"transportErrors"`
	SkippedAttempts    int    `json:"skippedAttempts"`
	CompletedChecks    int    `json:"completedChecks"`
	InconclusiveChecks int    `json:"inconclusiveChecks"`
	SkippedChecks      int    `json:"skippedChecks"`
	CircuitOpen        bool   `json:"circuitOpen"`
	BaselineOutcome    string `json:"baselineOutcome,omitempty"`
	// Resume checkpoint: options fingerprint and check labels already
	// completed by earlier runs of the same request/options.
	OptionsHash         string   `json:"optionsHash,omitempty"`
	CompletedChecksList []string `json:"completedChecksList,omitempty"`
	ResumedChecks       int      `json:"resumedChecks"`
	Error               string   `json:"error,omitempty"`
}

type ScanActivity struct {
	ID      int64  `json:"id"`
	Time    int64  `json:"time"`
	Source  string `json:"source"`
	JobID   string `json:"jobId,omitempty"`
	FlowID  int64  `json:"flowId,omitempty"`
	Message string `json:"message"`
}

// nextScanJobIDLocked allocates a run ID. Caller must hold activeScanMu.
func (a *App) nextScanJobIDLocked() string {
	a.scanJobSeq++
	return fmt.Sprintf("scan-%d", a.scanJobSeq)
}

func (a *App) nextScanJobID() string {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	return a.nextScanJobIDLocked()
}

func (a *App) isCurrentActiveScanJob(job *ActiveScanJob) bool {
	if job == nil {
		return false
	}
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	if job.ID != "" {
		return a.activeScanJobs != nil && a.activeScanJobs[job.ID] == job
	}
	for _, candidate := range a.activeScanJobs {
		if candidate == job {
			return true
		}
	}
	return false
}

// applyRunStats copies final engine statistics onto a job snapshot.
func applyRunStats(j *ActiveScanJob, stats activescan.RunStats) {
	j.Responses = int(stats.Responses)
	j.Timeouts = int(stats.Timeouts)
	j.ConnectionErrors = int(stats.ConnectionErrors)
	j.TLSErrors = int(stats.TLSErrors)
	j.TransportErrors = int(stats.TransportErrors)
	j.SkippedAttempts = int(stats.SkippedAttempts)
	j.CompletedChecks = int(stats.CompletedChecks)
	j.InconclusiveChecks = int(stats.InconclusiveChecks)
	j.SkippedChecks = int(stats.SkippedChecks)
	j.CircuitOpen = stats.CircuitOpen
	j.BaselineOutcome = stats.BaselineOutcome
}

// noteScanExchange folds one live exchange outcome into a running job.
func (a *App) noteScanExchange(job *ActiveScanJob, exchange *proxy.Flow) {
	if job == nil {
		return
	}
	outcome := proxy.ClassifyFlowOutcome(exchange)
	a.updateScanJob(job, func(j *ActiveScanJob) {
		switch outcome {
		case proxy.OutcomeResponse:
			j.Responses++
		case proxy.OutcomeTimeout:
			j.Timeouts++
		case proxy.OutcomeConnectionError:
			j.ConnectionErrors++
		case proxy.OutcomeTLSError:
			j.TLSErrors++
		case proxy.OutcomeSkipped:
			j.SkippedAttempts++
		default:
			j.TransportErrors++
		}
	})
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
	current := false
	if job.ID != "" {
		current = a.activeScanJobs[job.ID] == job
	} else {
		for _, candidate := range a.activeScanJobs {
			if candidate == job {
				current = true
				break
			}
		}
	}
	if !current {
		a.activeScanMu.Unlock()
		return
	}
	change(job)
	snapshot := *job
	a.activeScanMu.Unlock()
	a.emit("activescan:job", snapshot)
}

func (a *App) logScan(source string, flowID int64, message string) {
	a.logScanJob(source, flowID, "", message)
}

func (a *App) logScanJob(source string, flowID int64, jobID string, message string) {
	entry := ScanActivity{Time: time.Now().UnixMilli(), Source: source, JobID: jobID, FlowID: flowID, Message: message}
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
