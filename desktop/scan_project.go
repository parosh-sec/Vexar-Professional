package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"sort"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
)

const maxDecodedScanState = 192 << 20

type scanProjectState struct {
	Version   int                  `json:"version"`
	Jobs      []ActiveScanJob      `json:"jobs"`
	Activity  []ScanActivity       `json:"activity"`
	Traffic   []ScanTraffic        `json:"traffic"`
	Defaults  SingleScanOptions    `json:"defaults"`
	Profiles  []ScanProfile        `json:"profiles"`
	Retention int                  `json:"retention"`
	Intruder  intruderProjectState `json:"intruder"`
	SiteJob   *SiteScanJob         `json:"siteJob,omitempty"`
	LiveTasks []liveTaskSnapshot   `json:"liveTasks,omitempty"`
}

type intruderProjectState struct {
	Config  IntruderConfig    `json:"config"`
	Status  string            `json:"status"`
	Results []intruder.Result `json:"results"`
	Flows   map[int]*FlowView `json:"flows"`
}

func (a *App) snapshotScanState() ([]byte, error) {
	a.activeScanMu.Lock()
	state := scanProjectState{Version: 1,
		Activity:  append([]ScanActivity{}, a.scanActivity...),
		Traffic:   append([]ScanTraffic{}, a.scanTraffic...),
		Jobs:      make([]ActiveScanJob, 0, len(a.activeScanJobs)),
		Defaults:  a.scanDefaults,
		Profiles:  append([]ScanProfile{}, a.scanProfiles...),
		Retention: a.scanRetention,
	}
	for _, job := range a.activeScanJobs {
		state.Jobs = append(state.Jobs, *job)
	}
	a.activeScanMu.Unlock()
	a.intruderResultMu.Lock()
	state.Intruder = intruderProjectState{Config: a.intruderConfig, Status: a.intruderStatus, Results: append([]intruder.Result{}, a.intruderResults...), Flows: make(map[int]*FlowView, len(a.intruderFlows))}
	maps.Copy(state.Intruder.Flows, a.intruderFlows)
	a.intruderResultMu.Unlock()
	a.siteScanMu.Lock()
	if a.siteScanJob != nil {
		copyJob := *a.siteScanJob
		state.SiteJob = &copyJob
	}
	a.siteScanMu.Unlock()
	state.LiveTasks = a.snapshotLiveTasks()
	sort.Slice(state.Jobs, func(i, j int) bool { return state.Jobs[i].StartedAt < state.Jobs[j].StartedAt })
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("encode scan state: %w", err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, fmt.Errorf("compress scan state: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finish scan state: %w", err)
	}
	return buf.Bytes(), nil
}

func (a *App) restoreScanState(compressed []byte) error {
	state := scanProjectState{Version: 1}
	if len(compressed) > 0 {
		zr, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return fmt.Errorf("open scan state: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(zr, maxDecodedScanState+1))
		_ = zr.Close()
		if err != nil {
			return fmt.Errorf("read scan state: %w", err)
		}
		if len(raw) > maxDecodedScanState {
			return fmt.Errorf("scan state exceeds %d decoded bytes", maxDecodedScanState)
		}
		if err := json.Unmarshal(raw, &state); err != nil {
			return fmt.Errorf("decode scan state: %w", err)
		}
		if state.Version != 1 {
			return fmt.Errorf("unsupported scan state version %d", state.Version)
		}
		if len(state.Jobs) > 2000 || len(state.Activity) > 5000 || len(state.Traffic) > scanTrafficMaxLimit || len(state.Profiles) > 30 {
			return fmt.Errorf("scan state has too many records")
		}
		if len(state.Intruder.Flows) > 5000 {
			return fmt.Errorf("intruder state has too many flow copies")
		}
		for _, result := range state.Intruder.Results {
			if result.Flow != nil {
				return fmt.Errorf("intruder summaries must not contain full exchanges")
			}
		}
		for _, flow := range state.Intruder.Flows {
			if flow != nil && (len(flow.RequestRaw) > maxIntruderInspectionBytes+100 || len(flow.ResponseRaw) > maxIntruderInspectionBytes+100) {
				return fmt.Errorf("intruder inspection copy is too large")
			}
		}
		for _, item := range state.Traffic {
			if len(item.RequestRaw) > scanMessageLimit || len(item.ResponseRaw) > scanMessageLimit {
				return fmt.Errorf("scan traffic entry %d exceeds preview limit", item.ID)
			}
		}
	}
	a.StopSiteScan()
	a.StopIntruder()
	a.activeScanMu.Lock()
	a.scanGeneration++
	for _, h := range a.activeScanCancel {
		h.cancel()
	}
	a.activeScanCancel = make(map[string]*activeScanHandle)
	a.activeScanJobs = make(map[string]*ActiveScanJob, len(state.Jobs))
	for i := range state.Jobs {
		job := state.Jobs[i]
		if job.ID == "" {
			job.ID = a.nextScanJobIDLocked()
		}
		switch job.Status {
		case "running", "paused", "stopping", "queued":
			job.Status, job.Current, job.FinishedAt = "stopped", "Interrupted when project was saved", time.Now().UnixMilli()
		}
		a.activeScanJobs[job.ID] = &job
	}
	if state.SiteJob != nil && state.SiteJob.ID == "" {
		state.SiteJob.ID = a.nextScanJobIDLocked()
	}
	// Attribute legacy traffic (no job id) to the restored job for its flow so
	// per-job filters keep working after a project load.
	jobByFlow := make(map[int64]string, len(a.activeScanJobs))
	for _, job := range a.activeScanJobs {
		jobByFlow[job.FlowID] = job.ID
	}
	a.scanActivity = append([]ScanActivity{}, state.Activity...)
	a.scanTraffic = append([]ScanTraffic{}, state.Traffic...)
	for i := range a.scanTraffic {
		item := &a.scanTraffic[i]
		if item.JobID == "" {
			switch item.Source {
			case "site":
				if state.SiteJob != nil {
					item.JobID = state.SiteJob.ID
				}
			default:
				item.JobID = jobByFlow[item.FlowID]
			}
		}
		if item.Outcome == "" {
			item.Outcome = proxy.ClassifyFlowOutcome(&proxy.Flow{StatusCode: item.StatusCode, Error: item.Error})
		}
	}
	a.scanDefaults = normalizeScanOptions(state.Defaults)
	a.scanProfiles = append([]ScanProfile{}, state.Profiles...)
	a.scanRetention = normalizeScanRetention(state.Retention)
	a.scanActivitySeq, a.scanTrafficSeq = 0, 0
	for _, item := range a.scanActivity {
		if item.ID > a.scanActivitySeq {
			a.scanActivitySeq = item.ID
		}
	}
	for _, item := range a.scanTraffic {
		if item.ID > a.scanTrafficSeq {
			a.scanTrafficSeq = item.ID
		}
	}
	a.activeScanMu.Unlock()
	a.intruderResultMu.Lock()
	a.intruderGeneration++
	a.intruderRuns = nil
	a.intruderRunOrder = nil
	a.intruderConfig = state.Intruder.Config
	a.intruderStatus = state.Intruder.Status
	if a.intruderStatus == "running" || a.intruderStatus == "paused" {
		a.intruderStatus = "stopped"
	}
	a.intruderResults = append([]intruder.Result{}, state.Intruder.Results...)
	a.intruderFlows = make(map[int]*FlowView, len(state.Intruder.Flows))
	a.intruderOrder = nil
	for index, flow := range state.Intruder.Flows {
		a.intruderFlows[index] = flow
		a.intruderOrder = append(a.intruderOrder, index)
	}
	sort.Ints(a.intruderOrder)
	a.intruderResultMu.Unlock()
	a.siteScanMu.Lock()
	if state.SiteJob != nil {
		job := *state.SiteJob
		if job.Status == "running" || job.Status == "paused" || job.Status == "stopping" {
			job.Status = "stopped"
			job.FinishedAt = time.Now().UnixMilli()
		}
		a.siteScanJob = &job
	} else {
		a.siteScanJob = nil
	}
	a.siteScanLast = nil
	a.siteScanMu.Unlock()
	// Stop any live tasks from the previous session, then restore stopped copies.
	a.liveMu.Lock()
	for _, t := range a.liveTasks {
		if t.cancel != nil {
			t.cancel()
		}
	}
	a.liveTasks = make(map[string]*liveTaskState)
	a.liveMu.Unlock()
	a.restoreLiveTasks(state.LiveTasks)
	return nil
}
