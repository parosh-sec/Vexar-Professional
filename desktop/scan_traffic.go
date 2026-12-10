package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

const scanTrafficLimit = 2500
const scanTrafficMaxLimit = 25000
const scanMessageLimit = 128 << 10

// ScanTrafficSummary is cheap to send to the UI for every probe.
type ScanTrafficSummary struct {
	ID            int64  `json:"id"`
	Time          int64  `json:"time"`
	Source        string `json:"source"`
	JobID         string `json:"jobId,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	FlowID        int64  `json:"flowId"`
	Check         string `json:"check"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	StatusCode    int    `json:"statusCode"`
	DurationMs    int64  `json:"durationMs"`
	RequestBytes  int    `json:"requestBytes"`
	ResponseBytes int    `json:"responseBytes"`
	Error         string `json:"error,omitempty"`
}

// ScanTraffic keeps bounded raw messages for the selected recent probe.
type ScanTraffic struct {
	ScanTrafficSummary
	RequestRaw        string `json:"requestRaw"`
	ResponseRaw       string `json:"responseRaw"`
	RequestTruncated  bool   `json:"requestTruncated"`
	ResponseTruncated bool   `json:"responseTruncated"`
}

func boundedScanRaw(raw []byte) (string, bool) {
	if len(raw) > scanMessageLimit {
		return string(raw[:scanMessageLimit]), true
	}
	return string(raw), false
}

func (a *App) recordScanTraffic(source string, flowID int64, check string, raw []byte, exchange *proxy.Flow) int64 {
	return a.recordScanTrafficForJob("", source, flowID, check, raw, exchange)
}

func (a *App) recordScanTrafficForJob(jobID string, source string, flowID int64, check string, raw []byte, exchange *proxy.Flow) int64 {
	if exchange != nil && len(exchange.Request.Raw) > 0 {
		raw = exchange.Request.Raw
	}
	outcome := proxy.OutcomeSkipped
	if exchange != nil {
		outcome = proxy.ClassifyFlowOutcome(exchange)
	}
	entry := ScanTraffic{ScanTrafficSummary: ScanTrafficSummary{
		Time: time.Now().UnixMilli(), Source: source, JobID: jobID, Outcome: outcome, FlowID: flowID,
		Check: check, RequestBytes: len(raw),
	}}
	entry.RequestRaw, entry.RequestTruncated = boundedScanRaw(raw)
	if exchange != nil {
		entry.Method, entry.URL = exchange.Method, exchange.URL
		entry.StatusCode, entry.DurationMs = exchange.StatusCode, exchange.Duration
		entry.ResponseBytes, entry.Error = len(exchange.Response.Raw), exchange.Error
		entry.ResponseRaw, entry.ResponseTruncated = boundedScanRaw(exchange.Response.Raw)
	}
	a.activeScanMu.Lock()
	a.scanTrafficSeq++
	entry.ID = a.scanTrafficSeq
	a.scanTraffic = append(a.scanTraffic, entry)
	retention := normalizeScanRetention(a.scanRetention)
	if len(a.scanTraffic) > retention {
		a.scanTraffic = append([]ScanTraffic(nil), a.scanTraffic[len(a.scanTraffic)-retention:]...)
	}
	a.activeScanMu.Unlock()
	a.emit("scan:traffic", entry.ScanTrafficSummary)
	return entry.ID
}

// GetScanTraffic returns newest-first summaries of recent scanner requests.
func (a *App) GetScanTraffic() []ScanTrafficSummary {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	out := make([]ScanTrafficSummary, 0, len(a.scanTraffic))
	for _, v := range slices.Backward(a.scanTraffic) {
		out = append(out, v.ScanTrafficSummary)
	}
	return out
}

// GetScanTrafficEntry returns raw messages for one retained scanner exchange.
func (a *App) GetScanTrafficEntry(id int64) (ScanTraffic, error) {
	a.activeScanMu.Lock()
	defer a.activeScanMu.Unlock()
	for _, v := range slices.Backward(a.scanTraffic) {
		if v.ID == id {
			return v, nil
		}
	}
	return ScanTraffic{}, fmt.Errorf("scan exchange %d is no longer retained", id)
}
