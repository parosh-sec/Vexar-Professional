package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/sequencer"
)

type sequencerSession struct {
	mu        sync.Mutex
	running   bool
	cancel    context.CancelFunc
	collected int
	target    int
	errors    int
	lastError string
	samples   []string
	report    sequencer.Report
}

// SequencerStatusView reports the live collection state and statistical report.
type SequencerStatusView struct {
	Running   bool             `json:"running"`
	Collected int              `json:"collected"`
	Target    int              `json:"target"`
	Errors    int              `json:"errors"`
	LastError string           `json:"lastError,omitempty"`
	Samples   []string         `json:"samples"`
	Report    sequencer.Report `json:"report"`
}

func (a *App) sequencerStatusLocked() SequencerStatusView {
	samplesCopy := make([]string, len(a.seq.samples))
	copy(samplesCopy, a.seq.samples)
	return SequencerStatusView{
		Running:   a.seq.running,
		Collected: a.seq.collected,
		Target:    a.seq.target,
		Errors:    a.seq.errors,
		LastError: a.seq.lastError,
		Samples:   samplesCopy,
		Report:    a.seq.report,
	}
}

// SequencerStatus returns the current Sequencer collection status and statistical report.
func (a *App) SequencerStatus() SequencerStatusView {
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	if a.seq.report.SampleCount == 0 && len(a.seq.samples) == 0 && a.seq.report.Summary == "" {
		a.seq.report = sequencer.Analyze(nil)
	}
	return a.sequencerStatusLocked()
}

// SequencerStop cancels any running live token collection.
func (a *App) SequencerStop() {
	a.seq.mu.Lock()
	cancel := a.seq.cancel
	a.seq.running = false
	a.seq.cancel = nil
	a.seq.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// SequencerClear resets all collected samples and reports.
func (a *App) SequencerClear() SequencerStatusView {
	a.SequencerStop()
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	a.seq.collected = 0
	a.seq.target = 0
	a.seq.errors = 0
	a.seq.lastError = ""
	a.seq.samples = nil
	a.seq.report = sequencer.Analyze(nil)
	return a.sequencerStatusLocked()
}

// SequencerImportSamples loads newline-delimited tokens and analyzes them.
func (a *App) SequencerImportSamples(samplesText string, appendExisting bool) (SequencerStatusView, error) {
	parsed := sequencer.ParseSampleLines(samplesText)
	if len(parsed) == 0 {
		return SequencerStatusView{}, errors.New("no token samples found in input")
	}
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	if !appendExisting {
		a.seq.samples = nil
		a.seq.errors = 0
		a.seq.lastError = ""
	}
	a.seq.samples = append(a.seq.samples, parsed...)
	if len(a.seq.samples) > 10000 {
		a.seq.samples = a.seq.samples[len(a.seq.samples)-10000:]
	}
	a.seq.collected = len(a.seq.samples)
	a.seq.target = len(a.seq.samples)
	a.seq.report = sequencer.Analyze(a.seq.samples)
	return a.sequencerStatusLocked(), nil
}

// SequencerExtractFromHistory extracts tokens from selected Proxy History flows and analyzes them.
func (a *App) SequencerExtractFromHistory(flowIDs []int64, cfg sequencer.ExtractConfig, appendExisting bool) (SequencerStatusView, error) {
	if len(flowIDs) == 0 {
		return SequencerStatusView{}, errors.New("select one or more flow IDs")
	}
	var extracted []string
	var errCount int
	var lastErr string
	for _, id := range flowIDs {
		f, ok := a.store.Get(id)
		if !ok || f == nil {
			errCount++
			continue
		}
		tok, err := sequencer.ExtractFromResponse(string(f.Response.Raw), cfg)
		if err != nil {
			errCount++
			lastErr = err.Error()
			continue
		}
		extracted = append(extracted, tok)
	}
	if len(extracted) == 0 {
		if lastErr != "" {
			return SequencerStatusView{}, fmt.Errorf("no tokens extracted (%s)", lastErr)
		}
		return SequencerStatusView{}, errors.New("no tokens extracted from selected flows")
	}
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	if !appendExisting {
		a.seq.samples = nil
	}
	a.seq.samples = append(a.seq.samples, extracted...)
	a.seq.collected = len(a.seq.samples)
	a.seq.target = len(a.seq.samples)
	a.seq.errors = errCount
	a.seq.lastError = lastErr
	a.seq.report = sequencer.Analyze(a.seq.samples)
	return a.sequencerStatusLocked(), nil
}

// SequencerAnalyze recomputes the statistical report over current samples.
func (a *App) SequencerAnalyze() SequencerStatusView {
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	a.seq.report = sequencer.Analyze(a.seq.samples)
	return a.sequencerStatusLocked()
}

// SequencerExport exports the current report and samples as "json" or "csv".
func (a *App) SequencerExport(format string) (string, error) {
	a.seq.mu.Lock()
	samples := make([]string, len(a.seq.samples))
	copy(samples, a.seq.samples)
	rep := sequencer.Analyze(samples)
	a.seq.report = rep
	a.seq.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "csv":
		return sequencer.ExportCSV(rep, samples), nil
	case "json", "":
		return sequencer.ExportJSON(rep, samples)
	default:
		return "", fmt.Errorf("unsupported export format %q", format)
	}
}

// SequencerStartLive sends repeated HTTP requests to collect and analyze tokens in real time.
func (a *App) SequencerStartLive(rawReq, protocol string, cfg sequencer.ExtractConfig, count, concurrency int) error {
	if strings.TrimSpace(rawReq) == "" {
		return errors.New("raw HTTP request is required")
	}
	if !strings.Contains(rawReq, "\r\n") && strings.Contains(rawReq, "\n") {
		rawReq = strings.ReplaceAll(rawReq, "\n", "\r\n")
	}
	if !strings.Contains(rawReq, "\r\n\r\n") {
		rawReq = strings.TrimRight(rawReq, "\r\n") + "\r\n\r\n"
	}
	if count <= 0 {
		count = 100
	}
	if count > 5000 {
		count = 5000
	}
	if concurrency <= 0 {
		concurrency = 5
	}
	if concurrency > 25 {
		concurrency = 25
	}
	scheme := strings.ToLower(strings.TrimSpace(protocol))
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	host := extractHostHeader(rawReq)
	if host == "" {
		return errors.New("request must include a Host header")
	}
	if strings.TrimSpace(cfg.Param) == "" {
		return errors.New("extraction parameter is required")
	}

	a.SequencerStop()

	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)

	a.seq.mu.Lock()
	a.seq.running = true
	a.seq.cancel = cancel
	a.seq.collected = 0
	a.seq.target = count
	a.seq.errors = 0
	a.seq.lastError = ""
	a.seq.samples = make([]string, 0, count)
	a.seq.report = sequencer.Analyze(nil)
	a.seq.mu.Unlock()

	a.mu.Lock()
	insecure := a.insecureUpstream
	upstream := a.upstreamProxy
	a.mu.Unlock()

	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: insecure,
		UpstreamProxy:    upstream,
		Timeout:          15 * time.Second,
	})

	go func() {
		defer cancel()
		jobs := make(chan int, count)
		for i := 0; i < count; i++ {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < concurrency; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range jobs {
					if ctx.Err() != nil {
						return
					}
					fl := sender.Send(ctx, []byte(rawReq), scheme, host)
					if fl == nil || fl.Error != "" {
						errMsg := "request failed"
						if fl != nil && fl.Error != "" {
							errMsg = fl.Error
						}
						a.seq.mu.Lock()
						a.seq.errors++
						a.seq.lastError = errMsg
						a.seq.mu.Unlock()
						continue
					}
					tok, err := sequencer.ExtractFromResponse(string(fl.Response.Raw), cfg)
					a.seq.mu.Lock()
					if err != nil {
						a.seq.errors++
						a.seq.lastError = err.Error()
					} else {
						a.seq.samples = append(a.seq.samples, tok)
						a.seq.collected = len(a.seq.samples)
					}
					shouldEmit := (len(a.seq.samples)+a.seq.errors)%10 == 0
					var snap SequencerStatusView
					if shouldEmit {
						a.seq.report = sequencer.Analyze(a.seq.samples)
						snap = a.sequencerStatusLocked()
					}
					a.seq.mu.Unlock()
					if shouldEmit {
						a.emit("sequencer:progress", snap)
					}
				}
			}()
		}
		wg.Wait()

		a.seq.mu.Lock()
		a.seq.running = false
		a.seq.cancel = nil
		a.seq.report = sequencer.Analyze(a.seq.samples)
		finalSnap := a.sequencerStatusLocked()
		a.seq.mu.Unlock()
		a.emit("sequencer:progress", finalSnap)
	}()

	return nil
}

func extractHostHeader(rawReq string) string {
	for _, line := range strings.Split(rawReq, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon > 0 && strings.EqualFold(strings.TrimSpace(line[:colon]), "Host") {
			return strings.TrimSpace(line[colon+1:])
		}
	}
	return ""
}
