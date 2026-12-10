package activescan

import (
	"sync"
	"sync/atomic"

	"github.com/vexar/vexar/internal/proxy"
)

// RunStats summarizes transport and check outcomes for one scan. A completed
// check is not the same as a negative result: checks whose probes never got a
// usable response are inconclusive, and checks stopped by the circuit breaker
// or budget are skipped.
type RunStats struct {
	Attempts           int64  `json:"attempts"`
	Responses          int64  `json:"responses"`
	Timeouts           int64  `json:"timeouts"`
	ConnectionErrors   int64  `json:"connectionErrors"`
	TLSErrors          int64  `json:"tlsErrors"`
	TransportErrors    int64  `json:"transportErrors"`
	SkippedAttempts    int64  `json:"skippedAttempts"`
	CompletedChecks    int64  `json:"completedChecks"`
	InconclusiveChecks int64  `json:"inconclusiveChecks"`
	SkippedChecks      int64  `json:"skippedChecks"`
	CircuitOpen        bool   `json:"circuitOpen"`
	BaselineOutcome    string `json:"baselineOutcome,omitempty"`
}

// TransportFailures is the total number of attempts that produced no response
// for a transport reason.
func (s RunStats) TransportFailures() int64 {
	return s.Timeouts + s.ConnectionErrors + s.TLSErrors + s.TransportErrors
}

type statsState struct {
	attempts           atomic.Int64
	responses          atomic.Int64
	timeouts           atomic.Int64
	connectionErrors   atomic.Int64
	tlsErrors          atomic.Int64
	transportErrors    atomic.Int64
	skippedAttempts    atomic.Int64
	completedChecks    atomic.Int64
	inconclusiveChecks atomic.Int64
	skippedChecks      atomic.Int64
	baselineOutcome    atomic.Value // string
}

func (s *statsState) recordFlow(f *proxy.Flow) string {
	if s == nil {
		return proxy.ClassifyFlowOutcome(f)
	}
	outcome := proxy.ClassifyFlowOutcome(f)
	s.attempts.Add(1)
	switch outcome {
	case proxy.OutcomeResponse:
		s.responses.Add(1)
	case proxy.OutcomeTimeout:
		s.timeouts.Add(1)
	case proxy.OutcomeConnectionError:
		s.connectionErrors.Add(1)
	case proxy.OutcomeTLSError:
		s.tlsErrors.Add(1)
	case proxy.OutcomeSkipped:
		s.skippedAttempts.Add(1)
	default:
		s.transportErrors.Add(1)
	}
	return outcome
}

func (s *statsState) recordSkippedAttempt() {
	if s != nil {
		s.skippedAttempts.Add(1)
	}
}

func (s *statsState) setBaselineOutcome(outcome string) {
	if s != nil && outcome != "" {
		s.baselineOutcome.Store(outcome)
	}
}

func (s *statsState) recordCheckOutcome(responses, failures, skipped int) {
	if s == nil {
		return
	}
	switch {
	case responses > 0:
		s.completedChecks.Add(1)
	case failures > 0:
		s.inconclusiveChecks.Add(1)
	case skipped > 0:
		s.skippedChecks.Add(1)
	default:
		// No sends and nothing skipped: a baseline-only or not-applicable
		// check that completed its evaluation.
		s.completedChecks.Add(1)
	}
}

func (s *statsState) recordSkippedCheck() {
	if s != nil {
		s.skippedChecks.Add(1)
	}
}

func (s *statsState) addSkippedChecks(n int) {
	if s != nil && n > 0 {
		s.skippedChecks.Add(int64(n))
	}
}

func (s *statsState) snapshot(circuitOpen bool) RunStats {
	if s == nil {
		return RunStats{CircuitOpen: circuitOpen}
	}
	out := RunStats{
		Attempts:           s.attempts.Load(),
		Responses:          s.responses.Load(),
		Timeouts:           s.timeouts.Load(),
		ConnectionErrors:   s.connectionErrors.Load(),
		TLSErrors:          s.tlsErrors.Load(),
		TransportErrors:    s.transportErrors.Load(),
		SkippedAttempts:    s.skippedAttempts.Load(),
		CompletedChecks:    s.completedChecks.Load(),
		InconclusiveChecks: s.inconclusiveChecks.Load(),
		SkippedChecks:      s.skippedChecks.Load(),
		CircuitOpen:        circuitOpen,
	}
	if v := s.baselineOutcome.Load(); v != nil {
		if str, ok := v.(string); ok {
			out.BaselineOutcome = str
		}
	}
	return out
}

// transportHealth is a per-scan circuit breaker. After a run of consecutive
// failed probe outcomes it stops sending, so an unhealthy target does not burn
// the whole check list on 30-second timeouts. A successful response resets it.
type transportHealth struct {
	mu             sync.Mutex
	threshold      int
	consecutive    int
	wafConsecutive int
	wafLastStatus  int
	wafLastLen     int
	open           bool
}

func newTransportHealth(threshold int) *transportHealth {
	return &transportHealth{threshold: threshold}
}

func (h *transportHealth) isOpen() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.open
}

func (h *transportHealth) recordSuccess() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.consecutive = 0
	h.wafConsecutive = 0
	h.mu.Unlock()
}

// recordWAFBlock tracks consecutive HTTP 429 or identical-size HTTP 403
// responses so a scan stops burning budget into a WAF block wall.
func (h *transportHealth) recordWAFBlock(status, respLen int) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.consecutive = 0
	if status == 429 {
		if h.wafLastStatus == 429 {
			h.wafConsecutive++
		} else {
			h.wafLastStatus = 429
			h.wafLastLen = respLen
			h.wafConsecutive = 1
		}
		if h.wafConsecutive >= 4 {
			h.open = true
			return true
		}
		return false
	}
	if status == 403 && respLen > 0 {
		if h.wafLastStatus == 403 && h.wafLastLen == respLen {
			h.wafConsecutive++
		} else {
			h.wafLastStatus = 403
			h.wafLastLen = respLen
			h.wafConsecutive = 1
		}
		if h.wafConsecutive >= 10 {
			h.open = true
			return true
		}
		return false
	}
	h.wafConsecutive = 0
	return false
}

func (h *transportHealth) recordFailure(outcome string) {
	if h == nil || h.threshold <= 0 {
		return
	}
	switch outcome {
	case proxy.OutcomeResponse, proxy.OutcomeSkipped:
		return
	}
	h.mu.Lock()
	h.consecutive++
	if h.consecutive >= h.threshold {
		h.open = true
	}
	h.mu.Unlock()
}
