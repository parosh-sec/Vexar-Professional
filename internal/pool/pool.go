// Package pool provides shared named concurrency and rate-limit resource pools
// used by Intruder and Scanner to bound target load cleanly.
package pool

import (
	"context"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Spec configures a named throttling pool.
type Spec struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Concurrency    int    `json:"concurrency"`
	RequestsPerSec int    `json:"requestsPerSec"` // 0 = unlimited RPS, concurrency-bound only
	MinDelayMs     int    `json:"minDelayMs,omitempty"`
	JitterMs       int    `json:"jitterMs,omitempty"`
	PerHost        bool   `json:"perHost,omitempty"`
}

// DefaultSpecs returns standard presets matching common assessment tiers.
func DefaultSpecs() []Spec {
	return []Spec{
		{ID: "low-noise", Name: "Low Noise (2 req/s, 2 threads)", Concurrency: 2, RequestsPerSec: 2},
		{ID: "standard", Name: "Standard (10 threads)", Concurrency: 10, RequestsPerSec: 0},
		{ID: "burst", Name: "Burst (32 threads)", Concurrency: 32, RequestsPerSec: 0},
	}
}

// Limiter coordinates concurrency and optional requests-per-second pacing.
type Limiter struct {
	spec     Spec
	sem      chan struct{}
	minGap   time.Duration
	minDelay time.Duration
	jitter   time.Duration
	inFlight atomic.Int64

	mu           sync.Mutex
	nextSlot     time.Time
	backoffUntil time.Time
}

// NewLimiter constructs a concurrency + RPS limiter from Spec.
func NewLimiter(s Spec) *Limiter {
	conc := s.Concurrency
	if conc <= 0 {
		conc = 10
	}
	s.Concurrency = conc
	var gap time.Duration
	if s.RequestsPerSec > 0 {
		gap = time.Second / time.Duration(s.RequestsPerSec)
	}
	var minDelay, jitter time.Duration
	if s.MinDelayMs > 0 {
		minDelay = time.Duration(s.MinDelayMs) * time.Millisecond
	}
	if s.JitterMs > 0 {
		jitter = time.Duration(s.JitterMs) * time.Millisecond
	}
	return &Limiter{
		spec:     s,
		sem:      make(chan struct{}, conc),
		minGap:   gap,
		minDelay: minDelay,
		jitter:   jitter,
	}
}

// Cap returns the configured maximum concurrency of this limiter.
func (l *Limiter) Cap() int {
	if l == nil {
		return 10
	}
	return cap(l.sem)
}

// InFlight returns the current number of acquired concurrency slots.
func (l *Limiter) InFlight() int {
	if l == nil {
		return 0
	}
	return int(l.inFlight.Load())
}

// Spec returns a copy of the Spec this limiter was constructed with.
func (l *Limiter) Spec() Spec {
	if l == nil {
		return Spec{}
	}
	return l.spec
}

// NotifyRateLimited applies adaptive backoff to the shared pool when an
// upstream responds with HTTP 429/503 or Retry-After.
func (l *Limiter) NotifyRateLimited(retryAfter time.Duration) {
	if l == nil {
		return
	}
	if retryAfter <= 0 {
		retryAfter = 1500 * time.Millisecond
	}
	if retryAfter > 30*time.Second {
		retryAfter = 30 * time.Second
	}
	until := time.Now().Add(retryAfter)
	l.mu.Lock()
	if until.After(l.backoffUntil) {
		l.backoffUntil = until
	}
	if until.After(l.nextSlot) {
		l.nextSlot = until
	}
	l.mu.Unlock()
}

// Acquire reserves a concurrency slot and obeys any configured RPS spacing.
// Call Release() when the request finishes.
func (l *Limiter) Acquire(ctx context.Context) bool {
	if l == nil {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case l.sem <- struct{}{}:
	}
	l.inFlight.Add(1)
	if !l.Pace(ctx) {
		l.inFlight.Add(-1)
		<-l.sem
		return false
	}
	return true
}

// Pace enforces the configured RPS spacing, fixed delay, jitter, and backoff
// for an already-held concurrency slot.
func (l *Limiter) Pace(ctx context.Context) bool {
	if l == nil {
		return ctx.Err() == nil
	}
	step := l.minGap
	if l.minDelay > step {
		step = l.minDelay
	}
	var extra time.Duration
	if l.jitter > 0 {
		extra = rand.N(l.jitter)
	}
	l.mu.Lock()
	now := time.Now()
	if step <= 0 && extra == 0 && !l.backoffUntil.After(now) {
		l.mu.Unlock()
		return ctx.Err() == nil
	}
	waitUntil := l.nextSlot
	if l.backoffUntil.After(waitUntil) {
		waitUntil = l.backoffUntil
	}
	if waitUntil.Before(now) {
		waitUntil = now
	}
	l.nextSlot = waitUntil.Add(step + extra)
	delay := time.Until(waitUntil)
	if delay == 0 && extra > 0 && step == 0 {
		delay = extra
	}
	l.mu.Unlock()
	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
	return true
}

// Release frees one concurrency slot acquired by Acquire.
func (l *Limiter) Release() {
	if l == nil {
		return
	}
	select {
	case <-l.sem:
		l.inFlight.Add(-1)
	default:
	}
}

// Manager stores custom + default pool specs safely and shares active limiters
// across concurrent callers targeting the same pool ID.
type Manager struct {
	mu          sync.RWMutex
	specs       []Spec
	limiters    map[string]*Limiter
	keyLimiters map[string]*Limiter
}

// NewManager initializes a pool manager with DefaultSpecs.
func NewManager() *Manager {
	return &Manager{
		specs:    DefaultSpecs(),
		limiters: make(map[string]*Limiter),
	}
}

// List returns all configured resource pools.
func (m *Manager) List() []Spec {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Spec, len(m.specs))
	copy(out, m.specs)
	return out
}

// Replace updates the pool list (re-adding defaults if empty).
func (m *Manager) Replace(in []Spec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(in) == 0 {
		m.specs = DefaultSpecs()
	} else {
		m.specs = append([]Spec(nil), in...)
	}
	m.keyLimiters = nil
	if m.limiters == nil {
		m.limiters = make(map[string]*Limiter)
		return
	}
	next := make(map[string]*Limiter, len(m.specs))
	for _, s := range m.specs {
		if existing, ok := m.limiters[s.ID]; ok && existing.matchesSpec(s) {
			next[s.ID] = existing
		}
	}
	m.limiters = next
}

// Get finds a pool by ID or Name, falling back to Standard if missing.
func (m *Manager) Get(idOrName string) Spec {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.findSpecLocked(idOrName)
}

func (m *Manager) findSpecLocked(idOrName string) Spec {
	for _, s := range m.specs {
		if s.ID == idOrName || s.Name == idOrName {
			return s
		}
	}
	return Spec{ID: "standard", Name: "Standard (10 threads)", Concurrency: 10}
}

// Limiter returns the shared Limiter for idOrName so concurrent attacks using
// the same resource pool coordinate concurrency and RPS pacing globally.
func (m *Manager) Limiter(idOrName string) *Limiter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.limiters == nil {
		m.limiters = make(map[string]*Limiter)
	}
	s := m.findSpecLocked(idOrName)
	if lim, ok := m.limiters[s.ID]; ok && lim != nil {
		return lim
	}
	lim := NewLimiter(s)
	m.limiters[s.ID] = lim
	return lim
}

func (l *Limiter) matchesSpec(s Spec) bool {
	if l == nil {
		return false
	}
	conc := s.Concurrency
	if conc <= 0 {
		conc = 10
	}
	var gap time.Duration
	if s.RequestsPerSec > 0 {
		gap = time.Second / time.Duration(s.RequestsPerSec)
	}
	return cap(l.sem) == conc && l.minGap == gap &&
		l.spec.MinDelayMs == s.MinDelayMs && l.spec.JitterMs == s.JitterMs && l.spec.PerHost == s.PerHost
}

// LimiterForKey returns a shared limiter for an arbitrary coordination key
// (for example one scanner host), creating or replacing it when the spec
// changes. In-flight holders keep their original limiter.
func (m *Manager) LimiterForKey(key string, s Spec) *Limiter {
	if m == nil || key == "" {
		return nil
	}
	if s.Concurrency <= 0 {
		s.Concurrency = 10
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keyLimiters == nil {
		m.keyLimiters = make(map[string]*Limiter)
	}
	if existing, ok := m.keyLimiters[key]; ok && existing != nil && existing.matchesSpec(s) {
		return existing
	}
	lim := NewLimiter(s)
	m.keyLimiters[key] = lim
	return lim
}
