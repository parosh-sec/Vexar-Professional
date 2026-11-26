// Package pool provides shared named concurrency and rate-limit resource pools
// used by Intruder and Scanner to bound target load cleanly.
package pool

import (
	"context"
	"sync"
	"time"
)

// Spec configures a named throttling pool.
type Spec struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Concurrency    int    `json:"concurrency"`
	RequestsPerSec int    `json:"requestsPerSec"` // 0 = unlimited RPS, concurrency-bound only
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
	sem    chan struct{}
	minGap time.Duration

	mu       sync.Mutex
	nextSlot time.Time
}

// NewLimiter constructs a concurrency + RPS limiter from Spec.
func NewLimiter(s Spec) *Limiter {
	conc := s.Concurrency
	if conc <= 0 {
		conc = 10
	}
	var gap time.Duration
	if s.RequestsPerSec > 0 {
		gap = time.Second / time.Duration(s.RequestsPerSec)
	}
	return &Limiter{
		sem:    make(chan struct{}, conc),
		minGap: gap,
	}
}

// Acquire reserves a concurrency slot and obeys any configured RPS spacing.
// Call Release() when the request finishes.
func (l *Limiter) Acquire(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case l.sem <- struct{}{}:
	}
	if !l.Pace(ctx) {
		<-l.sem
		return false
	}
	return true
}

// Pace enforces the configured RPS spacing for an already-held concurrency slot.
func (l *Limiter) Pace(ctx context.Context) bool {
	if l == nil || l.minGap <= 0 {
		return true
	}
	l.mu.Lock()
	now := time.Now()
	waitUntil := l.nextSlot
	if waitUntil.Before(now) {
		waitUntil = now
	}
	l.nextSlot = waitUntil.Add(l.minGap)
	delay := time.Until(waitUntil)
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
	select {
	case <-l.sem:
	default:
	}
}

// Manager stores custom + default pool specs safely.
type Manager struct {
	mu    sync.RWMutex
	specs []Spec
}

// NewManager initializes a pool manager with DefaultSpecs.
func NewManager() *Manager {
	return &Manager{specs: DefaultSpecs()}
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
		return
	}
	m.specs = append([]Spec(nil), in...)
}

// Get finds a pool by ID or Name, falling back to Standard if missing.
func (m *Manager) Get(idOrName string) Spec {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.specs {
		if s.ID == idOrName || s.Name == idOrName {
			return s
		}
	}
	return Spec{ID: "standard", Name: "Standard (10 threads)", Concurrency: 10}
}
