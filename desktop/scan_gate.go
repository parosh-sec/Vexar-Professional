package main

import (
	"context"
	"sync"
	"time"
)

// scanGate applies pause and a separate minimum interval for each host.
type scanGate struct {
	mu       sync.Mutex
	paused   bool
	change   chan struct{}
	lastSend map[string]time.Time
	backoff  map[string]time.Time
}

func (g *scanGate) Backoff(host string, d time.Duration) {
	if d <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.backoff == nil {
		g.backoff = make(map[string]time.Time)
	}
	until := time.Now().Add(d)
	if until.After(g.backoff[host]) {
		g.backoff[host] = until
	}
}

func (g *scanGate) SetPaused(paused bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused == paused {
		return
	}
	g.paused = paused
	if g.change != nil {
		close(g.change)
	}
	g.change = make(chan struct{})
}

func (g *scanGate) Paused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused
}

// WaitIfPaused blocks while paused, returning false only if ctx is cancelled.
func (g *scanGate) WaitIfPaused(ctx context.Context) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		g.mu.Lock()
		if !g.paused {
			g.mu.Unlock()
			return true
		}
		if g.change == nil {
			g.change = make(chan struct{})
		}
		ch := g.change
		g.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

func (g *scanGate) BeforeSend(ctx context.Context, host string, delay time.Duration) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		g.mu.Lock()
		if g.change == nil {
			g.change = make(chan struct{})
		}
		change, paused := g.change, g.paused
		wait := delay - time.Since(g.lastSend[host])
		if until := g.backoff[host]; !until.IsZero() {
			if bw := time.Until(until); bw > wait {
				wait = bw
			}
		}
		if !paused && wait <= 0 {
			if g.lastSend == nil {
				g.lastSend = make(map[string]time.Time)
			}
			g.lastSend[host] = time.Now()
			g.mu.Unlock()
			return true
		}
		g.mu.Unlock()
		if paused {
			select {
			case <-change:
				continue
			case <-ctx.Done():
				return false
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			continue
		case <-change:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return false
		}
	}
}
