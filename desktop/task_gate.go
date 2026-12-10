package main

import (
	"context"
	"sync"
)

// taskGate coordinates pausing and resuming crawler and discovery tasks.
type taskGate struct {
	mu     sync.Mutex
	paused bool
	change chan struct{}
}

func (g *taskGate) SetPaused(paused bool) {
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

func (g *taskGate) Paused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused
}

// WaitIfPaused blocks while paused, returning false only if ctx is cancelled.
func (g *taskGate) WaitIfPaused(ctx context.Context) bool {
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
