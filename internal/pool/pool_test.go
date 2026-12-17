package pool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiterSpacingAndManager(t *testing.T) {
	mgr := NewManager()
	if len(mgr.List()) != 3 {
		t.Fatalf("expected 3 default pools, got %d", len(mgr.List()))
	}
	lim := NewLimiter(Spec{ID: "p", Concurrency: 2, RequestsPerSec: 20}) // 50ms spacing
	start := time.Now()
	for range 3 {
		if !lim.Acquire(t.Context()) {
			t.Fatal("acquire canceled")
		}
		lim.Release()
	}
	if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
		t.Fatalf("expected >=80ms RPS pacing for 3 slots at 20 rps, got %v", elapsed)
	}
}

func TestManagerSharedLimiterAndReplace(t *testing.T) {
	mgr := NewManager()
	l1 := mgr.Limiter("low-noise")
	l2 := mgr.Limiter("Low Noise (2 req/s, 2 threads)")
	if l1 != l2 {
		t.Fatalf("expected shared *Limiter pointer for identical pool ID/name")
	}
	lFallback := mgr.Limiter("nonexistent")
	lStd := mgr.Limiter("standard")
	if lFallback != lStd {
		t.Fatalf("expected fallback limiter to share standard pool instance")
	}

	// Replacing with same spec preserves the limiter instance; changing limits rotates it.
	specs := mgr.List()
	for i := range specs {
		if specs[i].ID == "standard" {
			specs[i].Concurrency = 4
		}
	}
	mgr.Replace(specs)
	if mgr.Limiter("low-noise") != l1 {
		t.Fatal("unchanged pool limiter should stay shared across Replace")
	}
	if mgr.Limiter("standard") == lStd {
		t.Fatal("changed pool spec should replace cached limiter")
	}
}

func TestLimiterConcurrencyBackoffDelayAndCancel(t *testing.T) {
	lim := NewLimiter(Spec{ID: "c", Concurrency: 3, MinDelayMs: 15, JitterMs: 10})
	var inFlight, maxObserved atomic.Int64
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !lim.Acquire(t.Context()) {
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			inFlight.Add(-1)
			lim.Release()
		}()
	}
	wg.Wait()
	if got := maxObserved.Load(); got > 3 || got < 2 {
		t.Fatalf("maxObserved concurrency = %d, want 2..3", got)
	}

	// Backoff enforcement
	start := time.Now()
	lim.NotifyRateLimited(120 * time.Millisecond)
	if !lim.Acquire(t.Context()) {
		t.Fatal("acquire after backoff failed")
	}
	lim.Release()
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("expected >=100ms backoff delay, got %v", elapsed)
	}

	// Cancellation aborts waiting acquire
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	lim.NotifyRateLimited(500 * time.Millisecond)
	if lim.Acquire(ctx) {
		lim.Release()
		t.Fatal("expected canceled acquire to return false")
	}
}
