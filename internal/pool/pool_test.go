package pool

import (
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
