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
	for i := 0; i < 3; i++ {
		if !lim.Acquire(t.Context()) {
			t.Fatal("acquire canceled")
		}
		lim.Release()
	}
	if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
		t.Fatalf("expected >=80ms RPS pacing for 3 slots at 20 rps, got %v", elapsed)
	}
}
