package main

import (
	"context"
	"testing"
	"time"
)

func TestTaskGatePauseResumeAndCancel(t *testing.T) {
	gate := &taskGate{}
	gate.SetPaused(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan bool, 1)
	go func() { result <- gate.WaitIfPaused(ctx) }()
	select {
	case <-result:
		t.Fatal("sent while paused")
	case <-time.After(15 * time.Millisecond):
	}
	gate.SetPaused(false)
	select {
	case allowed := <-result:
		if !allowed {
			t.Fatal("resume did not allow send")
		}
	case <-time.After(time.Second):
		t.Fatal("resume did not unblock")
	}
	gate.SetPaused(true)
	go func() { result <- gate.WaitIfPaused(ctx) }()
	cancel()
	select {
	case allowed := <-result:
		if allowed {
			t.Fatal("sent after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not unblock pause")
	}
}
