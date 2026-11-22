package main

import (
	"context"
	"testing"
	"time"
)

func TestScanGatePauseResumeAndCancel(t *testing.T) {
	gate := &scanGate{}
	gate.SetPaused(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan bool, 1)
	go func() { result <- gate.BeforeSend(ctx, "example.com", 0) }()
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
	go func() { result <- gate.BeforeSend(ctx, "example.com", 0) }()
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

func TestScanGateRateIsPerHost(t *testing.T) {
	gate := &scanGate{}
	ctx := context.Background()
	if !gate.BeforeSend(ctx, "a.test", 80*time.Millisecond) || !gate.BeforeSend(ctx, "b.test", 80*time.Millisecond) {
		t.Fatal("initial sends failed")
	}
	start := time.Now()
	if !gate.BeforeSend(ctx, "a.test", 80*time.Millisecond) {
		t.Fatal("rate-limited send failed")
	}
	if time.Since(start) < 60*time.Millisecond {
		t.Fatal("same-host delay was not enforced")
	}
}
