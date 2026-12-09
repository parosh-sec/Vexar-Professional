package main

import (
	"fmt"
	"net"
	"os"
	"testing"
	"time"
)

func reserveNonEphemeralAddr(t *testing.T) string {
	t.Helper()
	base := 19100 + (os.Getpid() % 5000)
	for offset := range 200 {
		addr := fmt.Sprintf("127.0.0.1:%d", base+offset)
		if ln, err := net.Listen("tcp", addr); err == nil {
			_ = ln.Close()
			return addr
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestStartProxyDoesNotDeadlock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	addr := reserveNonEphemeralAddr(t)

	app, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer func() { _ = app.StopProxy() }()
	app.addr = addr

	runWithTimeout := func(label string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s failed: %v", label, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s deadlocked (exceeded 3s)", label)
		}
	}

	// Simulate clicking "Open Browser" (StartProxy("")).
	runWithTimeout("StartProxy(\"\")", func() error {
		st, err := app.StartProxy("")
		if err != nil {
			return err
		}
		if !st.Running || st.Addr != addr {
			t.Fatalf("unexpected proxy status: %+v (want addr %q)", st, addr)
		}
		return nil
	})

	// Lock must be released cleanly so status/settings/idempotent start never block.
	runWithTimeout("GetStatus/GetNetworkSettings while running", func() error {
		if st := app.GetStatus(); !st.Running || st.Addr != addr {
			t.Fatalf("GetStatus = %+v, want running on %s", st, addr)
		}
		if cfg := app.GetNetworkSettings(); cfg.ListenerAddr != addr {
			t.Fatalf("GetNetworkSettings.ListenerAddr = %q, want %q", cfg.ListenerAddr, addr)
		}
		if st, err := app.StartProxy(addr); err != nil || !st.Running {
			t.Fatalf("idempotent StartProxy(%q) = %+v, %v", addr, st, err)
		}
		return nil
	})

	runWithTimeout("StopProxy", func() error {
		return app.StopProxy()
	})
	if st := app.GetStatus(); st.Running {
		t.Fatalf("expected proxy stopped, got %+v", st)
	}

	// Simulate clicking "Proxy off -> Proxy on" with explicit address.
	runWithTimeout("StartProxy(explicit)", func() error {
		st, err := app.StartProxy(addr)
		if err != nil {
			return err
		}
		if !st.Running || st.Addr != addr {
			t.Fatalf("unexpected explicit status: %+v", st)
		}
		return app.StopProxy()
	})
}
