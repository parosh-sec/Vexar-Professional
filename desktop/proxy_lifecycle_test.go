package main

import (
	"fmt"
	"net"
	"os"
	"strings"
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
	// The probe in reserveNonEphemeralAddr closes its listener before
	// StartProxy binds, so another process (including a parallel test run or
	// a second checkout of this repo) can steal the port in between. Retry
	// on that specific error with a fresh reservation instead of flaking.
	runWithTimeout("StartProxy(\"\")", func() error {
		var st ProxyStatus
		var err error
		for attempt := 0; attempt < 5; attempt++ {
			st, err = app.StartProxy("")
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "address already in use") {
				return err
			}
			addr = reserveNonEphemeralAddr(t)
			app.addr = addr
		}
		if err != nil {
			return err
		}
		addr = st.Addr
		if !st.Running || st.Addr == "" {
			t.Fatalf("unexpected proxy status: %+v", st)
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

	// Simulate clicking "Proxy off -> Proxy on" with explicit address. Same
	// probe-to-bind race as above, so retry on a fresh reservation.
	runWithTimeout("StartProxy(explicit)", func() error {
		var st ProxyStatus
		var err error
		for attempt := 0; attempt < 5; attempt++ {
			st, err = app.StartProxy(addr)
			if err == nil {
				break
			}
			if !strings.Contains(err.Error(), "address already in use") {
				return err
			}
			addr = reserveNonEphemeralAddr(t)
			app.addr = addr
		}
		if err != nil {
			return err
		}
		if !st.Running || st.Addr != addr {
			t.Fatalf("unexpected explicit status: %+v", st)
		}
		return app.StopProxy()
	})
}
