package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/scanner"
)

func TestStartActiveScanEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(q, `' AND '1'='2`):
			fmt.Fprint(w, "<html>results: 0 items</html>")
		case strings.Contains(q, `' AND '1'='1`):
			fmt.Fprint(w, "<html>results for you: 3 items found</html>")
		case strings.Contains(q, "'"):
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
		default:
			fmt.Fprint(w, "<html>results for you: 3 items found</html>")
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a := &App{store: history.New(10), scanner: scanner.New()}

	// No seed -> error before launch.
	if _, err := a.StartActiveScan(activescan.Config{Preset: "balanced"}); err == nil {
		t.Fatal("expected error when no seed is provided")
	}
	// Unknown stop id -> error.
	if err := a.StopActiveScan("9999"); err == nil {
		t.Fatal("expected error stopping unknown scan")
	}

	raw := "GET /search?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	id, err := a.StartActiveScan(activescan.Config{
		Preset: "balanced", Concurrency: 4, Checks: []string{"sqli"},
		RawRequest: raw, Scheme: "http", Host: host, Name: "test scan",
	})
	if err != nil {
		t.Fatalf("StartActiveScan: %v", err)
	}
	if id == "" {
		t.Fatal("empty scan id")
	}

	deadline := time.Now().Add(30 * time.Second)
	var final activescan.Task
	for time.Now().Before(deadline) {
		runs := a.ListActiveScans()
		if len(runs) == 0 {
			t.Fatal("scan run disappeared from list")
		}
		final = runs[0]
		if final.Status == "done" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if final.Status != "done" {
		t.Fatalf("scan did not finish: %+v", final)
	}
	if final.Name != "test scan" {
		t.Errorf("run name = %q", final.Name)
	}
	found := false
	for _, f := range a.scanner.Findings() {
		if f.Title == "SQL injection" && f.Kind == "active" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected active SQLi finding in scanner store, got %+v", a.scanner.Findings())
	}
	if checks := a.GetActiveScanChecks(); len(checks) == 0 || checks[0].ID != "sqli" {
		t.Errorf("check catalog wrong: %+v", checks)
	}
	if presets := a.GetActiveScanPresets(); len(presets) != 4 {
		t.Errorf("expected 4 presets, got %d", len(presets))
	}
}

// TestBlindSSRFCorrelation: a Deep SSRF scan sends OAST-embedded probes; a
// callback arriving afterwards (injected here as the target would produce)
// is correlated into a certain finding by the desktop service.
func TestBlindSSRFCorrelation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/fetchsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>ok page</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	client, err := oast.NewClient(oast.Config{ServerURL: "127.0.0.1:9", PollPeriod: time.Hour}, nil)
	if err != nil {
		t.Fatalf("oast client: %v", err)
	}
	a := &App{store: history.New(10), scanner: scanner.New(), oastClient: client}

	// Simulate the target calling back after the blind probes are sent.
	go func() {
		time.Sleep(700 * time.Millisecond)
		client.Store().Add(oast.Interaction{
			ID: "test-callback-1", CorrelationID: "testcorr", RuleID: "activescan",
			Protocol: oast.ProtocolHTTP, RemoteAddr: "127.0.0.1",
		})
	}()

	raw := "GET /fetchsafe?url=http://example.com/ HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	if _, err := a.StartActiveScan(activescan.Config{
		Preset: "deep", Checks: []string{"ssrf"}, Concurrency: 4,
		RawRequest: raw, Scheme: "http", Host: host, Name: "blind test",
	}); err != nil {
		t.Fatalf("StartActiveScan: %v", err)
	}

	deadline := time.Now().Add(20 * time.Second)
	found := false
	for time.Now().Before(deadline) {
		for _, f := range a.scanner.Findings() {
			if f.Title == "Server-side request forgery (blind, OAST)" && f.Confidence == "certain" && f.Kind == "active" {
				found = true
			}
		}
		if found {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected blind SSRF OAST finding, got %+v", a.scanner.Findings())
	}
}

func TestStartActiveScanValidatesForcedPoints(t *testing.T) {
	srv := sqliTestServer()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	a := &App{store: history.New(10), scanner: scanner.New()}
	raw := "GET /search?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	_, err := a.StartActiveScan(activescan.Config{
		Preset: "balanced", RawRequest: raw, Scheme: "http", Host: host,
		ForcedPoints: []string{"missing=substring"},
	})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected forced-point validation error, got %v", err)
	}
	if runs := a.ListActiveScans(); len(runs) != 0 {
		t.Errorf("no scan should have started, got %+v", runs)
	}
}

func TestPauseResumeAndStopActiveScan(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond)
		fmt.Fprint(w, "<html>ok</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	a := &App{store: history.New(10), scanner: scanner.New()}
	raw := "GET /search?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	id, err := a.StartActiveScan(activescan.Config{
		Preset: "deep", Concurrency: 1, Checks: []string{"sqli", "xss_reflected"},
		RawRequest: raw, Scheme: "http", Host: host, Name: "pause test",
	})
	if err != nil {
		t.Fatalf("StartActiveScan: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if err := a.PauseActiveScan(id, true); err != nil {
		t.Fatalf("PauseActiveScan(true): %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	runs := a.ListActiveScans()
	if len(runs) == 0 || runs[0].Status != "paused" {
		t.Fatalf("expected paused status, got %+v", runs)
	}
	if err := a.PauseActiveScan(id, false); err != nil {
		t.Fatalf("PauseActiveScan(false): %v", err)
	}
	if err := a.StopActiveScan(id); err != nil {
		t.Fatalf("StopActiveScan: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		runs = a.ListActiveScans()
		if runs[0].Status == "stopped" || runs[0].Status == "done" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if runs[0].Status != "stopped" && runs[0].Status != "done" {
		t.Fatalf("expected scan to settle, got %+v", runs[0])
	}
}
