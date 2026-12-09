package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestDiscoverySoft404Calibration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("DB_PASSWORD=demo-value-only\nAPP_ENV=staging"))
			return
		}
		// Simulate an SPA soft-404 returning 200 OK with constant HTML shell.
		if strings.HasPrefix(r.URL.Path, "/_vexar") || r.URL.Path != "/.env" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><body>Custom Soft 404 Page Shell</body></html>"))
		}
	}))
	defer srv.Close()

	hits, err := Run(t.Context(), Config{
		BaseURL:     srv.URL,
		CustomPaths: []string{".env", "does-not-exist", "also-missing"},
		Concurrency: 2,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(hits) != 1 || hits[0].Path != "/.env" {
		t.Fatalf("expected only /.env to pass soft-404 filter, got %+v", hits)
	}
}

func TestDiscoveryDynamicSoft404AndWildcardRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("SECRET_KEY=ok\nPORT=8080"))
		case "/redirect-check":
			w.Header().Set("Location", "/login?next="+r.URL.Path)
			w.WriteHeader(302)
		default:
			// Dynamic catch-all reflecting request path & nonce (varies >40B across probes)
			w.WriteHeader(200)
			_, _ = fmt.Fprintf(w, "<html><body>Not found: %s req=%d static shell tokens for app page</body></html>", r.URL.Path, len(r.URL.Path)*99991)
		}
	}))
	defer srv.Close()

	var nextID int64
	hits, err := Run(t.Context(), Config{
		BaseURL:     srv.URL,
		CustomPaths: []string{".env", "missing-one", "missing-two-longer-path-suffix"},
		Concurrency: 2,
	}, nil, func(f *proxy.Flow) {
		nextID++
		f.ID = nextID
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(hits) != 1 || hits[0].Path != "/.env" || hits[0].FlowID != 1 {
		t.Fatalf("expected only /.env with flowId=1, got %+v", hits)
	}
}

func TestDiscoveryWordlistFileAndHideStatuses(t *testing.T) {
	wlPath := filepath.Join(t.TempDir(), "seclist.txt")
	if err := os.WriteFile(wlPath, []byte("# SecLists comment\nadmin-panel\nhidden-403\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin-panel":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("admin login"))
		case "/hidden-403":
			w.WriteHeader(403)
			_, _ = w.Write([]byte("forbidden"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	hits, err := Run(t.Context(), Config{
		BaseURL:      srv.URL,
		Preset:       "file",
		WordlistPath: wlPath,
		HideStatuses: []int{403},
		Concurrency:  2,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run with WordlistPath failed: %v", err)
	}
	if len(hits) != 1 || hits[0].Path != "/admin-panel" {
		t.Fatalf("expected only /admin-panel (with 403 hidden), got %+v", hits)
	}
}

func TestDiscoveryFollowCanonicalSameSiteRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", "/v2/")
			w.WriteHeader(307)
		case "/v2/.env":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("SECRET_TOKEN=ok"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	var probesMu sync.Mutex
	var probes []ProbeEvent
	hits, err := Run(t.Context(), Config{
		BaseURL:         srv.URL + "/",
		Preset:          "custom",
		CustomPaths:     []string{".env", "missing"},
		FollowRedirects: true,
		Concurrency:     2,
		OnProbe: func(ev ProbeEvent) {
			probesMu.Lock()
			probes = append(probes, ev)
			probesMu.Unlock()
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("Run FollowRedirects failed: %v", err)
	}
	if len(hits) != 1 || hits[0].Path != "/v2/.env" {
		t.Fatalf("expected resolved base redirect hit /v2/.env, got %+v", hits)
	}
	if len(probes) < 4 {
		t.Fatalf("expected redirect + calibration + probe events, got %d", len(probes))
	}
}

func TestDiscoveryAutoThrottle429DoesNotDeadlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_vexar") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("rate limited"))
	}))
	defer srv.Close()

	var candidates []string
	for i := range 32 {
		candidates = append(candidates, fmt.Sprintf("p%d", i))
	}

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, Config{
			BaseURL:      srv.URL,
			Preset:       "custom",
			CustomPaths:  candidates,
			Concurrency:  8,
			AutoThrottle: true,
			HideStatuses: []int{429},
		}, nil, nil)
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean early return without error on 429 throttle stop, got %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("discovery.Run deadlocked when workers aborted after consecutive 429 responses")
	}
}
