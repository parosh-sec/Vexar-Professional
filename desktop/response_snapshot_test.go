package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestResponseSnapshotLifecycle(t *testing.T) {
	a := testApp()
	defer a.snapshots.close()
	const doc = "<!doctype html><p>Local capture</p>"
	link, err := a.ResponseSnapshot(doc, false)
	if err != nil {
		t.Fatal(err)
	}
	same, err := a.ResponseSnapshot(doc, false)
	if err != nil || same != link {
		t.Fatal("preview links should identify the same document", err)
	}
	u, _ := url.Parse(link)
	if u.Hostname() != "127.0.0.1" {
		t.Fatal("snapshot listener is not loopback")
	}
	resp, err := http.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != doc || resp.Header.Get("Content-Security-Policy") != snapshotPolicy {
		t.Fatal("snapshot changed or lost isolation")
	}
	req := httptest.NewRequest("GET", "http://example.test"+u.Path, nil)
	w := httptest.NewRecorder()
	a.snapshots.ServeHTTP(w, req)
	if w.Code != 404 {
		t.Fatal("unexpected Host accepted")
	}
	a.snapshots.mu.Lock()
	item := a.snapshots.items[u.Path]
	item.expires = time.Now().Add(-time.Second)
	a.snapshots.items[u.Path] = item
	a.snapshots.mu.Unlock()
	w = httptest.NewRecorder()
	a.snapshots.ServeHTTP(w, httptest.NewRequest("GET", link, nil))
	if w.Code != 404 {
		t.Fatal("expired snapshot accessible")
	}
}

func TestCapturedPreviewAssets(t *testing.T) {
	a := testApp()
	defer a.store.Close()
	a.store.Add(&proxy.Flow{ID: 1, Method: "GET", Scheme: "https", Host: "demo.test", Path: "/ui.css?v=2", StatusCode: 200, Response: proxy.Message{Headers: http.Header{"Content-Type": {"text/css"}}, Body: []byte("p{color:navy}")}})
	refs := []string{"../ui.css?v=2", "../ui.css?v=1", "https://elsewhere.test/ui.css?v=2"}
	got := a.CapturedPreviewAssets("https://demo.test/pages/a", refs)
	if len(got) != 1 || !strings.HasPrefix(got[refs[0]], "data:text/css;base64,") {
		t.Fatalf("unexpected matching assets: %v", got)
	}
}

func TestReadDecodedBodyLimit(t *testing.T) {
	data := bytes.NewReader(make([]byte, proxy.MaxDecodedBody+1))
	if out, err := proxy.ReadDecodedBody(data); err != proxy.ErrDecodedBodyLimit || out != nil {
		t.Fatal("expected bounded display failure")
	}
}

func TestOpenResponseSnapshotUsesIssuedURLAndReportsLauncherError(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux system browser handoff")
	}
	dir := t.TempDir()
	opener := filepath.Join(dir, "xdg-open")
	output := filepath.Join(dir, "opened-url")
	t.Setenv("PATH", dir)
	t.Setenv("SNAPSHOT_TEST_OUTPUT", output)
	if err := os.WriteFile(opener, []byte("#!/bin/sh\nprintf '%s' \"$1\" > \"$SNAPSHOT_TEST_OUTPUT\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	a := testApp()
	defer a.snapshots.close()
	link, err := a.ResponseSnapshot("<p>snapshot</p>", true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(output)
	if err != nil || string(got) != link {
		t.Fatal("launcher did not receive snapshot URL", err)
	}
	if err := os.WriteFile(opener, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = a.ResponseSnapshot("<p>snapshot</p>", true); err == nil {
		t.Fatal("launcher failure was ignored")
	}
}
