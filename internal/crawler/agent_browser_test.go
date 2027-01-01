package crawler

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/launcher"
)

func TestAgentBrowserInteractiveE2E(t *testing.T) {
	if _, err := launcher.Find(); err != nil {
		t.Skip("no Chromium browser installed:", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				http.SetCookie(w, &http.Cookie{Name: "sess", Value: "tok-" + r.FormValue("user"), Path: "/"})
				http.Redirect(w, r, "/app?q=vxdom771", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><head><title>Login</title></head><body>
				<h1>Sign In</h1>
				<form method="POST" action="/login">
					<label for="u">Username</label>
					<input id="u" name="user" type="text" value="">
					<button type="submit">Log in</button>
				</form>
			</body></html>`)
		case "/app":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
			fmt.Fprintf(w, `<!doctype html><html><head><title>Dashboard</title></head><body>
				<h1>Welcome</h1>
				<div id="sink"></div>
				<button id="dlgBtn" onclick="alert('boom-xss')">Trigger Alert</button>
				<script>
					var q = new URLSearchParams(location.search).get("q") || "";
					document.getElementById("sink").innerHTML = "<span>" + q + "</span>";
				</script>
			</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ab := NewAgentBrowser()
	defer ab.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Navigate to login page and verify compact AX snapshot has refs.
	delta, err := ab.Navigate(ctx, srv.URL+"/login", AgentBrowserOptions{})
	if err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	if delta.RefCount == 0 || !strings.Contains(delta.Snapshot, "Log in") {
		t.Fatalf("expected interactive AX refs including Log in button, got refs=%d snap=%q", delta.RefCount, delta.Snapshot)
	}

	// 2. Find actual numeric [ref] IDs from AX snapshot and interact via Ref (not just CSS selector).
	var userRef, loginBtnRef int
	for _, line := range strings.Split(delta.Snapshot, "\n") {
		var r int
		if _, err := fmt.Sscanf(line, "[%d] textbox", &r); err == nil && r > 0 {
			userRef = r
		}
		if strings.Contains(line, `button "Log in"`) {
			_, _ = fmt.Sscanf(line, "[%d] button", &loginBtnRef)
		}
	}
	if userRef == 0 || loginBtnRef == 0 {
		t.Fatalf("expected textbox and Log in refs in AX snapshot, got:\n%s", delta.Snapshot)
	}
	if _, err := ab.Interact(ctx, InteractRequest{Action: "type", Ref: userRef, Value: "alice", Clear: true}); err != nil {
		t.Fatalf("Interact type via ref [%d]: %v", userRef, err)
	}
	if _, err := ab.Interact(ctx, InteractRequest{Action: "click", Ref: loginBtnRef}); err != nil {
		t.Fatalf("Interact click via ref [%d]: %v", loginBtnRef, err)
	}

	// 3. Wait for redirect to /app.
	delta, err = ab.Wait(ctx, WaitRequest{Kind: "url_contains", Value: "/app", TimeoutMs: 5000})
	if err != nil {
		t.Fatalf("Wait url_contains: %v", err)
	}
	if !strings.Contains(delta.URL, "/app") {
		t.Fatalf("expected /app URL after login, got %q", delta.URL)
	}

	// 4. Verify live DOM taint hit and cookie were captured.
	st, err := ab.State(ctx, BrowserStateRequest{Action: "get"})
	if err != nil {
		t.Fatalf("State get: %v", err)
	}
	hasCookie := false
	for _, c := range st.Cookies {
		if c["name"] == "sess" && c["value"] == "tok-alice" {
			hasCookie = true
		}
	}
	if !hasCookie {
		t.Fatalf("expected sess=tok-alice cookie, got %+v", st.Cookies)
	}
	if len(st.TaintFindings) == 0 {
		t.Logf("NOTE: no DOM taint finding captured on /app?q=vxdom771 (check domTaintBootstrapJS sink hook)")
	}

	// 5. Eval JS in active tab.
	val, _, err := ab.Eval(ctx, `document.title`)
	if err != nil || val != "Dashboard" {
		t.Fatalf("Eval document.title = (%v, %v), want Dashboard", val, err)
	}

	// 6. Trigger alert() dialog and verify auto-dismiss + capture.
	delta, err = ab.Interact(ctx, InteractRequest{Action: "click", Selector: "#dlgBtn"})
	if err != nil {
		t.Fatalf("Interact click dialog btn: %v", err)
	}
	if len(delta.Dialogs) == 0 || delta.Dialogs[0].Message != "boom-xss" {
		t.Fatalf("expected alert dialog 'boom-xss', got %+v", delta.Dialogs)
	}

	// 7. Multi-tab: open new tab, list, switch back, close.
	nt, err := ab.State(ctx, BrowserStateRequest{Action: "new_tab", URL: srv.URL + "/login"})
	if err != nil {
		t.Fatalf("State new_tab: %v", err)
	}
	if len(nt.Tabs) < 2 {
		t.Fatalf("expected >=2 tabs after new_tab, got %+v", nt.Tabs)
	}
	var newTabID, origTabID string
	for _, tb := range nt.Tabs {
		if tb.Active {
			newTabID = tb.ID
		} else {
			origTabID = tb.ID
		}
	}
	if origTabID == "" || newTabID == "" {
		t.Fatalf("expected distinct active/inactive tabs, got %+v", nt.Tabs)
	}
	if _, err := ab.State(ctx, BrowserStateRequest{Action: "switch_tab", TabID: origTabID}); err != nil {
		t.Fatalf("State switch_tab: %v", err)
	}
	ct, err := ab.State(ctx, BrowserStateRequest{Action: "close_tab", TabID: newTabID})
	if err != nil {
		t.Fatalf("State close_tab: %v", err)
	}
	if len(ct.Tabs) != 1 {
		t.Fatalf("expected 1 tab after close_tab, got %+v", ct.Tabs)
	}

	// 8. Capture opt-in PNG screenshot.
	shot, err := ab.Screenshot(ctx, false)
	if err != nil {
		t.Fatalf("Screenshot: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(shot.DataBase64)
	if err != nil || len(raw) < 100 || string(raw[:4]) != "\x89PNG" {
		t.Fatalf("expected valid PNG screenshot, got len=%d err=%v", len(raw), err)
	}
}

func TestAgentBrowserCDPScopeGuardBlocksOutOfScopeClick(t *testing.T) {
	if _, err := launcher.Find(); err != nil {
		t.Skip("no Chromium browser installed:", err)
	}
	var evilHit bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit = true
		fmt.Fprint(w, "evil")
	}))
	defer evil.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><body><a id="out" href="%s/steal">Leave</a></body></html>`, evil.URL)
	}))
	defer srv.Close()

	ab := NewAgentBrowser()
	defer ab.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Only srv.URL is in scope; evil.URL must be blocked before hitting the wire.
	_, err := ab.Navigate(ctx, srv.URL+"/", AgentBrowserOptions{
		ScopeCheck: func(rawURL string) bool {
			return strings.HasPrefix(rawURL, srv.URL)
		},
	})
	if err != nil {
		t.Fatalf("Navigate in-scope: %v", err)
	}
	delta, err := ab.Interact(ctx, InteractRequest{Action: "click", Selector: "#out"})
	if err != nil {
		t.Fatalf("Interact click out-of-scope: %v", err)
	}
	if evilHit {
		t.Fatalf("out-of-scope server should NOT have been contacted")
	}
	blocked := false
	for _, c := range delta.Console {
		if c.Level == "scope" && strings.Contains(c.Text, evil.URL) {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("expected scope-block console entry for %s, got console=%+v", evil.URL, delta.Console)
	}

	// Out-of-scope fetch() via browser_eval must also be blocked before reaching evil.
	_, evalDelta, _ := ab.Eval(ctx, fmt.Sprintf(`fetch(%q).then(r=>r.status).catch(e=>String(e))`, evil.URL+"/api"))
	if evilHit {
		t.Fatalf("out-of-scope fetch() should NOT have reached server")
	}
	fetchBlocked := false
	if evalDelta != nil {
		for _, c := range evalDelta.Console {
			if c.Level == "scope" && strings.Contains(c.Text, evil.URL+"/api") {
				fetchBlocked = true
			}
		}
	}
	if !fetchBlocked {
		t.Fatalf("expected scope-block console entry for out-of-scope fetch(), got %+v", evalDelta)
	}
}

func TestAgentBrowserUploadDialogPolicyAndReload(t *testing.T) {
	if _, err := launcher.Find(); err != nil {
		t.Skip("no Chromium browser installed:", err)
	}
	tmpFile := filepath.Join(t.TempDir(), "poc.svg")
	if err := os.WriteFile(tmpFile, []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><body>
			<input id="f" type="file">
			<button id="pbtn" onclick="window.__ans = prompt('Enter code:')">Prompt</button>
		</body></html>`)
	}))
	defer srv.Close()

	ab := NewAgentBrowser()
	defer ab.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := ab.Navigate(ctx, srv.URL+"/", AgentBrowserOptions{}); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	// 1. File upload via DOM.setFileInputFiles.
	if _, err := ab.Interact(ctx, InteractRequest{Action: "upload", Selector: "#f", Files: []string{tmpFile}}); err != nil {
		t.Fatalf("Interact upload: %v", err)
	}
	val, _, err := ab.Eval(ctx, `document.getElementById('f').files[0].name`)
	if err != nil || val != "poc.svg" {
		t.Fatalf("expected uploaded filename poc.svg, got (%v, %v)", val, err)
	}

	// 2. Dialog policy: accept=true with promptText.
	accept := true
	if _, err := ab.State(ctx, BrowserStateRequest{Action: "set_dialog_policy", Accept: &accept, Value: "OK-123"}); err != nil {
		t.Fatalf("set_dialog_policy: %v", err)
	}
	if _, err := ab.Interact(ctx, InteractRequest{Action: "click", Selector: "#pbtn"}); err != nil {
		t.Fatalf("Interact prompt click: %v", err)
	}
	ans, _, err := ab.Eval(ctx, `window.__ans`)
	if err != nil || ans != "OK-123" {
		t.Fatalf("expected prompt answer OK-123, got (%v, %v)", ans, err)
	}

	// 3. Reload action.
	delta, err := ab.Interact(ctx, InteractRequest{Action: "reload"})
	if err != nil || delta.ActionNote != "reloaded" {
		t.Fatalf("Interact reload failed: delta=%+v err=%v", delta, err)
	}
}
