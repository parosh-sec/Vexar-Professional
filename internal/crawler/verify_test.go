package crawler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/launcher"
)

func TestBuildAutoPostFormHTML(t *testing.T) {
	out := BuildAutoPostFormHTML(`https://target.example.com/profile?a="x"`, map[string]string{
		"bio": `"><script>alert(1)</script>`,
	})
	if !strings.Contains(out, `action="https://target.example.com/profile?a=&#34;x&#34;"`) {
		t.Fatalf("expected HTML-escaped action URL, got:\n%s", out)
	}
	if !strings.Contains(out, `value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`) {
		t.Fatalf("expected HTML-escaped field value, got:\n%s", out)
	}
	if !strings.Contains(out, `submit()`) {
		t.Fatalf("expected auto-submit script, got:\n%s", out)
	}
}

func TestCDPBrowserVerifyEventCapture(t *testing.T) {
	b := &cdpBrowser{
		captureVerify: true,
		inflight:      make(map[string]bool),
	}

	b.handleCDPEvent("Page.javascriptDialogOpening", json.RawMessage(`{"type":"alert","message":"xss1","url":"https://app.example.com/"}`))
	b.handleCDPEvent("Runtime.consoleAPICalled", json.RawMessage(`{"type":"log","args":[{"value":"hello"},{"value":42}]}`))
	b.handleCDPEvent("Log.entryAdded", json.RawMessage(`{"entry":{"level":"error","source":"security","text":"Refused to execute inline script because it violates CSP"}}`))
	b.handleCDPEvent("Runtime.exceptionThrown", json.RawMessage(`{"exceptionDetails":{"text":"Uncaught","exception":{"description":"ReferenceError: bad is not defined"}}}`))

	if len(b.dialogs) != 1 || b.dialogs[0].Type != "alert" || b.dialogs[0].Message != "xss1" {
		t.Fatalf("unexpected captured dialogs: %+v", b.dialogs)
	}
	if len(b.console) != 3 {
		t.Fatalf("expected 3 captured console/CSP/exception events, got %+v", b.console)
	}
	if b.console[1].Source != "security" || !strings.Contains(b.console[1].Text, "CSP") {
		t.Fatalf("expected CSP log entry preserved, got %+v", b.console[1])
	}
}

func TestVerifyInBrowserLiveChrome(t *testing.T) {
	if _, err := launcher.Find(); err != nil {
		t.Skipf("no Chromium browser binary available: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/get-xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>Hello ` + r.URL.Query().Get("q") + `</body></html>`))
	})
	mux.HandleFunc("/post-xss", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>Bio: ` + r.FormValue("bio") + `</body></html>`))
	})
	mux.HandleFunc("/csp-blocked", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'none'")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script>alert('blocked')</script>safe</body></html>`))
	})
	mux.HandleFunc("/dom-xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><div id="out"></div><script>
			document.getElementById('out').innerHTML = 'hi ' + (new URLSearchParams(location.search)).get('vxdom');
		</script></body></html>`))
	})
	mux.HandleFunc("/cookie-xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		c, err := r.Cookie("vx_session")
		if err != nil || c.Value != "chrome_cookie_ok" {
			_, _ = w.Write([]byte(`<html><body>unauth</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><script>alert('vx_auth_cookie')</script></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()

	// 1. Reflected GET XSS triggers alert dialog.
	resGet, err := VerifyInBrowser(ctx, nil, "", VerifyRequest{
		URL:        srv.URL + `/get-xss?q=%3Cscript%3Ealert('vx_get')%3C/script%3E`,
		CaptureDOM: true,
		WaitMs:     1200,
	})
	if err != nil {
		t.Fatalf("live Chrome GET XSS verify failed: %v", err)
	}
	if len(resGet.Dialogs) == 0 || resGet.Dialogs[0].Message != "vx_get" {
		t.Fatalf("expected alert('vx_get') dialog from Chrome, got: %+v", resGet)
	}

	// 2. Reflected POST XSS via auto-submitted PoC form triggers alert dialog.
	resPost, err := VerifyInBrowser(ctx, nil, "", VerifyRequest{
		URL:        srv.URL + "/post-xss",
		Method:     "POST",
		FormFields: map[string]string{"bio": `<img src=x onerror="alert('vx_post')">`},
		CaptureDOM: true,
		WaitMs:     1500,
	})
	if err != nil {
		t.Fatalf("live Chrome POST XSS verify failed: %v", err)
	}
	if len(resPost.Dialogs) == 0 || resPost.Dialogs[0].Message != "vx_post" || !strings.Contains(resPost.FinalURL, "/post-xss") {
		t.Fatalf("expected POST XSS alert('vx_post') on /post-xss, got: %+v", resPost)
	}

	// 3. CSP violation blocks alert and reports security error in Console.
	resCSP, err := VerifyInBrowser(ctx, nil, "", VerifyRequest{
		URL:    srv.URL + "/csp-blocked",
		WaitMs: 1000,
	})
	if err != nil {
		t.Fatalf("live Chrome CSP verify failed: %v", err)
	}
	if len(resCSP.Dialogs) != 0 {
		t.Fatalf("expected 0 dialogs under CSP script-src 'none', got: %+v", resCSP.Dialogs)
	}
	sawCSP := false
	for _, cm := range resCSP.Console {
		if strings.Contains(strings.ToLower(cm.Text), "content security policy") || strings.Contains(cm.Text, "Refused to execute") {
			sawCSP = true
			break
		}
	}
	if !sawCSP {
		t.Fatalf("expected CSP violation message in Console, got: %+v", resCSP.Console)
	}

	// 4. DOM XSS instrumentation captures query param -> Element.innerHTML flow.
	resDOM, err := VerifyInBrowser(ctx, nil, "", VerifyRequest{
		URL:    srv.URL + "/dom-xss?vxdom=tainted_payload_123",
		WaitMs: 1000,
	})
	if err != nil {
		t.Fatalf("live Chrome DOM XSS verify failed: %v", err)
	}
	if len(resDOM.DOMFindings) == 0 || resDOM.DOMFindings[0].Sink != "Element.innerHTML" {
		t.Fatalf("expected DOM-XSS finding into Element.innerHTML, got: %+v", resDOM.DOMFindings)
	}

	// 5. Authenticated Cookie injection reaches backend in Chrome & triggers dialog.
	resAuth, err := VerifyInBrowser(ctx, nil, "", VerifyRequest{
		URL:     srv.URL + "/cookie-xss",
		Cookies: []VerifyCookie{{Name: "vx_session", Value: "chrome_cookie_ok", URL: srv.URL + "/"}},
		WaitMs:  1000,
	})
	if err != nil {
		t.Fatalf("live Chrome cookie-authenticated XSS verify failed: %v", err)
	}
	if len(resAuth.Dialogs) == 0 || resAuth.Dialogs[0].Message != "vx_auth_cookie" {
		t.Fatalf("expected authenticated alert('vx_auth_cookie'), got: %+v", resAuth)
	}
}
