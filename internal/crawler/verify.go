package crawler

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/cert"
)

// VerifyCookie injects an HTTP cookie into the headless Chromium session prior
// to verifying an authenticated route or PoC.
type VerifyCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
	URL    string `json:"url,omitempty"`
}

// VerifyRequest describes a live headless Chromium verification run against an
// in-scope URL or auto-submitted POST form PoC.
type VerifyRequest struct {
	URL        string            `json:"url"`
	Method     string            `json:"method,omitempty"` // "GET" (default) or "POST"
	FormFields map[string]string `json:"form_fields,omitempty"`
	Cookies    []VerifyCookie    `json:"cookies,omitempty"`
	WaitMs     int               `json:"wait_ms,omitempty"`
	CaptureDOM bool              `json:"capture_dom,omitempty"`
}

// VerifyDialog records any alert/confirm/prompt/beforeunload triggered during page load.
type VerifyDialog struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	URL     string `json:"url,omitempty"`
}

// VerifyConsoleMsg records browser console logs, runtime JS exceptions, and CSP violations.
type VerifyConsoleMsg struct {
	Level  string `json:"level"`
	Text   string `json:"text"`
	Source string `json:"source,omitempty"`
}

// VerifyResult summarizes observed client-side execution signals in headless Chromium.
type VerifyResult struct {
	InitialURL  string             `json:"initial_url"`
	FinalURL    string             `json:"final_url"`
	Title       string             `json:"title"`
	Dialogs     []VerifyDialog     `json:"dialogs,omitempty"`
	Console     []VerifyConsoleMsg `json:"console,omitempty"`
	DOMFindings []DOMFinding       `json:"dom_findings,omitempty"`
	DOMSnippet  string             `json:"dom_snippet,omitempty"`
}

// BuildAutoPostFormHTML renders an isolated HTML page that auto-submits fields via POST.
func BuildAutoPostFormHTML(actionURL string, fields map[string]string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html><body><form id="f" method="POST" action="`)
	b.WriteString(html.EscapeString(actionURL))
	b.WriteString(`">`)
	for k, v := range fields {
		b.WriteString(`<input type="hidden" name="`)
		b.WriteString(html.EscapeString(k))
		b.WriteString(`" value="`)
		b.WriteString(html.EscapeString(v))
		b.WriteString(`"/>`)
	}
	b.WriteString(`</form><script>document.getElementById("f").submit();</script></body></html>`)
	return b.String()
}

// VerifyInBrowser launches headless Chromium (optionally routed through proxyAddr),
// executes a GET navigation or auto-submitted POST PoC, and reports dialogs,
// CSP/console errors, runtime DOM-XSS taint findings, and bounded DOM output.
func VerifyInBrowser(ctx context.Context, ca *cert.Authority, proxyAddr string, req VerifyRequest) (*VerifyResult, error) {
	if strings.TrimSpace(req.URL) == "" {
		return nil, errors.New("verify URL is required")
	}
	waitMs := req.WaitMs
	if waitMs <= 0 {
		waitMs = 1200
	} else if waitMs > 15000 {
		waitMs = 15000
	}

	sess, err := startHeadlessCDP(ca, proxyAddr, true)
	if err != nil {
		return nil, err
	}
	defer sess.close()

	sess.mu.Lock()
	sess.captureVerify = true
	sess.autoDismissDialogs = true
	sess.mu.Unlock()

	if id, err := sess.sendCommand("Log.enable", nil); err == nil {
		_, _ = sess.waitCommand(ctx, id, 2*time.Second)
	}

	for _, c := range req.Cookies {
		if strings.TrimSpace(c.Name) == "" {
			continue
		}
		params := map[string]any{"name": c.Name, "value": c.Value}
		if c.URL != "" {
			params["url"] = c.URL
		} else {
			params["url"] = req.URL
		}
		if c.Domain != "" {
			params["domain"] = c.Domain
		}
		if c.Path != "" {
			params["path"] = c.Path
		}
		if id, err := sess.sendCommand("Network.setCookie", params); err == nil {
			_, _ = sess.waitCommand(ctx, id, 2*time.Second)
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "POST" {
		ftID, err := sess.sendCommand("Page.getFrameTree", nil)
		if err != nil {
			return nil, err
		}
		rawFT, err := sess.waitCommand(ctx, ftID, 3*time.Second)
		if err != nil {
			return nil, err
		}
		var ft struct {
			FrameTree struct {
				Frame struct {
					ID string `json:"id"`
				} `json:"frame"`
			} `json:"frameTree"`
		}
		if json.Unmarshal(rawFT, &ft) != nil || ft.FrameTree.Frame.ID == "" {
			return nil, errors.New("crawler: failed to resolve main CDP frame for POST verification")
		}
		sess.mu.Lock()
		sess.loadFired = false
		clear(sess.inflight)
		sess.lastActivity = time.Now()
		sess.mu.Unlock()
		pocHTML := BuildAutoPostFormHTML(req.URL, req.FormFields)
		setID, err := sess.sendCommand("Page.setDocumentContent", map[string]any{
			"frameId": ft.FrameTree.Frame.ID,
			"html":    pocHTML,
		})
		if err != nil {
			return nil, err
		}
		_, _ = sess.waitCommand(ctx, setID, 3*time.Second)
		// Wait briefly for the POST form navigation load event to begin & settle.
		sess.waitForNavigatedLoad(ctx, 3*time.Second)
	} else {
		sess.mu.Lock()
		sess.loadFired = false
		clear(sess.inflight)
		sess.lastActivity = time.Now()
		sess.mu.Unlock()
		navID, err := sess.sendCommand("Page.navigate", map[string]any{"url": req.URL})
		if err != nil {
			return nil, err
		}
		if _, err := sess.waitCommand(ctx, navID, 10*time.Second); err != nil {
			return nil, err
		}
	}

	sess.waitNetworkIdle(ctx, time.Duration(waitMs)*time.Millisecond, 300*time.Millisecond)

	expr := `(function(){
      if (typeof window.__vexarCheckProtoPollution === "function") window.__vexarCheckProtoPollution();
      return JSON.stringify({
        href: location.href || "",
        title: document.title || "",
        body: (document.body ? document.body.innerHTML : "").slice(0, 8192),
        findings: window.__vexarFindings || []
      });
    })()`
	evalID, err := sess.sendCommand("Runtime.evaluate", map[string]any{
		"expression":    expr,
		"returnByValue": true,
	})
	var finalURL, title, domSnippet string
	if err == nil {
		if rawEval, werr := sess.waitCommand(ctx, evalID, 4*time.Second); werr == nil {
			var reply struct {
				Result struct {
					Value string `json:"value"`
				} `json:"result"`
			}
			if json.Unmarshal(rawEval, &reply) == nil && reply.Result.Value != "" {
				var snap struct {
					Href     string       `json:"href"`
					Title    string       `json:"title"`
					Body     string       `json:"body"`
					Findings []DOMFinding `json:"findings"`
				}
				if json.Unmarshal([]byte(reply.Result.Value), &snap) == nil {
					finalURL = snap.Href
					title = snap.Title
					if req.CaptureDOM {
						domSnippet = snap.Body
					}
					sess.mu.Lock()
					sess.findings = append(sess.findings, snap.Findings...)
					sess.mu.Unlock()
				}
			}
		}
	}

	sess.mu.Lock()
	dialogs := append([]VerifyDialog(nil), sess.dialogs...)
	console := append([]VerifyConsoleMsg(nil), sess.console...)
	sess.mu.Unlock()

	return &VerifyResult{
		InitialURL:  req.URL,
		FinalURL:    finalURL,
		Title:       title,
		Dialogs:     dialogs,
		Console:     console,
		DOMFindings: sess.drainFindings(),
		DOMSnippet:  domSnippet,
	}, nil
}
