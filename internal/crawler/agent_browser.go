package crawler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/launcher"
	"golang.org/x/net/websocket"
)

const (
	defaultAgentBrowserIdle = 15 * time.Minute
	maxAgentAXNodes         = 160
	maxAgentAXBytes         = 12 * 1024
	maxAgentEvents          = 200
)

// AgentBrowserOptions configures launching or attaching to a persistent CDP browser.
type AgentBrowserOptions struct {
	CA          *cert.Authority
	ProxyAddr   string
	Visible     bool
	AttachPort  int
	IdleTimeout time.Duration
	ScopeCheck  func(rawURL string) bool
}

// BrowserTabInfo describes one open tab in the persistent browser.
type BrowserTabInfo struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	URL    string `json:"url"`
	Active bool   `json:"active"`
}

// BrowserNetEntry records one HTTP request observed by CDP since the last action.
type BrowserNetEntry struct {
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   int    `json:"status,omitempty"`
	Location string `json:"location,omitempty"`
	Type     string `json:"type,omitempty"`
}

// BrowserDelta is the compact delta-first response returned after browser actions.
type BrowserDelta struct {
	URL           string            `json:"url"`
	Title         string            `json:"title"`
	TabID         string            `json:"tab_id,omitempty"`
	Snapshot      string            `json:"snapshot,omitempty"`
	RefCount      int               `json:"ref_count,omitempty"`
	Truncated     bool              `json:"truncated,omitempty"`
	Dialogs       []VerifyDialog    `json:"dialogs,omitempty"`
	Console       []VerifyConsoleMsg `json:"console,omitempty"`
	TaintFindings []DOMFinding      `json:"taint_findings,omitempty"`
	NewRequests   []BrowserNetEntry `json:"new_requests,omitempty"`
	FlowIDs       []int64           `json:"flow_ids,omitempty"`
	ActionNote    string            `json:"action_note,omitempty"`
}

// InteractRequest describes one DOM interaction.
type InteractRequest struct {
	Action   string   `json:"action"` // click|type|select|hover|press_key|upload|back|forward|reload
	Ref      int      `json:"ref,omitempty"`
	Selector string   `json:"selector,omitempty"`
	Value    string   `json:"value,omitempty"`
	Key      string   `json:"key,omitempty"`
	Files    []string `json:"files,omitempty"`
	Submit   bool     `json:"submit,omitempty"`
	Clear    bool     `json:"clear,omitempty"`
	WaitMs   int      `json:"wait_ms,omitempty"`
}

// WaitRequest describes a condition to wait for in the active tab.
type WaitRequest struct {
	Kind      string `json:"kind"` // selector|text|url_contains|dialog|idle
	Value     string `json:"value,omitempty"`
	TimeoutMs int    `json:"timeout_ms,omitempty"`
}

// BrowserStateRequest queries or mutates cookies, storage, tabs, or dialogs.
type BrowserStateRequest struct {
	Action     string        `json:"action"` // get|set_cookie|delete_cookie|clear_cookies|set_local_storage|set_session_storage|list_tabs|new_tab|switch_tab|close_tab|set_dialog_policy
	Key        string        `json:"key,omitempty"`
	Value      string        `json:"value,omitempty"`
	URL        string        `json:"url,omitempty"`
	Domain     string        `json:"domain,omitempty"`
	AllDomains bool          `json:"all_domains,omitempty"`
	Accept     *bool         `json:"accept,omitempty"`
	TabID      string        `json:"tab_id,omitempty"`
	Cookie     *VerifyCookie `json:"cookie,omitempty"`
}

// BrowserStateResult holds the result of a BrowserStateRequest.
type BrowserStateResult struct {
	URL            string            `json:"url,omitempty"`
	Title          string            `json:"title,omitempty"`
	Cookies        []map[string]any  `json:"cookies,omitempty"`
	LocalStorage   map[string]string `json:"local_storage,omitempty"`
	SessionStorage map[string]string `json:"session_storage,omitempty"`
	Tabs           []BrowserTabInfo  `json:"tabs,omitempty"`
	Dialogs        []VerifyDialog    `json:"dialogs,omitempty"`
	TaintFindings  []DOMFinding      `json:"taint_findings,omitempty"`
	Note           string            `json:"note,omitempty"`
}

// BrowserScreenshotResult returns a base64 PNG capture from the active tab.
type BrowserScreenshotResult struct {
	URL         string `json:"url"`
	Title       string `json:"title"`
	MimeType    string `json:"mime_type"`
	DataBase64  string `json:"data_base64"`
	Bytes       int    `json:"bytes"`
}

type agentTabTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// AgentBrowser maintains a single persistent CDP browser session shared across MCP calls.
type AgentBrowser struct {
	mu           sync.Mutex
	cmd          *exec.Cmd
	profileDir   string
	ownsProcess  bool
	debugPort    int
	activeTabID  string
	ws           *websocket.Conn
	seq          int64
	msgCh        chan cdpEnvelope
	doneCh       chan struct{}
	lastActivity time.Time
	idleTimeout  time.Duration
	scopeCheck   func(string) bool
	httpClient   *http.Client

	refs         map[int]int64 // snapshot ref -> backendDOMNodeId
	inflight     map[string]bool
	reqByID      map[string]BrowserNetEntry
	newRequests  []BrowserNetEntry
	dialogs      []VerifyDialog
	console      []VerifyConsoleMsg
	findings     []DOMFinding
	allFindings  []DOMFinding
	allDialogs   []VerifyDialog
	dialogAccept bool
	dialogPrompt string
	seenFindings map[string]bool
	stopWatchCh  chan struct{}
	watchRunning bool
}

// NewAgentBrowser creates an idle persistent browser controller.
func NewAgentBrowser() *AgentBrowser {
	return &AgentBrowser{
		idleTimeout:  defaultAgentBrowserIdle,
		httpClient:   &http.Client{Timeout: 3 * time.Second},
		refs:         map[int]int64{},
		inflight:     map[string]bool{},
		reqByID:      map[string]BrowserNetEntry{},
		seenFindings: map[string]bool{},
	}
}

// Active reports whether a CDP session is currently connected.
func (a *AgentBrowser) Active() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ws != nil
}

// Ensure connects to an existing session, attaches to opts.AttachPort, or launches Chromium.
func (a *AgentBrowser) Ensure(opts AgentBrowserOptions) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if opts.ScopeCheck != nil {
		a.scopeCheck = opts.ScopeCheck
	}
	if opts.IdleTimeout > 0 {
		a.idleTimeout = opts.IdleTimeout
	}
	if a.ws != nil && a.isConnAlive() {
		a.lastActivity = time.Now()
		return nil
	}
	a.closeLocked()

	if opts.AttachPort > 0 {
		if err := a.attachPortLocked(opts.AttachPort, false); err == nil {
			return nil
		}
	}
	return a.launchLocked(opts)
}

// AttachPort attaches to an already-running loopback Chromium debugger port.
func (a *AgentBrowser) AttachPort(port int, scopeCheck func(string) bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if scopeCheck != nil {
		a.scopeCheck = scopeCheck
	}
	a.closeLocked()
	return a.attachPortLocked(port, false)
}

// Close tears down the CDP connection (and kills Chromium if AgentBrowser launched it).
func (a *AgentBrowser) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closeLocked()
}

func (a *AgentBrowser) isConnAlive() bool {
	if a.doneCh == nil {
		return false
	}
	select {
	case <-a.doneCh:
		return false
	default:
		return true
	}
}

func (a *AgentBrowser) launchLocked(opts AgentBrowserOptions) error {
	b, err := launcher.Find()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	profileDir, err := os.MkdirTemp("", "vexar-agent-*")
	if err != nil {
		return err
	}
	args := []string{
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"--user-data-dir=" + profileDir,
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--remote-allow-origins=http://127.0.0.1",
	}
	if !opts.Visible {
		args = append(args, "--headless=new")
	}
	if opts.ProxyAddr != "" {
		args = append(args, "--proxy-server=http://"+launcher.LocalAddr(opts.ProxyAddr), "--proxy-bypass-list=<-loopback>")
	}
	if opts.CA != nil {
		if keys, err := launcher.TrustedKeys(opts.CA); err == nil && keys != "" {
			args = append(args, "--ignore-certificate-errors-spki-list="+keys)
		}
	}
	args = append(args, "about:blank")
	cmd := exec.Command(b.Path, args...)
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(profileDir)
		return err
	}
	a.cmd = cmd
	a.profileDir = profileDir
	a.ownsProcess = true
	if err := a.attachPortLocked(port, true); err != nil {
		a.closeLocked()
		return err
	}
	a.startWatchdogLocked()
	return nil
}

func (a *AgentBrowser) attachPortLocked(port int, owned bool) error {
	deadline := time.Now().Add(20 * time.Second)
	var chosen agentTabTarget
	for time.Now().Before(deadline) {
		tabs, err := a.listTargetsOnPort(port)
		if err == nil {
			for _, tab := range tabs {
				if tab.Type == "page" && tab.WebSocketDebuggerURL != "" {
					chosen = tab
					break
				}
			}
			if chosen.WebSocketDebuggerURL != "" {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if chosen.WebSocketDebuggerURL == "" {
		return fmt.Errorf("agent browser: CDP port %d did not become ready", port)
	}
	a.debugPort = port
	a.ownsProcess = owned
	return a.connectTargetLocked(chosen)
}

func (a *AgentBrowser) connectTargetLocked(tab agentTabTarget) error {
	a.disconnectWSLocked()
	ws, err := websocket.Dial(tab.WebSocketDebuggerURL, "", "http://127.0.0.1")
	if err != nil {
		return err
	}
	a.ws = ws
	a.activeTabID = tab.ID
	a.msgCh = make(chan cdpEnvelope, 256)
	a.doneCh = make(chan struct{})
	a.lastActivity = time.Now()
	a.refs = map[int]int64{}
	a.inflight = map[string]bool{}
	a.reqByID = map[string]BrowserNetEntry{}
	go a.readLoop(ws, a.msgCh, a.doneCh)
	return a.initTabLocked()
}

func (a *AgentBrowser) readLoop(ws *websocket.Conn, msgCh chan cdpEnvelope, doneCh chan struct{}) {
	defer close(doneCh)
	for {
		var raw string
		if err := websocket.Message.Receive(ws, &raw); err != nil {
			return
		}
		var env cdpEnvelope
		if json.Unmarshal([]byte(raw), &env) != nil {
			continue
		}
		select {
		case msgCh <- env:
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *AgentBrowser) disconnectWSLocked() {
	if a.ws != nil {
		_ = a.ws.Close()
		a.ws = nil
	}
	if a.doneCh != nil {
		select {
		case <-a.doneCh:
		case <-time.After(800 * time.Millisecond):
		}
		a.doneCh = nil
	}
}

func (a *AgentBrowser) closeLocked() {
	if a.watchRunning && a.stopWatchCh != nil {
		close(a.stopWatchCh)
		a.stopWatchCh = nil
		a.watchRunning = false
	}
	a.disconnectWSLocked()
	if a.ownsProcess && a.cmd != nil && a.cmd.Process != nil {
		_ = a.cmd.Process.Kill()
		_, _ = a.cmd.Process.Wait()
	}
	if a.ownsProcess && a.profileDir != "" {
		_ = os.RemoveAll(a.profileDir)
	}
	a.cmd = nil
	a.profileDir = ""
	a.ownsProcess = false
	a.debugPort = 0
	a.activeTabID = ""
	a.refs = map[int]int64{}
	a.inflight = map[string]bool{}
	a.reqByID = map[string]BrowserNetEntry{}
	a.newRequests = nil
	a.dialogs = nil
	a.console = nil
	a.findings = nil
	a.allFindings = nil
	a.allDialogs = nil
	a.seenFindings = map[string]bool{}
}

func (a *AgentBrowser) startWatchdogLocked() {
	if a.watchRunning || a.idleTimeout <= 0 || !a.ownsProcess {
		return
	}
	ch := make(chan struct{})
	a.stopWatchCh = ch
	a.watchRunning = true
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ch:
				return
			case <-ticker.C:
				a.mu.Lock()
				idle := a.ws != nil && a.ownsProcess && time.Since(a.lastActivity) > a.idleTimeout
				if idle {
					a.closeLocked()
					a.mu.Unlock()
					return
				}
				a.mu.Unlock()
			}
		}
	}()
}

func (a *AgentBrowser) listTargetsOnPort(port int) ([]agentTabTarget, error) {
	resp, err := a.httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", port))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tabs []agentTabTarget
	if err := json.NewDecoder(resp.Body).Decode(&tabs); err != nil {
		return nil, err
	}
	return tabs, nil
}

func (a *AgentBrowser) initTabLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmds := []struct {
		method string
		params map[string]any
	}{
		{"Page.enable", nil},
		{"Runtime.enable", nil},
		{"Network.enable", nil},
		{"Log.enable", nil},
		{"DOM.enable", nil},
		{"Accessibility.enable", nil},
		{"Runtime.addBinding", map[string]any{"name": "__vexar_taint_report"}},
		{"Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": domTaintBootstrapJS}},
	}
	if a.scopeCheck != nil {
		cmds = append(cmds, struct {
			method string
			params map[string]any
		}{
			"Fetch.enable",
			map[string]any{
				"patterns": []map[string]any{
					{"resourceType": "Document", "requestStage": "Request"},
					{"resourceType": "XHR", "requestStage": "Request"},
					{"resourceType": "Fetch", "requestStage": "Request"},
				},
			},
		})
	}
	for _, c := range cmds {
		id, err := a.sendCmdLocked(c.method, c.params)
		if err != nil {
			return err
		}
		if _, err := a.waitCmdLocked(ctx, id, 5*time.Second); err != nil {
			// Some headless builds return unsupported for optional domains; continue cleanly.
			if c.method == "Page.enable" || c.method == "Runtime.enable" {
				return err
			}
		}
	}
	return nil
}

func (a *AgentBrowser) sendCmdLocked(method string, params map[string]any) (int64, error) {
	if a.ws == nil {
		return 0, errors.New("agent browser: not connected")
	}
	a.seq++
	id := a.seq
	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	payload, _ := json.Marshal(msg)
	if err := websocket.Message.Send(a.ws, string(payload)); err != nil {
		return 0, err
	}
	return id, nil
}

func (a *AgentBrowser) waitCmdLocked(ctx context.Context, targetID int64, timeout time.Duration) (json.RawMessage, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-a.doneCh:
			return nil, errors.New("agent browser: CDP connection closed")
		case <-timer.C:
			return nil, fmt.Errorf("agent browser: CDP command %d timed out", targetID)
		case env := <-a.msgCh:
			if env.Method != "" {
				a.handleEventLocked(env.Method, env.Params)
			}
			if env.ID == targetID && targetID > 0 {
				return env.Result, nil
			}
		}
	}
}

func (a *AgentBrowser) callLocked(ctx context.Context, method string, params map[string]any, timeout time.Duration) (json.RawMessage, error) {
	id, err := a.sendCmdLocked(method, params)
	if err != nil {
		return nil, err
	}
	return a.waitCmdLocked(ctx, id, timeout)
}

func (a *AgentBrowser) drainEventsLocked(wait time.Duration) {
	deadline := time.Now().Add(wait)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		select {
		case env := <-a.msgCh:
			if env.Method != "" {
				a.handleEventLocked(env.Method, env.Params)
			}
		case <-time.After(rem):
			return
		}
	}
}

func (a *AgentBrowser) handleEventLocked(method string, params json.RawMessage) {
	a.lastActivity = time.Now()
	switch method {
	case "Fetch.requestPaused":
		var p struct {
			RequestID string `json:"requestId"`
			Request   struct {
				URL string `json:"url"`
			} `json:"request"`
		}
		if json.Unmarshal(params, &p) == nil && p.RequestID != "" {
			u := strings.TrimSpace(p.Request.URL)
			if (strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) && a.scopeCheck != nil && !a.scopeCheck(u) {
				_, _ = a.sendCmdLocked("Fetch.failRequest", map[string]any{
					"requestId":   p.RequestID,
					"errorReason": "BlockedByClient",
				})
				a.console = appendCapped(a.console, VerifyConsoleMsg{
					Level: "scope",
					Text:  "Blocked out-of-scope request: " + u,
				}, maxAgentEvents)
			} else {
				_, _ = a.sendCmdLocked("Fetch.continueRequest", map[string]any{
					"requestId": p.RequestID,
				})
			}
		}
	case "Page.javascriptDialogOpening":
		var p struct {
			Type          string `json:"type"`
			Message       string `json:"message"`
			DefaultPrompt string `json:"defaultPrompt"`
		}
		if json.Unmarshal(params, &p) == nil {
			d := VerifyDialog{Type: p.Type, Message: p.Message}
			a.dialogs = appendCapped(a.dialogs, d, maxAgentEvents)
			a.allDialogs = appendCapped(a.allDialogs, d, maxAgentEvents)
			params := map[string]any{"accept": a.dialogAccept}
			if a.dialogAccept && p.Type == "prompt" && a.dialogPrompt != "" {
				params["promptText"] = a.dialogPrompt
			}
			// Auto-handle using current policy so CDP calls never deadlock on alert()/confirm()/prompt().
			_, _ = a.sendCmdLocked("Page.handleJavaScriptDialog", params)
		}
	case "Runtime.consoleAPICalled":
		var p struct {
			Type string `json:"type"`
			Args []struct {
				Value json.RawMessage `json:"value"`
				Desc  string          `json:"description"`
			} `json:"args"`
		}
		if json.Unmarshal(params, &p) == nil && (p.Type == "error" || p.Type == "warning" || p.Type == "assert") {
			parts := make([]string, 0, len(p.Args))
			for _, arg := range p.Args {
				if len(arg.Value) > 0 && string(arg.Value) != "null" {
					parts = append(parts, strings.Trim(string(arg.Value), `"`))
				} else if arg.Desc != "" {
					parts = append(parts, arg.Desc)
				}
			}
			a.console = appendCapped(a.console, VerifyConsoleMsg{Level: p.Type, Text: strings.Join(parts, " ")}, maxAgentEvents)
		}
	case "Runtime.exceptionThrown":
		var p struct {
			ExceptionDetails struct {
				Text      string `json:"text"`
				Exception struct {
					Description string `json:"description"`
				} `json:"exception"`
			} `json:"exceptionDetails"`
		}
		if json.Unmarshal(params, &p) == nil {
			txt := p.ExceptionDetails.Exception.Description
			if txt == "" {
				txt = p.ExceptionDetails.Text
			}
			a.console = appendCapped(a.console, VerifyConsoleMsg{Level: "exception", Text: txt}, maxAgentEvents)
		}
	case "Log.entryAdded":
		var p struct {
			Entry struct {
				Source string `json:"source"`
				Level  string `json:"level"`
				Text   string `json:"text"`
			} `json:"entry"`
		}
		if json.Unmarshal(params, &p) == nil && (p.Entry.Level == "error" || p.Entry.Source == "security") {
			lvl := p.Entry.Level
			if strings.Contains(strings.ToLower(p.Entry.Text), "content security policy") {
				lvl = "csp"
			}
			a.console = appendCapped(a.console, VerifyConsoleMsg{Level: lvl, Text: p.Entry.Text}, maxAgentEvents)
		}
	case "Runtime.bindingCalled":
		var p struct {
			Name    string `json:"name"`
			Payload string `json:"payload"`
		}
		if json.Unmarshal(params, &p) == nil && p.Name == "__vexar_taint_report" {
			var df DOMFinding
			if json.Unmarshal([]byte(p.Payload), &df) == nil {
				key := df.Kind + "|" + df.Source + "|" + df.Sink + "|" + df.Evidence
				if !a.seenFindings[key] {
					a.seenFindings[key] = true
					a.findings = appendCapped(a.findings, df, maxAgentEvents)
					a.allFindings = appendCapped(a.allFindings, df, maxAgentEvents)
				}
			}
		}
	case "Network.requestWillBeSent":
		var p struct {
			RequestID string `json:"requestId"`
			Type      string `json:"type"`
			Request   struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
		}
		if json.Unmarshal(params, &p) == nil && p.RequestID != "" {
			a.inflight[p.RequestID] = true
			if strings.HasPrefix(p.Request.URL, "http://") || strings.HasPrefix(p.Request.URL, "https://") {
				entry := BrowserNetEntry{Method: p.Request.Method, URL: p.Request.URL, Type: p.Type}
				a.reqByID[p.RequestID] = entry
			}
		}
	case "Network.responseReceived":
		var p struct {
			RequestID string `json:"requestId"`
			Response  struct {
				Status  int               `json:"status"`
				Headers map[string]string `json:"headers"`
			} `json:"response"`
		}
		if json.Unmarshal(params, &p) == nil && p.RequestID != "" {
			if entry, ok := a.reqByID[p.RequestID]; ok {
				entry.Status = p.Response.Status
				for hk, hv := range p.Response.Headers {
					if strings.EqualFold(hk, "location") {
						entry.Location = hv
						break
					}
				}
				a.newRequests = appendCapped(a.newRequests, entry, maxAgentEvents)
				delete(a.reqByID, p.RequestID)
			}
		}
	case "Network.loadingFinished", "Network.loadingFailed":
		var p struct {
			RequestID string `json:"requestId"`
		}
		if json.Unmarshal(params, &p) == nil && p.RequestID != "" {
			delete(a.inflight, p.RequestID)
		}
	}
}

func appendCapped[T any](s []T, v T, max int) []T {
	s = append(s, v)
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func (a *AgentBrowser) resetDeltaBuffersLocked() {
	a.dialogs = nil
	a.console = nil
	a.findings = nil
	a.newRequests = nil
}

func (a *AgentBrowser) flushRemainingRequestsLocked() {
	for id, entry := range a.reqByID {
		a.newRequests = appendCapped(a.newRequests, entry, maxAgentEvents)
		delete(a.reqByID, id)
	}
}

func (a *AgentBrowser) pageMetaLocked(ctx context.Context) (pageURL, title string) {
	res, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{
		"expression":    `JSON.stringify({url: location.href, title: document.title || ""})`,
		"returnByValue": true,
	}, 4*time.Second)
	if err != nil {
		return "", ""
	}
	var env struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(res, &env) != nil {
		return "", ""
	}
	var meta struct {
		URL   string `json:"url"`
		Title string `json:"title"`
	}
	_ = json.Unmarshal([]byte(env.Result.Value), &meta)
	return meta.URL, meta.Title
}

func (a *AgentBrowser) waitIdleLocked(ctx context.Context, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	quietSince := time.Now()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case env := <-a.msgCh:
			if env.Method != "" {
				a.handleEventLocked(env.Method, env.Params)
				quietSince = time.Now()
			}
		case <-time.After(60 * time.Millisecond):
			if len(a.inflight) == 0 && time.Since(quietSince) >= 180*time.Millisecond {
				return
			}
		}
	}
}

// Navigate opens url in the active tab, waits for load/idle, and returns a delta + AX snapshot.
func (a *AgentBrowser) Navigate(ctx context.Context, rawURL string, opts AgentBrowserOptions) (*BrowserDelta, error) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return nil, fmt.Errorf("agent browser: only http/https URLs are allowed")
	}
	if err := a.Ensure(opts); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scopeCheck != nil && !a.scopeCheck(rawURL) {
		return nil, fmt.Errorf("agent browser: %s is out of scope", rawURL)
	}
	a.resetDeltaBuffersLocked()
	if _, err := a.callLocked(ctx, "Page.navigate", map[string]any{"url": rawURL}, 15*time.Second); err != nil {
		return nil, err
	}
	a.waitIdleLocked(ctx, 4*time.Second)
	a.drainEventsLocked(120 * time.Millisecond)
	return a.buildDeltaLocked(ctx, "")
}

// Snapshot returns a compact Accessibility-tree snapshot with numeric [ref] IDs.
func (a *AgentBrowser) Snapshot(ctx context.Context) (*BrowserDelta, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws == nil || !a.isConnAlive() {
		return nil, errors.New("agent browser: no active session (call browser_navigate first)")
	}
	a.drainEventsLocked(80 * time.Millisecond)
	return a.buildDeltaLocked(ctx, "")
}

func (a *AgentBrowser) buildDeltaLocked(ctx context.Context, note string) (*BrowserDelta, error) {
	a.flushRemainingRequestsLocked()
	curURL, title := a.pageMetaLocked(ctx)
	snap, refCount, truncated := a.captureAXSnapshotLocked(ctx)
	delta := &BrowserDelta{
		URL:           curURL,
		Title:         title,
		TabID:         a.activeTabID,
		Snapshot:      snap,
		RefCount:      refCount,
		Truncated:     truncated,
		Dialogs:       append([]VerifyDialog(nil), a.dialogs...),
		Console:       append([]VerifyConsoleMsg(nil), a.console...),
		TaintFindings: append([]DOMFinding(nil), a.findings...),
		NewRequests:   append([]BrowserNetEntry(nil), a.newRequests...),
		ActionNote:    note,
	}
	a.resetDeltaBuffersLocked()
	return delta, nil
}

var interactiveAXRoles = map[string]bool{
	"link": true, "button": true, "textbox": true, "searchbox": true,
	"combobox": true, "checkbox": true, "radio": true, "switch": true,
	"tab": true, "menuitem": true, "menuitemcheckbox": true, "menuitemradio": true,
	"option": true, "listbox": true, "slider": true, "spinbutton": true,
}

func (a *AgentBrowser) captureAXSnapshotLocked(ctx context.Context) (string, int, bool) {
	res, err := a.callLocked(ctx, "Accessibility.getFullAXTree", nil, 6*time.Second)
	if err != nil {
		return "(AX tree unavailable: " + err.Error() + ")", 0, false
	}
	var env struct {
		Nodes []struct {
			Ignored          bool  `json:"ignored"`
			BackendDOMNodeID int64 `json:"backendDOMNodeId"`
			Role             struct {
				Value string `json:"value"`
			} `json:"role"`
			Name struct {
				Value string `json:"value"`
			} `json:"name"`
			Value struct {
				Value any `json:"value"`
			} `json:"value"`
			Description struct {
				Value string `json:"value"`
			} `json:"description"`
		} `json:"nodes"`
	}
	if json.Unmarshal(res, &env) != nil {
		return "(failed to parse AX tree)", 0, false
	}
	newRefs := map[int]int64{}
	var b strings.Builder
	refSeq := 0
	lines := 0
	truncated := false
	for _, n := range env.Nodes {
		if n.Ignored {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(n.Role.Value))
		name := strings.TrimSpace(strings.ReplaceAll(n.Name.Value, "\n", " "))
		if len(name) > 120 {
			name = name[:120] + "…"
		}
		valStr := ""
		if n.Value.Value != nil {
			valStr = strings.TrimSpace(fmt.Sprintf("%v", n.Value.Value))
			if len(valStr) > 80 {
				valStr = valStr[:80] + "…"
			}
		}
		isInteractive := interactiveAXRoles[role] && n.BackendDOMNodeID > 0
		if !isInteractive {
			if (role == "heading" || role == "status" || role == "alert") && name != "" {
				// Keep concise structural context lines.
			} else {
				continue
			}
		}
		if lines >= maxAgentAXNodes || b.Len() >= maxAgentAXBytes {
			truncated = true
			break
		}
		if isInteractive {
			refSeq++
			newRefs[refSeq] = n.BackendDOMNodeID
			fmt.Fprintf(&b, "[%d] %s", refSeq, role)
		} else {
			fmt.Fprintf(&b, "%s", role)
		}
		if name != "" {
			fmt.Fprintf(&b, " %q", name)
		}
		if valStr != "" && valStr != name {
			fmt.Fprintf(&b, " value=%q", valStr)
		}
		b.WriteByte('\n')
		lines++
	}
	a.refs = newRefs
	// Append compact input hints for unnamed form fields (e.g. unassociated <label>).
	if extra := a.unnamedInputHintsLocked(ctx); extra != "" && b.Len() < maxAgentAXBytes {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(extra)
	}
	if b.Len() == 0 {
		return "(no interactive elements found)", 0, false
	}
	return strings.TrimRight(b.String(), "\n"), refSeq, truncated
}

func (a *AgentBrowser) unnamedInputHintsLocked(ctx context.Context) string {
	expr := `(function(){
		var out=[];
		var els=document.querySelectorAll('input,textarea,select');
		for(var i=0;i<els.length&&out.length<12;i++){
			var e=els[i];
			if(e.type==='hidden') continue;
			var aria=(e.getAttribute('aria-label')||'').trim();
			var id=e.id||'';
			var hasLabel=id && document.querySelector('label[for="'+id+'"]');
			if(aria||hasLabel) continue;
			var hint=[];
			if(e.name) hint.push('name='+e.name);
			if(e.type) hint.push('type='+e.type);
			if(e.placeholder) hint.push('placeholder='+e.placeholder);
			if(e.previousElementSibling && e.previousElementSibling.tagName==='LABEL'){
				hint.push('label='+e.previousElementSibling.textContent.trim().slice(0,40));
			}
			if(hint.length) out.push('input('+(hint.join(' '))+' )');
		}
		return out.join('\n');
	})()`
	res, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, 3*time.Second)
	if err != nil {
		return ""
	}
	var env struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(res, &env) != nil || env.Result.Value == "" {
		return ""
	}
	return "Unnamed fields:\n" + env.Result.Value
}

// Interact performs click/type/select/hover/press_key by AX ref or CSS selector.
func (a *AgentBrowser) Interact(ctx context.Context, req InteractRequest) (*BrowserDelta, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws == nil || !a.isConnAlive() {
		return nil, errors.New("agent browser: no active session (call browser_navigate first)")
	}
	a.resetDeltaBuffersLocked()
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "back":
		_, _ = a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": `history.back()`}, 3*time.Second)
		a.waitIdleLocked(ctx, 2*time.Second)
		return a.buildDeltaLocked(ctx, "back ok")
	case "forward":
		_, _ = a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": `history.forward()`}, 3*time.Second)
		a.waitIdleLocked(ctx, 2*time.Second)
		return a.buildDeltaLocked(ctx, "forward ok")
	case "reload":
		_, _ = a.callLocked(ctx, "Page.reload", nil, 10*time.Second)
		a.waitIdleLocked(ctx, 3*time.Second)
		return a.buildDeltaLocked(ctx, "reloaded")
	case "upload":
		if len(req.Files) == 0 {
			return nil, errors.New("agent browser: upload requires files[] absolute local path(s)")
		}
		for _, fp := range req.Files {
			if _, err := os.Stat(fp); err != nil {
				return nil, fmt.Errorf("agent browser: upload file %q: %w", fp, err)
			}
		}
		backendID, err := a.resolveBackendNodeIDLocked(ctx, req.Ref, req.Selector)
		if err != nil {
			return nil, err
		}
		if _, err := a.callLocked(ctx, "DOM.setFileInputFiles", map[string]any{
			"backendNodeId": backendID,
			"files":         req.Files,
		}, 6*time.Second); err != nil {
			return nil, err
		}
		a.waitIdleLocked(ctx, 1*time.Second)
		return a.buildDeltaLocked(ctx, fmt.Sprintf("uploaded %d file(s)", len(req.Files)))
	case "press_key":
		key := req.Key
		if key == "" {
			key = "Enter"
		}
		_, _ = a.callLocked(ctx, "Input.dispatchKeyEvent", map[string]any{"type": "keyDown", "key": key, "text": keyText(key)}, 3*time.Second)
		_, _ = a.callLocked(ctx, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": key}, 3*time.Second)
		a.waitIdleLocked(ctx, 2*time.Second)
		return a.buildDeltaLocked(ctx, "pressed "+key)
	}

	objID, err := a.resolveTargetObjectLocked(ctx, req.Ref, req.Selector)
	if err != nil {
		return nil, err
	}
	var fn string
	var args []map[string]any
	switch action {
	case "click":
		fn = `function(){ this.scrollIntoView({block:"center"}); this.focus && this.focus(); this.click(); return "clicked"; }`
	case "hover":
		fn = `function(){ this.scrollIntoView({block:"center"}); this.dispatchEvent(new MouseEvent("mouseover",{bubbles:true})); this.dispatchEvent(new MouseEvent("mouseenter",{bubbles:false})); return "hovered"; }`
	case "type":
		clear := req.Clear
		submit := req.Submit
		fn = `function(val, clear, submit){
			this.scrollIntoView({block:"center"});
			this.focus && this.focus();
			if (clear) { this.value = ""; }
			this.value = clear ? val : ((this.value || "") + val);
			this.dispatchEvent(new Event("input", {bubbles:true}));
			this.dispatchEvent(new Event("change", {bubbles:true}));
			if (submit && this.form) {
				if (this.form.requestSubmit) this.form.requestSubmit(); else this.form.submit();
			}
			return "typed";
		}`
		args = []map[string]any{{"value": req.Value}, {"value": clear}, {"value": submit}}
	case "select":
		fn = `function(val){
			this.value = val;
			this.dispatchEvent(new Event("input", {bubbles:true}));
			this.dispatchEvent(new Event("change", {bubbles:true}));
			return "selected";
		}`
		args = []map[string]any{{"value": req.Value}}
	default:
		return nil, fmt.Errorf("agent browser: unsupported action %q", req.Action)
	}
	params := map[string]any{
		"objectId":            objID,
		"functionDeclaration": fn,
		"returnByValue":       true,
	}
	if len(args) > 0 {
		params["arguments"] = args
	}
	if _, err := a.callLocked(ctx, "Runtime.callFunctionOn", params, 6*time.Second); err != nil {
		return nil, err
	}
	wait := 1500 * time.Millisecond
	if req.WaitMs > 0 && req.WaitMs <= 15000 {
		wait = time.Duration(req.WaitMs) * time.Millisecond
	}
	a.waitIdleLocked(ctx, wait)
	a.drainEventsLocked(120 * time.Millisecond)
	return a.buildDeltaLocked(ctx, action+" ok")
}

func keyText(key string) string {
	if key == "Enter" {
		return "\r"
	}
	if len(key) == 1 {
		return key
	}
	return ""
}

func (a *AgentBrowser) resolveBackendNodeIDLocked(ctx context.Context, ref int, selector string) (int64, error) {
	if ref > 0 {
		backendID, ok := a.refs[ref]
		if !ok {
			return 0, fmt.Errorf("agent browser: unknown ref [%d] (run browser_snapshot to refresh)", ref)
		}
		return backendID, nil
	}
	objID, err := a.resolveTargetObjectLocked(ctx, 0, selector)
	if err != nil {
		return 0, err
	}
	res, err := a.callLocked(ctx, "DOM.describeNode", map[string]any{"objectId": objID}, 5*time.Second)
	if err != nil {
		return 0, err
	}
	var env struct {
		Node struct {
			BackendNodeID int64 `json:"backendNodeId"`
		} `json:"node"`
	}
	if json.Unmarshal(res, &env) != nil || env.Node.BackendNodeID == 0 {
		return 0, fmt.Errorf("agent browser: failed to resolve backendNodeId for %q", selector)
	}
	return env.Node.BackendNodeID, nil
}

func (a *AgentBrowser) resolveTargetObjectLocked(ctx context.Context, ref int, selector string) (string, error) {
	if ref > 0 {
		backendID, ok := a.refs[ref]
		if !ok {
			return "", fmt.Errorf("agent browser: unknown ref [%d] (run browser_snapshot to refresh)", ref)
		}
		res, err := a.callLocked(ctx, "DOM.resolveNode", map[string]any{"backendNodeId": backendID}, 5*time.Second)
		if err != nil {
			return "", err
		}
		var env struct {
			Object struct {
				ObjectID string `json:"objectId"`
			} `json:"object"`
		}
		if json.Unmarshal(res, &env) != nil || env.Object.ObjectID == "" {
			return "", fmt.Errorf("agent browser: element [%d] is no longer attached to DOM", ref)
		}
		return env.Object.ObjectID, nil
	}
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return "", errors.New("agent browser: provide either ref or selector")
	}
	expr := fmt.Sprintf(`document.querySelector(%s)`, strconv.Quote(sel))
	res, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": expr}, 5*time.Second)
	if err != nil {
		return "", err
	}
	var env struct {
		Result struct {
			ObjectID string `json:"objectId"`
			Subtype  string `json:"subtype"`
		} `json:"result"`
	}
	if json.Unmarshal(res, &env) != nil || env.Result.ObjectID == "" || env.Result.Subtype == "null" {
		return "", fmt.Errorf("agent browser: selector %q matched no element", sel)
	}
	return env.Result.ObjectID, nil
}

// Wait blocks until the specified condition is satisfied or timeout expires.
func (a *AgentBrowser) Wait(ctx context.Context, req WaitRequest) (*BrowserDelta, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws == nil || !a.isConnAlive() {
		return nil, errors.New("agent browser: no active session (call browser_navigate first)")
	}
	timeout := 5 * time.Second
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
		if timeout > 30*time.Second {
			timeout = 30 * time.Second
		}
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "idle" || kind == "" {
		a.waitIdleLocked(ctx, timeout)
		return a.buildDeltaLocked(ctx, "network idle")
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		a.drainEventsLocked(100 * time.Millisecond)
		switch kind {
		case "dialog":
			if len(a.dialogs) > 0 {
				return a.buildDeltaLocked(ctx, "dialog captured")
			}
		case "url_contains":
			u, _ := a.pageMetaLocked(ctx)
			if strings.Contains(strings.ToLower(u), strings.ToLower(req.Value)) {
				return a.buildDeltaLocked(ctx, "url matched")
			}
		case "selector":
			expr := fmt.Sprintf(`Boolean(document.querySelector(%s))`, strconv.Quote(req.Value))
			if a.evalBoolLocked(ctx, expr) {
				return a.buildDeltaLocked(ctx, "selector matched")
			}
		case "text":
			expr := fmt.Sprintf(`Boolean(document.body && document.body.innerText.toLowerCase().includes(%s))`, strconv.Quote(strings.ToLower(req.Value)))
			if a.evalBoolLocked(ctx, expr) {
				return a.buildDeltaLocked(ctx, "text matched")
			}
		default:
			return nil, fmt.Errorf("agent browser: unknown wait kind %q", req.Kind)
		}
		time.Sleep(150 * time.Millisecond)
	}
	return a.buildDeltaLocked(ctx, fmt.Sprintf("wait(%s) timed out after %v", kind, timeout))
}

func (a *AgentBrowser) evalBoolLocked(ctx context.Context, expr string) bool {
	res, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, 3*time.Second)
	if err != nil {
		return false
	}
	var env struct {
		Result struct {
			Value bool `json:"value"`
		} `json:"result"`
	}
	_ = json.Unmarshal(res, &env)
	return env.Result.Value
}

// Eval runs JavaScript in the active tab and returns the serialized value + event delta.
func (a *AgentBrowser) Eval(ctx context.Context, expr string) (any, *BrowserDelta, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws == nil || !a.isConnAlive() {
		return nil, nil, errors.New("agent browser: no active session (call browser_navigate first)")
	}
	a.resetDeltaBuffersLocked()
	res, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"awaitPromise":  true,
		"returnByValue": true,
	}, 10*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var env struct {
		Result struct {
			Type        string `json:"type"`
			Value       any    `json:"value"`
			Description string `json:"description"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	_ = json.Unmarshal(res, &env)
	a.drainEventsLocked(120 * time.Millisecond)
	delta, _ := a.buildDeltaLocked(ctx, "eval complete")
	if env.ExceptionDetails != nil {
		return nil, delta, fmt.Errorf("js exception: %s", env.ExceptionDetails.Text)
	}
	if env.Result.Value != nil {
		return env.Result.Value, delta, nil
	}
	return env.Result.Description, delta, nil
}

// State reads or mutates cookies, storage, tabs, dialogs, and accumulated taint findings.
func (a *AgentBrowser) State(ctx context.Context, req BrowserStateRequest) (*BrowserStateResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws == nil || !a.isConnAlive() {
		return nil, errors.New("agent browser: no active session (call browser_navigate first)")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "get"
	}
	out := &BrowserStateResult{}
	switch action {
	case "get":
		out.URL, out.Title = a.pageMetaLocked(ctx)
		if cres, err := a.callLocked(ctx, "Network.getAllCookies", nil, 5*time.Second); err == nil {
			var ce struct {
				Cookies []map[string]any `json:"cookies"`
			}
			_ = json.Unmarshal(cres, &ce)
			filterDomain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.Domain), "."))
			if filterDomain == "" && !req.AllDomains {
				if u, err := url.Parse(out.URL); err == nil {
					filterDomain = strings.ToLower(u.Hostname())
				}
			}
			if filterDomain != "" && !req.AllDomains {
				filtered := make([]map[string]any, 0, len(ce.Cookies))
				for _, c := range ce.Cookies {
					dom, _ := c["domain"].(string)
					dom = strings.ToLower(strings.TrimPrefix(dom, "."))
					if dom == filterDomain || strings.HasSuffix(filterDomain, "."+dom) || strings.HasSuffix(dom, "."+filterDomain) {
						filtered = append(filtered, c)
					}
				}
				out.Cookies = filtered
			} else {
				out.Cookies = ce.Cookies
			}
		}
		out.LocalStorage = a.readStorageLocked(ctx, "localStorage")
		out.SessionStorage = a.readStorageLocked(ctx, "sessionStorage")
		out.Dialogs = append([]VerifyDialog(nil), a.allDialogs...)
		out.TaintFindings = append([]DOMFinding(nil), a.allFindings...)
		out.Tabs = a.listTabInfosLocked()
	case "delete_cookie":
		if req.Cookie == nil || req.Cookie.Name == "" {
			return nil, errors.New("agent browser: cookie with name required")
		}
		params := map[string]any{"name": req.Cookie.Name}
		if req.Cookie.Domain != "" {
			params["domain"] = req.Cookie.Domain
		} else if req.Domain != "" {
			params["domain"] = req.Domain
		}
		if req.Cookie.Path != "" {
			params["path"] = req.Cookie.Path
		}
		if req.URL != "" {
			params["url"] = req.URL
		}
		if _, err := a.callLocked(ctx, "Network.deleteCookies", params, 5*time.Second); err != nil {
			return nil, err
		}
		out.Note = "cookie deleted: " + req.Cookie.Name
	case "clear_cookies":
		if req.AllDomains {
			if _, err := a.callLocked(ctx, "Network.clearBrowserCookies", nil, 5*time.Second); err != nil {
				return nil, err
			}
			out.Note = "cleared all browser cookies"
			break
		}
		targetDom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(req.Domain), "."))
		if targetDom == "" {
			curURL, _ := a.pageMetaLocked(ctx)
			if u, err := url.Parse(curURL); err == nil {
				targetDom = strings.ToLower(u.Hostname())
			}
		}
		if targetDom == "" {
			return nil, errors.New("agent browser: provide domain or navigate to a page first (or set all_domains=true)")
		}
		removed := 0
		if cres, err := a.callLocked(ctx, "Network.getAllCookies", nil, 5*time.Second); err == nil {
			var ce struct {
				Cookies []struct {
					Name   string `json:"name"`
					Domain string `json:"domain"`
					Path   string `json:"path"`
				} `json:"cookies"`
			}
			_ = json.Unmarshal(cres, &ce)
			for _, c := range ce.Cookies {
				dom := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
				if dom == targetDom || strings.HasSuffix(targetDom, "."+dom) || strings.HasSuffix(dom, "."+targetDom) {
					params := map[string]any{"name": c.Name, "domain": c.Domain}
					if c.Path != "" {
						params["path"] = c.Path
					}
					_, _ = a.callLocked(ctx, "Network.deleteCookies", params, 4*time.Second)
					removed++
				}
			}
		}
		out.Note = fmt.Sprintf("cleared %d cookies for %s", removed, targetDom)
	case "set_cookie":
		if req.Cookie == nil || req.Cookie.Name == "" {
			return nil, errors.New("agent browser: cookie with name required")
		}
		params := map[string]any{
			"name":  req.Cookie.Name,
			"value": req.Cookie.Value,
			"path":  req.Cookie.Path,
		}
		if params["path"] == "" {
			params["path"] = "/"
		}
		if req.Cookie.Domain != "" {
			params["domain"] = req.Cookie.Domain
		}
		if req.URL != "" {
			params["url"] = req.URL
		}
		_, err := a.callLocked(ctx, "Network.setCookie", params, 5*time.Second)
		if err != nil {
			return nil, err
		}
		out.Note = "cookie set"
	case "set_local_storage", "set_session_storage":
		store := "localStorage"
		if action == "set_session_storage" {
			store = "sessionStorage"
		}
		expr := fmt.Sprintf(`%s.setItem(%s, %s); true`, store, strconv.Quote(req.Key), strconv.Quote(req.Value))
		_, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, 4*time.Second)
		if err != nil {
			return nil, err
		}
		out.Note = store + " updated"
	case "list_tabs":
		out.Tabs = a.listTabInfosLocked()
	case "new_tab":
		targetURL := "about:blank"
		if req.URL != "" {
			if a.scopeCheck != nil && !a.scopeCheck(req.URL) {
				return nil, fmt.Errorf("agent browser: %s is out of scope", req.URL)
			}
			targetURL = req.URL
		}
		httpReq, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("http://127.0.0.1:%d/json/new?%s", a.debugPort, url.QueryEscape(targetURL)), nil)
		resp, err := a.httpClient.Do(httpReq)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var tab agentTabTarget
		if err := json.NewDecoder(resp.Body).Decode(&tab); err != nil {
			return nil, err
		}
		if err := a.connectTargetLocked(tab); err != nil {
			return nil, err
		}
		out.Tabs = a.listTabInfosLocked()
		out.Note = "opened tab " + tab.ID
	case "switch_tab":
		tabs, err := a.listTargetsOnPort(a.debugPort)
		if err != nil {
			return nil, err
		}
		var found *agentTabTarget
		for i := range tabs {
			if tabs[i].ID == req.TabID {
				found = &tabs[i]
				break
			}
		}
		if found == nil {
			return nil, fmt.Errorf("agent browser: tab %q not found", req.TabID)
		}
		if err := a.connectTargetLocked(*found); err != nil {
			return nil, err
		}
		out.Tabs = a.listTabInfosLocked()
		out.Note = "switched to tab " + found.ID
	case "close_tab":
		id := req.TabID
		if id == "" {
			id = a.activeTabID
		}
		resp, err := a.httpClient.Get(fmt.Sprintf("http://127.0.0.1:%d/json/close/%s", a.debugPort, url.PathEscape(id)))
		if err == nil {
			_ = resp.Body.Close()
		}
		if id == a.activeTabID {
			tabs, _ := a.listTargetsOnPort(a.debugPort)
			var next *agentTabTarget
			for i := range tabs {
				if tabs[i].Type == "page" && tabs[i].ID != id && tabs[i].WebSocketDebuggerURL != "" {
					next = &tabs[i]
					break
				}
			}
			if next != nil {
				_ = a.connectTargetLocked(*next)
			} else {
				a.disconnectWSLocked()
			}
		}
		// Chromium's /json/close responds before the target disappears from /json/list.
		deadline := time.Now().Add(3 * time.Second)
		for {
			tabs := a.listTabInfosLocked()
			stillOpen := false
			for _, tab := range tabs {
				if tab.ID == id {
					stillOpen = true
					break
				}
			}
			out.Tabs = tabs
			if !stillOpen || time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		out.Note = "closed tab " + id
	case "set_dialog_policy":
		if req.Accept != nil {
			a.dialogAccept = *req.Accept
		}
		a.dialogPrompt = req.Value
		out.Note = fmt.Sprintf("dialog policy updated: accept=%v", a.dialogAccept)
	default:
		return nil, fmt.Errorf("agent browser: unknown state action %q", req.Action)
	}
	return out, nil
}

func (a *AgentBrowser) readStorageLocked(ctx context.Context, store string) map[string]string {
	expr := fmt.Sprintf(`(function(){var o={};try{for(var i=0;i<%s.length;i++){var k=%s.key(i);o[k]=%s.getItem(k)||"";}}catch(_){}return JSON.stringify(o);})()`, store, store, store)
	res, err := a.callLocked(ctx, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, 4*time.Second)
	if err != nil {
		return nil
	}
	var env struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.Unmarshal(res, &env) != nil {
		return nil
	}
	out := map[string]string{}
	_ = json.Unmarshal([]byte(env.Result.Value), &out)
	return out
}

func (a *AgentBrowser) listTabInfosLocked() []BrowserTabInfo {
	if a.debugPort <= 0 {
		return nil
	}
	tabs, err := a.listTargetsOnPort(a.debugPort)
	if err != nil {
		return nil
	}
	var out []BrowserTabInfo
	for _, t := range tabs {
		if t.Type != "page" {
			continue
		}
		out = append(out, BrowserTabInfo{
			ID:     t.ID,
			Title:  t.Title,
			URL:    t.URL,
			Active: t.ID == a.activeTabID,
		})
	}
	return out
}

// Screenshot captures a PNG of the active tab viewport (or full page).
func (a *AgentBrowser) Screenshot(ctx context.Context, fullPage bool) (*BrowserScreenshotResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws == nil || !a.isConnAlive() {
		return nil, errors.New("agent browser: no active session (call browser_navigate first)")
	}
	curURL, title := a.pageMetaLocked(ctx)
	params := map[string]any{"format": "png"}
	if fullPage {
		params["captureBeyondViewport"] = true
	}
	res, err := a.callLocked(ctx, "Page.captureScreenshot", params, 10*time.Second)
	if err != nil {
		return nil, err
	}
	var env struct {
		Data string `json:"data"`
	}
	if json.Unmarshal(res, &env) != nil || env.Data == "" {
		return nil, errors.New("agent browser: empty screenshot response")
	}
	raw, _ := base64.StdEncoding.DecodeString(env.Data)
	return &BrowserScreenshotResult{
		URL:        curURL,
		Title:      title,
		MimeType:   "image/png",
		DataBase64: env.Data,
		Bytes:      len(raw),
	}, nil
}
