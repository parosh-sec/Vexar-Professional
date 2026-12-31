package tamper

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dop251/goja"
	"github.com/google/uuid"
	"github.com/vexar/vexar/internal/proxy"
)

var errTimeout = errors.New("tamper script execution timed out (limit: 50ms)")

// LogEntry captures an output line emitted by console.log/warn/error in a script.
type LogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
}

// RequestWrapper exposes HTTP request properties and modification methods to Goja.
type RequestWrapper struct {
	Method  string
	URL     string
	Path    string
	Host    string
	Headers http.Header
	Body    []byte
	Dropped bool
	Edited  bool
}

func (r *RequestWrapper) GetHeader(name string) string {
	return r.Headers.Get(name)
}

func (r *RequestWrapper) SetHeader(name, value string) {
	r.Headers.Set(name, value)
	r.Edited = true
}

func (r *RequestWrapper) RemoveHeader(name string) {
	r.Headers.Del(name)
	r.Edited = true
}

func (r *RequestWrapper) GetBody() string {
	return string(r.Body)
}

func (r *RequestWrapper) SetBody(b string) {
	r.Body = []byte(b)
	r.Edited = true
}

func (r *RequestWrapper) Drop() {
	r.Dropped = true
}

// ResponseWrapper exposes HTTP response properties and modification methods to Goja.
type ResponseWrapper struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Dropped    bool
	Edited     bool
}

func (r *ResponseWrapper) GetHeader(name string) string {
	return r.Headers.Get(name)
}

func (r *ResponseWrapper) SetHeader(name, value string) {
	r.Headers.Set(name, value)
	r.Edited = true
}

func (r *ResponseWrapper) RemoveHeader(name string) {
	r.Headers.Del(name)
	r.Edited = true
}

func (r *ResponseWrapper) GetBody() string {
	return string(r.Body)
}

func (r *ResponseWrapper) SetBody(b string) {
	r.Body = []byte(b)
	r.Edited = true
}

func (r *ResponseWrapper) Drop() {
	r.Dropped = true
}

// ScriptItem is one entry in the user's multi-script Tamper library.
type ScriptItem struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Enabled bool     `json:"enabled"`
	Code    string   `json:"code"`
	Tools   []string `json:"tools,omitempty"` // e.g. ["proxy", "repeater", "intruder"]
	program *goja.Program
}

// Engine compiles and runs tamper scripts on proxy transactions.
type Engine struct {
	mu             sync.RWMutex
	enabled        bool
	source         string
	program        *goja.Program
	library        []ScriptItem
	logs           []LogEntry
	maxLogs        int
	onLog          func(LogEntry)
	logSubSeq      int64
	logSubs        map[int64]func(LogEntry)
	httpClient     *http.Client
	allowLocalHTTP bool
	scopeCheck     func(scheme, host, path string) bool
	timeout        time.Duration
}

// NewEngine creates a new Tamper Engine.
func NewEngine() *Engine {
	e := &Engine{
		maxLogs: 500,
		logSubs: make(map[int64]func(LogEntry)),
		timeout: 50 * time.Millisecond,
	}
	e.httpClient = e.newGuardedHTTPClient()
	return e
}

// SetTimeoutMs sets the per-invocation JS execution timeout, clamped to [10, 5000] ms.
func (e *Engine) SetTimeoutMs(ms int) {
	if ms < 10 {
		ms = 10
	} else if ms > 5000 {
		ms = 5000
	}
	e.mu.Lock()
	e.timeout = time.Duration(ms) * time.Millisecond
	e.mu.Unlock()
}

// TimeoutMs returns the configured per-invocation JS execution timeout in milliseconds.
func (e *Engine) TimeoutMs() int {
	e.mu.RLock()
	d := e.timeout
	e.mu.RUnlock()
	if d <= 0 {
		return 50
	}
	return int(d / time.Millisecond)
}

func (e *Engine) timeoutDuration() time.Duration {
	e.mu.RLock()
	d := e.timeout
	e.mu.RUnlock()
	if d <= 0 {
		return 50 * time.Millisecond
	}
	return d
}

// SetScopeCheck sets an optional scope predicate allowing intentional in-scope local/private
// lab endpoints in vexar.http while still keeping link-local cloud metadata blocked.
func (e *Engine) SetScopeCheck(fn func(scheme, host, path string) bool) {
	e.mu.Lock()
	e.scopeCheck = fn
	e.mu.Unlock()
}

// SetAllowLocalHTTP relaxes loopback/private SSRF restrictions on vexar.http (intended for tests).
func (e *Engine) SetAllowLocalHTTP(allow bool) {
	e.mu.Lock()
	e.allowLocalHTTP = allow
	e.mu.Unlock()
}

// SetOnLog sets the callback for streaming log entries to the UI.
func (e *Engine) SetOnLog(fn func(LogEntry)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onLog = fn
}

// SetEnabled enables or disables script execution.
func (e *Engine) SetEnabled(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = enabled
}

// IsEnabled reports whether the engine is active (either active single script or enabled library script).
func (e *Engine) IsEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.enabled {
		return false
	}
	if e.program != nil {
		return true
	}
	for _, s := range e.library {
		if s.Enabled && s.program != nil {
			return true
		}
	}
	return false
}

// SetLibrary compiles and stores a collection of tamper scripts executed sequentially when enabled.
func (e *Engine) SetLibrary(items []ScriptItem) error {
	compiled := make([]ScriptItem, 0, len(items))
	for _, it := range items {
		if strings.TrimSpace(it.Code) != "" {
			prog, err := goja.Compile("tamper-"+it.ID+".js", it.Code, false)
			if err != nil {
				return fmt.Errorf("script %q compilation error: %w", it.Name, err)
			}
			it.program = prog
		}
		compiled = append(compiled, it)
	}
	e.mu.Lock()
	e.library = compiled
	e.mu.Unlock()
	return nil
}

// Library returns a snapshot of the configured tamper script library.
func (e *Engine) Library() []ScriptItem {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]ScriptItem, len(e.library))
	for i, it := range e.library {
		it.program = nil
		it.Tools = append([]string(nil), it.Tools...)
		out[i] = it
	}
	return out
}

func (e *Engine) programsForTool(tool string) []*goja.Program {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.enabled {
		return nil
	}
	var progs []*goja.Program
	for _, s := range e.library {
		if !s.Enabled || s.program == nil {
			continue
		}
		if len(s.Tools) == 0 || tool == "" {
			progs = append(progs, s.program)
			continue
		}
		for _, t := range s.Tools {
			if strings.EqualFold(t, tool) {
				progs = append(progs, s.program)
				break
			}
		}
	}
	if len(e.library) == 0 && e.program != nil {
		progs = append(progs, e.program)
	}
	return progs
}

// SetScript compiles and loads the provided JavaScript code.
func (e *Engine) SetScript(source string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	trimmed := strings.TrimSpace(source)
	if trimmed == "" {
		e.source = ""
		e.program = nil
		return nil
	}

	prog, err := goja.Compile("tamper.js", source, false)
	if err != nil {
		return fmt.Errorf("script compilation error: %w", err)
	}

	e.source = source
	e.program = prog
	return nil
}

// GetScript returns the currently loaded script source and enabled state.
func (e *Engine) GetScript() (string, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.source, e.enabled
}

// GetLogs returns a snapshot of buffered log entries.
func (e *Engine) GetLogs() []LogEntry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]LogEntry, len(e.logs))
	copy(out, e.logs)
	return out
}

// AsHooks returns request and response hook functions suitable for Proxy.SetTamperHooks.
func (e *Engine) AsHooks() (proxy.RequestTamperer, proxy.ResponseTamperer) {
	return e.ProcessRequest, e.ProcessResponse
}

// ClearLogs clears the log buffer.
func (e *Engine) ClearLogs() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logs = nil
}

// TestRun executes onRequest and onResponse on a mock HTTP transaction and returns captured logs.
func (e *Engine) TestRun() ([]LogEntry, error) {
	e.mu.RLock()
	if e.program == nil {
		e.mu.RUnlock()
		return nil, errors.New("no tamper script compiled; please write a script first")
	}
	prog := e.program
	e.mu.RUnlock()

	var collected []LogEntry
	var collMu sync.Mutex

	e.mu.Lock()
	e.logSubSeq++
	subID := e.logSubSeq
	if e.logSubs == nil {
		e.logSubs = make(map[int64]func(LogEntry))
	}
	e.logSubs[subID] = func(entry LogEntry) {
		collMu.Lock()
		collected = append(collected, entry)
		collMu.Unlock()
	}
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		delete(e.logSubs, subID)
		e.mu.Unlock()
	}()

	snapLogs := func() []LogEntry {
		collMu.Lock()
		defer collMu.Unlock()
		return append([]LogEntry(nil), collected...)
	}

	_ = prog
	e.addLog("INFO", "[Dry Run] Testing onRequest with mock request: GET /api/v1/user")
	mockReq := []byte("GET /api/v1/user HTTP/1.1\r\nHost: example.com\r\nUser-Agent: VEXAR/1.0\r\nAccept: application/json\r\n\r\n{\"username\":\"pentester\",\"role\":\"user\"}")
	newReq, dropped, err := e.ProcessRequest(mockReq, "https", "example.com")
	if err != nil {
		e.addLog("ERROR", fmt.Sprintf("[Dry Run] onRequest execution failed: %v", err))
		return snapLogs(), err
	}
	if dropped {
		e.addLog("WARN", "[Dry Run] Request was DROPPED by script")
	} else if len(newReq) > 0 {
		e.addLog("INFO", fmt.Sprintf("[Dry Run] Request modified successfully (%d bytes)", len(newReq)))
	}

	e.addLog("INFO", "[Dry Run] Testing onResponse with mock response: HTTP/1.1 200 OK")
	mockResHeaders := http.Header{}
	mockResHeaders.Set("Content-Type", "application/json")
	mockResHeaders.Set("Server", "nginx/1.24.0")
	mockResHeaders.Set("Strict-Transport-Security", "max-age=31536000")
	mockResHeaders.Set("Content-Security-Policy", "default-src 'self'")
	mockResBody := []byte("{\"status\":\"ok\",\"role\":\"user\",\"isAdmin\":false}")
	_, newStatus, _, newBody, resDropped, resErr := e.ProcessResponse(nil, 200, mockResHeaders, mockResBody)
	if resErr != nil {
		e.addLog("ERROR", fmt.Sprintf("[Dry Run] onResponse execution failed: %v", resErr))
		return snapLogs(), resErr
	}
	if resDropped {
		e.addLog("WARN", "[Dry Run] Response was DROPPED by script")
	} else {
		e.addLog("INFO", fmt.Sprintf("[Dry Run] Response Status: %d, Resulting Body: %s", newStatus, string(newBody)))
	}

	return snapLogs(), nil
}

// TestRunCode compiles and dry-runs code inside an isolated temporary engine
// without modifying the live script, enabled state, or global proxy log buffer.
func (e *Engine) TestRunCode(code string) ([]LogEntry, error) {
	e.mu.RLock()
	timeout := e.timeout
	allowLocal := e.allowLocalHTTP
	scopeCheck := e.scopeCheck
	e.mu.RUnlock()

	sandbox := &Engine{
		maxLogs:        100,
		logSubs:        make(map[int64]func(LogEntry)),
		timeout:        timeout,
		allowLocalHTTP: allowLocal,
		scopeCheck:     scopeCheck,
		enabled:        true,
	}
	if sandbox.timeout <= 0 {
		sandbox.timeout = 50 * time.Millisecond
	}
	sandbox.httpClient = sandbox.newGuardedHTTPClient()
	if err := sandbox.SetScript(code); err != nil {
		return nil, err
	}
	return sandbox.TestRun()
}

func (e *Engine) addLog(level, msg string) {
	entry := LogEntry{
		Timestamp: time.Now(),
		Level:     level,
		Message:   msg,
	}
	e.mu.Lock()
	e.logs = append(e.logs, entry)
	if len(e.logs) > e.maxLogs {
		e.logs = e.logs[len(e.logs)-e.maxLogs:]
	}
	cb := e.onLog
	subs := make([]func(LogEntry), 0, len(e.logSubs))
	for _, s := range e.logSubs {
		if s != nil {
			subs = append(subs, s)
		}
	}
	e.mu.Unlock()

	if cb != nil {
		cb(entry)
	}
	for _, s := range subs {
		s(entry)
	}
}

func (e *Engine) newRuntime(ctx context.Context, onNetStart, onNetDone func()) *goja.Runtime {
	vm := goja.New()
	vm.SetMaxCallStackSize(256)

	// console utilities
	console := vm.NewObject()
	_ = console.Set("log", func(call goja.FunctionCall) goja.Value {
		e.addLog("INFO", formatArgs(call.Arguments))
		return goja.Undefined()
	})
	_ = console.Set("warn", func(call goja.FunctionCall) goja.Value {
		e.addLog("WARN", formatArgs(call.Arguments))
		return goja.Undefined()
	})
	_ = console.Set("error", func(call goja.FunctionCall) goja.Value {
		e.addLog("ERROR", formatArgs(call.Arguments))
		return goja.Undefined()
	})
	_ = vm.Set("console", console)

	// crypto utilities
	cryptoObj := vm.NewObject()
	_ = cryptoObj.Set("md5", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		sum := md5.Sum([]byte(input))
		return vm.ToValue(hex.EncodeToString(sum[:]))
	})
	_ = cryptoObj.Set("sha1", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		sum := sha1.Sum([]byte(input))
		return vm.ToValue(hex.EncodeToString(sum[:]))
	})
	_ = cryptoObj.Set("sha256", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		sum := sha256.Sum256([]byte(input))
		return vm.ToValue(hex.EncodeToString(sum[:]))
	})
	_ = cryptoObj.Set("hmacSha256", func(call goja.FunctionCall) goja.Value {
		key := call.Argument(0).String()
		data := call.Argument(1).String()
		h := hmac.New(sha256.New, []byte(key))
		h.Write([]byte(data))
		return vm.ToValue(hex.EncodeToString(h.Sum(nil)))
	})
	_ = cryptoObj.Set("randomBytes", func(call goja.FunctionCall) goja.Value {
		n := int(call.Argument(0).ToInteger())
		if n <= 0 || n > 1024 {
			n = 16
		}
		buf := make([]byte, n)
		_, _ = rand.Read(buf)
		return vm.ToValue(hex.EncodeToString(buf))
	})
	_ = cryptoObj.Set("hexEncode", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		return vm.ToValue(hex.EncodeToString([]byte(input)))
	})
	_ = cryptoObj.Set("hexDecode", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		dec, err := hex.DecodeString(strings.TrimSpace(input))
		if err != nil {
			return vm.ToValue("")
		}
		return vm.ToValue(string(dec))
	})
	_ = cryptoObj.Set("base64Encode", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		return vm.ToValue(base64.StdEncoding.EncodeToString([]byte(input)))
	})
	_ = cryptoObj.Set("base64Decode", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(input))
		if err != nil {
			return vm.ToValue("")
		}
		return vm.ToValue(string(dec))
	})
	_ = vm.Set("crypto", cryptoObj)

	// base64 utilities
	b64Obj := vm.NewObject()
	_ = b64Obj.Set("encode", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		return vm.ToValue(base64.StdEncoding.EncodeToString([]byte(input)))
	})
	_ = b64Obj.Set("decode", func(call goja.FunctionCall) goja.Value {
		input := call.Argument(0).String()
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(input))
		if err != nil {
			return vm.ToValue("")
		}
		return vm.ToValue(string(dec))
	})
	_ = vm.Set("base64", b64Obj)

	// uuid utility
	uuidObj := vm.NewObject()
	_ = uuidObj.Set("v4", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(uuid.NewString())
	})
	_ = vm.Set("uuid", uuidObj)

	// vexar namespace compatibility
	vexarObj := vm.NewObject()
	_ = vexarObj.Set("crypto", cryptoObj)
	_ = vexarObj.Set("base64", b64Obj)
	_ = vexarObj.Set("uuid", uuidObj)
	var httpCalls atomic.Int32
	_ = vexarObj.Set("http", func(call goja.FunctionCall) goja.Value {
		if httpCalls.Add(1) > 4 {
			return vm.ToValue(map[string]any{"statusCode": 0, "error": "tamper vexar.http call limit exceeded (max 4 per hook)"})
		}
		method := call.Argument(0).String()
		targetURL := call.Argument(1).String()
		if method == "" {
			method = http.MethodGet
		}
		parsedURL, err := url.Parse(targetURL)
		if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
			return vm.ToValue(map[string]any{"statusCode": 0, "error": "tamper vexar.http only supports absolute http:// or https:// URLs"})
		}
		if _, err := e.authorizeHTTPURL(parsedURL); err != nil {
			return vm.ToValue(map[string]any{"statusCode": 0, "error": err.Error()})
		}
		var bodyReader io.Reader
		if len(call.Arguments) >= 4 && !goja.IsUndefined(call.Argument(3)) && !goja.IsNull(call.Argument(3)) {
			bodyReader = strings.NewReader(call.Argument(3).String())
		}
		req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), targetURL, bodyReader)
		if err != nil {
			return vm.ToValue(map[string]any{"statusCode": 0, "error": err.Error()})
		}
		if len(call.Arguments) >= 3 {
			if hdrMap, ok := call.Argument(2).Export().(map[string]any); ok {
				for k, v := range hdrMap {
					req.Header.Set(k, fmt.Sprint(v))
				}
			}
		}
		e.mu.RLock()
		client := e.httpClient
		e.mu.RUnlock()
		if client == nil {
			client = e.newGuardedHTTPClient()
		}
		if onNetStart != nil {
			onNetStart()
		}
		resp, err := client.Do(req)
		if onNetDone != nil {
			onNetDone()
		}
		if err != nil {
			return vm.ToValue(map[string]any{"statusCode": 0, "error": err.Error()})
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return vm.ToValue(map[string]any{
			"statusCode": resp.StatusCode,
			"body":       string(b),
		})
	})
	_ = vm.Set("vexar", vexarObj)

	return vm
}

func formatArgs(args []goja.Value) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = a.String()
	}
	return strings.Join(parts, " ")
}

// ProcessRequest executes onRequest(req) across active tamper scripts for proxy traffic.
func (e *Engine) ProcessRequest(raw []byte, scheme, host string) ([]byte, bool, error) {
	return e.ToolProcessRequest("proxy", raw, scheme, host)
}

// ToolProcessRequest executes onRequest(req) across active tamper scripts targeting tool.
func (e *Engine) ToolProcessRequest(tool string, raw []byte, scheme, host string) ([]byte, bool, error) {
	progs := e.programsForTool(tool)
	if len(progs) == 0 {
		return raw, false, nil
	}
	cur := raw
	for _, prog := range progs {
		next, drop, err := e.runRequestProg(prog, cur, scheme, host)
		if err != nil {
			return cur, false, err
		}
		if drop {
			return nil, true, nil
		}
		cur = next
	}
	return cur, false, nil
}

func (e *Engine) runRequestProg(prog *goja.Program, raw []byte, scheme, host string) ([]byte, bool, error) {
	if prog == nil {
		return raw, false, nil
	}

	req, err := proxy.ParseRawRequest(raw, scheme, host)
	if err != nil {
		return raw, false, err
	}

	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	if len(body) == 0 {
		if _, after, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
			body = after
		}
	}

	wrap := &RequestWrapper{
		Method:  req.Method,
		URL:     req.URL.String(),
		Path:    req.URL.RequestURI(),
		Host:    host,
		Headers: req.Header.Clone(),
		Body:    body,
	}

	rtCtx, rtCancel := context.WithTimeout(context.Background(), max(e.timeout, 3*time.Second))
	defer rtCancel()
	vm, stopWatchdog := e.newWatchedRuntime(rtCtx)
	defer stopWatchdog()

	if _, err := vm.RunProgram(prog); err != nil {
		e.addLog("ERROR", fmt.Sprintf("script init error: %v", err))
		return raw, false, err
	}

	onRequestVal := vm.Get("onRequest")
	if onRequestVal == nil || goja.IsUndefined(onRequestVal) || goja.IsNull(onRequestVal) {
		return raw, false, nil
	}

	onReqFn, ok := goja.AssertFunction(onRequestVal)
	if !ok {
		return raw, false, nil
	}

	reqObj := vm.NewObject()
	_ = reqObj.Set("method", wrap.Method)
	_ = reqObj.Set("url", wrap.URL)
	_ = reqObj.Set("path", wrap.Path)
	_ = reqObj.Set("host", wrap.Host)
	_ = reqObj.Set("getHeader", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		return vm.ToValue(wrap.GetHeader(name))
	})
	_ = reqObj.Set("setHeader", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		val := call.Argument(1).String()
		wrap.SetHeader(name, val)
		return goja.Undefined()
	})
	_ = reqObj.Set("removeHeader", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		wrap.RemoveHeader(name)
		return goja.Undefined()
	})
	_ = reqObj.Set("getBody", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(wrap.GetBody())
	})
	_ = reqObj.Set("setBody", func(call goja.FunctionCall) goja.Value {
		b := call.Argument(0).String()
		wrap.SetBody(b)
		return goja.Undefined()
	})
	_ = reqObj.Set("drop", func(call goja.FunctionCall) goja.Value {
		wrap.Drop()
		return goja.Undefined()
	})

	if _, err := onReqFn(goja.Undefined(), reqObj); err != nil {
		e.addLog("ERROR", fmt.Sprintf("onRequest error: %v", err))
		return raw, false, err
	}

	// In case script updated properties directly:
	if m := reqObj.Get("method"); m != nil && !goja.IsUndefined(m) {
		if mStr := m.String(); mStr != "" && mStr != wrap.Method {
			wrap.Method = mStr
			wrap.Edited = true
		}
	}
	if p := reqObj.Get("path"); p != nil && !goja.IsUndefined(p) {
		if pStr := p.String(); pStr != "" && pStr != wrap.Path {
			wrap.Path = pStr
			wrap.Edited = true
		}
	}

	if wrap.Dropped {
		return nil, true, nil
	}

	if wrap.Edited {
		newRaw := rebuildRawRequest(wrap)
		return newRaw, false, nil
	}

	return raw, false, nil
}

// ProcessResponse executes onResponse(res) across active tamper scripts for proxy traffic.
func (e *Engine) ProcessResponse(raw []byte, status int, headers http.Header, body []byte) ([]byte, int, http.Header, []byte, bool, error) {
	return e.ToolProcessResponse("proxy", raw, status, headers, body)
}

// ToolProcessResponse executes onResponse(res) across active tamper scripts targeting tool.
func (e *Engine) ToolProcessResponse(tool string, raw []byte, status int, headers http.Header, body []byte) ([]byte, int, http.Header, []byte, bool, error) {
	progs := e.programsForTool(tool)
	if len(progs) == 0 {
		return raw, status, headers, body, false, nil
	}
	curRaw, curStatus, curHdr, curBody := raw, status, headers, body
	for _, prog := range progs {
		nRaw, nStatus, nHdr, nBody, drop, err := e.runResponseProg(prog, curRaw, curStatus, curHdr, curBody)
		if err != nil {
			return curRaw, curStatus, curHdr, curBody, false, err
		}
		if drop {
			return nil, curStatus, curHdr, curBody, true, nil
		}
		curRaw, curStatus, curHdr, curBody = nRaw, nStatus, nHdr, nBody
	}
	return curRaw, curStatus, curHdr, curBody, false, nil
}

func (e *Engine) runResponseProg(prog *goja.Program, raw []byte, status int, headers http.Header, body []byte) ([]byte, int, http.Header, []byte, bool, error) {
	if prog == nil {
		return raw, status, headers, body, false, nil
	}

	wrap := &ResponseWrapper{
		StatusCode: status,
		Headers:    headers.Clone(),
		Body:       append([]byte(nil), body...),
	}

	rtCtx, rtCancel := context.WithTimeout(context.Background(), max(e.timeout, 3*time.Second))
	defer rtCancel()
	vm, stopWatchdog := e.newWatchedRuntime(rtCtx)
	defer stopWatchdog()

	if _, err := vm.RunProgram(prog); err != nil {
		e.addLog("ERROR", fmt.Sprintf("script init error: %v", err))
		return raw, status, headers, body, false, err
	}

	onRespVal := vm.Get("onResponse")
	if onRespVal == nil || goja.IsUndefined(onRespVal) || goja.IsNull(onRespVal) {
		return raw, status, headers, body, false, nil
	}

	onRespFn, ok := goja.AssertFunction(onRespVal)
	if !ok {
		return raw, status, headers, body, false, nil
	}

	resObj := vm.NewObject()
	_ = resObj.Set("statusCode", wrap.StatusCode)
	_ = resObj.Set("getHeader", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		return vm.ToValue(wrap.GetHeader(name))
	})
	_ = resObj.Set("setHeader", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		val := call.Argument(1).String()
		wrap.SetHeader(name, val)
		return goja.Undefined()
	})
	_ = resObj.Set("removeHeader", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		wrap.RemoveHeader(name)
		return goja.Undefined()
	})
	_ = resObj.Set("getBody", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(wrap.GetBody())
	})
	_ = resObj.Set("setBody", func(call goja.FunctionCall) goja.Value {
		b := call.Argument(0).String()
		wrap.SetBody(b)
		return goja.Undefined()
	})
	_ = resObj.Set("drop", func(call goja.FunctionCall) goja.Value {
		wrap.Drop()
		return goja.Undefined()
	})

	if _, err := onRespFn(goja.Undefined(), resObj); err != nil {
		e.addLog("ERROR", fmt.Sprintf("onResponse error: %v", err))
		return raw, status, headers, body, false, err
	}

	if sc := resObj.Get("statusCode"); sc != nil && !goja.IsUndefined(sc) {
		if code := int(sc.ToInteger()); code > 0 && code != wrap.StatusCode {
			wrap.StatusCode = code
			wrap.Edited = true
		}
	}

	if wrap.Dropped {
		return nil, status, headers, body, true, nil
	}

	if wrap.Edited {
		newRaw := rebuildRawResponse(wrap)
		return newRaw, wrap.StatusCode, wrap.Headers, wrap.Body, false, nil
	}

	return raw, status, headers, body, false, nil
}

func rebuildRawRequest(w *RequestWrapper) []byte {
	var buf bytes.Buffer
	method := w.Method
	if method == "" {
		method = "GET"
	}
	path := w.Path
	if path == "" {
		path = "/"
	}
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", method, path)
	if w.Headers.Get("Host") == "" && w.Host != "" {
		w.Headers.Set("Host", w.Host)
	}
	w.Headers.Del("Transfer-Encoding")
	if len(w.Body) > 0 || w.Headers.Get("Content-Length") != "" ||
		strings.EqualFold(method, "POST") || strings.EqualFold(method, "PUT") || strings.EqualFold(method, "PATCH") {
		w.Headers.Set("Content-Length", fmt.Sprintf("%d", len(w.Body)))
	}
	_ = w.Headers.Write(&buf)
	buf.WriteString("\r\n")
	buf.Write(w.Body)
	return buf.Bytes()
}

func rebuildRawResponse(w *ResponseWrapper) []byte {
	var buf bytes.Buffer
	status := w.StatusCode
	if status == 0 {
		status = 200
	}
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	w.Headers.Del("Transfer-Encoding")
	if status != http.StatusNoContent && status != http.StatusNotModified && (status < 100 || status >= 200) {
		w.Headers.Set("Content-Length", fmt.Sprintf("%d", len(w.Body)))
	}
	_ = w.Headers.Write(&buf)
	buf.WriteString("\r\n")
	buf.Write(w.Body)
	return buf.Bytes()
}

func (e *Engine) newWatchedRuntime(rtCtx context.Context) (*goja.Runtime, func()) {
	var wdMu sync.Mutex
	stopped := false
	inNet := false
	var vm *goja.Runtime
	var timer *time.Timer
	limit := e.timeoutDuration()
	arm := func() {
		if timer != nil {
			timer.Stop()
		}
		timer = time.AfterFunc(limit, func() {
			wdMu.Lock()
			if stopped || inNet {
				wdMu.Unlock()
				return
			}
			wdMu.Unlock()
			vm.Interrupt(fmt.Errorf("tamper script execution timed out (limit: %s)", limit))
		})
	}
	onNetStart := func() {
		wdMu.Lock()
		inNet = true
		if timer != nil {
			timer.Stop()
		}
		wdMu.Unlock()
	}
	onNetDone := func() {
		wdMu.Lock()
		inNet = false
		if !stopped {
			arm()
		}
		wdMu.Unlock()
	}
	stopAll := func() {
		wdMu.Lock()
		stopped = true
		if timer != nil {
			timer.Stop()
		}
		wdMu.Unlock()
	}
	vm = e.newRuntime(rtCtx, onNetStart, onNetDone)
	arm()
	return vm, stopAll
}

func (e *Engine) authorizeHTTPURL(u *url.URL) (bool, error) {
	e.mu.RLock()
	allowLocal := e.allowLocalHTTP
	scopeCheck := e.scopeCheck
	e.mu.RUnlock()
	if allowLocal {
		return true, nil
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false, errors.New("tamper vexar.http requires a hostname")
	}
	if host == "metadata.google.internal" || host == "metadata" {
		return false, fmt.Errorf("tamper vexar.http blocked restricted metadata host %q", host)
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()) {
		return false, fmt.Errorf("tamper vexar.http blocked link-local/multicast address %q", host)
	}
	isLocalOrPriv := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() {
			isLocalOrPriv = true
		}
	}
	if isLocalOrPriv {
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if scopeCheck == nil || !scopeCheck(u.Scheme, u.Host, p) {
			return false, fmt.Errorf("tamper vexar.http blocked local/private target %q (add it to Target Scope to permit)", u.Host)
		}
	}
	return false, nil
}

func (e *Engine) newGuardedHTTPClient() *http.Client {
	baseDialer := &net.Dialer{Timeout: 3 * time.Second}
	checkIP := func(scopeCheck func(scheme, host, path string) bool, host, addr string, ip net.IP) error {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("tamper vexar.http refused restricted IP %s", ip)
		}
		if ip.IsLoopback() || ip.IsPrivate() {
			inScope := scopeCheck != nil && (scopeCheck("https", addr, "/") || scopeCheck("http", addr, "/") ||
				scopeCheck("https", host, "/") || scopeCheck("http", host, "/"))
			if !inScope {
				return fmt.Errorf("tamper vexar.http refused local/private resolved IP %s", ip)
			}
		}
		return nil
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			e.mu.RLock()
			allowLocal := e.allowLocalHTTP
			scopeCheck := e.scopeCheck
			e.mu.RUnlock()
			if allowLocal {
				return baseDialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil {
				if err := checkIP(scopeCheck, host, addr, ip); err != nil {
					return nil, err
				}
				return baseDialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("tamper vexar.http: DNS lookup returned no addresses for %s", host)
			}
			for _, candidate := range ips {
				if err := checkIP(scopeCheck, host, addr, candidate.IP); err != nil {
					return nil, err
				}
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   3 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("tamper vexar.http: too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("tamper vexar.http blocked redirect to scheme %q", req.URL.Scheme)
			}
			if _, err := e.authorizeHTTPURL(req.URL); err != nil {
				return err
			}
			return nil
		},
	}
}
