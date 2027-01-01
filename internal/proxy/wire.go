package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/rules"

	"golang.org/x/net/http2"
	xproxy "golang.org/x/net/proxy"
)

// This file exposes the proxy's HTTP wire codec and a standalone sender so the
// repeater and intruder produce transactions identical to intercepted ones.

// ParseRawRequest converts raw HTTP/1.1 request bytes (as edited in the UI)
// into an *http.Request targeting scheme://host. It is the exported form of
// the parser the proxy uses for edited requests.
func ParseRawRequest(raw []byte, scheme, host string) (*http.Request, error) {
	return rawToRequest(raw, scheme, host)
}

// SerializeRequest renders req + body into the raw form shown in the UI.
func SerializeRequest(req *http.Request, body []byte) []byte {
	return requestToRaw(req, body)
}

// SerializeResponse renders resp + body into raw form.
func SerializeResponse(resp *http.Response, body []byte) []byte {
	return responseToRaw(resp, body)
}

// configureUpstreamTransport wires http/https/socks5 upstream proxies onto tr.
func configureUpstreamTransport(tr *http.Transport, upstream string, dialTimeout time.Duration) error {
	upstream = strings.TrimSpace(upstream)
	if upstream == "" {
		return nil
	}
	u, err := url.Parse(upstream)
	if err != nil {
		return fmt.Errorf("proxy: invalid upstream proxy URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
		return nil
	case "socks5", "socks5h":
		if dialTimeout <= 0 {
			dialTimeout = 15 * time.Second
		}
		dialer, err := xproxy.FromURL(u, &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second})
		if err != nil {
			return fmt.Errorf("proxy: configure SOCKS5 upstream: %w", err)
		}
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := dialer.(xproxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return dialer.Dial(network, addr)
		}
		return nil
	default:
		return fmt.Errorf("proxy: unsupported upstream proxy scheme %q (use http, https, socks5)", u.Scheme)
	}
}

// SendOptions controls protocol selection, redirects, and header handling per send.
type SendOptions struct {
	Protocol        string `json:"protocol,omitempty"` // "auto" (default), "http1", "http2", "raw"
	FollowRedirects bool   `json:"followRedirects,omitempty"`
	RedirectPolicy  string `json:"redirectPolicy,omitempty"` // "never" (default), "same-site", "in-scope", "always"
	MaxRedirects    int    `json:"maxRedirects,omitempty"`
	PreserveCL      bool   `json:"preserveCL,omitempty"`
	TimeoutMs       int    `json:"timeoutMs,omitempty"`
	Tool            string `json:"tool,omitempty"`
	SkipMiddleware  bool   `json:"skipMiddleware,omitempty"`
	SkipSession     bool   `json:"skipSession,omitempty"`

	ScopeCheck func(scheme, host, path string) bool `json:"-"`
}

// SenderMiddleware intercepts outbound Sender requests and responses (Cookie Jar,
// Session Handling Macros, Match & Replace, and Tamper).
type SenderMiddleware struct {
	PrepareRequest    func(tool, scheme, host string, raw []byte) ([]byte, bool, error)
	PrepareRequestCtx func(ctx context.Context, tool, scheme, host string, raw []byte, skipSession bool) ([]byte, bool, error)
	OnResponse        func(tool, scheme, host string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow) *Flow
	OnResponseCtx     func(ctx context.Context, tool, scheme, host string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow, skipSession bool) *Flow
}

// WrapMiddlewareRules layers a per-attack Match & Replace set on top of base
// (which may be nil): base runs first (session handling, global rules,
// tamper), then the attack-local rules rewrite the final request. Response
// rules rewrite the raw response and re-parse it so status/headers/body stay
// consistent. Returns base unchanged when set is nil or empty.
func WrapMiddlewareRules(base *SenderMiddleware, set *rules.Set) *SenderMiddleware {
	if set == nil {
		return base
	}
	return &SenderMiddleware{
		PrepareRequest: func(tool, scheme, host string, raw []byte) ([]byte, bool, error) {
			cur := raw
			if base != nil && base.PrepareRequest != nil {
				var drop bool
				var err error
				cur, drop, err = base.PrepareRequest(tool, scheme, host, cur)
				if err != nil || drop {
					return cur, drop, err
				}
			}
			return set.Apply(rules.PhaseRequest, host, cur), false, nil
		},
		PrepareRequestCtx: func(ctx context.Context, tool, scheme, host string, raw []byte, skipSession bool) ([]byte, bool, error) {
			cur := raw
			if base != nil {
				if base.PrepareRequestCtx != nil {
					var drop bool
					var err error
					cur, drop, err = base.PrepareRequestCtx(ctx, tool, scheme, host, cur, skipSession)
					if err != nil || drop {
						return cur, drop, err
					}
				} else if base.PrepareRequest != nil {
					var drop bool
					var err error
					cur, drop, err = base.PrepareRequest(tool, scheme, host, cur)
					if err != nil || drop {
						return cur, drop, err
					}
				}
			}
			return set.Apply(rules.PhaseRequest, host, cur), false, nil
		},
		OnResponse: func(tool, scheme, host string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow) *Flow {
			res := f
			if base != nil && base.OnResponse != nil {
				res = base.OnResponse(tool, scheme, host, reqRaw, res, retryFn)
			}
			return applyResponseRules(set, host, res)
		},
		OnResponseCtx: func(ctx context.Context, tool, scheme, host string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow, skipSession bool) *Flow {
			res := f
			if base != nil {
				if base.OnResponseCtx != nil {
					res = base.OnResponseCtx(ctx, tool, scheme, host, reqRaw, res, retryFn, skipSession)
				} else if base.OnResponse != nil {
					res = base.OnResponse(tool, scheme, host, reqRaw, res, retryFn)
				}
			}
			return applyResponseRules(set, host, res)
		},
	}
}

func applyResponseRules(set *rules.Set, host string, f *Flow) *Flow {
	if f == nil || len(f.Response.Raw) == 0 || f.Response.Truncated {
		return f
	}
	rewritten := set.Apply(rules.PhaseResponse, host, f.Response.Raw)
	if len(rewritten) == 0 || bytes.Equal(rewritten, f.Response.Raw) {
		return f
	}
	f.Response.Raw = rewritten
	f.Edited = true
	if statusCode, hdr, body, err := ParseHTTPResponse(rewritten); err == nil {
		f.Response.Headers = hdr
		f.Response.Body = body
		f.StatusCode = statusCode
	}
	return f
}

// Sender issues one-off requests outside the intercepting listener, used by
// the repeater and intruder. Transports are cached per protocol mode.
type Sender struct {
	cfg     SenderConfig
	client  *http.Client
	trMu    sync.Mutex
	trCache map[string]http.RoundTripper
	certEnt []clientCertEntry
	mwMu    sync.RWMutex
	mw      *SenderMiddleware
	tlsRec  *tlsRecorder
}

// SenderConfig tunes a Sender.
type SenderConfig struct {
	Timeout time.Duration
	// DialTimeout, TLSHandshakeTimeout and ResponseHeaderTimeout bound the
	// individual transport phases. Zero values derive conservative defaults
	// from Timeout in buildTransport.
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	InsecureUpstream      bool
	UpstreamProxy         string
	ClientCerts           []ClientCertConfig
	Tool                  string
	Middleware            *SenderMiddleware
	// FollowRedirects, when false (the default), returns 3xx responses as-is
	// so the operator sees exactly what the server sent.
	FollowRedirects bool
}

func normalizeSendProtocol(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "http1", "http/1.1", "h1":
		return "http1"
	case "http2", "http/2", "h2":
		return "http2"
	case "raw":
		return "raw"
	default:
		return "auto"
	}
}

func buildTransport(cfg SenderConfig, protocol string, entries []clientCertEntry, rec *tlsRecorder) *http.Transport {
	proto := normalizeSendProtocol(protocol)
	var nextProtos []string
	switch proto {
	case "http1":
		nextProtos = []string{"http/1.1"}
	case "http2":
		nextProtos = []string{"h2"}
	default:
		nextProtos = []string{"h2", "http/1.1"}
	}
	overallTimeout := cfg.Timeout
	if overallTimeout <= 0 {
		overallTimeout = 30 * time.Second
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = min(10*time.Second, overallTimeout)
	}
	tlsTimeout := cfg.TLSHandshakeTimeout
	if tlsTimeout <= 0 {
		tlsTimeout = min(15*time.Second, overallTimeout)
	}
	headerTimeout := cfg.ResponseHeaderTimeout
	if headerTimeout < 0 {
		headerTimeout = 0
	} else if headerTimeout == 0 {
		headerTimeout = overallTimeout
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2:     proto != "http1",
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: min(time.Second, overallTimeout),
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureUpstream, //nolint:gosec // deliberate for testing
			MinVersion:         tls.VersionTLS10,
			NextProtos:         nextProtos,
		},
	}
	if proto == "http1" {
		tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	} else if proto == "http2" {
		// Force HTTP/2 ALPN without letting stdlib fallback to HTTP/1.1.
		_ = http2.ConfigureTransport(tr)
	}
	_ = configureUpstreamTransport(tr, cfg.UpstreamProxy, dialTimeout)
	// Always dial TLS manually so handshake state can be recorded for
	// passive certificate observations (previously only with mTLS entries).
	tr.DialTLSContext = newMTLSDialFunc(cfg.UpstreamProxy, cfg.InsecureUpstream, entries, proto, rec)
	return tr
}

func buildH2CTransport(cfg SenderConfig) http.RoundTripper {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return DialUpstreamContext(ctx, addr, cfg.UpstreamProxy, timeout)
		},
	}
}

// NewSender builds a Sender. The zero SenderConfig yields a 30s timeout, no
// redirect following, and upstream TLS verification disabled (matching the
// proxy's interception posture).
func NewSender(cfg SenderConfig) *Sender {
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	entries, _ := parseClientCertEntries(cfg.ClientCerts)
	rec := newTLSRecorder()
	tr := buildTransport(cfg, "auto", entries, rec)
	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Sender{
		cfg:     cfg,
		client:  client,
		trCache: map[string]http.RoundTripper{"auto": tr},
		certEnt: entries,
		mw:      cfg.Middleware,
		tlsRec:  rec,
	}
}

// SetMiddleware installs or clears outbound request/response hooks.
func (s *Sender) SetMiddleware(mw *SenderMiddleware) {
	s.mwMu.Lock()
	s.mw = mw
	s.mwMu.Unlock()
}

func (s *Sender) middleware() *SenderMiddleware {
	s.mwMu.RLock()
	mw := s.mw
	s.mwMu.RUnlock()
	return mw
}

// Send parses raw request bytes, dispatches them to scheme://host and returns
// a fully-populated Flow describing the exchange while keeping any edited Host header intact.
func (s *Sender) Send(ctx context.Context, raw []byte, scheme, host string) *Flow {
	return s.send(ctx, raw, scheme, host, strings.TrimSpace(host) != "", SendOptions{FollowRedirects: s.cfg.FollowRedirects})
}

// SendWithOptions dispatches raw bytes with explicit protocol, redirect, and header flags.
func (s *Sender) SendWithOptions(ctx context.Context, raw []byte, scheme, host string, opts SendOptions) *Flow {
	return s.send(ctx, raw, scheme, host, strings.TrimSpace(host) != "", opts)
}

// SendTo is Send, but always connects to scheme://addr, whatever the Host
// header says. The header goes out unchanged, so a scan can show a server a
// Host other than its own.
func (s *Sender) SendTo(ctx context.Context, raw []byte, scheme, addr string) *Flow {
	return s.send(ctx, raw, scheme, addr, true, SendOptions{FollowRedirects: s.cfg.FollowRedirects})
}

func (s *Sender) clientForOptions(scheme string, opts SendOptions) (*http.Client, string, func()) {
	proto := normalizeSendProtocol(opts.Protocol)
	cacheKey := proto
	useH2C := proto == "http2" && strings.EqualFold(scheme, "http")
	if useH2C {
		cacheKey = "h2c"
	}
	if cacheKey == "auto" && opts.TimeoutMs <= 0 {
		return s.client, proto, func() {}
	}
	s.trMu.Lock()
	if s.trCache == nil {
		s.trCache = make(map[string]http.RoundTripper)
	}
	rt, ok := s.trCache[cacheKey]
	if !ok {
		if useH2C {
			rt = buildH2CTransport(s.cfg)
		} else {
			rt = buildTransport(s.cfg, proto, s.certEnt, s.tlsRec)
		}
		s.trCache[cacheKey] = rt
	}
	s.trMu.Unlock()

	timeout := s.cfg.Timeout
	if opts.TimeoutMs > 0 {
		timeout = time.Duration(opts.TimeoutMs) * time.Millisecond
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, proto, func() {}
}

func withTimingTrace(ctx context.Context, timings *FlowTimings, start time.Time) context.Context {
	var dnsStart, connStart, tlsStart time.Time
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			if !dnsStart.IsZero() {
				timings.DNS = time.Since(dnsStart).Milliseconds()
			}
		},
		ConnectStart: func(string, string) { connStart = time.Now() },
		ConnectDone: func(string, string, error) {
			if !connStart.IsZero() {
				timings.Connect = time.Since(connStart).Milliseconds()
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			if !tlsStart.IsZero() {
				timings.TLS = time.Since(tlsStart).Milliseconds()
			}
		},
		GotFirstResponseByte: func() {
			timings.TTFB = time.Since(start).Milliseconds()
		},
	}
	return httptrace.WithClientTrace(ctx, trace)
}

func canonicalRedirectKey(method, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.ToUpper(method) + " " + rawURL
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = canonicalAuthority(u.Scheme, u.Host)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return strings.ToUpper(method) + " " + u.String()
}

func (s *Sender) send(ctx context.Context, raw []byte, scheme, host string, pinned bool, opts SendOptions) *Flow {
	overallStart := time.Now()
	policy := NormalizeRedirectPolicy(opts.RedirectPolicy, opts.FollowRedirects)
	maxHops := EffectiveMaxRedirects(opts.MaxRedirects)

	origScheme, origHost := scheme, host
	curRaw, curScheme, curHost, curPinned := raw, scheme, host, pinned
	visited := make(map[string]struct{})
	var chain []RedirectHop
	redirectsFollowed := 0

	for hop := 1; ; hop++ {
		curOpts := opts
		curOpts.FollowRedirects = false
		curOpts.RedirectPolicy = RedirectPolicyNever
		if hop > 1 && !SameOrigin(origScheme, origHost, curScheme, curHost) {
			curOpts.SkipSession = true
		}

		curFlow := s.sendSingleHop(ctx, curRaw, curScheme, curHost, curPinned, curOpts)
		if curFlow == nil {
			return nil
		}
		if hop == 1 {
			visited[canonicalRedirectKey(curFlow.Method, curFlow.URL)] = struct{}{}
		}

		loc := ""
		if curFlow.Response.Headers != nil {
			loc = curFlow.Response.Headers.Get("Location")
		}
		hopRec := RedirectHop{
			Hop:         hop,
			Method:      curFlow.Method,
			URL:         curFlow.URL,
			Proto:       curFlow.Proto,
			StatusCode:  curFlow.StatusCode,
			Location:    loc,
			DurationMs:  curFlow.Duration,
			RespHeaders: curFlow.Response.Headers.Clone(),
			RespRaw:     clipHopRaw(curFlow.Response.Raw),
		}

		canRedirect := policy != RedirectPolicyNever &&
			curFlow.Error == "" &&
			IsRedirectStatus(curFlow.StatusCode) &&
			strings.TrimSpace(loc) != ""

		if !canRedirect {
			if len(chain) > 0 {
				chain = append(chain, hopRec)
				curFlow.RedirectChain = chain
				curFlow.Duration = time.Since(overallStart).Milliseconds()
				if curFlow.Timings != nil {
					curFlow.Timings.Total = curFlow.Duration
				}
			}
			return curFlow
		}

		nextTarget, err := BuildRedirectTarget(curRaw, curScheme, curHost, curFlow.StatusCode, loc)
		if err != nil {
			hopRec.BlockedReason = err.Error()
			chain = append(chain, hopRec)
			curFlow.RedirectChain = chain
			curFlow.Duration = time.Since(overallStart).Milliseconds()
			return curFlow
		}

		if allowed, reason := RedirectAllowed(policy, origScheme, origHost, nextTarget.Scheme, nextTarget.Host, nextTarget.Path, opts.ScopeCheck); !allowed {
			hopRec.BlockedReason = reason
			chain = append(chain, hopRec)
			curFlow.RedirectChain = chain
			curFlow.Duration = time.Since(overallStart).Milliseconds()
			return curFlow
		}

		key := canonicalRedirectKey(nextTarget.Method, nextTarget.URL)
		if _, seen := visited[key]; seen {
			msg := fmt.Sprintf("redirect loop detected (%s %s)", nextTarget.Method, nextTarget.URL)
			hopRec.BlockedReason = msg
			chain = append(chain, hopRec)
			curFlow.RedirectChain = chain
			curFlow.Error = msg
			curFlow.Duration = time.Since(overallStart).Milliseconds()
			return curFlow
		}

		if redirectsFollowed >= maxHops {
			msg := fmt.Sprintf("exceeded max redirects (%d)", maxHops)
			hopRec.BlockedReason = msg
			chain = append(chain, hopRec)
			curFlow.RedirectChain = chain
			curFlow.Error = msg
			curFlow.Duration = time.Since(overallStart).Milliseconds()
			return curFlow
		}

		visited[key] = struct{}{}
		chain = append(chain, hopRec)
		redirectsFollowed++
		curRaw = nextTarget.Raw
		curScheme = nextTarget.Scheme
		curHost = nextTarget.Host
		curPinned = strings.TrimSpace(curHost) != ""
	}
}

func (s *Sender) sendSingleHop(ctx context.Context, raw []byte, scheme, host string, pinned bool, opts SendOptions) *Flow {
	start := time.Now()
	timings := &FlowTimings{}
	f := &Flow{
		ID:      nextFlowID(),
		Scheme:  scheme,
		Host:    host,
		Started: start,
	}
	defer func() {
		if s.tlsRec != nil && scheme == "https" {
			f.TLS = s.tlsRec.snapshot(host)
		}
	}()

	var mw *SenderMiddleware
	if !opts.SkipMiddleware {
		if opts.Tool == "" {
			opts.Tool = s.cfg.Tool
		}
		mw = s.middleware()
		if mw != nil && (mw.PrepareRequestCtx != nil || mw.PrepareRequest != nil) {
			var (
				nextRaw []byte
				drop    bool
				err     error
			)
			if mw.PrepareRequestCtx != nil {
				nextRaw, drop, err = mw.PrepareRequestCtx(ctx, opts.Tool, scheme, host, raw, opts.SkipSession)
			} else if !opts.SkipSession {
				nextRaw, drop, err = mw.PrepareRequest(opts.Tool, scheme, host, raw)
			}
			if err != nil {
				f.Error = "middleware: " + err.Error()
				f.Duration = time.Since(start).Milliseconds()
				return f
			}
			if drop {
				f.Error = "dropped by session/tamper rule"
				f.Duration = time.Since(start).Milliseconds()
				return f
			}
			if len(nextRaw) > 0 {
				raw = nextRaw
			}
		}
	}

	applyOnResponse := func(cur *Flow) *Flow {
		if mw == nil || (mw.OnResponseCtx == nil && mw.OnResponse == nil) {
			return cur
		}
		retry := func(retryRaw []byte) *Flow {
			ro := opts
			ro.SkipSession = true
			return s.sendSingleHop(ctx, retryRaw, scheme, host, pinned, ro)
		}
		if mw.OnResponseCtx != nil {
			return mw.OnResponseCtx(ctx, opts.Tool, scheme, host, raw, cur, retry, opts.SkipSession)
		}
		if opts.SkipSession {
			return cur
		}
		return mw.OnResponse(opts.Tool, scheme, host, raw, cur, retry)
	}

	if !opts.PreserveCL {
		raw = syncRawContentLength(raw)
	}

	protoMode := normalizeSendProtocol(opts.Protocol)
	if protoMode == "raw" || (opts.PreserveCL && protoMode != "http2") {
		res := s.sendRawWire(ctx, raw, scheme, host, opts, start, timings, f)
		return applyOnResponse(res)
	}

	req, err := ParseRawRequest(raw, scheme, host)
	if err != nil {
		f.Error = err.Error()
		f.Duration = time.Since(start).Milliseconds()
		return f
	}
	if protoMode == "http1" {
		req.Proto = "HTTP/1.1"
		req.ProtoMajor = 1
		req.ProtoMinor = 1
	}
	if pinned && strings.TrimSpace(host) != "" {
		// Dial the caller's explicit target host:port while leaving req.Host intact on the wire.
		req.URL.Host = host
	}
	f.Host = host
	if f.Host == "" {
		f.Host = req.URL.Host
	}
	reqBody, reqBodyErr := captureBody(&req.Body)
	reqTruncated := errors.Is(reqBodyErr, errBodyTooLarge)
	if reqBodyErr != nil && !reqTruncated {
		f.Error = "request body: " + reqBodyErr.Error()
	}
	if !reqTruncated && len(reqBody) > 0 {
		bodyCopy := append([]byte(nil), reqBody...)
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyCopy)), nil
		}
	}
	// Only rebuild the raw snapshot when the body was fully captured; a
	// truncated snapshot would advertise the wrong Content-Length.
	if LimitAcceptEncoding(req.Header) && !reqTruncated {
		raw = requestToRaw(req, reqBody)
	}
	req = req.WithContext(withTimingTrace(ctx, timings, start))

	f.Method = req.Method
	f.Path = req.URL.RequestURI()
	f.URL = scheme + "://" + host + req.URL.RequestURI()
	f.Request = Message{
		Raw: raw, Headers: req.Header.Clone(), Body: reqBody,
		ContentLength: req.ContentLength, Truncated: reqTruncated,
	}

	client, activeProto, cleanup := s.clientForOptions(scheme, opts)
	defer cleanup()

	resp, err := client.Do(req)
	if err != nil {
		f.Error = err.Error()
		f.Duration = time.Since(start).Milliseconds()
		timings.Total = f.Duration
		f.Timings = timings
		return f
	}
	respBody, respBodyErr := captureBody(&resp.Body)
	_ = resp.Body.Close()
	respTruncated := errors.Is(respBodyErr, errBodyTooLarge)
	if respBodyErr != nil && !respTruncated && f.Error == "" {
		f.Error = "response body: " + respBodyErr.Error()
	}
	if activeProto == "http2" && resp.ProtoMajor != 2 && f.Error == "" {
		f.Error = fmt.Sprintf("HTTP/2 required by protocol setting, but server negotiated %s", resp.Proto)
	}
	f.StatusCode = resp.StatusCode
	f.Proto = resp.Proto
	f.Response = Message{
		Raw: responseToRaw(resp, respBody), Headers: resp.Header.Clone(), Body: respBody,
		ContentLength: resp.ContentLength, Truncated: respTruncated, Proto: resp.Proto,
	}
	f.Duration = time.Since(start).Milliseconds()
	timings.Total = f.Duration
	f.Timings = timings
	return applyOnResponse(f)
}

func (s *Sender) sendRawWire(ctx context.Context, raw []byte, scheme, host string, opts SendOptions, start time.Time, timings *FlowTimings, f *Flow) *Flow {
	targetAddr := ensureHostPort(host, scheme)

	// Best-effort metadata extraction while preserving exact wire bytes.
	if parsed, err := ParseRawRequest(raw, scheme, host); err == nil {
		f.Method = parsed.Method
		f.Path = parsed.URL.RequestURI()
		f.URL = scheme + "://" + host + parsed.URL.RequestURI()
		reqBody, _ := captureBody(&parsed.Body)
		f.Request = Message{Raw: raw, Headers: parsed.Header.Clone(), Body: reqBody, ContentLength: int64(len(reqBody))}
	} else {
		f.Method = "RAW"
		f.URL = scheme + "://" + host
		f.Request = Message{Raw: raw, Headers: http.Header{}, Body: []byte{}}
	}

	wireBytes := raw
	if !opts.PreserveCL {
		wireBytes = syncRawContentLength(raw)
		f.Request.Raw = wireBytes
	}

	timeout := s.cfg.Timeout
	if opts.TimeoutMs > 0 {
		timeout = time.Duration(opts.TimeoutMs) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialStart := time.Now()
	var conn net.Conn
	var err error
	rawConn, derr := DialUpstreamContext(ctx, targetAddr, s.cfg.UpstreamProxy, timeout)
	timings.Connect = time.Since(dialStart).Milliseconds()
	if derr != nil {
		f.Error = derr.Error()
		f.Duration = time.Since(start).Milliseconds()
		timings.Total = f.Duration
		f.Timings = timings
		return f
	}
	if strings.EqualFold(scheme, "https") {
		sniHost := hostOnly(host)
		tlsStart := time.Now()
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         sniHost,
			InsecureSkipVerify: s.cfg.InsecureUpstream, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
			Certificates:       certificatesForHost(s.certEnt, host),
		})
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			f.Error = err.Error()
			f.Duration = time.Since(start).Milliseconds()
			timings.Total = f.Duration
			f.Timings = timings
			return f
		}
		timings.TLS = time.Since(tlsStart).Milliseconds()
		conn = tlsConn
	} else {
		conn = rawConn
	}
	doneCtx := make(chan struct{})
	defer close(doneCtx)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-doneCtx:
		}
	}()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err = conn.Write(wireBytes); err != nil {
		f.Error = err.Error()
		f.Duration = time.Since(start).Milliseconds()
		timings.Total = f.Duration
		f.Timings = timings
		return f
	}

	br := bufio.NewReader(conn)
	_, _ = br.Peek(1)
	timings.TTFB = time.Since(start).Milliseconds()
	resp, err := http.ReadResponse(br, &http.Request{Method: f.Method})
	if err != nil {
		f.Error = err.Error()
		f.Duration = time.Since(start).Milliseconds()
		timings.Total = f.Duration
		f.Timings = timings
		return f
	}
	respBody, _ := captureBody(&resp.Body)
	_ = resp.Body.Close()

	f.StatusCode = resp.StatusCode
	f.Proto = resp.Proto
	f.Response = Message{
		Raw: responseToRaw(resp, respBody), Headers: resp.Header.Clone(), Body: respBody,
		ContentLength: resp.ContentLength, Proto: resp.Proto,
	}
	f.Duration = time.Since(start).Milliseconds()
	timings.Total = f.Duration
	f.Timings = timings
	return f
}

// SyncRawContentLength updates Content-Length to match the raw body length when safe.
// Requests with duplicate Content-Length headers or Transfer-Encoding headers are left
// untouched so intentional smuggling payloads are never silently normalized. Empty GET
// or HEAD requests never gain Content-Length: 0.
func SyncRawContentLength(raw []byte) []byte {
	return syncRawContentLength(raw)
}

func syncRawContentLength(raw []byte) []byte {
	crlfIdx := bytes.Index(raw, []byte("\r\n\r\n"))
	lfIdx := bytes.Index(raw, []byte("\n\n"))
	sepIdx := -1
	eol := "\r\n"
	if crlfIdx >= 0 && (lfIdx < 0 || crlfIdx < lfIdx) {
		sepIdx = crlfIdx
		eol = "\r\n"
	} else if lfIdx >= 0 {
		sepIdx = lfIdx
		eol = "\n"
	} else {
		return raw
	}
	body := raw[sepIdx+len(eol)*2:]
	bodyLen := len(body)
	lines := strings.Split(string(raw[:sepIdx]), eol)
	if len(lines) == 0 {
		return raw
	}
	method := ""
	isRespWithoutBody := false
	if parts := strings.Fields(lines[0]); len(parts) > 0 {
		firstUpper := strings.ToUpper(parts[0])
		if strings.HasPrefix(firstUpper, "HTTP/") && len(parts) >= 2 {
			st := parts[1]
			if st == "204" || st == "304" || strings.HasPrefix(st, "1") {
				isRespWithoutBody = true
			}
		} else {
			method = firstUpper
		}
	}
	var clIndices []int
	hasTE := false
	for i := 1; i < len(lines); i++ {
		if k, _, ok := strings.Cut(lines[i], ":"); ok {
			low := strings.ToLower(strings.TrimSpace(k))
			if low == "content-length" {
				clIndices = append(clIndices, i)
			} else if low == "transfer-encoding" {
				hasTE = true
			}
		}
	}
	if len(clIndices) > 1 || hasTE || isRespWithoutBody {
		return raw
	}
	if bodyLen > 0 {
		if len(clIndices) == 1 {
			idx := clIndices[0]
			origKey, _, _ := strings.Cut(lines[idx], ":")
			lines[idx] = origKey + ": " + strconv.Itoa(bodyLen)
		} else {
			lines = append(lines, "Content-Length: "+strconv.Itoa(bodyLen))
		}
	} else if len(clIndices) == 1 {
		idx := clIndices[0]
		if method == http.MethodGet || method == http.MethodHead {
			lines = append(lines[:idx], lines[idx+1:]...)
		} else {
			origKey, _, _ := strings.Cut(lines[idx], ":")
			lines[idx] = origKey + ": 0"
		}
	} else {
		return raw
	}
	out := make([]byte, 0, len(raw)+32)
	out = append(out, strings.Join(lines, eol)...)
	out = append(out, eol...)
	out = append(out, eol...)
	out = append(out, body...)
	return out
}
