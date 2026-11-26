package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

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
func configureUpstreamTransport(tr *http.Transport, upstream string) error {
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
		dialer, err := xproxy.FromURL(u, &net.Dialer{Timeout: 15 * time.Second})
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
	PreserveCL      bool   `json:"preserveCL,omitempty"`
	TimeoutMs       int    `json:"timeoutMs,omitempty"`
	Tool            string `json:"tool,omitempty"`
	SkipMiddleware  bool   `json:"skipMiddleware,omitempty"`
	SkipSession     bool   `json:"skipSession,omitempty"`
}

// SenderMiddleware intercepts outbound Sender requests and responses (Cookie Jar,
// Session Handling Macros, Match & Replace, and Tamper).
type SenderMiddleware struct {
	PrepareRequest    func(tool, scheme, host string, raw []byte) ([]byte, bool, error)
	PrepareRequestCtx func(ctx context.Context, tool, scheme, host string, raw []byte, skipSession bool) ([]byte, bool, error)
	OnResponse        func(tool, scheme, host string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow) *Flow
	OnResponseCtx     func(ctx context.Context, tool, scheme, host string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow, skipSession bool) *Flow
}

// Sender issues one-off requests outside the intercepting listener, used by
// the repeater and intruder. Transports are cached per protocol mode.
type Sender struct {
	cfg     SenderConfig
	client  *http.Client
	trMu    sync.Mutex
	trCache map[string]*http.Transport
	certEnt []clientCertEntry
	mwMu    sync.RWMutex
	mw      *SenderMiddleware
}

// SenderConfig tunes a Sender.
type SenderConfig struct {
	Timeout          time.Duration
	InsecureUpstream bool
	UpstreamProxy    string
	ClientCerts      []ClientCertConfig
	Tool             string
	Middleware       *SenderMiddleware
	// FollowRedirects, when false (the default), returns 3xx responses as-is
	// so the operator sees exactly what the server sent.
	FollowRedirects bool
}

func buildTransport(cfg SenderConfig, protocol string, entries []clientCertEntry) *http.Transport {
	tr := &http.Transport{
		ForceAttemptHTTP2:   protocol != "http1",
		TLSHandshakeTimeout: 15 * time.Second,
		MaxIdleConns:        64,
		IdleConnTimeout:     60 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureUpstream, //nolint:gosec // deliberate for testing
			MinVersion:         tls.VersionTLS10,
		},
	}
	if protocol == "http1" {
		tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	}
	_ = configureUpstreamTransport(tr, cfg.UpstreamProxy)
	if len(entries) > 0 {
		tr.DialTLSContext = newMTLSDialFunc(cfg.UpstreamProxy, cfg.InsecureUpstream, entries, protocol == "http1")
	}
	return tr
}

// NewSender builds a Sender. The zero SenderConfig yields a 30s timeout, no
// redirect following, and upstream TLS verification disabled (matching the
// proxy's interception posture).
func NewSender(cfg SenderConfig) *Sender {
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	entries, _ := parseClientCertEntries(cfg.ClientCerts)
	tr := buildTransport(cfg, "auto", entries)
	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: tr,
	}
	if !cfg.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &Sender{
		cfg:     cfg,
		client:  client,
		trCache: map[string]*http.Transport{"auto": tr},
		certEnt: entries,
		mw:      cfg.Middleware,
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
// a fully-populated Flow describing the exchange.
func (s *Sender) Send(ctx context.Context, raw []byte, scheme, host string) *Flow {
	return s.send(ctx, raw, scheme, host, false, SendOptions{FollowRedirects: s.cfg.FollowRedirects})
}

// SendWithOptions dispatches raw bytes with explicit protocol, redirect, and header flags.
func (s *Sender) SendWithOptions(ctx context.Context, raw []byte, scheme, host string, opts SendOptions) *Flow {
	return s.send(ctx, raw, scheme, host, false, opts)
}

// SendTo is Send, but always connects to scheme://addr, whatever the Host
// header says. The header goes out unchanged, so a scan can show a server a
// Host other than its own.
func (s *Sender) SendTo(ctx context.Context, raw []byte, scheme, addr string) *Flow {
	return s.send(ctx, raw, scheme, addr, true, SendOptions{FollowRedirects: s.cfg.FollowRedirects})
}

func (s *Sender) clientForOptions(opts SendOptions) (*http.Client, func()) {
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto == "" {
		proto = "auto"
	}
	if proto == "auto" && opts.FollowRedirects == s.cfg.FollowRedirects && opts.TimeoutMs <= 0 {
		return s.client, func() {}
	}
	s.trMu.Lock()
	if s.trCache == nil {
		s.trCache = make(map[string]*http.Transport)
	}
	tr, ok := s.trCache[proto]
	if !ok {
		tr = buildTransport(s.cfg, proto, s.certEnt)
		s.trCache[proto] = tr
	}
	s.trMu.Unlock()

	timeout := s.cfg.Timeout
	if opts.TimeoutMs > 0 {
		timeout = time.Duration(opts.TimeoutMs) * time.Millisecond
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	if !opts.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client, func() {}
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

func (s *Sender) send(ctx context.Context, raw []byte, scheme, host string, pinned bool, opts SendOptions) *Flow {
	start := time.Now()
	timings := &FlowTimings{}
	f := &Flow{
		ID:      nextFlowID(),
		Scheme:  scheme,
		Host:    host,
		Started: start,
	}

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
			return s.send(ctx, retryRaw, scheme, host, pinned, ro)
		}
		if mw.OnResponseCtx != nil {
			return mw.OnResponseCtx(ctx, opts.Tool, scheme, host, raw, cur, retry, opts.SkipSession)
		}
		if opts.SkipSession {
			return cur
		}
		return mw.OnResponse(opts.Tool, scheme, host, raw, cur, retry)
	}

	if strings.EqualFold(opts.Protocol, "raw") || (opts.PreserveCL && !strings.EqualFold(opts.Protocol, "http2")) {
		res := s.sendRawWire(ctx, raw, scheme, host, opts, start, timings, f)
		return applyOnResponse(res)
	}

	req, err := ParseRawRequest(raw, scheme, host)
	if err != nil {
		f.Error = err.Error()
		f.Duration = time.Since(start).Milliseconds()
		return f
	}
	if pinned {
		// The client dials URL.Host and sends req.Host as the header.
		req.URL.Host = host
	}
	reqBody, reqBodyErr := captureBody(&req.Body)
	reqTruncated := errors.Is(reqBodyErr, errBodyTooLarge)
	if reqBodyErr != nil && !reqTruncated {
		f.Error = "request body: " + reqBodyErr.Error()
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

	client, cleanup := s.clientForOptions(opts)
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
		if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
			bodyLen := len(raw) - (idx + 4)
			headStr := string(raw[:idx])
			lines := strings.Split(headStr, "\r\n")
			replaced := false
			for i, l := range lines {
				if strings.HasPrefix(strings.ToLower(l), "content-length:") {
					lines[i] = fmt.Sprintf("Content-Length: %d", bodyLen)
					replaced = true
				}
			}
			if !replaced && bodyLen > 0 {
				lines = append(lines, fmt.Sprintf("Content-Length: %d", bodyLen))
			}
			wireBytes = append([]byte(strings.Join(lines, "\r\n")+"\r\n\r\n"), raw[idx+4:]...)
			f.Request.Raw = wireBytes
		}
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
