package race

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/vexar/vexar/internal/proxy"
)

// Target represents a request to be dispatched in a race attack.
type Target struct {
	ID              int64                                     `json:"id"`
	Scheme          string                                    `json:"scheme"`
	Host            string                                    `json:"host"`
	Raw             []byte                                    `json:"raw"`
	Protocol        string                                    `json:"protocol,omitempty"`
	PreserveCL      bool                                      `json:"preserveCL,omitempty"`
	FollowRedirects bool                                      `json:"followRedirects,omitempty"`
	RedirectPolicy  string                                    `json:"redirectPolicy,omitempty"`
	MaxRedirects    int                                       `json:"maxRedirects,omitempty"`
	ScopeCheck      func(scheme, host, path string) bool      `json:"-"`
}

// Engine dispatches concurrent requests for race condition exploitation.
type Engine struct {
	InsecureUpstream bool
	UpstreamProxy    string
	Timeout          time.Duration
}

// NewEngine creates a new race engine.
func NewEngine(insecure bool) *Engine {
	return &Engine{
		InsecureUpstream: insecure,
		Timeout:          30 * time.Second,
	}
}

// DetectHTTP3 checks if the response headers advertise HTTP/3 via Alt-Svc.
func DetectHTTP3(h http.Header) (bool, string) {
	alt := h.Get("Alt-Svc")
	if alt == "" {
		return false, ""
	}
	for part := range strings.SplitSeq(alt, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "h3=") || strings.HasPrefix(part, "h3-29=") {
			return true, part
		}
	}
	return false, ""
}

// SendRace dispatches targets according to the specified mode:
//   - "single_packet": HTTP/2 single-packet attack with multiplexed streams and synchronized final frames.
//     Falls back gracefully to barrier synchronization if HTTP/2 is not negotiated.
//   - "parallel": microsecond barrier-synchronized multi-connection dispatch.
//   - "sequence": sequential dispatch.
func (e *Engine) SendRace(ctx context.Context, targets []Target, mode string) ([]*proxy.Flow, error) {
	if len(targets) == 0 {
		return []*proxy.Flow{}, nil
	}

	switch mode {
	case "single_packet", "single_packet_h2":
		prepared := make([]Target, len(targets))
		for i, t := range targets {
			cp := t
			if !cp.PreserveCL {
				cp.Raw = proxy.SyncRawContentLength(cp.Raw)
			}
			prepared[i] = cp
		}
		// Check if all targets target the same host and scheme
		firstHost := prepared[0].Host
		firstScheme := prepared[0].Scheme
		sameTarget := true
		for _, t := range prepared[1:] {
			if t.Host != firstHost || t.Scheme != firstScheme {
				sameTarget = false
				break
			}
		}

		if sameTarget && strings.EqualFold(firstScheme, "https") {
			flows, err := e.sendSinglePacketH2(ctx, prepared)
			if err == nil {
				return flows, nil
			}
			// If H2 negotiation failed or was rejected, fall back to barrier parallel
		}
		return e.sendBarrierParallel(ctx, prepared)

	case "parallel":
		return e.sendBarrierParallel(ctx, targets)

	case "sequence":
		return e.sendSequential(ctx, targets)

	default:
		return nil, fmt.Errorf("unsupported race mode: %s", mode)
	}
}

func (e *Engine) sendSequential(ctx context.Context, targets []Target) ([]*proxy.Flow, error) {
	sender := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: e.InsecureUpstream, UpstreamProxy: e.UpstreamProxy, Timeout: e.Timeout})
	flows := make([]*proxy.Flow, len(targets))
	for i, t := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		flows[i] = sender.SendWithOptions(ctx, t.Raw, t.Scheme, t.Host, proxy.SendOptions{
			Protocol:        t.Protocol,
			PreserveCL:      t.PreserveCL,
			FollowRedirects: t.FollowRedirects,
			RedirectPolicy:  t.RedirectPolicy,
			MaxRedirects:    t.MaxRedirects,
			ScopeCheck:      t.ScopeCheck,
		})
	}
	return flows, nil
}

func (e *Engine) sendBarrierParallel(ctx context.Context, targets []Target) ([]*proxy.Flow, error) {
	sender := proxy.NewSender(proxy.SenderConfig{InsecureUpstream: e.InsecureUpstream, UpstreamProxy: e.UpstreamProxy, Timeout: e.Timeout})
	flows := make([]*proxy.Flow, len(targets))

	var wg sync.WaitGroup
	barrier := make(chan struct{})
	ready := make(chan struct{}, len(targets))

	for i, t := range targets {
		wg.Add(1)
		go func(idx int, target Target) {
			defer wg.Done()
			ready <- struct{}{}
			select {
			case <-barrier:
			case <-ctx.Done():
				flows[idx] = &proxy.Flow{
					ID:      time.Now().UnixNano(),
					Scheme:  target.Scheme,
					Host:    target.Host,
					Error:   ctx.Err().Error(),
					Started: time.Now(),
				}
				return
			}
			flows[idx] = sender.SendWithOptions(ctx, target.Raw, target.Scheme, target.Host, proxy.SendOptions{
				Protocol:        target.Protocol,
				PreserveCL:      target.PreserveCL,
				FollowRedirects: target.FollowRedirects,
				RedirectPolicy:  target.RedirectPolicy,
				MaxRedirects:    target.MaxRedirects,
				ScopeCheck:      target.ScopeCheck,
			})
		}(i, t)
	}

	// Wait until all workers are waiting on the barrier
	for range targets {
		select {
		case <-ready:
		case <-ctx.Done():
			close(barrier)
			wg.Wait()
			return nil, ctx.Err()
		}
	}

	// Release barrier simultaneously
	close(barrier)
	wg.Wait()
	return flows, nil
}

type h2StreamResult struct {
	status    int
	headers   http.Header
	body      []byte
	err       error
	duration  int64
	finished  time.Time
	completed bool
}

func raceHostPort(host string) string {
	host = strings.TrimSpace(host)
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "443")
}

func raceHostOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

// sendSinglePacketH2 executes the Single-Packet Attack over a single multiplexed HTTP/2 connection.
func (e *Engine) sendSinglePacketH2(ctx context.Context, targets []Target) ([]*proxy.Flow, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	host := targets[0].Host
	dialHost := raceHostPort(host)

	dialCtx, cancelDial := context.WithTimeout(ctx, 10*time.Second)
	defer cancelDial()

	baseConn, err := proxy.DialUpstreamContext(dialCtx, dialHost, e.UpstreamProxy, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("tcp dial failed: %w", err)
	}
	tlsConn := tls.Client(baseConn, &tls.Config{
		InsecureSkipVerify: e.InsecureUpstream, //nolint:gosec
		NextProtos:         []string{"h2", "http/1.1"},
		ServerName:         raceHostOnly(host),
	})
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = baseConn.Close()
		return nil, fmt.Errorf("tls handshake failed: %w", err)
	}
	defer tlsConn.Close()

	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		return nil, errors.New("upstream does not negotiate h2")
	}

	// Set TCP_NODELAY on the underlying TCP connection so the final release write goes out immediately.
	if tc, ok := tlsConn.NetConn().(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(true)
	} else if tc, ok := baseConn.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(true)
	}

	// Write HTTP/2 client preface
	if _, err := io.WriteString(tlsConn, http2.ClientPreface); err != nil {
		return nil, fmt.Errorf("failed to write preface: %w", err)
	}

	// Write initial settings frame
	var settingsBuf bytes.Buffer
	settingsFramer := http2.NewFramer(&settingsBuf, nil)
	_ = settingsFramer.WriteSettings(
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1048576},
	)
	if _, err := tlsConn.Write(settingsBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("failed to write settings: %w", err)
	}

	results := make(map[uint32]*h2StreamResult, len(targets))
	streamToTarget := make(map[uint32]int, len(targets))
	var resMu sync.Mutex

	var streamDone sync.WaitGroup
	streamDone.Add(len(targets))

	// Pre-encode request frames and release batch
	var preStageBuf bytes.Buffer
	var releaseBuf bytes.Buffer
	preStageFramer := http2.NewFramer(&preStageBuf, nil)
	releaseFramer := http2.NewFramer(&releaseBuf, nil)

	type plannedStream struct {
		streamID   uint32
		req        *http.Request
		reqRaw     []byte
		targetIdx  int
		lastByte   []byte
		hasTrailer bool
	}

	var planned []plannedStream

	for i, t := range targets {
		streamID := uint32(1 + i*2)
		results[streamID] = &h2StreamResult{headers: make(http.Header)}
		streamToTarget[streamID] = i

		req, err := proxy.ParseRawRequest(t.Raw, t.Scheme, t.Host)
		if err != nil {
			return nil, fmt.Errorf("target %d parse error: %w", i, err)
		}

		var reqBodyBytes []byte
		if req.Body != nil {
			reqBodyBytes, _ = io.ReadAll(req.Body)
		}

		// Encode headers into HPACK block
		var hpackBuf bytes.Buffer
		enc := hpack.NewEncoder(&hpackBuf)

		path := req.URL.RequestURI()
		if path == "" {
			path = "/"
		}
		_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: req.Method})
		_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: t.Scheme})
		_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: req.Host})
		_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: path})

		for k, vv := range req.Header {
			lowerK := strings.ToLower(k)
			if lowerK == "connection" || lowerK == "keep-alive" || lowerK == "proxy-connection" || lowerK == "transfer-encoding" || lowerK == "upgrade" {
				continue
			}
			for _, v := range vv {
				_ = enc.WriteField(hpack.HeaderField{Name: lowerK, Value: v})
			}
		}

		// Pre-stage HEADERS frame without endStream
		_ = preStageFramer.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: hpackBuf.Bytes(),
			EndStream:     false,
			EndHeaders:    true,
		})

		var lastByte []byte
		if len(reqBodyBytes) > 0 {
			headBody := reqBodyBytes[:len(reqBodyBytes)-1]
			lastByte = reqBodyBytes[len(reqBodyBytes)-1:]
			if len(headBody) > 0 {
				_ = preStageFramer.WriteData(streamID, false, headBody)
			}
		} else {
			lastByte = []byte{}
		}

		// Prepare final DATA frame with endStream=true for the release batch
		_ = releaseFramer.WriteData(streamID, true, lastByte)

		planned = append(planned, plannedStream{
			streamID:  streamID,
			req:       req,
			reqRaw:    t.Raw,
			targetIdx: i,
			lastByte:  lastByte,
		})
	}

	markDone := func(res *h2StreamResult) {
		if res != nil && !res.completed {
			res.completed = true
			if res.finished.IsZero() {
				res.finished = time.Now()
			}
			streamDone.Done()
		}
	}

	// Frame reader goroutine
	readCtx, cancelRead := context.WithTimeout(ctx, e.Timeout)
	defer cancelRead()

	var writeMu sync.Mutex
	connWrite := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, werr := tlsConn.Write(b)
		return werr
	}

	go func() {
		framer := http2.NewFramer(tlsConn, tlsConn)
		headerFrags := make(map[uint32][]byte)
		connWinUnacked := uint32(0)
		streamWinUnacked := make(map[uint32]uint32)
		dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) {})

		decodeHeaderBlock := func(streamID uint32, frag []byte, endStream bool) {
			resMu.Lock()
			res, ok := results[streamID]
			if ok {
				hf, err := dec.DecodeFull(frag)
				if err == nil {
					for _, field := range hf {
						if field.Name == ":status" {
							res.status, _ = strconv.Atoi(field.Value)
						} else if !strings.HasPrefix(field.Name, ":") {
							res.headers.Add(field.Name, field.Value)
						}
					}
				}
				if endStream {
					markDone(res)
				}
			}
			resMu.Unlock()
		}

		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				resMu.Lock()
				for _, res := range results {
					if res.status == 0 && res.err == nil {
						res.err = err
						markDone(res)
					}
				}
				resMu.Unlock()
				return
			}

			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					var ackBuf bytes.Buffer
					ackFramer := http2.NewFramer(&ackBuf, nil)
					_ = ackFramer.WriteSettingsAck()
					_ = connWrite(ackBuf.Bytes())
				}

			case *http2.PingFrame:
				if !f.IsAck() {
					var pingBuf bytes.Buffer
					pingFramer := http2.NewFramer(&pingBuf, nil)
					_ = pingFramer.WritePing(true, f.Data)
					_ = connWrite(pingBuf.Bytes())
				}

			case *http2.HeadersFrame:
				sid := f.StreamID
				if f.HeadersEnded() {
					decodeHeaderBlock(sid, f.HeaderBlockFragment(), f.StreamEnded())
				} else {
					headerFrags[sid] = append([]byte(nil), f.HeaderBlockFragment()...)
					if f.StreamEnded() {
						resMu.Lock()
						if res := results[sid]; res != nil {
							res.finished = time.Now()
						}
						resMu.Unlock()
					}
				}

			case *http2.ContinuationFrame:
				sid := f.StreamID
				frag := append(headerFrags[sid], f.HeaderBlockFragment()...)
				if f.HeadersEnded() {
					delete(headerFrags, sid)
					endStream := false
					resMu.Lock()
					if res := results[sid]; res != nil && !res.finished.IsZero() {
						endStream = true
					}
					resMu.Unlock()
					decodeHeaderBlock(sid, frag, endStream)
				} else {
					headerFrags[sid] = frag
				}

			case *http2.DataFrame:
				data := f.Data()
				resMu.Lock()
				res, ok := results[f.StreamID]
				if ok {
					res.body = append(res.body, data...)
					if f.StreamEnded() {
						markDone(res)
					}
				}
				resMu.Unlock()
				if n := uint32(len(data)); n > 0 {
					connWinUnacked += n
					streamWinUnacked[f.StreamID] += n
					var winBuf bytes.Buffer
					wf := http2.NewFramer(&winBuf, nil)
					if connWinUnacked >= 32768 {
						_ = wf.WriteWindowUpdate(0, connWinUnacked)
						connWinUnacked = 0
					}
					if !f.StreamEnded() && streamWinUnacked[f.StreamID] >= 32768 {
						_ = wf.WriteWindowUpdate(f.StreamID, streamWinUnacked[f.StreamID])
						streamWinUnacked[f.StreamID] = 0
					}
					if winBuf.Len() > 0 {
						_ = connWrite(winBuf.Bytes())
					}
				}

			case *http2.RSTStreamFrame:
				resMu.Lock()
				res, ok := results[f.StreamID]
				if ok {
					if res.status == 0 && f.ErrCode != http2.ErrCodeNo && res.err == nil {
						res.err = fmt.Errorf("stream reset with error code: %v", f.ErrCode)
					}
					markDone(res)
				}
				resMu.Unlock()

			case *http2.GoAwayFrame:
				resMu.Lock()
				for sid, res := range results {
					if sid > f.LastStreamID && res.status == 0 && res.err == nil {
						res.err = fmt.Errorf("server sent GOAWAY: %v", f.ErrCode)
						markDone(res)
					}
				}
				resMu.Unlock()
			}
		}
	}()

	// 1. Send all pre-staged HEADERS and pre-body data frames
	if err := connWrite(preStageBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("failed to pre-stage frames: %w", err)
	}

	// 2. Allow server a brief moment (10ms) to process headers and park on final byte
	time.Sleep(10 * time.Millisecond)

	// 3. Single-Packet Release: Write all final DATA frames in a single TCP write
	startDispatch := time.Now()
	if err := connWrite(releaseBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("failed to dispatch release batch: %w", err)
	}

	// Wait for all streams to finish or timeout
	doneCh := make(chan struct{})
	go func() {
		streamDone.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-readCtx.Done():
	}

	elapsed := time.Since(startDispatch).Milliseconds()

	// Build Flow views
	flows := make([]*proxy.Flow, len(targets))
	resMu.Lock()
	defer resMu.Unlock()

	for _, p := range planned {
		target := targets[p.targetIdx]
		r := results[p.streamID]
		dur := elapsed
		if !r.finished.IsZero() {
			dur = max(0, r.finished.Sub(startDispatch).Milliseconds())
		}

		f := &proxy.Flow{
			ID:       time.Now().UnixNano() + int64(p.targetIdx),
			Scheme:   target.Scheme,
			Host:     target.Host,
			Method:   p.req.Method,
			Path:     p.req.URL.RequestURI(),
			URL:      target.Scheme + "://" + target.Host + p.req.URL.RequestURI(),
			Started:  startDispatch,
			Duration: dur,
			Proto:    "HTTP/2.0",
			Request: proxy.Message{
				Raw:     target.Raw,
				Headers: p.req.Header.Clone(),
			},
		}

		if r.err != nil {
			f.Error = r.err.Error()
		} else {
			f.StatusCode = r.status
			var respRaw strings.Builder
			respRaw.WriteString(fmt.Sprintf("HTTP/2.0 %d %s\r\n", r.status, http.StatusText(r.status)))
			for k, vv := range r.headers {
				for _, v := range vv {
					respRaw.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
				}
			}
			respRaw.WriteString("\r\n")
			respRaw.Write(r.body)

			f.Response = proxy.Message{
				Raw:           []byte(respRaw.String()),
				Headers:       r.headers.Clone(),
				Body:          r.body,
				ContentLength: int64(len(r.body)),
				Proto:         "HTTP/2.0",
			}
		}

		flows[p.targetIdx] = f
	}

	return flows, nil
}
