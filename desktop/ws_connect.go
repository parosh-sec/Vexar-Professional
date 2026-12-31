package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// ConnectWebSocket opens a VEXAR-initiated WebSocket connection to an
// arbitrary endpoint, automatically injecting Cookie Jar / Session cookies
// when no explicit Cookie header is set.
func (a *App) ConnectWebSocket(rawURL string, headers map[string]string) (int64, error) {
	return a.connectWebSocketInternal(rawURL, headers, false)
}

func (a *App) connectWebSocketInternal(rawURL string, headers map[string]string, allowAllScope bool) (int64, error) {
	a.mu.Lock()
	p := a.proxy
	a.mu.Unlock()
	if p == nil {
		return 0, errors.New("proxy is not running")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return 0, errors.New("invalid WebSocket URL")
	}
	if !allowAllScope {
		if err := a.checkTarget(u.Host); err != nil {
			return 0, err
		}
	}
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	if h.Get("Cookie") == "" {
		httpScheme := "https"
		if strings.EqualFold(u.Scheme, "ws") {
			httpScheme = "http"
		}
		probeReq := []byte("GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
		if prepared := a.ensureSession().PrepareRequestCtx(context.Background(), "websocket", httpScheme, u.Host, probeReq); len(prepared) > 0 {
			for _, ln := range strings.Split(string(prepared), "\n") {
				ln = strings.TrimRight(ln, "\r")
				if ln == "" {
					break
				}
				if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Cookie") {
					h.Set("Cookie", strings.TrimSpace(v))
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id, err := p.ConnectWebSocket(ctx, rawURL, h)
	if err != nil {
		return 0, err
	}
	if a.ws != nil {
		a.ws.markSource(id, "direct")
	}
	return id, nil
}

// DisconnectWebSocket closes a connection opened with ConnectWebSocket.
func (a *App) DisconnectWebSocket(id int64) {
	a.withProxy(func(p *proxy.Proxy) { p.DisconnectWebSocket(id) })
}

// AnnotateWSFrame attaches an operator note or highlight color to a captured frame.
func (a *App) AnnotateWSFrame(sessionID, frameID int64, note, highlight string) bool {
	if a.ws == nil {
		return false
	}
	return a.ws.AnnotateFrame(sessionID, frameID, note, highlight)
}

// SendWSBurst fires count frames concurrently behind a Go barrier on a live
// WebSocket session for race-condition testing.
func (a *App) SendWSBurst(sessionID int64, opcode, dataBase64 string, count int) (int, error) {
	if count < 2 {
		count = 2
	}
	if count > 50 {
		count = 50
	}
	if _, err := base64.StdEncoding.DecodeString(dataBase64); err != nil {
		return 0, err
	}

	ready := make(chan struct{}, count)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	var sent atomic.Int32
	var firstErr error
	var errOnce sync.Once

	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-barrier
			if serr := a.sendWSFrameInternal(sessionID, opcode, dataBase64, true); serr != nil {
				errOnce.Do(func() { firstErr = serr })
				return
			}
			sent.Add(1)
		}()
	}
	for range count {
		<-ready
	}
	close(barrier)
	wg.Wait()
	return int(sent.Load()), firstErr
}
