package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// wsLiveWriter keeps injected frames from interleaving with relayed frames.
type wsLiveWriter struct {
	mu        sync.Mutex
	writer    io.Writer
	closeFn   func()
	host, url string
}

func (p *Proxy) closeAllWS() {
	if p.wsInterceptor != nil {
		p.wsInterceptor.ForwardAll()
	}
	p.wsMu.RLock()
	fns := make([]func(), 0, len(p.wsWriters))
	for _, w := range p.wsWriters {
		if w != nil && w.closeFn != nil {
			fns = append(fns, w.closeFn)
		}
	}
	p.wsMu.RUnlock()
	for _, fn := range fns {
		fn()
	}
}

func (w *wsLiveWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.Write(data)
}

// SendWebSocketFrame writes one masked client frame to an open proxied
// connection. Only text and binary payloads are accepted.
func (p *Proxy) SendWebSocketFrame(id int64, opcode WSOpcode, payload []byte) error {
	if opcode != WSOpText && opcode != WSOpBinary {
		return errors.New("only text and binary frames can be replayed")
	}
	if len(payload) > 64<<10 {
		return errors.New("WebSocket replay payload exceeds 64 KiB")
	}
	if opcode == WSOpText && !utf8.Valid(payload) {
		return errors.New("text frame payload must be valid UTF-8")
	}
	p.wsMu.RLock()
	writer := p.wsWriters[id]
	p.wsMu.RUnlock()
	if writer == nil {
		return errors.New("WebSocket session is no longer open")
	}
	if err := writeWSFrame(writer, opcode, true, payload); err != nil {
		return err
	}
	p.emitWSFrame(id, writer.host, writer.url, WSFrame{Direction: "client->server", Opcode: opcode, Final: true, Masked: true, Payload: append([]byte(nil), payload...)})
	return nil
}

// isWebSocketUpgrade reports whether h carries the headers of a WebSocket
// handshake request (RFC 6455 §4.1): Connection: Upgrade and
// Upgrade: websocket. Both are checked as comma-separated token lists, since
// browsers may send "Connection: keep-alive, Upgrade".
func isWebSocketUpgrade(h http.Header) bool {
	return headerHasToken(h, "Connection", "upgrade") && strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket")
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// pipeAndCapture copies bytes from src to dst one WebSocket frame at a time without interception.
func pipeAndCapture(direction string, src io.Reader, dst io.Writer, onFrame func(WSFrame)) {
	pipeAndCaptureIntercept(direction, src, dst, nil, onFrame)
}

// pipeAndCaptureIntercept copies bytes from src to dst one WebSocket frame at a time,
// invoking onFrame for each captured frame and consulting interceptFrame when set.
func pipeAndCaptureIntercept(
	direction string,
	src io.Reader,
	dst io.Writer,
	interceptFrame func(WSFrame) (forward bool, modified bool, opcode WSOpcode, payload []byte),
	onFrame func(WSFrame),
) {
	var assembler wsMessageAssembler
	var fragRaw [][]byte
	for {
		raw, frame, err := readWSFrame(src)
		if err != nil {
			for _, fr := range fragRaw {
				_, _ = dst.Write(fr)
			}
			fragRaw = nil
			if len(raw) > 0 {
				if _, werr := dst.Write(raw); werr != nil {
					return
				}
			}
			if err != io.EOF {
				_, _ = io.Copy(dst, src)
			}
			return
		}
		frame.Direction = direction
		assembled, ready := assembler.Feed(frame)
		if !ready {
			if len(raw) > 0 {
				fragRaw = append(fragRaw, raw)
			}
			continue
		}
		// Control frames (Close/Ping/Pong) may arrive mid-fragmented message per RFC 6455 §5.4.
		// Never flush or clear in-progress data fragments when forwarding a control frame.
		isControl := assembled.Opcode&0x08 != 0
		var pendingRaws [][]byte
		if !isControl {
			pendingRaws = fragRaw
			fragRaw = nil
		}

		forward, modified, editOp, editPayload := true, false, assembled.Opcode, assembled.Payload
		if interceptFrame != nil {
			forward, modified, editOp, editPayload = interceptFrame(assembled)
		}
		if !forward {
			continue
		}
		if modified {
			if werr := writeWSFrame(dst, editOp, assembled.Masked, editPayload); werr != nil {
				return
			}
			assembled.Opcode = editOp
			assembled.Payload = editPayload
			assembled.Edited = true
		} else {
			for _, fr := range pendingRaws {
				if _, werr := dst.Write(fr); werr != nil {
					return
				}
			}
			if len(raw) > 0 {
				if _, werr := dst.Write(raw); werr != nil {
					return
				}
			}
		}
		if onFrame != nil {
			onFrame(assembled)
		}
	}
}

// websocketHandshakeRequest serialises req's handshake verbatim: unlike
// requestToRaw, it preserves Upgrade/Connection and every Sec-WebSocket-*
// header rather than treating them as hop-by-hop, since the upstream server
// needs them intact to complete the handshake.
func websocketHandshakeRequest(req *http.Request) []byte {
	var b bytes.Buffer
	path := req.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", req.Host)
	for k, vals := range req.Header {
		if k == "Host" || http.CanonicalHeaderKey(k) == "Sec-WebSocket-Extensions" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// websocketHandshakeResponse serialises resp's status line and headers
// verbatim (including Upgrade/Connection/Sec-WebSocket-Accept), with no body.
func websocketHandshakeResponse(resp *http.Response) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %s\r\n", resp.Status)
	for k, vals := range resp.Header {
		if http.CanonicalHeaderKey(k) == "Sec-WebSocket-Extensions" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// handleWebSocketPlain proxies a ws:// (unencrypted) upgrade: it hijacks the
// client connection, dials the target in plain TCP, performs the handshake,
// and bridges frames once the upstream confirms with 101.
func (p *Proxy) handleWebSocketPlain(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	host := ensureHostPort(r.Host, "ws")
	upstream, err := DialUpstreamContext(r.Context(), host, p.cfg.UpstreamProxy, 15*time.Second)
	if err != nil {
		writeRawError(clientConn, "websocket upstream dial failed: "+err.Error())
		return
	}
	defer upstream.Close()

	// bufrw.Reader may already hold bytes read from the socket ahead of the
	// parsed request line/headers; it transparently continues from clientConn
	// once exhausted, so it is the correct reader for anything the client
	// sends after the handshake.
	p.bridgeWebSocket(bufrw.Reader, clientConn, func() { _ = clientConn.Close() }, upstream, r, host, "ws", nil)
}

// handleWebSocketTunnel proxies a WebSocket upgrade found inside a CONNECT
// tunnel: wss:// when the tunnel was TLS ("https"), ws:// when it was plaintext
// ("http"). It dials the upstream the same way, performs the handshake, and on
// success bridges frames — taking over the connection for the remainder of its
// life (the caller's request-read loop must stop).
func (p *Proxy) handleWebSocketTunnel(conn net.Conn, br *bufio.Reader, req *http.Request, authority, scheme string) {
	var upstream net.Conn
	var err error
	wsScheme := "ws"
	if scheme == "https" {
		wsScheme = "wss"
	}
	dialAddr := ensureHostPort(authority, wsScheme)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rawConn, err := DialUpstreamContext(ctx, dialAddr, p.cfg.UpstreamProxy, 15*time.Second)
	if err == nil && scheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         hostOnly(authority),
			InsecureSkipVerify: p.cfg.InsecureUpstream, //nolint:gosec // deliberate for interception
			MinVersion:         tls.VersionTLS10,
			Certificates:       certificatesForHost(p.certEntries, authority),
		})
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
		} else {
			upstream = tlsConn
		}
	} else if err == nil {
		upstream = rawConn
	}
	if err != nil {
		writeRawError(conn, "websocket upstream dial failed: "+err.Error())
		return
	}
	defer upstream.Close()

	p.bridgeWebSocket(br, conn, func() { _ = conn.Close() }, upstream, req, authority, wsScheme, nil)
}

// bridgeWebSocket performs the upstream handshake, relays the response back
// to the client, and — only on a 101 Switching Protocols — bridges frames in
// both directions (with best-effort capture) until either side closes.
// closeClient closes the client connection; it is invoked (alongside closing
// upstream) as soon as either direction ends, so a peer closing its side
// promptly unblocks the other side's blocked Read instead of leaking a
// goroutine that waits forever for a peer that already left.
func (p *Proxy) bridgeWebSocket(clientReader io.Reader, clientWriter io.Writer, closeClient func(), upstream io.ReadWriteCloser, req *http.Request, authority, scheme string, onOpen func(id int64)) {
	// Apply Match & Replace rules to the handshake exactly like a normal
	// outbound request. Without this, header manipulations on the upgrade
	// request (X-Forwarded-For, Origin, custom auth headers) never reach the
	// server, even though they work on every other proxied request.
	handshake := p.applyRewrite("request", authority, websocketHandshakeRequest(req))
	if _, err := upstream.Write(handshake); err != nil {
		return
	}

	upstreamReader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upstreamReader, req)
	if err != nil {
		return
	}
	// bodyAllowedForStatus(101) is false in net/http, so ReadResponse never
	// consumes bytes past the header block for a Switching Protocols reply;
	// upstreamReader is already correctly positioned for the frame stream.
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	if _, err := clientWriter.Write(websocketHandshakeResponse(resp)); err != nil {
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return // upstream declined the upgrade; nothing more to bridge
	}

	url := scheme + "://" + authority + req.URL.RequestURI()
	id := nextFlowID()
	host := authority
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = upstream.Close()
			closeClient()
		})
	}

	writer := &wsLiveWriter{writer: upstream, closeFn: closeBoth, host: host, url: url}
	p.wsMu.Lock()
	if p.wsWriters == nil {
		p.wsWriters = make(map[int64]*wsLiveWriter)
	}
	p.wsWriters[id] = writer
	p.wsMu.Unlock()
	defer func() { p.wsMu.Lock(); delete(p.wsWriters, id); p.wsMu.Unlock() }()
	p.emitWSOpen(id, host, url)
	p.emitWSHandshake(id, handshake, websocketHandshakeResponse(resp))
	if onOpen != nil {
		onOpen(id)
	}
	onFrame := func(f WSFrame) { p.emitWSFrame(id, host, url, f) }
	interceptFrame := func(f WSFrame) (bool, bool, WSOpcode, []byte) {
		modified := false
		if f.Opcode == WSOpText || f.Opcode == WSOpBinary {
			if next, changed := p.applyWSRewrite(f.Direction, host, f.Payload); changed {
				f.Payload = next
				modified = true
			}
		}
		if p.wsInterceptor != nil && p.wsInterceptor.Enabled() {
			fwd, heldMod, op, payload := p.wsInterceptor.Hold(id, host, url, f)
			if !fwd {
				return false, false, 0, nil
			}
			if heldMod {
				return true, true, op, payload
			}
		}
		if modified {
			return true, true, f.Opcode, f.Payload
		}
		return true, false, f.Opcode, nil
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pipeAndCaptureIntercept("client->server", clientReader, writer, interceptFrame, onFrame)
		closeBoth() // client is gone (or errored): unblock the server->client reader too
	}()
	go func() {
		defer wg.Done()
		pipeAndCaptureIntercept("server->client", upstreamReader, clientWriter, interceptFrame, onFrame)
		closeBoth() // server is gone (or errored): unblock the client->server reader too
	}()
	wg.Wait()
	if p.wsInterceptor != nil {
		p.wsInterceptor.CancelSession(id)
	}
	p.emitWSClose(id, host, url)
}

// ConnectWebSocket dials an arbitrary WebSocket endpoint directly on VEXAR's
// behalf. The connection is bridged and captured like any proxied WebSocket, so
// frames can be inspected, replayed and fuzzed. It returns the captured session
// id once the upgrade succeeds.
func (p *Proxy) ConnectWebSocket(ctx context.Context, rawURL string, headers http.Header) (int64, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return 0, errors.New("invalid WebSocket URL")
	}
	scheme := strings.ToLower(u.Scheme)
	secure := scheme == "wss" || scheme == "https"
	wsScheme := "ws"
	if secure {
		wsScheme = "wss"
	}
	switch scheme {
	case "ws", "wss", "http", "https":
	default:
		return 0, errors.New("URL must be ws(s):// or http(s)://")
	}
	authority := u.Host
	if _, _, splitErr := net.SplitHostPort(authority); splitErr != nil {
		if secure {
			authority = net.JoinHostPort(u.Hostname(), "443")
		} else {
			authority = net.JoinHostPort(u.Hostname(), "80")
		}
	}

	upstream, err := DialUpstreamContext(ctx, authority, p.cfg.UpstreamProxy, 15*time.Second)
	if err != nil {
		return 0, err
	}
	if secure {
		tlsConn := tls.Client(upstream, &tls.Config{
			ServerName:         hostOnly(authority),
			InsecureSkipVerify: p.cfg.InsecureUpstream, //nolint:gosec // deliberate for interception
			MinVersion:         tls.VersionTLS10,
			Certificates:       certificatesForHost(p.certEntries, authority),
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = upstream.Close()
			return 0, err
		}
		upstream = tlsConn
	}

	key := make([]byte, 16)
	_, _ = rand.Read(key)
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: http.Header{}}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))
	for k, vv := range headers {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}

	bridgeSide, ourSide := net.Pipe()
	ready := make(chan int64, 1)
	go func() {
		defer close(ready)
		p.bridgeWebSocket(bridgeSide, bridgeSide, func() { _ = bridgeSide.Close() }, upstream, req, authority, wsScheme, func(id int64) { ready <- id })
	}()
	// The bridge writes the handshake response and inbound frames into our
	// side of the pipe; drain it so the bridge never blocks.
	go func() { _, _ = io.Copy(io.Discard, ourSide) }()

	select {
	case id, ok := <-ready:
		if !ok {
			_ = ourSide.Close()
			return 0, errors.New("WebSocket upgrade was declined")
		}
		p.wsMu.Lock()
		if p.wsClients == nil {
			p.wsClients = make(map[int64]net.Conn)
		}
		p.wsClients[id] = bridgeSide
		p.wsMu.Unlock()
		return id, nil
	case <-ctx.Done():
		_ = bridgeSide.Close()
		_ = ourSide.Close()
		return 0, ctx.Err()
	}
}

// DisconnectWebSocket closes a connection opened with ConnectWebSocket.
func (p *Proxy) DisconnectWebSocket(id int64) {
	p.wsMu.Lock()
	c := p.wsClients[id]
	delete(p.wsClients, id)
	p.wsMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}
