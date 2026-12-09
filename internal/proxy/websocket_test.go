package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // required by RFC 6455's handshake, not for security
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/cert"
)

const wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func wsAcceptKey(key string) string {
	h := sha1.New() //nolint:gosec
	h.Write([]byte(key + wsMagicGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func randomWSKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// wsEchoServer is a minimal hand-rolled RFC 6455 server: it completes the
// handshake and echoes every frame it receives back unmasked, closing on a
// Close frame or read error. No external WebSocket library is used, keeping
// the core module dependency-free even in tests.
func wsEchoServer(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				accept := wsAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
				fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
				for {
					_, f, err := readWSFrame(br)
					if err != nil {
						return
					}
					if f.Opcode == WSOpClose {
						return
					}
					if werr := writeWSFrame(conn, f.Opcode, false, f.Payload); werr != nil {
						return
					}
				}
			}()
		}
	}()
	return ln
}

func TestWebSocketPlainEndToEnd(t *testing.T) {
	backend := wsEchoServer(t)
	defer backend.Close()
	backendHost := backend.Addr().String()

	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	p, err := New(Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}

	opened := make(chan string, 1)
	openedID := make(chan int64, 1)
	closed := make(chan string, 1)
	frames := make(chan WSFrame, 8)
	p.OnWSOpen(func(id int64, host, url string) { opened <- host; openedID <- id })
	p.OnWSClose(func(id int64, host, url string) { closed <- host })
	p.OnWSFrame(func(id int64, host, url string, f WSFrame) { frames <- f })

	if err := p.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.Stop(ctx)
	}()

	// Dial the proxy directly and speak the handshake in absolute-form, the
	// way a browser configured with an HTTP proxy would for a ws:// URL.
	clientConn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer clientConn.Close()

	key := randomWSKey(t)
	fmt.Fprintf(clientConn, "GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		backendHost, backendHost, key)

	br := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	wantAccept := wsAcceptKey(key)
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wantAccept {
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q (proxy must relay the handshake verbatim)", got, wantAccept)
	}

	select {
	case host := <-opened:
		if host != backendHost {
			t.Fatalf("OnWSOpen host = %q, want %q", host, backendHost)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnWSOpen never fired")
	}

	// Client -> server: masked text frame, expect it echoed back unmasked.
	if err := writeWSFrame(clientConn, WSOpText, true, []byte("hello")); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	_, echoed, err := readWSFrame(br)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if echoed.Masked || echoed.Opcode != WSOpText || string(echoed.Payload) != "hello" {
		t.Fatalf("echo wrong: %+v", echoed)
	}

	// Both directions must have been captured via OnWSFrame.
	var sawClientToServer, sawServerToClient bool
	for range 2 {
		select {
		case f := <-frames:
			switch f.Direction {
			case "client->server":
				sawClientToServer = true
				if string(f.Payload) != "hello" {
					t.Fatalf("captured client frame payload = %q", f.Payload)
				}
			case "server->client":
				sawServerToClient = true
			default:
				t.Fatalf("unexpected direction %q", f.Direction)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for captured frames")
		}
	}
	if !sawClientToServer || !sawServerToClient {
		t.Fatalf("missing capture: client->server=%v server->client=%v", sawClientToServer, sawServerToClient)
	}

	// Inject a binary frame into the same live tunnel and verify the echo and
	// capture. A second writer must not corrupt the relayed frame stream.
	id := <-openedID
	if err := p.SendWebSocketFrame(id, WSOpBinary, []byte{0xff, 0x00}); err != nil {
		t.Fatalf("replay binary frame: %v", err)
	}
	_, replayEcho, err := readWSFrame(br)
	if err != nil || replayEcho.Opcode != WSOpBinary || string(replayEcho.Payload) != string([]byte{0xff, 0x00}) {
		t.Fatalf("replay echo = %+v, err = %v", replayEcho, err)
	}
	if err := p.SendWebSocketFrame(id, WSOpText, []byte{0xff}); err == nil {
		t.Fatal("invalid UTF-8 text frame accepted")
	}

	// Closing the client side must unwind the whole bridge (proves the
	// cross-close logic actually unblocks the other direction) and fire
	// OnWSClose rather than hanging forever.
	clientConn.Close()
	select {
	case host := <-closed:
		if host != backendHost {
			t.Fatalf("OnWSClose host = %q, want %q", host, backendHost)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnWSClose never fired; bridge likely leaked a blocked goroutine")
	}
	if err := p.SendWebSocketFrame(id, WSOpText, []byte("late")); err == nil {
		t.Fatal("replayed to a closed connection")
	}
}

func TestWebSocketUpgradeNotBrokenByHopByHopStripping(t *testing.T) {
	// Regression guard: a plain (non-WebSocket) request must still have its
	// Connection/Upgrade headers treated as hop-by-hop as before; only an
	// actual WebSocket upgrade should take the dedicated bridging path.
	h := http.Header{}
	h.Set("Connection", "keep-alive")
	if isWebSocketUpgrade(h) {
		t.Fatal("plain keep-alive request misdetected as a WebSocket upgrade")
	}
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "h2c") // some other upgrade protocol, not websocket
	if isWebSocketUpgrade(h) {
		t.Fatal("non-websocket Upgrade misdetected as a WebSocket upgrade")
	}
	h.Set("Upgrade", "websocket")
	if !isWebSocketUpgrade(h) {
		t.Fatal("genuine websocket upgrade not detected")
	}
	// Real browsers send "Connection: keep-alive, Upgrade" for the handshake.
	h.Set("Connection", "keep-alive, Upgrade")
	if !isWebSocketUpgrade(h) {
		t.Fatal("comma-separated Connection token list not handled")
	}
}

func TestWebSocketInterleavedPingDoesNotCorruptFragmentedData(t *testing.T) {
	var in bytes.Buffer
	// Fragment 1: FIN=0, opcode=Text, "hel"
	in.Write([]byte{0x01, 0x03})
	in.WriteString("hel")
	// Interleaved control frame: Ping "p"
	_ = writeWSFrame(&in, WSOpPing, false, []byte("p"))
	// Fragment 2: FIN=1, opcode=Continuation, "lo"
	_ = writeWSFrame(&in, WSOpContinuation, false, []byte("lo"))

	var out bytes.Buffer
	var seen []string
	pipeAndCaptureIntercept(
		"server->client",
		&in,
		&out,
		func(f WSFrame) (bool, bool, WSOpcode, []byte) {
			if f.Opcode == WSOpText && string(f.Payload) == "hello" {
				return true, true, WSOpText, []byte("EDITED")
			}
			return true, false, f.Opcode, f.Payload
		},
		func(f WSFrame) {
			seen = append(seen, f.Opcode.String()+":"+string(f.Payload))
		},
	)

	// Output must contain ONLY Ping("p") followed by single edited Text("EDITED") — never stray "hel"!
	r := bytes.NewReader(out.Bytes())
	_, f1, err := readWSFrame(r)
	if err != nil || f1.Opcode != WSOpPing || string(f1.Payload) != "p" {
		t.Fatalf("frame 1 = %+v err=%v, want ping(p)", f1, err)
	}
	_, f2, err := readWSFrame(r)
	if err != nil || f2.Opcode != WSOpText || string(f2.Payload) != "EDITED" {
		t.Fatalf("frame 2 = %+v err=%v, want single text(EDITED)", f2, err)
	}
	if _, _, err := readWSFrame(r); err != io.EOF {
		t.Fatalf("expected clean EOF after 2 frames, got err=%v", err)
	}
}

func TestWebSocketHandshakeGoesThroughRewriter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, rerr := http.ReadRequest(br)
		if rerr != nil {
			return
		}
		got <- req.Header.Get("X-Injected")
		accept := wsAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		time.Sleep(200 * time.Millisecond)
	}()

	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	p, err := New(Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}
	p.SetRewriter(func(phase, host string, raw []byte) []byte {
		if phase != "request" {
			return raw
		}
		return []byte(strings.Replace(string(raw), "\r\n\r\n", "\r\nX-Injected: yes\r\n\r\n", 1))
	})
	handshakeSeen := make(chan string, 1)
	p.OnWSHandshake(func(id int64, reqRaw, respRaw []byte) {
		handshakeSeen <- string(reqRaw)
	})
	if err := p.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.Stop(ctx)
	}()

	clientConn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer clientConn.Close()
	target := ln.Addr().String()
	fmt.Fprintf(clientConn, "GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		target, target, randomWSKey(t))
	br := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	select {
	case v := <-got:
		if v != "yes" {
			t.Fatalf("upstream saw X-Injected=%q, want %q", v, "yes")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream never received the handshake")
	}
	// The handshake hook must expose the request exactly as rewritten.
	select {
	case hs := <-handshakeSeen:
		if !strings.Contains(hs, "X-Injected: yes") {
			t.Fatalf("handshake hook saw an un-rewritten request: %q", hs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnWSHandshake never fired")
	}
}

func TestConnectWebSocketClient(t *testing.T) {
	backend := wsEchoServer(t)
	defer backend.Close()

	ca, err := cert.NewEphemeralAuthority()
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	p, err := New(Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}
	frames := make(chan WSFrame, 16)
	p.OnWSFrame(func(id int64, host, url string, f WSFrame) { frames <- f })
	if err := p.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.Stop(ctx)
	}()

	id, err := p.ConnectWebSocket(context.Background(), "ws://"+backend.Addr().String()+"/ws", http.Header{"Origin": {"https://app.target.com"}})
	if err != nil {
		t.Fatalf("ConnectWebSocket: %v", err)
	}
	if id <= 0 {
		t.Fatalf("session id = %d", id)
	}
	if err := p.SendWebSocketFrame(id, WSOpText, []byte("hello-connect")); err != nil {
		t.Fatalf("send: %v", err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case f := <-frames:
			if f.Direction == "server->client" && string(f.Payload) == "hello-connect" {
				p.DisconnectWebSocket(id)
				return
			}
		case <-deadline:
			t.Fatal("no echoed frame from the connected session")
		}
	}
}
