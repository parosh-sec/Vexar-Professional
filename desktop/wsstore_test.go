package main

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestWSStoreLifecycle(t *testing.T) {
	s := newWSStore()
	var events []string
	s.onEvent = func(kind string, sess *WSSession, frame *WSFrameView) {
		events = append(events, kind)
	}

	s.onOpen(1, "example.com", "wss://example.com/ws")
	s.onFrame(1, "example.com", "wss://example.com/ws", proxy.WSFrame{
		Direction: "client->server", Opcode: proxy.WSOpText, Final: true, Payload: []byte("hi"),
	})
	s.onFrame(1, "example.com", "wss://example.com/ws", proxy.WSFrame{
		Direction: "server->client", Opcode: proxy.WSOpBinary, Final: true, Payload: []byte{0xff, 0x00},
	})
	s.onClose(1, "example.com", "wss://example.com/ws")

	if got := []string{"open", "frame", "frame", "close"}; len(events) != len(got) {
		t.Fatalf("events = %v", events)
	}

	sessions := s.List()
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d", len(sessions))
	}
	sess := sessions[0]
	if sess.Open {
		t.Fatal("session should be closed")
	}
	if len(sess.Frames) != 2 {
		t.Fatalf("frames = %d", len(sess.Frames))
	}
	if !sess.Frames[0].IsText || sess.Frames[0].Text != "hi" {
		t.Fatalf("text frame wrong: %+v", sess.Frames[0])
	}
	if sess.Frames[1].IsText {
		t.Fatalf("binary frame misclassified as text: %+v", sess.Frames[1])
	}
	decoded, err := base64.StdEncoding.DecodeString(sess.Frames[1].DataBase64)
	if err != nil || !bytes.Equal(decoded, []byte{0xff, 0x00}) {
		t.Fatalf("binary frame changed: %v, %v", decoded, err)
	}
}

func TestWSStoreReportsPayloadTruncation(t *testing.T) {
	s := newWSStore()
	s.onOpen(1, "x", "wss://x/")
	s.onFrame(1, "x", "wss://x/", proxy.WSFrame{Opcode: proxy.WSOpBinary, Payload: bytes.Repeat([]byte{0xa5}, maxWSFrameCaptureBytes+7)})
	frame := s.List()[0].Frames[0]
	data, err := base64.StdEncoding.DecodeString(frame.DataBase64)
	if err != nil || !frame.Truncated || frame.Length != maxWSFrameCaptureBytes+7 || len(data) != maxWSFrameCaptureBytes {
		t.Fatalf("frame capture bounds: %+v, %v", frame, err)
	}
}

func TestWSStoreFrameCap(t *testing.T) {
	s := newWSStore()
	s.onOpen(1, "x", "wss://x/")
	for range maxWSFramesPerSession + 50 {
		s.onFrame(1, "x", "wss://x/", proxy.WSFrame{Direction: "client->server", Opcode: proxy.WSOpBinary, Payload: []byte{1}})
	}
	sess := s.List()[0]
	if len(sess.Frames) != maxWSFramesPerSession {
		t.Fatalf("frames = %d, want cap %d", len(sess.Frames), maxWSFramesPerSession)
	}
}

func TestWSStoreClear(t *testing.T) {
	s := newWSStore()
	s.onOpen(1, "x", "wss://x/")
	s.Clear()
	if len(s.List()) != 0 {
		t.Fatal("expected empty store after Clear")
	}
}

func TestWSStoreSessionCapAndCallbackSafety(t *testing.T) {
	s := newWSStore()
	s.onEvent = func(kind string, sess *WSSession, frame *WSFrameView) {
		_ = len(sess.Frames)
		_ = sess.Open
	}
	for i := int64(1); i <= maxWSSessions+25; i++ {
		s.onOpen(i, "x.test", "wss://x.test/ws")
		s.onFrame(i, "x.test", "wss://x.test/ws", proxy.WSFrame{Direction: "client->server", Opcode: proxy.WSOpText, Payload: []byte("ping")})
		if i%2 == 0 {
			s.onClose(i, "x.test", "wss://x.test/ws")
		}
	}
	list := s.List()
	if len(list) != maxWSSessions {
		t.Fatalf("sessions = %d, want cap %d", len(list), maxWSSessions)
	}
}

func TestWSStoreSourceTagging(t *testing.T) {
	s := newWSStore()
	var lastSource string
	s.onEvent = func(kind string, sess *WSSession, _ *WSFrameView) {
		if kind == "open" && sess != nil {
			lastSource = sess.Source
		}
	}
	s.onOpen(1, "example.com", "wss://example.com/chat")
	if got := s.List()[0].Source; got != "proxy" {
		t.Fatalf("expected default source 'proxy', got %q", got)
	}
	s.markSource(1, "direct")
	if got := s.List()[0].Source; got != "direct" {
		t.Fatalf("expected updated source 'direct', got %q", got)
	}
	if lastSource != "direct" {
		t.Fatalf("expected open event to propagate source 'direct', got %q", lastSource)
	}
}
