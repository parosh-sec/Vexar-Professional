package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWaitForWSFrameMatchesDelayedFrameAndTimesOut(t *testing.T) {
	var mu sync.Mutex
	frames := []WebSocketFrame{
		{Direction: "client", Opcode: "text", Text: `{"msg":"hi"}`, Length: 12},
	}
	srv := NewServer(Deps{
		WebSockets: func() []WebSocketSession {
			mu.Lock()
			defer mu.Unlock()
			cp := append([]WebSocketFrame(nil), frames...)
			return []WebSocketSession{{ID: 42, Host: "lab.test", Frames: cp}}
		},
	}, func() Options { return Options{Level: LevelRead, UnlimitedBudget: true} })

	go func() {
		time.Sleep(80 * time.Millisecond)
		mu.Lock()
		frames = append(frames, WebSocketFrame{Direction: "server", Opcode: "text", Text: `{"reply":"done"}`, Length: 16})
		mu.Unlock()
	}()

	res := srv.waitForWSFrame(context.Background(), json.RawMessage(`{"session_id":42,"after_index":1,"direction":"server","pattern":"DONE","timeout_ms":1500}`))
	if res.IsError || res.StructuredContent["matched"] != true || res.StructuredContent["index"] != 1 {
		t.Fatalf("expected matched frame #1, got: %+v", res)
	}
	if !strings.Contains(res.Content[0]["text"], "done") {
		t.Fatalf("expected frame text in response, got: %s", res.Content[0]["text"])
	}

	timeoutRes := srv.waitForWSFrame(context.Background(), json.RawMessage(`{"session_id":42,"after_index":2,"pattern":"never","timeout_ms":120}`))
	if timeoutRes.IsError || timeoutRes.StructuredContent["matched"] != false || timeoutRes.StructuredContent["timed_out"] != true {
		t.Fatalf("expected clean timeout result, got: %+v", timeoutRes)
	}
}
