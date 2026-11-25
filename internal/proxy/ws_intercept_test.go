package proxy

import (
	"testing"
	"time"
)

func TestWSInterceptorHoldModifyAndDrop(t *testing.T) {
	wsi := newWSInterceptor()
	wsi.SetEnabled(true)

	done := make(chan struct {
		fwd bool
		mod bool
		op  WSOpcode
		pl  []byte
	}, 1)

	go func() {
		fwd, mod, op, pl := wsi.Hold(1, "example.com", "wss://example.com/ws", WSFrame{
			Direction: "client->server",
			Opcode:    WSOpText,
			Final:     true,
			Masked:    true,
			Payload:   []byte("orig"),
		})
		done <- struct {
			fwd bool
			mod bool
			op  WSOpcode
			pl  []byte
		}{fwd, mod, op, pl}
	}()

	var held *HeldWSFrame
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		p := wsi.Pending()
		if len(p) == 1 {
			held = p[0]
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if held == nil {
		t.Fatal("frame was not held")
	}

	wsi.Resolve(held.ID, true, WSOpText, []byte("edited"))
	res := <-done
	if !res.fwd || !res.mod || string(res.pl) != "edited" {
		t.Fatalf("unexpected resolution: %+v", res)
	}
}
