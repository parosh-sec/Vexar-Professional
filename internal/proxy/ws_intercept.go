package proxy

import (
	"bytes"
	"sync"
	"sync/atomic"
)

// HeldWSFrame is a paused WebSocket frame awaiting Forward or Drop.
type HeldWSFrame struct {
	ID        int64  `json:"id"`
	SessionID int64  `json:"sessionId"`
	Direction string `json:"direction"`
	Host      string `json:"host"`
	URL       string `json:"url"`
	Opcode    string `json:"opcode"`
	Payload   []byte `json:"-"`

	opcodeVal WSOpcode
	masked    bool
	resolve   chan wsResolution
}

type wsResolution struct {
	forward bool
	opcode  WSOpcode
	payload []byte
}

// WSInterceptor pauses live WebSocket frames when enabled.
type WSInterceptor struct {
	mu      sync.RWMutex
	enabled bool
	pending map[int64]*HeldWSFrame
	onHold  func(*HeldWSFrame)
}

var wsHoldSeq atomic.Int64

func newWSInterceptor() *WSInterceptor {
	return &WSInterceptor{pending: make(map[int64]*HeldWSFrame)}
}

func (w *WSInterceptor) SetEnabled(enabled bool) {
	w.mu.Lock()
	w.enabled = enabled
	w.mu.Unlock()
	if !enabled {
		w.ForwardAll()
	}
}

// CancelSession drops any held frames belonging to a closing WebSocket session
// so pipeAndCaptureIntercept goroutines never deadlock waiting on Hold.
func (w *WSInterceptor) CancelSession(sessionID int64) {
	w.mu.RLock()
	var targets []*HeldWSFrame
	for _, h := range w.pending {
		if h.SessionID == sessionID {
			targets = append(targets, h)
		}
	}
	w.mu.RUnlock()
	for _, h := range targets {
		select {
		case h.resolve <- wsResolution{forward: false}:
		default:
		}
	}
}

func (w *WSInterceptor) Enabled() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.enabled
}

func (w *WSInterceptor) SetOnHold(fn func(*HeldWSFrame)) {
	w.mu.Lock()
	w.onHold = fn
	w.mu.Unlock()
}

func (w *WSInterceptor) Pending() []*HeldWSFrame {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]*HeldWSFrame, 0, len(w.pending))
	for _, h := range w.pending {
		out = append(out, h)
	}
	return out
}

// Hold blocks the frame relay if enabled and returns whether to forward (with possibly edited bytes) and whether it was modified.
func (w *WSInterceptor) Hold(sessionID int64, host, rawURL string, f WSFrame) (forward bool, modified bool, editedOpcode WSOpcode, editedPayload []byte) {
	if !w.Enabled() {
		return true, false, f.Opcode, nil
	}
	if f.Opcode == WSOpClose || f.Opcode == WSOpPing || f.Opcode == WSOpPong {
		return true, false, f.Opcode, nil
	}
	id := wsHoldSeq.Add(1)
	h := &HeldWSFrame{
		ID:        id,
		SessionID: sessionID,
		Direction: f.Direction,
		Host:      host,
		URL:       rawURL,
		Opcode:    f.Opcode.String(),
		Payload:   append([]byte(nil), f.Payload...),
		opcodeVal: f.Opcode,
		masked:    f.Masked,
		resolve:   make(chan wsResolution, 1),
	}
	w.mu.Lock()
	w.pending[id] = h
	cb := w.onHold
	w.mu.Unlock()

	if cb != nil {
		cb(h)
	}

	res := <-h.resolve
	w.mu.Lock()
	delete(w.pending, id)
	w.mu.Unlock()

	if !res.forward {
		return false, false, 0, nil
	}
	if res.payload == nil && res.opcode == 0 {
		return true, false, f.Opcode, nil
	}
	op := res.opcode
	if op == 0 {
		op = f.Opcode
	}
	outPayload := res.payload
	if outPayload == nil {
		outPayload = f.Payload
	}
	edited := op != f.Opcode || !bytes.Equal(outPayload, f.Payload)
	return true, edited, op, outPayload
}

// Resolve resumes a held WebSocket frame with forward/drop and optional edited payload/opcode.
func (w *WSInterceptor) Resolve(id int64, forward bool, opcode WSOpcode, payload []byte) {
	w.mu.RLock()
	h, ok := w.pending[id]
	w.mu.RUnlock()
	if !ok {
		return
	}
	select {
	case h.resolve <- wsResolution{forward: forward, opcode: opcode, payload: payload}:
	default:
	}
}

// ForwardAll releases every held WebSocket frame unmodified.
func (w *WSInterceptor) ForwardAll() {
	w.mu.RLock()
	ids := make([]int64, 0, len(w.pending))
	for id := range w.pending {
		ids = append(ids, id)
	}
	w.mu.RUnlock()
	for _, id := range ids {
		w.Resolve(id, true, 0, nil)
	}
}
