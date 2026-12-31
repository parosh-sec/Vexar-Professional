package main

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vexar/vexar/internal/proxy"
)

// inflateWS tries permessage-deflate decompression (RFC 7692) on a text or
// binary payload. The sender strips the trailing 00 00 FF FF sync flush, so
// it is re-appended before inflating.
func inflateWS(payload []byte) ([]byte, bool) {
	if len(payload) == 0 {
		return payload, false
	}
	buf := append(append([]byte(nil), payload...), 0, 0, 0xff, 0xff)
	r := flate.NewReader(bytes.NewReader(buf))
	out, err := io.ReadAll(io.LimitReader(r, 1<<20))
	_ = r.Close()
	if err != nil {
		return payload, false
	}
	return out, true
}

// maxWSFramesPerSession bounds how many frames a single connection's log
// retains in memory by default; older frames are dropped once the cap is hit.
const (
	maxWSFramesPerSession  = 5000
	maxWSFrameCaptureBytes = 64 << 10
	maxWSSessions          = 200
)

// WSFrameView is the JSON-friendly projection of a captured WebSocket frame.
type WSFrameView struct {
	ID         int64     `json:"id"`
	Direction  string    `json:"direction"`
	Opcode     string    `json:"opcode"`
	Final      bool      `json:"final"`
	Masked     bool      `json:"masked"`
	Length     int       `json:"length"`
	Text       string    `json:"text"`
	IsText     bool      `json:"isText"`
	Compressed bool      `json:"compressed,omitempty"`
	DataBase64 string    `json:"dataBase64,omitempty"`
	Truncated  bool      `json:"truncated,omitempty"`
	Note       string    `json:"note,omitempty"`
	Highlight  string    `json:"highlight,omitempty"`
	At         time.Time `json:"at"`
}

// WSSession tracks one bridged WebSocket connection and its captured frames.
type WSSession struct {
	ID       int64         `json:"id"`
	Host     string        `json:"host"`
	URL      string        `json:"url"`
	Source   string        `json:"source,omitempty"` // "proxy" (browser-initiated) or "direct" (VEXAR-initiated)
	Open     bool          `json:"open"`
	OpenedAt time.Time     `json:"openedAt"`
	ClosedAt time.Time     `json:"closedAt,omitzero"`
	Frames   []WSFrameView `json:"frames"`
	// Handshake is the upgrade request as sent upstream (after Match &
	// Replace) and the server's response, capped for display.
	HandshakeRequest  string `json:"handshakeRequest,omitempty"`
	HandshakeResponse string `json:"handshakeResponse,omitempty"`
}

// maxWSHandshakeBytes bounds the stored handshake text.
const maxWSHandshakeBytes = 32 << 10

// onHandshake records the upgrade exchange for a session.
func (s *wsStore) onHandshake(id int64, reqRaw, respRaw []byte) {
	capBytes := func(b []byte) string {
		if len(b) > maxWSHandshakeBytes {
			b = b[:maxWSHandshakeBytes]
		}
		return string(b)
	}
	s.mu.Lock()
	sess := s.sessions[id]
	if sess != nil {
		sess.HandshakeRequest = capBytes(reqRaw)
		sess.HandshakeResponse = capBytes(respRaw)
	}
	s.mu.Unlock()
}

// wsStore is an in-memory, bounded log of WebSocket sessions and their
// frames, fed by the proxy's OnWSOpen/OnWSFrame/OnWSClose hooks.
type wsStore struct {
	mu          sync.Mutex
	maxFrames   int
	nextFrameID int64
	order       []int64
	sessions    map[int64]*WSSession
	onEvent     func(kind string, session *WSSession, frame *WSFrameView)
}

func (s *wsStore) AnnotateFrame(sessionID, frameID int64, note, highlight string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return false
	}
	for i := range sess.Frames {
		if sess.Frames[i].ID == frameID {
			sess.Frames[i].Note = note
			sess.Frames[i].Highlight = highlight
			return true
		}
	}
	return false
}

func newWSStore() *wsStore {
	return &wsStore{maxFrames: maxWSFramesPerSession, sessions: make(map[int64]*WSSession)}
}

// SetMaxFrames updates the retained WebSocket frame limit per session.
func (s *wsStore) SetMaxFrames(limit int) {
	if limit < 500 {
		limit = 500
	}
	if limit > 20000 {
		limit = 20000
	}
	s.mu.Lock()
	s.maxFrames = limit
	for _, sess := range s.sessions {
		if over := len(sess.Frames) - limit; over > 0 {
			sess.Frames = append([]WSFrameView(nil), sess.Frames[over:]...)
		}
	}
	s.mu.Unlock()
}

func cloneWSSession(sess *WSSession, withFrames bool) *WSSession {
	if sess == nil {
		return nil
	}
	cp := *sess
	if withFrames {
		cp.Frames = append([]WSFrameView(nil), sess.Frames...)
	} else {
		cp.Frames = nil
	}
	return &cp
}

func (s *wsStore) evictSessionsLocked() {
	for len(s.order) > maxWSSessions {
		evictIdx := -1
		for i, id := range s.order {
			if sess := s.sessions[id]; sess == nil || !sess.Open {
				evictIdx = i
				break
			}
		}
		if evictIdx == -1 {
			evictIdx = 0
		}
		id := s.order[evictIdx]
		s.order = append(s.order[:evictIdx], s.order[evictIdx+1:]...)
		delete(s.sessions, id)
	}
}

func (s *wsStore) onOpen(id int64, host, url string) {
	s.mu.Lock()
	sess := &WSSession{ID: id, Host: host, URL: url, Source: "proxy", Open: true, OpenedAt: time.Now()}
	s.sessions[id] = sess
	s.order = append(s.order, id)
	s.evictSessionsLocked()
	cb := s.onEvent
	var snap *WSSession
	if cb != nil {
		snap = cloneWSSession(sess, true)
	}
	s.mu.Unlock()
	if cb != nil {
		cb("open", snap, nil)
	}
}

func (s *wsStore) markSource(id int64, source string) {
	s.mu.Lock()
	sess, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	sess.Source = source
	cb := s.onEvent
	var snap *WSSession
	if cb != nil {
		snap = cloneWSSession(sess, true)
	}
	s.mu.Unlock()
	if cb != nil {
		cb("open", snap, nil)
	}
}

func (s *wsStore) onFrame(id int64, host, url string, f proxy.WSFrame) {
	view := WSFrameView{
		Direction: f.Direction,
		Opcode:    f.Opcode.String(),
		Final:     f.Final,
		Masked:    f.Masked,
		Length:    len(f.Payload),
		At:        time.Now(),
	}
	// Permessage-deflate: only inflate when RSV1 is set (RFC 7692).
	if f.Opcode == proxy.WSOpText || f.Opcode == proxy.WSOpBinary {
		if f.RSV1 {
			if plain, ok := inflateWS(f.Payload); ok && len(plain) > 0 && utf8.Valid(plain) {
				view.Compressed = true
				view.IsText = true
				view.Text = string(plain[:min(len(plain), maxWSFrameCaptureBytes)])
			}
		} else if f.Opcode == proxy.WSOpText && utf8.Valid(f.Payload) {
			view.IsText = true
			view.Text = string(f.Payload[:min(len(f.Payload), maxWSFrameCaptureBytes)])
		}
	}
	capture := f.Payload
	if len(capture) > maxWSFrameCaptureBytes {
		capture = capture[:maxWSFrameCaptureBytes]
		view.Truncated = true
	}
	view.DataBase64 = base64.StdEncoding.EncodeToString(capture)

	s.mu.Lock()
	s.nextFrameID++
	view.ID = s.nextFrameID
	sess, ok := s.sessions[id]
	if !ok {
		// Frame arrived before/without an open event; synthesize the session
		// so nothing is silently dropped.
		sess = &WSSession{ID: id, Host: host, URL: url, Open: true, OpenedAt: time.Now()}
		s.sessions[id] = sess
		s.order = append(s.order, id)
		s.evictSessionsLocked()
	}
	sess.Frames = append(sess.Frames, view)
	limit := s.maxFrames
	if limit <= 0 {
		limit = maxWSFramesPerSession
	}
	if over := len(sess.Frames) - limit; over > 0 {
		sess.Frames = sess.Frames[over:]
	}
	cb := s.onEvent
	var snap *WSSession
	if cb != nil {
		snap = cloneWSSession(sess, true)
	}
	s.mu.Unlock()
	if cb != nil {
		frameCopy := view
		cb("frame", snap, &frameCopy)
	}
}

func (s *wsStore) onClose(id int64, host, url string) {
	s.mu.Lock()
	sess, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return
	}
	sess.Open = false
	sess.ClosedAt = time.Now()
	cb := s.onEvent
	var snap *WSSession
	if cb != nil {
		snap = cloneWSSession(sess, true)
	}
	s.mu.Unlock()
	if cb != nil {
		cb("close", snap, nil)
	}
}

// List returns a snapshot of all sessions, oldest first.
func (s *wsStore) List() []WSSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]WSSession, 0, len(s.order))
	for _, id := range s.order {
		if sess := s.sessions[id]; sess != nil {
			copySession := *sess
			copySession.Frames = append([]WSFrameView(nil), sess.Frames...)
			out = append(out, copySession)
		}
	}
	return out
}

// Frame returns a copy of one captured frame by index, if it exists.
func (s *wsStore) Frame(id int64, index int) (WSFrameView, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[id]
	if sess == nil || index < 0 || index >= len(sess.Frames) {
		return WSFrameView{}, false
	}
	return sess.Frames[index], true
}

func (s *wsStore) Info(id int64) (host string, open bool, found bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[id]; session != nil {
		return session.Host, session.Open, true
	}
	return "", false, false
}

// Clear discards all sessions and frames.
func (s *wsStore) Clear() {
	s.mu.Lock()
	s.order = nil
	s.sessions = make(map[int64]*WSSession)
	s.mu.Unlock()
}

// Restore replaces captured WebSocket sessions from saved project data.
func (s *wsStore) Restore(sessions []WSSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.order = make([]int64, 0, len(sessions))
	s.sessions = make(map[int64]*WSSession, len(sessions))
	for _, sess := range sessions {
		cp := sess
		cp.Frames = append([]WSFrameView(nil), sess.Frames...)
		s.sessions[cp.ID] = &cp
		s.order = append(s.order, cp.ID)
	}
}
