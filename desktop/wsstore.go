package main

import (
	"encoding/base64"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vexar/vexar/internal/proxy"
)

// maxWSFramesPerSession bounds how many frames a single connection's log
// retains in memory by default; older frames are dropped once the cap is hit.
const maxWSFramesPerSession = 5000
const maxWSFrameCaptureBytes = 64 << 10

// WSFrameView is the JSON-friendly projection of a captured WebSocket frame.
type WSFrameView struct {
	Direction  string    `json:"direction"`
	Opcode     string    `json:"opcode"`
	Final      bool      `json:"final"`
	Masked     bool      `json:"masked"`
	Length     int       `json:"length"`
	Text       string    `json:"text"`
	IsText     bool      `json:"isText"`
	DataBase64 string    `json:"dataBase64,omitempty"`
	Truncated  bool      `json:"truncated,omitempty"`
	At         time.Time `json:"at"`
}

// WSSession tracks one bridged WebSocket connection and its captured frames.
type WSSession struct {
	ID       int64         `json:"id"`
	Host     string        `json:"host"`
	URL      string        `json:"url"`
	Open     bool          `json:"open"`
	OpenedAt time.Time     `json:"openedAt"`
	ClosedAt time.Time     `json:"closedAt,omitempty"`
	Frames   []WSFrameView `json:"frames"`
}

// wsStore is an in-memory, bounded log of WebSocket sessions and their
// frames, fed by the proxy's OnWSOpen/OnWSFrame/OnWSClose hooks.
type wsStore struct {
	mu        sync.Mutex
	maxFrames int
	order     []int64
	sessions  map[int64]*WSSession
	onEvent   func(kind string, session *WSSession, frame *WSFrameView)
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

func (s *wsStore) onOpen(id int64, host, url string) {
	s.mu.Lock()
	sess := &WSSession{ID: id, Host: host, URL: url, Open: true, OpenedAt: time.Now()}
	s.sessions[id] = sess
	s.order = append(s.order, id)
	cb := s.onEvent
	s.mu.Unlock()
	if cb != nil {
		cb("open", sess, nil)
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
	if f.Opcode == proxy.WSOpText && utf8.Valid(f.Payload) {
		view.IsText = true
		view.Text = string(f.Payload[:min(len(f.Payload), maxWSFrameCaptureBytes)])
	}
	capture := f.Payload
	if len(capture) > maxWSFrameCaptureBytes {
		capture = capture[:maxWSFrameCaptureBytes]
		view.Truncated = true
	}
	view.DataBase64 = base64.StdEncoding.EncodeToString(capture)

	s.mu.Lock()
	sess, ok := s.sessions[id]
	if !ok {
		// Frame arrived before/without an open event; synthesize the session
		// so nothing is silently dropped.
		sess = &WSSession{ID: id, Host: host, URL: url, Open: true, OpenedAt: time.Now()}
		s.sessions[id] = sess
		s.order = append(s.order, id)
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
	s.mu.Unlock()
	if cb != nil {
		cb("frame", sess, &view)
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
	s.mu.Unlock()
	if cb != nil {
		cb("close", sess, nil)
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
