package main

import (
	"encoding/base64"
	"sync"
	"unicode/utf8"

	"github.com/vexar/vexar/internal/mcp"
	"github.com/vexar/vexar/internal/proxy"
)

// webSocketCapture keeps the headless proxy's MCP view bounded in memory.
type webSocketCapture struct {
	mu       sync.Mutex
	order    []int64
	sessions map[int64]*mcp.WebSocketSession
}

func newWebSocketCapture() *webSocketCapture {
	return &webSocketCapture{sessions: make(map[int64]*mcp.WebSocketSession)}
}

func (c *webSocketCapture) onOpen(id int64, host, url string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open(id, host, url)
}

func (c *webSocketCapture) open(id int64, host, url string) *mcp.WebSocketSession {
	if session := c.sessions[id]; session != nil {
		return session
	}
	const maxSessions = 200
	if len(c.order) >= maxSessions {
		delete(c.sessions, c.order[0])
		c.order = c.order[1:]
	}
	session := &mcp.WebSocketSession{ID: id, Host: host, URL: url, Open: true}
	c.sessions[id] = session
	c.order = append(c.order, id)
	return session
}

func (c *webSocketCapture) onFrame(id int64, host, url string, frame proxy.WSFrame) {
	const maxCaptureBytes = 64 << 10
	capBytes := frame.Payload
	truncated := false
	if len(capBytes) > maxCaptureBytes {
		capBytes = capBytes[:maxCaptureBytes]
		truncated = true
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	session := c.open(id, host, url)
	item := mcp.WebSocketFrame{
		Direction:  frame.Direction,
		Opcode:     frame.Opcode.String(),
		Length:     len(frame.Payload),
		DataBase64: base64.StdEncoding.EncodeToString(capBytes),
		Truncated:  truncated,
	}
	if frame.Opcode == proxy.WSOpText && utf8.Valid(capBytes) {
		item.Text = string(capBytes)
	}
	session.Frames = append(session.Frames, item)
	const maxFrames = 2000
	if len(session.Frames) > maxFrames {
		session.Frames = session.Frames[len(session.Frames)-maxFrames:]
	}
}

func (c *webSocketCapture) onClose(id int64, _, _ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if session := c.sessions[id]; session != nil {
		session.Open = false
	}
}

func (c *webSocketCapture) info(id int64) (host string, open bool, found bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[id]; s != nil {
		return s.Host, s.Open, true
	}
	return "", false, false
}

func (c *webSocketCapture) list() []mcp.WebSocketSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]mcp.WebSocketSession, 0, len(c.order))
	for _, id := range c.order {
		if session := c.sessions[id]; session != nil {
			copySession := *session
			copySession.Frames = append([]mcp.WebSocketFrame(nil), session.Frames...)
			out = append(out, copySession)
		}
	}
	return out
}
