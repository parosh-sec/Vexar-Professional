package mcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// replayWSFrameTool replays one captured frame (optionally edited) into its
// live session - the WebSocket equivalent of sending a captured frame to
// Repeater and testing a modified copy.
func (s *Server) replayWSFrameTool(args json.RawMessage) toolResult {
	if s.deps.SendWSFrame == nil {
		return errorResult("WebSocket sending is unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("replay_websocket_frame requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		SessionID   int64  `json:"session_id"`
		Index       int    `json:"index"`
		Text        string `json:"text"`
		DataBase64  string `json:"data_base64"`
		Opcode      string `json:"opcode"`
		ReplaceFrom string `json:"replace_from"`
		ReplaceTo   string `json:"replace_to"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.SessionID <= 0 {
		return errorResult("session_id is required")
	}
	if s.deps.GetWSFrame == nil {
		return errorResult("captured frame lookup is unavailable in this session")
	}
	frame, ok := s.deps.GetWSFrame(a.SessionID, a.Index)
	if !ok {
		return errorResult("frame #%d not found in session %d", a.Index, a.SessionID)
	}

	opcode := strings.ToLower(strings.TrimSpace(a.Opcode))
	if opcode == "" {
		opcode = strings.ToLower(frame.Opcode)
	}
	if opcode != "text" && opcode != "binary" {
		opcode = "text"
	}

	payload := frame.Text
	dataB64 := frame.DataBase64
	edited := false
	switch {
	case a.DataBase64 != "":
		if _, err := base64.StdEncoding.DecodeString(a.DataBase64); err != nil {
			return errorResult("data_base64 is not valid base64: %v", err)
		}
		dataB64, edited = a.DataBase64, true
		payload = string(mustB64Decode(a.DataBase64))
	case a.Text != "":
		payload, edited = a.Text, true
		dataB64 = base64.StdEncoding.EncodeToString([]byte(a.Text))
	case a.ReplaceFrom != "" && frame.Text != "":
		payload = strings.ReplaceAll(frame.Text, a.ReplaceFrom, a.ReplaceTo)
		edited = payload != frame.Text
		dataB64 = base64.StdEncoding.EncodeToString([]byte(payload))
	}
	if dataB64 == "" && payload != "" {
		dataB64 = base64.StdEncoding.EncodeToString([]byte(payload))
	}
	if dataB64 == "" {
		dataB64 = frame.DataBase64
	}
	if err := s.deps.SendWSFrame(a.SessionID, opcode, dataB64); err != nil {
		return errorResult("frame replay failed: %v", err)
	}
	verb := "replayed"
	if edited {
		verb = "replayed (edited)"
	}
	return textResult("Frame #%d %s into session %d as %s (%d bytes).", a.Index, verb, a.SessionID, opcode, len(mustB64Decode(dataB64)))
}

func mustB64Decode(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

func (s *Server) listWSInterceptQueueTool(json.RawMessage) toolResult {
	if s.deps.GetPendingWSFrames == nil {
		return errorResult("WebSocket intercept queue is unavailable in this session")
	}
	pending := s.deps.GetPendingWSFrames()
	var b strings.Builder
	fmt.Fprintf(&b, "%d held WebSocket frame(s):\n", len(pending))
	for _, p := range pending {
		fmt.Fprintf(&b, "- id=%d session=%d %s %s %q\n", p.ID, p.SessionID, p.Direction, p.Opcode, clip(p.Text, 120))
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"pending": pending},
	}
}

func (s *Server) resolveWSInterceptTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("resolve_ws_intercept requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		ID         int64  `json:"id"`
		Action     string `json:"action"`
		Opcode     string `json:"opcode"`
		Text       string `json:"text"`
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "forward":
		if s.deps.ForwardHeldWSFrame == nil {
			return errorResult("forwarding held WebSocket frames is unavailable in this session")
		}
		data := a.DataBase64
		if a.Text != "" {
			data = base64.StdEncoding.EncodeToString([]byte(a.Text))
		}
		if err := s.deps.ForwardHeldWSFrame(a.ID, a.Opcode, data); err != nil {
			return errorResult("could not forward held frame: %v", err)
		}
		return textResult("Forwarded held WebSocket frame %d.", a.ID)
	case "drop":
		if s.deps.DropHeldWSFrame == nil {
			return errorResult("dropping held WebSocket frames is unavailable in this session")
		}
		s.deps.DropHeldWSFrame(a.ID)
		return textResult("Dropped held WebSocket frame %d.", a.ID)
	default:
		return errorResult("action must be forward or drop")
	}
}

// connectWebSocketTool opens a VEXAR-initiated WebSocket connection.
func (s *Server) connectWebSocketTool(args json.RawMessage) toolResult {
	if s.deps.ConnectWebSocket == nil {
		return errorResult("WebSocket connections are unavailable in this session")
	}
	if !s.canEdit() {
		return errorResult("connect_websocket requires read-and-test access in VEXAR's AI settings")
	}
	var a struct {
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(a.URL) == "" {
		return errorResult("url is required")
	}
	u, uerr := url.Parse(strings.TrimSpace(a.URL))
	if uerr != nil || u.Host == "" {
		return errorResult("valid ws:// or wss:// url is required")
	}
	httpScheme := "https"
	if strings.EqualFold(u.Scheme, "ws") {
		httpScheme = "http"
	} else if !strings.EqualFold(u.Scheme, "wss") {
		return errorResult("url scheme must be ws or wss")
	}
	if msg, ok := s.allowedURL(httpScheme, u.Host, u.RequestURI()); !ok {
		return errorResult("%s", msg)
	}
	if msg, ok := s.reserveBudget(1); !ok {
		return errorResult("%s", msg)
	}
	id, err := s.deps.ConnectWebSocket(strings.TrimSpace(a.URL), a.Headers)
	if err != nil {
		return errorResult("WebSocket connect failed: %v", err)
	}
	return textResult("Connected to %s as WebSocket session #%d. Use send_websocket_frame / send_ws_batch with session_id=%d.", a.URL, id, id)
}

// disconnectWebSocketTool closes a VEXAR-initiated connection.
func (s *Server) disconnectWebSocketTool(args json.RawMessage) toolResult {
	if !s.canEdit() {
		return errorResult("disconnect_websocket requires read-and-test access in VEXAR's AI settings")
	}
	if s.deps.DisconnectWebSocket == nil {
		return errorResult("WebSocket connections are unavailable in this session")
	}
	var a struct {
		SessionID int64 `json:"session_id"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.SessionID <= 0 {
		return errorResult("valid session_id is required")
	}
	s.deps.DisconnectWebSocket(a.SessionID)
	return textResult("Disconnected WebSocket session %d.", a.SessionID)
}
