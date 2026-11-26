package mcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/scope"
)

func (s *Server) getWebSocketFrameBytes(args json.RawMessage) toolResult {
	if s.maskingEnabled() {
		return errorResult("raw frame bytes are unavailable while credential masking is enabled")
	}
	if s.deps.WebSockets == nil {
		return errorResult("WebSocket capture is unavailable")
	}
	var a struct {
		SessionID int64 `json:"session_id"`
		Index     *int  `json:"index"`
		Offset    int   `json:"offset"`
		Limit     int   `json:"limit"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.SessionID <= 0 || a.Index == nil || *a.Index < 0 || a.Offset < 0 {
		return errorResult("valid session_id, index and offset are required")
	}
	if a.Limit <= 0 || a.Limit > 65536 {
		a.Limit = 4096
	}
	for _, session := range s.deps.WebSockets() {
		if session.ID != a.SessionID {
			continue
		}
		if *a.Index >= len(session.Frames) {
			return errorResult("frame index %d not found", *a.Index)
		}
		frame := session.Frames[*a.Index]
		data, err := base64.StdEncoding.DecodeString(frame.DataBase64)
		if err != nil {
			return errorResult("captured frame data is corrupt")
		}
		if a.Offset > len(data) {
			a.Offset = len(data)
		}
		end := min(a.Offset+a.Limit, len(data))
		return toolResult{Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("Frame %d: %d captured bytes%s.", *a.Index, len(data), map[bool]string{true: " (truncated)", false: ""}[frame.Truncated])}}, StructuredContent: map[string]any{"session_id": a.SessionID, "index": *a.Index, "offset": a.Offset, "captured": len(data), "original_length": frame.Length, "truncated": frame.Truncated, "data_base64": base64.StdEncoding.EncodeToString(data[a.Offset:end])}}
	}
	return errorResult("WebSocket session #%d not found", a.SessionID)
}

func (s *Server) searchHistory(args json.RawMessage) toolResult {
	var a struct {
		Query           string   `json:"query"`
		Bambda          string   `json:"bambda"`
		CustomColScript string   `json:"custom_col_script"`
		Deduplicate     bool     `json:"deduplicate"`
		InScopeOnly     bool     `json:"in_scope_only"`
		HideStatus      []int    `json:"hide_status"`
		Text            string   `json:"text"`
		Methods         []string `json:"methods"`
		SearchBodies    bool     `json:"search_bodies"`
		MinStatus       int      `json:"min_status"`
		MaxStatus       int      `json:"max_status"`
		MinLength       int      `json:"min_length"`
		MaxLength       *int     `json:"max_length"`
		MinDuration     int64    `json:"min_duration_ms"`
		MaxDuration     *int64   `json:"max_duration_ms"`
		MIME            string   `json:"mime"`
		Extension       string   `json:"extension"`
		HasParameters   bool     `json:"has_parameters"`
		Annotated       bool     `json:"annotated"`
		Edited          bool     `json:"edited"`
		Listener        string   `json:"listener"`
		Offset          int      `json:"offset"`
		Limit           int      `json:"limit"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if a.Offset < 0 || a.MinLength < 0 || a.MinDuration < 0 || (a.MaxLength != nil && *a.MaxLength < 0) || (a.MaxDuration != nil && *a.MaxDuration < 0) {
		return errorResult("offset, length and duration must be nonnegative")
	}
	maxLimit := 200
	if s.opts().FullRaw {
		maxLimit = 1000
	}
	if a.Limit <= 0 || a.Limit > maxLimit {
		a.Limit = 50
	}
	f := history.Filter{
		Query: a.Query, Bambda: a.Bambda, CustomColScript: a.CustomColScript, Deduplicate: a.Deduplicate,
		Text: a.Text, Methods: a.Methods, SearchBodies: a.SearchBodies,
		MinStatus: a.MinStatus, MaxStatus: a.MaxStatus, MinLength: a.MinLength, MinDuration: a.MinDuration,
		MIME: a.MIME, Extension: a.Extension, HasParameters: a.HasParameters, Annotated: a.Annotated, Edited: a.Edited, Listener: a.Listener,
	}
	if len(a.HideStatus) > 0 {
		f.HideStatus = make(map[int]bool, len(a.HideStatus))
		for _, code := range a.HideStatus {
			f.HideStatus[code] = true
		}
	}
	if a.InScopeOnly {
		if s.deps.GetScopeConfig != nil {
			cfg := scope.NormalizeConfig(s.deps.GetScopeConfig())
			if um := scope.URLMatcher(cfg.Include, cfg.Exclude); um != nil {
				f.URLScope = um
			} else {
				f.Scope = scope.Matcher(cfg.Hosts)
			}
		} else if s.deps.URLScope != nil {
			f.URLScope = s.deps.URLScope
		} else if s.deps.Scope != nil {
			f.Scope = s.deps.Scope()
		}
	}
	if a.MaxLength != nil {
		f.MaxLengthSet, f.MaxLength = true, *a.MaxLength
	}
	if a.MaxDuration != nil {
		f.MaxDurationSet, f.MaxDuration = true, *a.MaxDuration
	}
	if _, err := f.Compile(); err != nil {
		return errorResult("%v", err)
	}
	page := s.deps.Store.ListPage(f, a.Offset, a.Limit)
	entries := make([]map[string]any, 0, len(page.Entries))
	for _, e := range page.Entries {
		path, comment := e.Path, e.Comment
		if s.maskingEnabled() {
			path = s.maskTarget(path)
			comment = s.secrets.maskPayload(comment)
		}
		item := map[string]any{"id": e.ID, "method": e.Method, "scheme": e.Scheme, "host": e.Host, "path": path, "statusCode": e.StatusCode, "length": e.Length, "durationMs": e.DurationMs, "mime": e.MIME, "comment": comment, "highlight": e.Highlight, "listener": e.Listener, "edited": e.Edited, "error": e.Error}
		if e.CustomCol != "" {
			item["customCol"] = e.CustomCol
		}
		entries = append(entries, item)
	}
	return toolResult{Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("%d matching flows; showing %d from offset %d. Use get_flow or get_flow_bytes for evidence.", page.Total, len(entries), a.Offset)}}, StructuredContent: map[string]any{"total": page.Total, "offset": a.Offset, "entries": entries}}
}
