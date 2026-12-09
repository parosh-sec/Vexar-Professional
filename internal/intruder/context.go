package intruder

import (
	"bytes"
	"strings"
)

// PositionContext reports the insertion context of a payload position. It uses
// the literal text surrounding the position in the original request, so the
// same payload list can be encoded correctly for a query parameter, a header,
// or a JSON body without operator intervention.
func (t *Template) PositionContext(pos int) PayloadContext {
	if pos < 0 || pos >= len(t.baseValues) {
		return CtxRaw
	}
	offset := 0
	for i := 0; i <= pos && i < len(t.segments); i++ {
		offset += len(t.segments[i])
		if i < pos {
			offset += len(t.baseValues[i])
		}
	}
	raw := t.renderWithMarkers()
	return RequestContext(raw, offset)
}

// renderWithMarkers reconstructs the request with base values in place. It is
// only used to locate a position's context; it never leaves the package.
func (t *Template) renderWithMarkers() []byte {
	return t.Render(nil)
}

// RequestContext classifies the byte offset inside a raw HTTP request.
func RequestContext(raw []byte, offset int) PayloadContext {
	if offset < 0 {
		offset = 0
	}
	if offset > len(raw) {
		offset = len(raw)
	}
	headerEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	sepLen := 4
	if headerEnd < 0 {
		headerEnd = bytes.Index(raw, []byte("\n\n"))
		sepLen = 2
	}
	bodyStart := len(raw)
	if headerEnd >= 0 {
		bodyStart = headerEnd + sepLen
	}

	if offset < bodyStart {
		return requestHeadContext(raw, offset)
	}
	contentType := requestContentType(raw)
	switch {
	case strings.Contains(contentType, "json"):
		return CtxJSON
	case strings.Contains(contentType, "xml"):
		return CtxXML
	case strings.Contains(contentType, "x-www-form-urlencoded"):
		return CtxForm
	case strings.Contains(contentType, "multipart/form-data"):
		return CtxMultipart
	case strings.Contains(contentType, "graphql"):
		return CtxGraphQL
	}
	body := raw[bodyStart:]
	t := bytes.TrimSpace(body)
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		return CtxJSON
	}
	if len(t) > 0 && t[0] == '<' {
		return CtxXML
	}
	return CtxRaw
}

// requestHeadContext classifies a position inside the request line or headers.
func requestHeadContext(raw []byte, offset int) PayloadContext {
	lineStart := bytes.LastIndexByte(raw[:offset], '\n') + 1
	lineEnd := bytes.IndexByte(raw[offset:], '\n')
	if lineEnd < 0 {
		lineEnd = len(raw)
	} else {
		lineEnd += offset
	}
	line := string(raw[lineStart:lineEnd])

	firstLineEnd := bytes.IndexByte(raw, '\n')
	if firstLineEnd < 0 {
		firstLineEnd = len(raw)
	} else if firstLineEnd > 0 && raw[firstLineEnd-1] == '\r' {
		firstLineEnd--
	}
	if offset <= firstLineEnd {
		// Request line: METHOD SP target SP HTTP/x.y
		parts := strings.SplitN(line, " ", 3)
		rel := offset - lineStart
		if len(parts) >= 2 {
			methodEnd := len(parts[0]) + 1
			targetEnd := methodEnd + len(parts[1])
			if rel >= methodEnd && rel <= targetEnd {
				if strings.Contains(parts[1], "?") && strings.Index(parts[1], "?") < rel-methodEnd {
					if strings.Contains(parts[1], "graphql") {
						return CtxGraphQL
					}
					return CtxQuery
				}
				return CtxPath
			}
		}
		return CtxRaw
	}

	// Header line: "Name: value". Compare case-insensitively.
	if colon := strings.IndexByte(line, ':'); colon > 0 {
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		switch name {
		case "cookie":
			return CtxCookie
		case "content-type":
			v := strings.ToLower(line[colon+1:])
			switch {
			case strings.Contains(v, "json"):
				return CtxJSON
			case strings.Contains(v, "xml"):
				return CtxXML
			case strings.Contains(v, "x-www-form-urlencoded"):
				return CtxForm
			case strings.Contains(v, "multipart/form-data"):
				return CtxMultipart
			}
		}
	}
	// Value of a non-Cookie header, or an unknown header position.
	return CtxHeader
}

// requestContentType returns the lowercased Content-Type header value.
func requestContentType(raw []byte) string {
	head := raw
	if end := bytes.Index(raw, []byte("\r\n\r\n")); end >= 0 {
		head = raw[:end]
	}
	for _, line := range strings.Split(string(head), "\r\n") {
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			if strings.EqualFold(strings.TrimSpace(line[:colon]), "content-type") {
				return strings.ToLower(strings.TrimSpace(line[colon+1:]))
			}
		}
	}
	return ""
}
