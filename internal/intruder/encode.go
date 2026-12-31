package intruder

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"net/url"
	"strings"
)

// Encoder modes accepted by Config.Encoder. "auto" picks a conservative,
// structure-preserving encoder from the insertion context; an explicit mode
// forces one transformation for every payload position.
const (
	EncoderAuto   = "auto"
	EncoderNone   = "none"
	EncoderURL    = "url"    // application/x-www-form-urlencoded / query
	EncoderJSON   = "json"   // escape inside a JSON string literal
	EncoderXML    = "xml"    // XML entity escape
	EncoderHTML   = "html"   // HTML entity escape
	EncoderHeader = "header" // strip CR/LF to protect the request line
	EncoderCookie = "cookie" // percent-encode cookie-breaking characters
	EncoderPath   = "path"   // encode path-breaking characters, keep '/'
	EncoderBase64 = "base64"
	EncoderHex    = "hex"
)

// PayloadEncoder maps a payload into the wire form required by one payload
// position. It never changes the meaning of a payload for the target: the
// server decodes the result back to the original bytes. Encoding is
// deliberately conservative so payloads that are already encoded, or that are
// complete documents (XXE, SMTP injection), survive unchanged.
type PayloadEncoder struct {
	mode string
	ctx  PayloadContext
	flag PayloadFlag
}

// NewPayloadEncoder builds an encoder for one position. mode may be empty
// (treated as "none"). flags describe the payload list; FlagCRLF disables the
// CR/LF stripping in header/cookie modes because the list exists to test
// exactly that.
func NewPayloadEncoder(mode string, ctx PayloadContext, flag PayloadFlag) *PayloadEncoder {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = EncoderNone
	}
	return &PayloadEncoder{mode: mode, ctx: ctx, flag: flag}
}

// Mode reports the configured mode.
func (e *PayloadEncoder) Mode() string { return e.mode }

// Context reports the insertion context the encoder targets.
func (e *PayloadEncoder) Context() PayloadContext { return e.ctx }

// Encode returns the wire representation of p.
func (e *PayloadEncoder) Encode(p string) string {
	switch e.mode {
	case EncoderURL:
		return url.QueryEscape(p)
	case EncoderJSON:
		return encodeJSONString(p)
	case EncoderXML:
		return encodeXML(p)
	case EncoderHTML:
		return html.EscapeString(p)
	case EncoderHeader:
		return encodeHeader(p, e.flag&FlagCRLF != 0)
	case EncoderCookie:
		return encodeCookie(p, e.flag&FlagCRLF != 0)
	case EncoderPath:
		return encodePath(p)
	case EncoderBase64:
		return base64.StdEncoding.EncodeToString([]byte(p))
	case EncoderHex:
		return hex.EncodeToString([]byte(p))
	case EncoderAuto:
		return e.auto(p)
	default:
		return p
	}
}

func (e *PayloadEncoder) auto(p string) string {
	switch e.ctx {
	case CtxQuery, CtxForm, CtxGraphQL:
		return encodeFormValue(p)
	case CtxJSON:
		if looksJSONDocument(p) {
			return p
		}
		return encodeJSONString(p)
	case CtxXML:
		if looksXMLDocument(p) {
			return p
		}
		return encodeXML(p)
	case CtxHeader:
		return encodeHeader(p, e.flag&FlagCRLF != 0)
	case CtxCookie:
		return encodeCookie(p, e.flag&FlagCRLF != 0)
	case CtxPath:
		return encodePath(p)
	default:
		return p
	}
}

// encodeFormValue preserves query/body structure. It only escapes characters
// that would split or terminate a parameter, leaving '<', '>', quotes and
// braces intact so XSS/SSTI payloads reach the application unchanged after
// normal URL decoding.
func encodeFormValue(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '&':
			b.WriteString("%26")
		case ';':
			b.WriteString("%3B")
		case '=':
			b.WriteString("%3D")
		case '#':
			b.WriteString("%23")
		case '+':
			b.WriteString("%2B")
		case ' ':
			b.WriteString("%20")
		case '\r':
			b.WriteString("%0D")
		case '\n':
			b.WriteString("%0A")
		case 0:
			b.WriteString("%00")
		case '%':
			// Do not double-encode an existing %XX escape.
			if i+2 < len(p) && isHex(p[i+1]) && isHex(p[i+2]) {
				b.WriteByte(c)
			} else {
				b.WriteString("%25")
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// encodeJSONString escapes a value for a JSON string literal without adding
// the surrounding quotes. Existing JSON escapes (\" \u0022 \n) are preserved.
func encodeJSONString(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			if i+1 < len(p) && (p[i+1] == '"' || p[i+1] == '\\' || p[i+1] == '/' || (p[i+1] == 'u' && i+5 < len(p) && isHex4(p[i+2:i+6]))) {
				b.WriteByte(c)
			} else {
				b.WriteString(`\\`)
			}
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				raw, _ := json.Marshal(string(c))
				b.Write(raw[1 : len(raw)-1])
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

func encodeXML(p string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(p)
}

func encodeHeader(p string, keepCRLF bool) string {
	if keepCRLF {
		return p
	}
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '\r', '\n', 0:
			// Drop line terminators so a payload cannot split the request.
		default:
			if c < 0x20 && c != '\t' {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

func encodeCookie(p string, keepCRLF bool) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); i++ {
		c := p[i]
		if keepCRLF && (c == '\r' || c == '\n') {
			b.WriteByte(c)
			continue
		}
		switch c {
		case ';':
			b.WriteString("%3B")
		case ',':
			b.WriteString("%2C")
		case ' ':
			b.WriteString("%20")
		case '=':
			b.WriteString("%3D")
		case '"':
			b.WriteString("%22")
		case '\r', '\n', 0:
			// dropped
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func encodePath(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '?':
			b.WriteString("%3F")
		case '#':
			b.WriteString("%23")
		case ' ':
			b.WriteString("%20")
		case '\r', '\n', 0:
			// dropped
		case '%':
			if i+2 < len(p) && isHex(p[i+1]) && isHex(p[i+2]) {
				b.WriteByte(c)
			} else {
				b.WriteString("%25")
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func looksJSONDocument(p string) bool {
	t := strings.TrimSpace(p)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

func looksXMLDocument(p string) bool {
	t := strings.TrimSpace(p)
	return strings.HasPrefix(t, "<")
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isHex4(s string) bool {
	return len(s) == 4 && isHex(s[0]) && isHex(s[1]) && isHex(s[2]) && isHex(s[3])
}
