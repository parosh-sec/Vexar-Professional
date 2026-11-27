package mcp

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"strings"
	"unicode/utf8"
)

func (s *Server) transformDataTool(args json.RawMessage) toolResult {
	var a struct {
		Input       string   `json:"input"`
		InputBase64 string   `json:"input_base64"`
		Op          string   `json:"op"`
		Ops         []string `json:"ops"`
		Key         string   `json:"key"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	ops := append([]string(nil), a.Ops...)
	if strings.TrimSpace(a.Op) != "" {
		ops = append([]string{a.Op}, ops...)
	}
	if len(ops) == 0 {
		return errorResult("provide at least one operation in 'ops' (or 'op')")
	}
	if len(ops) > 16 {
		return errorResult("at most 16 chained transform ops are permitted per call")
	}

	var cur []byte
	if strings.TrimSpace(a.InputBase64) != "" {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.InputBase64))
		if err != nil {
			return errorResult("invalid input_base64: %v", err)
		}
		cur = dec
	} else {
		cur = []byte(a.Input)
	}

	for i, rawOp := range ops {
		op := strings.ToLower(strings.TrimSpace(rawOp))
		switch op {
		case "url_encode":
			cur = []byte(url.QueryEscape(string(cur)))
		case "url_decode":
			v, err := url.QueryUnescape(string(cur))
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			cur = []byte(v)
		case "base64_encode":
			cur = []byte(base64.StdEncoding.EncodeToString(cur))
		case "base64_decode":
			trimmed := strings.TrimSpace(string(cur))
			var (
				v   []byte
				err error
			)
			if strings.Contains(trimmed, "=") {
				v, err = base64.StdEncoding.DecodeString(trimmed)
			} else {
				v, err = base64.RawStdEncoding.DecodeString(trimmed)
			}
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			cur = v
		case "base64url_encode":
			cur = []byte(base64.RawURLEncoding.EncodeToString(cur))
		case "base64url_decode":
			trimmed := strings.TrimRight(strings.TrimSpace(string(cur)), "=")
			v, err := base64.RawURLEncoding.DecodeString(trimmed)
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			cur = v
		case "hex_encode":
			cur = []byte(hex.EncodeToString(cur))
		case "hex_decode":
			v, err := hex.DecodeString(strings.TrimSpace(string(cur)))
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			cur = v
		case "html_encode":
			cur = []byte(html.EscapeString(string(cur)))
		case "html_decode":
			cur = []byte(html.UnescapeString(string(cur)))
		case "gzip_compress":
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			if _, err := gw.Write(cur); err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			if err := gw.Close(); err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			cur = buf.Bytes()
		case "gzip_decompress":
			const maxGunzipBytes = 4 << 20
			gr, err := gzip.NewReader(bytes.NewReader(cur))
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			out, err := io.ReadAll(io.LimitReader(gr, maxGunzipBytes+1))
			_ = gr.Close()
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			if len(out) > maxGunzipBytes {
				return errorResult("step %d (%s): decompressed payload exceeds 4 MiB limit", i+1, op)
			}
			cur = out
		case "md5":
			sum := md5.Sum(cur)
			cur = []byte(hex.EncodeToString(sum[:]))
		case "sha1":
			sum := sha1.Sum(cur)
			cur = []byte(hex.EncodeToString(sum[:]))
		case "sha256":
			sum := sha256.Sum256(cur)
			cur = []byte(hex.EncodeToString(sum[:]))
		case "hmac_sha256":
			if a.Key == "" {
				return errorResult("step %d (%s): key parameter is required", i+1, op)
			}
			mac := hmac.New(sha256.New, []byte(a.Key))
			_, _ = mac.Write(cur)
			cur = []byte(hex.EncodeToString(mac.Sum(nil)))
		case "json_escape":
			encoded, err := json.Marshal(string(cur))
			if err != nil {
				return errorResult("step %d (%s): %v", i+1, op, err)
			}
			cur = encoded[1 : len(encoded)-1]
		case "unicode_escape":
			var b strings.Builder
			for _, r := range string(cur) {
				if r <= 0xFFFF {
					fmt.Fprintf(&b, `\u%04x`, r)
				} else {
					fmt.Fprintf(&b, `\U%08x`, r)
				}
			}
			cur = []byte(b.String())
		default:
			return errorResult("unsupported transform op %q", rawOp)
		}
	}

	b64Out := base64.StdEncoding.EncodeToString(cur)
	isUTF8 := utf8.Valid(cur) && bytes.IndexByte(cur, 0) < 0
	textOut := ""
	if isUTF8 {
		textOut = string(cur)
	} else {
		textOut = fmt.Sprintf("[binary %d bytes; base64=%s]", len(cur), b64Out)
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": textOut}},
		StructuredContent: map[string]any{
			"ops":           ops,
			"length":        len(cur),
			"output":        textOut,
			"output_base64": b64Out,
			"is_utf8":       isUTF8,
		},
	}
}
