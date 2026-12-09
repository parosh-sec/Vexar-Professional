package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// DecodeBody returns a human-readable form of body given the message headers,
// transparently undoing Content-Encoding when it recognises the scheme
// (gzip, deflate). It returns the decoded bytes and the encoding that was
// removed; when nothing is decoded it returns the original body and "".
//
// This is display-only: the proxy always forwards the original on-the-wire
// bytes untouched. Encodings it cannot handle (e.g. br, zstd) are left as-is;
// LimitAcceptEncoding keeps servers from choosing them.
func DecodeBody(headers http.Header, body []byte) (decoded []byte, encoding string) {
	out, enc, err := DecodeBodyChecked(headers, body)
	if err != nil {
		return body, ""
	}
	return out, enc
}

// MaxDecodedBody bounds expanded content independently of its compressed size.
const MaxDecodedBody = 8 << 20

var ErrDecodedBodyLimit = errors.New("decoded response exceeds the 8 MiB display limit")

func ReadDecodedBody(r io.Reader) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, MaxDecodedBody+1))
	if len(out) > MaxDecodedBody {
		return nil, ErrDecodedBodyLimit
	}
	return out, err
}

func DecodeBodyChecked(headers http.Header, body []byte) ([]byte, string, error) {
	enc := strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	if len(body) == 0 {
		return body, "", nil
	}
	var reader io.ReadCloser
	var err error
	switch enc {
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		reader, err = zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			reader = flate.NewReader(bytes.NewReader(body))
			err = nil
		}
	default:
		return body, "", nil
	}
	if err != nil {
		return body, "", err
	}
	defer reader.Close()
	out, err := ReadDecodedBody(reader)
	return out, enc, err
}

// decodable are the content codings DecodeBody can undo.
var decodable = map[string]bool{"gzip": true, "x-gzip": true, "deflate": true, "identity": true}

// LimitAcceptEncoding drops the codings DecodeBody can't undo (br, zstd, *) from
// an Accept-Encoding header, so servers answer in a form VEXAR can show, search
// and scan. Browsers ask for br and zstd, and CDNs such as Cloudflare use them,
// which left captured bodies unreadable. It reports whether h changed.
func LimitAcceptEncoding(h http.Header) bool {
	values := h.Values("Accept-Encoding")
	if len(values) == 0 {
		return false
	}
	var keep []string
	changed := false
	for _, line := range values {
		for part := range strings.SplitSeq(line, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				continue
			}
			name, _, _ := strings.Cut(tok, ";")
			if decodable[strings.ToLower(strings.TrimSpace(name))] {
				keep = append(keep, tok)
			} else {
				changed = true
			}
		}
	}
	if !changed {
		return false
	}
	if len(keep) == 0 {
		keep = []string{"identity"}
	}
	h.Set("Accept-Encoding", strings.Join(keep, ", "))
	return true
}

// DecodedBody is m's body with any Content-Encoding DecodeBody understands
// undone, for code that inspects content (scanners, searches, grep).
func (m Message) DecodedBody() []byte {
	body, _ := DecodeBody(m.Headers, m.Body)
	return body
}

// DecodeHTTPResponseRaw returns a raw HTTP response and body suitable for regex
// rewriting or JS tamper inspection by transparently decoding gzip/deflate
// Content-Encoding and stripping Content-Encoding + syncing Content-Length when decoded.
func DecodeHTTPResponseRaw(raw []byte, headers http.Header, body []byte) (plainRaw []byte, plainHdr http.Header, plainBody []byte, compressed bool) {
	if headers == nil {
		headers = http.Header{}
	}
	decoded, enc, err := DecodeBodyChecked(headers, body)
	if err != nil || enc == "" || enc == "identity" {
		return raw, headers, body, false
	}
	plainHdr = headers.Clone()
	plainHdr.Del("Content-Encoding")
	plainHdr.Set("Content-Length", fmt.Sprintf("%d", len(decoded)))

	statusLine := "HTTP/1.1 200 OK"
	if lineEnd := bytes.IndexAny(raw, "\r\n"); lineEnd > 0 {
		statusLine = string(raw[:lineEnd])
	}
	var b bytes.Buffer
	b.WriteString(statusLine)
	b.WriteString("\r\n")
	writeHeadersLen(&b, plainHdr, int64(len(decoded)))
	b.WriteString("\r\n")
	b.Write(decoded)
	return b.Bytes(), plainHdr, decoded, true
}

// ParseHTTPResponse parses raw HTTP response bytes into status code, headers, and body.
func ParseHTTPResponse(raw []byte) (int, http.Header, []byte, error) {
	resp, err := rawToResponse(raw, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	body, _ := captureBody(&resp.Body)
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	return resp.StatusCode, resp.Header, body, nil
}
