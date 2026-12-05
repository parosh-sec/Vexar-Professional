package main

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"

	"github.com/vexar/vexar/internal/proxy"
)

// decodeForDisplay decodes a response body for display. It delegates gzip and
// deflate to the dependency-free core (proxy.DecodeBody) and additionally
// handles brotli ("br") here, so the core module stays stdlib-only while the
// desktop app can still render brotli-compressed responses (common on modern
// sites) as readable text.
func decodeForDisplay(headers http.Header, body []byte) ([]byte, string, error) {
	enc := strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	if (enc == "br" || enc == "brotli") && len(body) > 0 {
		out, err := proxy.ReadDecodedBody(brotli.NewReader(bytes.NewReader(body)))
		return out, "br", err
	}
	return proxy.DecodeBodyChecked(headers, body)
}
