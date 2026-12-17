package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// maxBodyBytes caps how much of a single message body the proxy buffers for
// inspection. Beyond it the body is truncated and captureBody reports
// errBodyTooLarge so the flow is marked instead of silently ballooning memory.
const maxBodyBytes = 64 << 20

var captureLimitBytes atomic.Int64

func init() {
	captureLimitBytes.Store(maxBodyBytes)
}

// SetMaxCaptureBytes configures the per-message buffered inspection limit
// (clamped between 256 KiB and 64 MiB). Downstream forwarding always relays full streams.
func SetMaxCaptureBytes(limit int) {
	if limit < 256<<10 {
		limit = 256 << 10
	}
	if limit > maxBodyBytes {
		limit = maxBodyBytes
	}
	captureLimitBytes.Store(int64(limit))
}

// MaxCaptureBytes returns the active per-message buffered inspection limit.
func MaxCaptureBytes() int {
	v := int(captureLimitBytes.Load())
	if v <= 0 {
		return maxBodyBytes
	}
	return v
}

// errBodyTooLarge reports a body that exceeded maxBodyBytes; the returned
// bytes hold the first maxBodyBytes.
var errBodyTooLarge = errors.New("proxy: message body exceeds 64 MiB, truncated")

// Flow captures a single request/response transaction observed by the proxy.
// It is the unit of data shared across the history log, the repeater and the
// intruder. A Flow is a plain value container; capturing code fills it and
// downstream consumers read it.
type Flow struct {
	ID            int64         `json:"id"`
	Scheme        string        `json:"scheme"` // "http" or "https"
	Method        string        `json:"method"`
	Host          string        `json:"host"` // authority, e.g. example.com:443
	Path          string        `json:"path"` // path + raw query
	URL           string        `json:"url"`  // full reconstructed URL
	Started       time.Time     `json:"started"`
	Duration      int64         `json:"durationMs"`
	Timings       *FlowTimings  `json:"timings,omitempty"`
	RedirectChain []RedirectHop `json:"redirectChain,omitempty"`
	Listener      string        `json:"listener,omitempty"`
	Edited        bool          `json:"edited,omitempty"`
	IsStreaming   bool          `json:"isStreaming,omitempty"`
	Proto         string        `json:"proto,omitempty"`
	// TLS is the upstream peer certificate summary (HTTPS flows only).
	TLS *TLSInfo `json:"tls,omitempty"`

	Request  Message `json:"request"`
	Response Message `json:"response"`

	// StatusCode is duplicated out of Response for cheap list rendering.
	StatusCode int `json:"statusCode"`
	// Error holds a transport-level failure message, if the round trip failed.
	Error string `json:"error,omitempty"`
	// Comment and Highlight are user annotations set from the UI.
	Comment   string `json:"comment,omitempty"`
	Highlight string `json:"highlight,omitempty"`

	// responseClose mirrors the upstream response's Connection: close so the
	// tunnel loop knows not to reuse the decrypted connection.
	responseClose bool

	// responseStream is the complete, live response body when the stored
	// snapshot was truncated at maxBodyBytes. The tunnel relays it to the
	// client after roundTrip returns, so a large response is never shortened.
	// It is nil for flows that do not need relaying (e.g. Sender results).
	responseStream io.ReadCloser
	// responseProto and responseStatus preserve the upstream status line for
	// relaying a truncated response without rebuilding it from StatusCode.
	responseProto  string
	responseStatus string
}

// RedirectHop captures one HTTP transaction step in a redirect sequence so the
// user can inspect the original 3xx status, Location, headers, and any block/loop
// condition alongside the final response.
type RedirectHop struct {
	Hop    int    `json:"hop"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Proto  string `json:"proto,omitempty"`

	StatusCode    int         `json:"statusCode"`
	Location      string      `json:"location,omitempty"`
	DurationMs    int64       `json:"durationMs"`
	RespHeaders   http.Header `json:"respHeaders,omitempty"`
	RespRaw       string      `json:"respRaw,omitempty"`
	BlockedReason string      `json:"blockedReason,omitempty"`
}

// Message is a serialisable snapshot of one side of a transaction. Headers are
// stored raw so the exact on-the-wire ordering is preserved for editing and
// replay; Body holds the fully buffered payload.
type Message struct {
	// Raw is the complete message (start line + headers + CRLF + body) as
	// bytes. It is the source of truth the repeater edits and resends.
	Raw     []byte      `json:"-"`
	Headers http.Header `json:"headers"`
	Body    []byte      `json:"-"`
	// ContentLength is the declared length; -1 when unknown.
	ContentLength int64 `json:"contentLength"`
	// Truncated reports that Body holds only the first maxBodyBytes of the
	// payload. The full message is still forwarded; only the stored snapshot
	// is capped.
	Truncated bool   `json:"truncated,omitempty"`
	Proto     string `json:"proto,omitempty"`
}

// BodyString returns the body as text for display. Callers that need to know
// whether the payload is printable should inspect the content type first.
func (m Message) BodyString() string { return string(m.Body) }

// DecodedBodyString is DecodedBody as a string.
func (m Message) DecodedBodyString() string { return string(m.DecodedBody()) }

var flowSeq atomic.Int64

// MaxSafeFlowID is the largest flow ID that survives a JSON round-trip through
// JavaScript without precision loss (2^53 - 1). The Wails frontend receives IDs
// as JS numbers, so any ID above this becomes unselectable in the UI. Producers
// that mint flow IDs must stay within this range.
const MaxSafeFlowID = 1<<53 - 1

// nextFlowID hands out process-unique, monotonically increasing flow IDs.
func nextFlowID() int64 { return flowSeq.Add(1) }

// AllocateFlowID hands out a process-unique positive flow ID for flows generated
// outside the proxy listener (for example crawler, discovery, and imported flows).
func AllocateFlowID() int64 { return nextFlowID() }

// captureBody buffers at most maxBodyBytes for inspection and leaves a reader
// in place that replays the complete body, so callers can still forward the
// message downstream. A nil body yields an empty slice. Bodies larger than
// maxBodyBytes return the stored prefix plus errBodyTooLarge; the replacement
// reader serves the prefix followed by the rest of the original stream, so
// forwarding is never shortened.
func captureBody(rc *io.ReadCloser) ([]byte, error) {
	if rc == nil || *rc == nil {
		return []byte{}, nil
	}
	limit := MaxCaptureBytes()
	head, err := io.ReadAll(io.LimitReader(*rc, int64(limit)+1))
	if err != nil {
		// A read error makes the rest of the stream unusable, but leave a
		// readable (partial) body rather than a closed one.
		_ = (*rc).Close()
		*rc = io.NopCloser(bytes.NewReader(head))
		return head, err
	}
	if len(head) > limit {
		original := *rc
		*rc = replayReadCloser{
			Reader: io.MultiReader(bytes.NewReader(head), original),
			Closer: original,
		}
		return head[:limit], errBodyTooLarge
	}
	_ = (*rc).Close()
	*rc = io.NopCloser(bytes.NewReader(head))
	return head, nil
}

// FlowTimings records phase latency milestones in milliseconds.
type FlowTimings struct {
	DNS     int64 `json:"dnsMs"`
	Connect int64 `json:"connectMs"`
	TLS     int64 `json:"tlsMs"`
	TTFB    int64 `json:"ttfbMs"`
	Total   int64 `json:"totalMs"`
}

// replayReadCloser replays a buffered prefix and then continues with the
// original stream, closing it once the caller is done.
type replayReadCloser struct {
	io.Reader
	io.Closer
}
