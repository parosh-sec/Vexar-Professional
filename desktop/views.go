package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
)

// FlowView is a JSON-friendly projection of a proxy.Flow that exposes the raw
// request/response text (proxy.Flow keeps those as []byte with json:"-").
type FlowView struct {
	ID            int64               `json:"id"`
	Scheme        string              `json:"scheme"`
	Method        string              `json:"method"`
	Host          string              `json:"host"`
	Path          string              `json:"path"`
	URL           string              `json:"url"`
	StatusCode    int                 `json:"statusCode"`
	DurationMs    int64               `json:"durationMs"`
	Timings       *proxy.FlowTimings  `json:"timings,omitempty"`
	RedirectChain []proxy.RedirectHop `json:"redirectChain,omitempty"`
	Listener      string              `json:"listener,omitempty"`
	Edited        bool                `json:"edited,omitempty"`
	Error         string              `json:"error,omitempty"`
	ReqHeaders    map[string]string   `json:"reqHeaders"`
	RespHeaders   map[string]string   `json:"respHeaders"`
	RequestRaw    string              `json:"requestRaw"`
	ResponseRaw   string              `json:"responseRaw"`
	ReqRawBase64  string              `json:"reqRawBase64,omitempty"`
	RespRawBase64 string              `json:"respRawBase64,omitempty"`
	IsBinaryReq   bool                `json:"isBinaryReq,omitempty"`
	IsBinaryResp  bool                `json:"isBinaryResp,omitempty"`
	RespLength    int                 `json:"respLength"`
	MIME          string              `json:"mime"`
	PreviewNote   string              `json:"previewNote,omitempty"`
	// RespEncoding names the Content-Encoding that was transparently decoded
	// for display (e.g. "gzip"); empty when the body was shown verbatim.
	RespEncoding string `json:"respEncoding,omitempty"`
	Proto        string `json:"proto,omitempty"`
	AltSvcH3     bool   `json:"altSvcH3,omitempty"`
}

func isBinaryBytes(b []byte) bool {
	return len(b) > 0 && (!utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0)
}

func toFlowView(f *proxy.Flow) *FlowView {
	respRaw, enc, note := displayResponse(f)
	if f.Response.Truncated {
		note = strings.TrimSpace(note + " Partial capture: the full response body was not retained.")
	}
	proto := f.Proto
	if proto == "" && f.Response.Proto != "" {
		proto = f.Response.Proto
	}
	if proto == "" {
		proto = "HTTP/1.1"
	}
	altSvc := f.Response.Headers.Get("Alt-Svc")
	hasH3 := strings.Contains(altSvc, "h3")

	isBinReq := isBinaryBytes(f.Request.Raw)
	isBinResp := isBinaryBytes([]byte(respRaw))
	var reqB64, respB64 string
	if isBinReq {
		reqB64 = base64.StdEncoding.EncodeToString(f.Request.Raw)
	}
	if isBinResp {
		respB64 = base64.StdEncoding.EncodeToString([]byte(respRaw))
	}

	return &FlowView{
		ID:            f.ID,
		Scheme:        f.Scheme,
		Method:        f.Method,
		Host:          f.Host,
		Path:          f.Path,
		URL:           f.URL,
		StatusCode:    f.StatusCode,
		DurationMs:    f.Duration,
		Timings:       f.Timings,
		RedirectChain: f.RedirectChain,
		Listener:      f.Listener,
		Edited:        f.Edited,
		Error:         f.Error,
		ReqHeaders:    flatten(f.Request.Headers),
		RespHeaders:   flatten(f.Response.Headers),
		RequestRaw:    string(f.Request.Raw),
		ResponseRaw:   respRaw,
		ReqRawBase64:  reqB64,
		RespRawBase64: respB64,
		IsBinaryReq:   isBinReq,
		IsBinaryResp:  isBinResp,
		RespLength:    len(f.Response.Body),
		MIME:          mimeOf(f.Response.Headers),
		RespEncoding:  enc,
		PreviewNote:   note,
		Proto:         proto,
		AltSvcH3:      hasH3,
	}
}

// displayResponse returns the response as text for the UI, transparently
// decoding a compressed body so it is readable. When it decodes, it drops the
// Content-Encoding header and rewrites Content-Length to match the decoded
// body, preserving the original header order otherwise. The proxy still
// forwards the untouched on-the-wire bytes; this affects display only.
func displayResponse(f *proxy.Flow) (raw string, encoding string, note string) {
	decoded, enc, err := decodeForDisplay(f.Response.Headers, f.Response.Body)
	if err != nil {
		return string(f.Response.Raw), "", "Response decoding unavailable: " + err.Error()
	}
	if enc == "" {
		return string(f.Response.Raw), "", ""
	}
	sep := []byte("\r\n\r\n")
	i := bytes.Index(f.Response.Raw, sep)
	if i < 0 {
		return string(f.Response.Raw), "", ""
	}
	var out strings.Builder
	for line := range strings.SplitSeq(string(f.Response.Raw[:i]), "\r\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "content-encoding:"):
			continue
		case strings.HasPrefix(lower, "content-length:"):
			out.WriteString("Content-Length: ")
			out.WriteString(strconv.Itoa(len(decoded)))
			out.WriteString("\r\n")
		default:
			out.WriteString(line)
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	out.Write(decoded)
	return out.String(), enc, ""
}

// EntryView mirrors history.Entry but is defined here so Wails can bind it as
// a return type without importing internal packages into the frontend model.
type EntryView = history.Entry

func toEntryView(f *proxy.Flow) history.Entry {
	// Reuse the store's projection by listing a single-element view.
	return history.Entry{
		ID:         f.ID,
		Method:     f.Method,
		Scheme:     f.Scheme,
		Host:       f.Host,
		Path:       f.Path,
		StatusCode: f.StatusCode,
		Length:     len(f.Response.Body),
		MIME:       mimeOf(f.Response.Headers),
		DurationMs: f.Duration,
		Comment:    f.Comment,
		Highlight:  f.Highlight,
		Error:      f.Error,
	}
}

// HeldView is the frontend projection of an intercepted item.
type HeldView struct {
	ID        int64  `json:"id"`
	Direction string `json:"direction"`
	Host      string `json:"host"`
	Method    string `json:"method"`
	URL       string `json:"url"`
	Raw       string `json:"raw"`
}

func toHeldView(h *proxy.Held) HeldView {
	return HeldView{
		ID:        h.ID,
		Direction: string(h.Direction),
		Host:      h.Host,
		Method:    h.Method,
		URL:       h.URL,
		Raw:       string(h.Raw),
	}
}

func flatten(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[k] = strings.Join(vs, ", ")
	}
	return out
}

func mimeOf(h http.Header) string {
	ct := h.Get("Content-Type")
	if before, _, ok := strings.Cut(ct, ";"); ok {
		return strings.TrimSpace(before)
	}
	return ct
}
