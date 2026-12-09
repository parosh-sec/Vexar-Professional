package main

import (
	"bytes"
	"compress/flate"
	"testing"
)

// deflateWS mimics a permessage-deflate sender: raw deflate with the trailing
// 00 00 FF FF sync flush stripped.
func deflateWS(t *testing.T, plain string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	out := buf.Bytes()
	if len(out) >= 4 && out[len(out)-4] == 0 && out[len(out)-3] == 0 && out[len(out)-2] == 0xff && out[len(out)-1] == 0xff {
		out = out[:len(out)-4]
	}
	return out
}

func TestInflateWSRecoversPermessageDeflate(t *testing.T) {
	plain := "hello websocket world hello websocket world"
	got, ok := inflateWS(deflateWS(t, plain))
	if !ok || string(got) != plain {
		t.Fatalf("inflateWS = %q ok=%v, want %q", got, ok, plain)
	}
}

func TestInflateWSEmptyPayload(t *testing.T) {
	if _, ok := inflateWS(nil); ok {
		t.Error("empty payload should not report success")
	}
}
