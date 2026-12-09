package tamper

import (
	"net/http"
	"testing"
)

func BenchmarkProcessRequestNoScript(b *testing.B) {
	eng := NewEngine()
	raw := []byte("GET /api/items HTTP/1.1\r\nHost: example.com\r\n\r\n")

	b.ReportAllocs()
	for b.Loop() {
		out, dropped, err := eng.ProcessRequest(raw, "https", "example.com")
		if err != nil || dropped || len(out) == 0 {
			b.Fatalf("unexpected result: dropped=%v err=%v", dropped, err)
		}
	}
}

func BenchmarkProcessRequestActiveScript(b *testing.B) {
	eng := NewEngine()
	if err := eng.SetScript(`
function onRequest(req) {
  req.setHeader("X-Vexar-Bench", "1");
}
`); err != nil {
		b.Fatal(err)
	}
	eng.SetEnabled(true)
	raw := []byte("GET /api/items HTTP/1.1\r\nHost: example.com\r\n\r\n")

	b.ReportAllocs()
	for b.Loop() {
		out, dropped, err := eng.ProcessRequest(raw, "https", "example.com")
		if err != nil || dropped || len(out) == 0 {
			b.Fatalf("unexpected result: dropped=%v err=%v", dropped, err)
		}
	}
}

func BenchmarkProcessResponseActiveScript(b *testing.B) {
	eng := NewEngine()
	if err := eng.SetScript(`
function onResponse(res) {
  res.setHeader("X-Bench-Resp", "ok");
}
`); err != nil {
		b.Fatal(err)
	}
	eng.SetEnabled(true)
	hdr := http.Header{"Content-Type": {"application/json"}}
	body := []byte(`{"ok":true}`)

	b.ReportAllocs()
	for b.Loop() {
		_, status, _, outBody, dropped, err := eng.ProcessResponse(nil, 200, hdr.Clone(), body)
		if err != nil || dropped || status != 200 || len(outBody) == 0 {
			b.Fatalf("unexpected result: status=%d dropped=%v err=%v", status, dropped, err)
		}
	}
}
