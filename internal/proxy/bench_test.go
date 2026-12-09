package proxy

import (
	"bytes"
	"net/http"
	"testing"
)

func BenchmarkRequestToRaw(b *testing.B) {
	req, err := http.NewRequest(http.MethodPost, "https://api.example.com/v1/items?page=2&sort=asc", nil)
	if err != nil {
		b.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok_benchmark_123456")
	req.Header.Set("X-Request-Id", "req-001")
	body := []byte(`{"name":"widget","count":42,"active":true}`)

	b.ReportAllocs()
	for b.Loop() {
		out := requestToRaw(req, body)
		if len(out) == 0 {
			b.Fatal("empty raw request")
		}
	}
}

func BenchmarkRawToRequest(b *testing.B) {
	raw := []byte("POST /v1/items?page=2&sort=asc HTTP/1.1\r\n" +
		"Host: api.example.com\r\n" +
		"Authorization: Bearer tok_benchmark_123456\r\n" +
		"Content-Length: 41\r\n" +
		"Content-Type: application/json\r\n" +
		"\r\n" +
		`{"name":"widget","count":42,"active":true}`)

	b.ReportAllocs()
	for b.Loop() {
		req, err := rawToRequest(raw, "https", "api.example.com")
		if err != nil {
			b.Fatal(err)
		}
		_ = req.Body.Close()
	}
}

func BenchmarkSyncRawContentLength(b *testing.B) {
	raw := []byte("POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n" +
		string(bytes.Repeat([]byte("a"), 256)))

	b.ReportAllocs()
	for b.Loop() {
		out := SyncRawContentLength(raw)
		if len(out) == 0 {
			b.Fatal("empty synced request")
		}
	}
}
