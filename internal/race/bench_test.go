package race

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func BenchmarkDetectHTTP3(b *testing.B) {
	h := http.Header{}
	h.Set("Alt-Svc", `h2=":443"; ma=2592000, h3=":443"; ma=2592000`)

	b.ReportAllocs()
	for b.Loop() {
		ok, proto := DetectHTTP3(h)
		if !ok || proto == "" {
			b.Fatal("expected HTTP/3 detection")
		}
	}
}

func BenchmarkSendRaceParallelLocal(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	raw := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	targets := make([]Target, 4)
	for i := range targets {
		targets[i] = Target{ID: int64(i + 1), Scheme: "http", Host: host, Raw: raw}
	}
	eng := NewEngine(true)
	ctx := context.Background()

	b.ReportAllocs()
	for b.Loop() {
		flows, err := eng.SendRace(ctx, targets, "parallel")
		if err != nil {
			b.Fatal(err)
		}
		if len(flows) != len(targets) {
			b.Fatalf("flows = %d, want %d", len(flows), len(targets))
		}
	}
}
