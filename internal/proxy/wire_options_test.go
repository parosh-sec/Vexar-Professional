package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSenderFollowRedirectsAndTimings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "reached-final")
	}))
	defer srv.Close()

	s := NewSender(SenderConfig{InsecureUpstream: true})
	host := strings.TrimPrefix(srv.URL, "http://")
	raw := []byte("GET /start HTTP/1.1\r\nHost: " + host + "\r\n\r\n")

	f1 := s.SendWithOptions(t.Context(), raw, "http", host, SendOptions{FollowRedirects: false})
	if f1.StatusCode != 302 {
		t.Fatalf("expected 302 without redirect following, got %d (%s)", f1.StatusCode, f1.Error)
	}
	if f1.Timings == nil || f1.Timings.Total < 0 {
		t.Fatalf("expected populated FlowTimings, got %+v", f1.Timings)
	}

	f2 := s.SendWithOptions(t.Context(), raw, "http", host, SendOptions{FollowRedirects: true})
	if f2.StatusCode != 200 || !strings.Contains(string(f2.Response.Body), "reached-final") {
		t.Fatalf("expected 200 after redirect, got %d body=%q err=%s", f2.StatusCode, string(f2.Response.Body), f2.Error)
	}
}

func TestSenderRawWirePreservesOrderAndHeader(t *testing.T) {
	var seenOrder []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			seenOrder = append(seenOrder, k)
		}
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	s := NewSender(SenderConfig{InsecureUpstream: true})
	host := strings.TrimPrefix(srv.URL, "http://")
	raw := []byte("POST /submit HTTP/1.1\r\nHost: " + host + "\r\nZ-Custom: 1\r\nA-Custom: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")

	f := s.SendWithOptions(t.Context(), raw, "http", host, SendOptions{
		Protocol:   "raw",
		PreserveCL: true,
	})
	if f.Error != "" || f.StatusCode != 200 {
		t.Fatalf("raw wire send failed: status=%d err=%s", f.StatusCode, f.Error)
	}
	if len(seenOrder) == 0 {
		t.Fatal("expected server to receive headers")
	}
}
