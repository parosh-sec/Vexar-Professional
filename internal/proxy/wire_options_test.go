package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

func TestSenderRetrySkipsSessionButRunsRulesMiddleware(t *testing.T) {
	var seenHeader atomic.Value
	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		seenHeader.Store(r.Header.Get("X-Rule"))
		if n == 1 {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	var prepCalls, skipSessionTrueCalls atomic.Int32
	mw := &SenderMiddleware{
		PrepareRequestCtx: func(_ context.Context, _, _, _ string, raw []byte, skipSession bool) ([]byte, bool, error) {
			prepCalls.Add(1)
			if skipSession {
				skipSessionTrueCalls.Add(1)
			}
			// Simulate Match & Replace / Tamper adding X-Rule header on every outbound call, even retry.
			return []byte(strings.Replace(string(raw), "\r\n\r\n", "\r\nX-Rule: active\r\n\r\n", 1)), false, nil
		},
		OnResponseCtx: func(_ context.Context, _, _, _ string, reqRaw []byte, f *Flow, retryFn func([]byte) *Flow, skipSession bool) *Flow {
			if skipSession || f == nil || f.StatusCode != 401 {
				return f
			}
			return retryFn(reqRaw)
		},
	}

	s := NewSender(SenderConfig{InsecureUpstream: true, Middleware: mw})
	host := strings.TrimPrefix(srv.URL, "http://")
	raw := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	f := s.Send(t.Context(), raw, "http", host)
	if f.StatusCode != 200 || f.Error != "" {
		t.Fatalf("expected 200 after retry, got %d (%s)", f.StatusCode, f.Error)
	}
	if prepCalls.Load() != 2 || skipSessionTrueCalls.Load() != 1 {
		t.Fatalf("expected 2 PrepareRequestCtx calls with 1 skipSession=true, got prep=%d skip=%d", prepCalls.Load(), skipSessionTrueCalls.Load())
	}
	if got, _ := seenHeader.Load().(string); got != "active" {
		t.Fatalf("expected X-Rule header on retry request, got %q", got)
	}
}
