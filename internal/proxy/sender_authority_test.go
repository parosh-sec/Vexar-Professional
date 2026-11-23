package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestSenderUsesSchemeAndEditedHostForOriginForm(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Final-Host", r.Host)
		w.WriteHeader(http.StatusNoContent)
	})
	for _, tc := range []struct {
		scheme string
		server func(http.Handler) *httptest.Server
	}{
		{"http", httptest.NewServer},
		{"https", httptest.NewTLSServer},
	} {
		t.Run(tc.scheme, func(t *testing.T) {
			server := tc.server(handler)
			defer server.Close()
			target, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			raw := fmt.Appendf(nil, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target.Host)
			sender := NewSender(SenderConfig{InsecureUpstream: tc.scheme == "https"})
			flow := sender.Send(context.Background(), raw, tc.scheme, target.Host)
			if flow.Error != "" || flow.StatusCode != http.StatusNoContent {
				t.Fatalf("failed to reach local %s listener: status=%d error=%q", tc.scheme, flow.StatusCode, flow.Error)
			}
			if got := flow.Response.Headers.Get("X-Final-Host"); got != target.Host {
				t.Fatalf("listener got Host %q, want %q", got, target.Host)
			}
		})
	}
}
