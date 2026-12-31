package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestResolveUpstream(t *testing.T) {
	rules := []UpstreamRule{
		{ID: "disabled", Enabled: false, HostPattern: "api.example.com", UpstreamURL: "http://127.0.0.1:9999"},
		{ID: "local", Enabled: true, HostPattern: "*.local", UpstreamURL: ""},
		{ID: "internal", Enabled: true, HostPattern: "*.internal", UpstreamURL: "socks5://127.0.0.1:9050"},
		{ID: "port", Enabled: true, HostPattern: "special.test:8443", UpstreamURL: "http://127.0.0.1:8888"},
	}

	cases := []struct {
		addr   string
		global string
		want   string
	}{
		{"api.example.com:443", "http://127.0.0.1:8088", "http://127.0.0.1:8088"},
		{"db.local:5432", "http://127.0.0.1:8088", ""},
		{"svc.internal:443", "http://127.0.0.1:8088", "socks5://127.0.0.1:9050"},
		{"special.test:8443", "", "http://127.0.0.1:8888"},
		{"special.test:443", "http://127.0.0.1:8088", "http://127.0.0.1:8088"},
	}
	for _, tc := range cases {
		if got := ResolveUpstream(tc.addr, tc.global, rules); got != tc.want {
			t.Errorf("ResolveUpstream(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestResolveHostOverrideAndValidation(t *testing.T) {
	overrides := []HostOverride{
		{ID: "off", Enabled: false, HostPattern: "api.test", ResolveTo: "10.0.0.9"},
		{ID: "exact", Enabled: true, HostPattern: "api.test", ResolveTo: "127.0.0.1"},
		{ID: "wild", Enabled: true, HostPattern: "*.v6.test", ResolveTo: "::1"},
	}
	if got := ResolveHostOverride("api.test:8443", overrides); got != "127.0.0.1:8443" {
		t.Fatalf("got %q, want 127.0.0.1:8443", got)
	}
	if got := ResolveHostOverride("app.v6.test:443", overrides); got != "[::1]:443" {
		t.Fatalf("got %q, want [::1]:443", got)
	}
	if got := ResolveHostOverride("unmatched.test:443", overrides); got != "unmatched.test:443" {
		t.Fatalf("got %q, want unchanged", got)
	}
	if err := ValidateUpstreamURL("ftp://127.0.0.1:21"); err == nil {
		t.Fatal("expected unsupported scheme error")
	}
	if err := ValidateHostOverride(HostOverride{HostPattern: "a.test", ResolveTo: "bad target"}); err == nil {
		t.Fatal("expected invalid override target error")
	}
}

func TestHostOverridePreservesTLSSNI(t *testing.T) {
	var seenSNI string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			seenSNI = info.ServerName
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	fakeAddr := net.JoinHostPort("virtual.target.test", port)
	overrides := []HostOverride{
		{ID: "v1", Enabled: true, HostPattern: "virtual.target.test", ResolveTo: "127.0.0.1"},
	}
	conn, err := DialUpstreamContextWithRules(context.Background(), fakeAddr, "", 5*time.Second, nil, overrides)
	if err != nil {
		t.Fatalf("DialUpstreamContextWithRules: %v", err)
	}
	tconn := tls.Client(conn, &tls.Config{
		ServerName:         hostOnly(fakeAddr),
		InsecureSkipVerify: true, //nolint:gosec
	})
	if err := tconn.Handshake(); err != nil {
		_ = conn.Close()
		t.Fatalf("TLS handshake: %v", err)
	}
	_ = tconn.Close()
	if !strings.EqualFold(seenSNI, "virtual.target.test") {
		t.Fatalf("expected SNI virtual.target.test, got %q", seenSNI)
	}
}
