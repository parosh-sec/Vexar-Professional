package scanner

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func inspectTitles(t *testing.T, f *proxy.Flow) map[string]bool {
	t.Helper()
	s := New()
	s.Inspect(f)
	return titles(s.Findings())
}

func TestPassiveExpansionsCORS(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Access-Control-Allow-Origin", "https://evil.example")
	h.Set("Access-Control-Allow-Credentials", "true")
	f := flow(1, "https", "api.example.com", h)
	f.Request.Headers = http.Header{"Origin": []string{"https://evil.example"}}
	got := inspectTitles(t, f)
	if !got["Cross-origin resource sharing: arbitrary origin trusted"] {
		t.Errorf("expected arbitrary-origin CORS finding, got %v", got)
	}

	// Same-origin reflection is not flagged.
	h2 := http.Header{}
	h2.Set("Access-Control-Allow-Origin", "https://api.example.com")
	f2 := flow(2, "https", "api.example.com", h2)
	f2.Request.Headers = http.Header{"Origin": []string{"https://api.example.com"}}
	if got := inspectTitles(t, f2); got["Cross-origin resource sharing: arbitrary origin trusted"] {
		t.Error("same-origin ACAO reflection must not be flagged")
	}
}

func TestPassiveExpansionsMisc(t *testing.T) {
	cases := []struct {
		name  string
		flow  *proxy.Flow
		title string
	}{
		{"trace method", func() *proxy.Flow {
			f := flow(1, "https", "example.com", http.Header{})
			f.Method = "TRACE"
			return f
		}(), "HTTP TRACE method is enabled (observed)"},
		{"aspnet tracing", func() *proxy.Flow {
			f := flow(1, "https", "example.com:443", http.Header{})
			f.Path = "/trace.axd?id=1"
			return f
		}(), "ASP.NET tracing enabled"},
		{"sql in param", func() *proxy.Flow {
			f := flow(1, "https", "example.com", http.Header{})
			f.Path = "/search?q=select%20name%20from%20users"
			return f
		}(), "SQL statement in request parameter"},
		{"directory listing", func() *proxy.Flow {
			f := flow(1, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
			f.Response.Body = []byte("<html>Index of /files</html>")
			return f
		}(), "Directory listing"},
		{"mixed content", func() *proxy.Flow {
			f := flow(1, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
			f.Response.Body = []byte(`<html><script src="http://cdn.example/x.js"></script></html>`)
			return f
		}(), "Mixed content"},
		{"graphql introspection", func() *proxy.Flow {
			f := flow(1, "https", "example.com", http.Header{})
			f.Path = "/graphql"
			f.Request.Body = []byte(`{"query":"{__schema{types{name}}}"}`)
			return f
		}(), "GraphQL introspection enabled"},
		{"openapi", func() *proxy.Flow {
			f := flow(1, "https", "example.com", http.Header{})
			f.Path = "/v2/api-docs"
			return f
		}(), "OpenAPI definition found (passive scan check)"},
	}
	for _, tc := range cases {
		if got := inspectTitles(t, tc.flow); !got[tc.title] {
			t.Errorf("%s: expected %q in %v", tc.name, tc.title, got)
		}
	}

	// Cleartext password over HTTP (and not over HTTPS).
	mkPwd := func(scheme string) *proxy.Flow {
		f := flow(1, scheme, "example.com", http.Header{})
		f.Request.Body = []byte("user=bob&password=hunter2")
		return f
	}
	if got := inspectTitles(t, mkPwd("http")); !got["Cleartext submission of password"] {
		t.Errorf("http password submission not flagged: %v", got)
	}
	if got := inspectTitles(t, mkPwd("https")); got["Cleartext submission of password"] {
		t.Error("https password submission must not be flagged as cleartext")
	}
}

func TestPassiveASPNetRules(t *testing.T) {
	// ASP.NET debug error page.
	f := flow(1, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
	f.Response.Body = []byte("<html><title>Server Error in '/' Application.</title>An unhandled exception occurred during the execution of the current web request. Please review the stack trace. Microsoft .NET Framework</html>")
	if got := inspectTitles(t, f); !got["ASP.NET debugging enabled"] {
		t.Errorf("ASP.NET debug signature not flagged: %v", got)
	}
	// Web.config disclosure.
	f2 := flow(2, "https", "example.com", http.Header{"Content-Type": []string{"text/xml"}})
	f2.Path = "/web.config"
	if got := inspectTitles(t, f2); !got["Web.config file disclosed"] {
		t.Errorf("web.config not flagged: %v", got)
	}
}

func TestPassiveLongTail(t *testing.T) {
	b64 := func(b []byte) string {
		const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		var sb strings.Builder
		for i := 0; i < len(b); i += 3 {
			var v uint32
			n := 0
			for j := i; j < i+3 && j < len(b); j++ {
				v = v<<8 | uint32(b[j])
				n++
			}
			v <<= 8 * (3 - n)
			for k := 0; k < n+1; k++ {
				sb.WriteByte(enc[(v>>uint(18-6*k))&63])
			}
			for k := 0; k < 3-n; k++ {
				sb.WriteByte('=')
			}
		}
		return sb.String()
	}
	mk := func(mut func(f *proxy.Flow)) *proxy.Flow {
		f := flow(1, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
		if mut != nil {
			mut(f)
		}
		return f
	}

	// Long redirect.
	f := mk(func(f *proxy.Flow) {
		f.StatusCode = 302
		f.Response.Headers.Set("Location", "https://example.com/"+strings.Repeat("a", 1200))
	})
	if got := inspectTitles(t, f); !got["Long redirection response"] {
		t.Errorf("long redirect not flagged: %v", got)
	}

	// Base64-text parameter (printable decode) flagged; binary token not.
	f = mk(func(f *proxy.Flow) { f.Path = "/x?data=" + b64([]byte("Hello Text Session Data")) })
	if got := inspectTitles(t, f); !got["Base64-encoded data in parameter"] {
		t.Errorf("base64 text param not flagged: %v", got)
	}
	f = mk(func(f *proxy.Flow) {
		f.Path = "/x?tok=" + b64([]byte{0x01, 0x9f, 0x3c, 0xfa, 0x22, 0x87, 0x41, 0x10, 0xd4})
	})
	if got := inspectTitles(t, f); got["Base64-encoded data in parameter"] {
		t.Errorf("binary token must not be flagged as base64 text: %v", got)
	}

	// Cross-domain script include.
	f = mk(func(f *proxy.Flow) {
		f.Response.Body = []byte(`<html><script src="https://cdn.other.example/x.js"></script></html>`)
	})
	if got := inspectTitles(t, f); !got["Cross-domain script include"] {
		t.Errorf("cross-domain script not flagged: %v", got)
	}

	// Robots.txt + multiple content types + unrecognized charset.
	f = mk(func(f *proxy.Flow) { f.Path = "/robots.txt" })
	if got := inspectTitles(t, f); !got["Robots.txt file"] {
		t.Errorf("robots.txt not flagged: %v", got)
	}
	f = flow(1, "https", "example.com", http.Header{})
	f.Response.Headers["Content-Type"] = []string{"text/html", "text/html"}
	if got := inspectTitles(t, f); !got["Multiple content types specified"] {
		t.Errorf("multiple CT not flagged: %v", got)
	}
	f = flow(1, "https", "example.com", http.Header{"Content-Type": []string{"text/html; charset=klingon-9"}})
	if got := inspectTitles(t, f); !got["HTML uses unrecognized charset"] {
		t.Errorf("unrecognized charset not flagged: %v", got)
	}

	// Cross-domain POST (Origin header from another host).
	f = mk(func(f *proxy.Flow) {
		f.Method = "POST"
		f.Request.Headers = http.Header{"Origin": []string{"https://evil.example"}}
	})
	if got := inspectTitles(t, f); !got["Cross-domain POST"] {
		t.Errorf("cross-domain POST not flagged: %v", got)
	}

	// Referer leakage: token URL redirecting cross-domain.
	f = mk(func(f *proxy.Flow) {
		f.Path = "/page?token=abcd1234efgh5678"
		f.StatusCode = 302
		f.Response.Headers.Set("Location", "https://other.example/landing")
	})
	if got := inspectTitles(t, f); !got["Cross-domain Referer leakage"] {
		t.Errorf("referer leakage not flagged: %v", got)
	}

	// Password returned in later response (cross-flow), hash-tracked.
	s := New()
	sub := flow(10, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
	sub.Method = "POST"
	sub.Request.Body = []byte("user=bob&password=hunter2secret")
	sub.Response.Body = []byte("<html>login failed</html>")
	s.Inspect(sub)
	leak := flow(11, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
	leak.Response.Body = []byte("<html>your password hunter2secret was rejected</html>")
	s.Inspect(leak)
	leaked := false
	for _, fnd := range s.Findings() {
		if fnd.Title == "Password returned in later response" {
			leaked = true
		}
	}
	if !leaked {
		t.Errorf("later-response password leak not flagged: %v", titles(s.Findings()))
	}

	// Unencrypted communications after HTTPS seen for same host.
	s2 := New()
	secure := flow(20, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
	s2.Inspect(secure)
	plain := flow(21, "http", "example.com", http.Header{"Content-Type": []string{"text/html"}})
	s2.Inspect(plain)
	plainSeen := false
	for _, fnd := range s2.Findings() {
		if fnd.Title == "Unencrypted communications" {
			plainSeen = true
		}
	}
	if !plainSeen {
		t.Errorf("http-after-https not flagged: %v", titles(s2.Findings()))
	}
}

func TestPassiveTLSObservations(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	mk := func(info *proxy.TLSInfo) *proxy.Flow {
		f := flow(1, "https", "example.com", http.Header{"Content-Type": []string{"application/json"}})
		f.Started = now
		f.TLS = info
		return f
	}
	valid := &proxy.TLSInfo{
		Version: "TLS 1.3", Subject: "CN=example.com", Issuer: "CN=Trusted CA",
		Serial: "1001", NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(200 * 24 * time.Hour),
		DNSNames: []string{"example.com"}, Verified: true,
	}
	if got := inspectTitles(t, mk(valid)); got["TLS certificate expired"] || got["TLS certificate does not match host"] || got["TLS certificate is self-signed"] {
		t.Errorf("valid cert must produce no TLS findings, got %v", got)
	}

	expired := *valid
	expired.NotAfter = now.Add(-time.Hour)
	if got := inspectTitles(t, mk(&expired)); !got["TLS certificate expired"] {
		t.Errorf("expired cert not flagged: %v", got)
	}

	mismatch := *valid
	mismatch.DNSNames = []string{"other.example.net"}
	if got := inspectTitles(t, mk(&mismatch)); !got["TLS certificate does not match host"] {
		t.Errorf("hostname mismatch not flagged: %v", got)
	}

	selfSigned := *valid
	selfSigned.Issuer = selfSigned.Subject
	if got := inspectTitles(t, mk(&selfSigned)); !got["TLS certificate is self-signed"] {
		t.Errorf("self-signed cert not flagged: %v", got)
	}

	oldProto := *valid
	oldProto.Version = "TLS 1.0"
	if got := inspectTitles(t, mk(&oldProto)); !got["Obsolete TLS protocol version"] {
		t.Errorf("TLS 1.0 not flagged: %v", got)
	}

	// Wildcard SAN covers one label but not two.
	wild := *valid
	wild.DNSNames = []string{"*.example.com"}
	if !certMatchesHost(&wild, "api.example.com") {
		t.Error("wildcard should cover api.example.com")
	}
	if certMatchesHost(&wild, "a.b.example.com") {
		t.Error("wildcard must not cover a.b.example.com")
	}
	if certMatchesHost(&wild, "example.com") {
		t.Error("wildcard must not cover bare example.com")
	}
}
