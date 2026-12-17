package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func variantFlow(id int64, method, referer, ua, xff, body string) *proxy.Flow {
	h := http.Header{"Content-Type": []string{"text/html"}}
	f := flow(id, "https", "example.com", h)
	f.Method = method
	f.Path = "/page"
	f.URL = "https://example.com/page"
	f.Response.Body = []byte(body)
	reqH := http.Header{}
	if referer != "" {
		reqH.Set("Referer", referer)
	}
	if ua != "" {
		reqH.Set("User-Agent", ua)
	}
	if xff != "" {
		reqH.Set("X-Forwarded-For", xff)
	}
	f.Request.Headers = reqH
	return f
}

func TestVariantDependentResponses(t *testing.T) {
	s := New()
	long := strings.Repeat("content ", 100) // ~800 bytes vs ~10 baseline

	// Referer-dependent: same URL, different Referer, structurally different body.
	s.Inspect(variantFlow(1, "GET", "https://a.example/", "UA1", "", "short"))
	s.Inspect(variantFlow(2, "GET", "https://b.example/", "UA1", "", long))
	if got := titles(s.Findings()); !got["Referer-dependent response"] {
		t.Errorf("expected Referer-dependent response, got %v", got)
	}

	// UA-dependent on a fresh scanner.
	s2 := New()
	s2.Inspect(variantFlow(1, "GET", "https://a.example/", "BrowserA", "", long))
	s2.Inspect(variantFlow(2, "GET", "https://a.example/", "BrowserB", "", "tiny"))
	if got := titles(s2.Findings()); !got["User agent-dependent response"] {
		t.Errorf("expected UA-dependent response, got %v", got)
	}

	// XFF-dependent.
	s3 := New()
	s3.Inspect(variantFlow(1, "GET", "", "UA", "", long))
	s3.Inspect(variantFlow(2, "GET", "", "UA", "203.0.113.9", "tiny"))
	if got := titles(s3.Findings()); !got["Spoofable client IP address"] {
		t.Errorf("expected spoofable client IP finding, got %v", got)
	}

	// Same headers, different body (dynamic noise) -> nothing.
	s4 := New()
	s4.Inspect(variantFlow(1, "GET", "https://a.example/", "UA1", "", long))
	s4.Inspect(variantFlow(2, "GET", "https://a.example/", "UA1", "", "tiny-but-different"))
	if got := titles(s4.Findings()); got["Referer-dependent response"] || got["User agent-dependent response"] || got["Spoofable client IP address"] {
		t.Errorf("identical headers must not produce variant findings: %v", got)
	}

	// POST excluded: bodies legitimately differ per submission.
	s5 := New()
	s5.Inspect(variantFlow(1, "POST", "https://a.example/", "UA1", "", "short"))
	s5.Inspect(variantFlow(2, "POST", "https://b.example/", "UA2", "", long))
	if got := titles(s5.Findings()); got["Referer-dependent response"] || got["User agent-dependent response"] {
		t.Errorf("POST must be excluded from variant comparisons: %v", got)
	}
}

func TestDOMPassiveExtras(t *testing.T) {
	mk := func(id int64, body string) *proxy.Flow {
		f := flow(id, "https", "example.com", http.Header{"Content-Type": []string{"text/html"}})
		f.Response.Body = []byte(body)
		return f
	}
	cases := []struct {
		name  string
		body  string
		title string
	}{
		{"document.domain", `<script>document.domain='example.com';</script>`, "Document domain manipulation (DOM-based)"},
		{"link manip", `<script>var a=document.createElement('a');a.href=location.search;</script>`, "Link manipulation (DOM-based)"},
		{"postmessage no origin check", `<script>window.addEventListener('message',function(e){document.title=e.data;});</script>`, "HTML5 web message manipulation (DOM-based)"},
	}
	for _, tc := range cases {
		s := New()
		s.Inspect(mk(1, tc.body))
		if got := titles(s.Findings()); !got[tc.title] {
			t.Errorf("%s: expected %q, got %v", tc.name, tc.title, got)
		}
	}
	// Origin-checked message listener must not fire the web-message rule.
	s := New()
	s.Inspect(mk(1, `<script>window.addEventListener('message',function(e){if(e.origin!=='https://trusted.example')return;});</script>`))
	if got := titles(s.Findings()); got["HTML5 web message manipulation (DOM-based)"] {
		t.Error("origin-checked message listener must not be flagged")
	}
}
