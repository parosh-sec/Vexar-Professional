package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestStoredCanarySameSiteWSAndDiscoveryStream(t *testing.T) {
	sc := New()
	sc.TrackCanary("vxcan991", "https://app.example.com/comment", "text")

	fl := &proxy.Flow{
		ID:         12,
		Scheme:     "https",
		Host:       "app.example.com",
		URL:        "https://app.example.com/feed",
		Path:       "/feed",
		StatusCode: 200,
		Response: proxy.Message{
			Headers: http.Header{
				"Content-Type": []string{"text/html; charset=utf-8"},
				"Set-Cookie": []string{
					"session_id=abc123; HttpOnly; Secure",
					"prefs=dark; SameSite=None; HttpOnly",
				},
			},
			Body: []byte("<html><div>vxcan991</div></html>"),
		},
	}
	sc.Inspect(fl)

	wsFlow := &proxy.Flow{
		ID:         13,
		Scheme:     "https",
		Host:       "app.example.com",
		URL:        "https://app.example.com/ws",
		StatusCode: http.StatusSwitchingProtocols,
		Request: proxy.Message{
			Headers: http.Header{
				"Cookie": []string{"session_id=abc123"},
				"Origin": []string{"https://app.example.com"},
			},
		},
		Response: proxy.Message{
			Headers: http.Header{"Upgrade": []string{"websocket"}},
		},
	}
	sc.Inspect(wsFlow)

	findings := sc.Findings()
	var sawStored, sawSameSiteMissing, sawSameSiteNone, sawWS bool
	for _, f := range findings {
		if strings.Contains(f.Title, "stored XSS") {
			sawStored = true
		}
		if strings.Contains(f.Title, "without explicit SameSite") {
			sawSameSiteMissing = true
		}
		if strings.Contains(f.Title, "SameSite=None without Secure") {
			sawSameSiteNone = true
		}
		if strings.Contains(f.Title, "WebSocket handshake") {
			sawWS = true
		}
	}
	if !sawStored || !sawSameSiteMissing || !sawSameSiteNone || !sawWS {
		t.Fatalf("missing passive findings: stored=%v missingSameSite=%v noneNoSec=%v ws=%v all=%+v",
			sawStored, sawSameSiteMissing, sawSameSiteNone, sawWS, findings)
	}

	items := ExtractDiscoveryStream(func(yield func(*proxy.Flow) bool) {
		yield(&proxy.Flow{
			ID:   5,
			Host: "app.example.com",
			Path: "/app.js",
			Response: proxy.Message{
				Headers: http.Header{"Content-Type": []string{"application/javascript"}},
				Body:    []byte(`fetch("/api/v2/admin/users");`),
			},
		})
	})
	if len(items) == 0 || items[0].Value != "/api/v2/admin/users" {
		t.Fatalf("expected streamed endpoint discovery, got %+v", items)
	}
}
