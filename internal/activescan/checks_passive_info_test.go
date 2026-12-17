package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestPhaseDDOMBrowserChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	cases := []struct {
		checkID string
		finding crawler.DOMFinding
		final   string
	}{
		{"js_injection_dom", crawler.DOMFinding{Kind: "dom_js_injection", Title: "JS eval", Source: "location.hash", Sink: "eval"}, ""},
		{"open_redirect_dom", crawler.DOMFinding{Kind: "dom_open_redirect", Title: "DOM Redirect", Source: "location.search", Sink: "window.open"}, "https://vx-redir.invalid/vxdom771"},
		{"websocket_poisoning_dom", crawler.DOMFinding{Kind: "dom_websocket", Title: "WS Poison", Source: "location.search", Sink: "WebSocket"}, ""},
		{"local_file_path_dom", crawler.DOMFinding{Kind: "dom_local_path", Title: "Local File", Source: "location.hash", Sink: "XHR.open"}, ""},
		{"xpath_injection_dom", crawler.DOMFinding{Kind: "dom_xpath", Title: "DOM XPath", Source: "location.search", Sink: "document.evaluate"}, ""},
		{"json_injection_dom", crawler.DOMFinding{Kind: "dom_json", Title: "DOM JSON", Source: "location.hash", Sink: "JSON.parse"}, ""},
		{"cookie_manipulation_dom", crawler.DOMFinding{Kind: "dom_cookie", Title: "DOM Cookie", Source: "location.search", Sink: "document.cookie"}, ""},
		{"ajax_header_dom", crawler.DOMFinding{Kind: "dom_ajax_header", Title: "DOM Header", Source: "location.search", Sink: "XHR.setRequestHeader"}, ""},
		{"dos_dom", crawler.DOMFinding{Kind: "dom_dos", Title: "DOM ReDoS", Source: "location.search", Sink: "RegExp"}, ""},
		{"web_message_dom", crawler.DOMFinding{Kind: "postmessage", Title: "postMessage", Source: "window.postMessage", Sink: "message listener"}, ""},
		{"storage_manipulation_dom", crawler.DOMFinding{Kind: "dom_storage", Title: "DOM Storage", Source: "location.hash", Sink: "Storage.setItem"}, ""},
		{"link_manipulation_dom", crawler.DOMFinding{Kind: "dom_link", Title: "DOM Link", Source: "location.search", Sink: "HTMLAnchorElement.href"}, ""},
		{"document_domain_dom", crawler.DOMFinding{Kind: "dom_domain", Title: "DOM Domain", Source: "location.search", Sink: "document.domain"}, ""},
		{"dom_data_manipulation", crawler.DOMFinding{Kind: "dom_data", Title: "DOM Data", Source: "location.hash", Sink: "Element.setAttribute"}, ""},
	}

	for _, tc := range cases {
		var findings []scanner.Finding
		r := &Runner{
			Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
			Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2}),
			BrowserVerifier: func(ctx context.Context, targetURL string) (*crawler.VerifyResult, error) {
				if !strings.Contains(targetURL, "vxdom771") && !strings.Contains(targetURL, "vx-") && !strings.Contains(targetURL, "alert(1)") {
					return &crawler.VerifyResult{InitialURL: targetURL, FinalURL: targetURL}, nil
				}
				return &crawler.VerifyResult{
					InitialURL:  targetURL,
					FinalURL:    tc.final,
					DOMFindings: []crawler.DOMFinding{tc.finding},
				}, nil
			},
			OnFinding: func(f scanner.Finding) {
				findings = append(findings, f)
			},
		}
		r.Run(context.Background(), &Task{}, Config{
			Preset: "balanced",
			Checks: []string{tc.checkID},
		}, []SeedRequest{seedFor(t, srv, "/app?q=1")})
		assertHasCheck(t, findings, tc.checkID)
	}
}
