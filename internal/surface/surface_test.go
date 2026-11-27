package surface

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestGrepFlowAndExtractMany(t *testing.T) {
	htmlBody := `<html><body>
<form action="/api/transfer" method="POST">
  <input type="hidden" name="csrf_token" value="tok_123">
  <input type="text" name="amount" value="100">
  <input type="text" name="to_account">
</form>
<a href="/reports/view?report_id=99&tab=summary">View</a>
<script src="/static/app.js"></script>
<script>
fetch('/api/v1/users/profile');
axios.post("/v2/admin/impersonate", {});
var secretKey = "super_secret_demo_key_999";
</script>
</body></html>`

	f1 := &proxy.Flow{
		ID:     10,
		Method: "GET",
		URL:    "https://app.example.com/dashboard?view=main",
		Request: proxy.Message{
			Raw:     []byte("GET /dashboard?view=main HTTP/1.1\r\nHost: app.example.com\r\n\r\n"),
			Headers: http.Header{},
		},
		Response: proxy.Message{
			Raw:     []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + htmlBody),
			Headers: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
			Body:    []byte(htmlBody),
		},
	}

	f2 := &proxy.Flow{
		ID:     11,
		Method: "POST",
		URL:    "https://app.example.com/api/orders",
		Request: proxy.Message{
			Raw:     []byte("POST /api/orders HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\n\r\n{\"order\":{\"price\":10},\"items\":[{\"sku\":\"A1\"}]}"),
			Headers: http.Header{"Content-Type": []string{"application/json"}},
			Body:    []byte(`{"order":{"price":10},"items":[{"sku":"A1"}]}`),
		},
	}

	// 1. GrepFlow test
	re := regexp.MustCompile(`axios\.post|super_secret`)
	hits := GrepFlow(f1, re, "response", 10)
	if len(hits) != 2 {
		t.Fatalf("expected 2 grep hits, got %+v", hits)
	}
	if hits[0].Part != "resp_body" || hits[0].Line == 0 {
		t.Fatalf("unexpected hit metadata: %+v", hits[0])
	}

	// 2. ExtractMany test
	rep := ExtractMany([]*proxy.Flow{f1, f2})
	if rep.FlowsAnalyzed != 2 {
		t.Fatalf("expected 2 analyzed flows, got %d", rep.FlowsAnalyzed)
	}
	if len(rep.Forms) != 1 || !rep.Forms[0].HasCSRF || rep.Forms[0].Method != "POST" || rep.Forms[0].Action != "https://app.example.com/api/transfer" {
		t.Fatalf("unexpected form extraction: %+v", rep.Forms)
	}
	if len(rep.Leaks) == 0 {
		t.Fatalf("expected hardcoded secret assignment detected in leaks")
	}

	wantParams := map[string]bool{"view": false, "csrf_token": false, "amount": false, "order.price": false, "items[].sku": false, "report_id": false}
	for _, p := range rep.Params {
		if _, ok := wantParams[p.Name]; ok {
			wantParams[p.Name] = true
		}
	}
	for k, seen := range wantParams {
		if !seen {
			t.Fatalf("missing extracted param %q in %+v", k, rep.Params)
		}
	}

	wantEndpoints := map[string]bool{
		"https://app.example.com/reports/view?report_id=99&tab=summary": false,
		"https://app.example.com/static/app.js":                         false,
		"/api/v1/users/profile":                                         false,
		"/v2/admin/impersonate":                                         false,
	}
	for _, ep := range rep.Endpoints {
		if _, ok := wantEndpoints[ep.Target]; ok {
			wantEndpoints[ep.Target] = true
		}
	}
	for k, seen := range wantEndpoints {
		if !seen {
			t.Fatalf("missing extracted endpoint %q in %+v", k, rep.Endpoints)
		}
	}
}
