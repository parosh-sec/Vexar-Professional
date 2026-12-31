package surface

import (
	"net/http"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestRankPriorityHotspots(t *testing.T) {
	flows := []*proxy.Flow{
		{
			ID:     1,
			Method: "GET",
			URL:    "https://app.example.test/static/style.css",
		},
		{
			ID:      2,
			Method:  "POST",
			URL:     "https://app.example.test/graphql",
			Request: proxy.Message{Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"query":"mutation { updateRole(id:1) }"}`)},
		},
		{
			ID:     3,
			Method: "GET",
			URL:    "https://app.example.test/api/invoices/550e8400-e29b-41d4-a716-446655440000?next=/home",
		},
		{
			ID:     4,
			Method: "GET",
			URL:    "https://app.example.test/api/invoices/12345678-1234-1234-1234-1234567890ab?next=/home",
		},
		{
			ID:      5,
			Method:  "POST",
			URL:     "https://app.example.test/api/upload",
			Request: proxy.Message{Headers: http.Header{"Content-Type": {"multipart/form-data; boundary=abc"}}},
		},
		{
			ID:     6,
			Method: "POST",
			URL:    "https://app.example.test/api/auth/reset-password",
		},
	}

	rep := ExtractMany(flows)
	if len(rep.Hotspots) == 0 {
		t.Fatalf("expected hotspots to be populated")
	}
	for _, h := range rep.Hotspots {
		if h.Target == "https://app.example.test/static/style.css" {
			t.Fatalf("static asset must not be ranked as hotspot: %+v", h)
		}
	}
	cats := map[string]bool{}
	uuidCount := 0
	for _, h := range rep.Hotspots {
		cats[h.Category] = true
		if h.Target == "https://app.example.test/api/invoices/{uuid}" {
			uuidCount++
		}
	}
	for _, want := range []string{"graphql", "auth", "upload", "redirect_ssrf"} {
		if !cats[want] {
			t.Fatalf("missing hotspot category %q in %+v", want, rep.Hotspots)
		}
	}
	if uuidCount != 1 {
		t.Fatalf("expected UUID invoices endpoints to deduplicate to 1 hotspot, got %d (%+v)", uuidCount, rep.Hotspots)
	}
	// Ensure descending score ordering.
	for i := 1; i < len(rep.Hotspots); i++ {
		if rep.Hotspots[i].Score > rep.Hotspots[i-1].Score {
			t.Fatalf("hotspots not sorted descending: %+v", rep.Hotspots)
		}
	}
}
