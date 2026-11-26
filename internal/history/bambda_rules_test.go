package history

import (
	"net/http"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestStoreBambdaAutoTagging(t *testing.T) {
	st := New(100)
	if err := st.SetAutoTagRules([]BambdaRule{
		{
			ID:        "r1",
			Name:      "Flag 5xx errors",
			Enabled:   true,
			Script:    "flow.statusCode >= 500 && flow.path.indexOf('/api/') !== -1",
			Highlight: "red",
			Comment:   "5xx on API",
		},
		{
			ID:        "r2",
			Name:      "Disabled rule",
			Enabled:   false,
			Script:    "true",
			Highlight: "purple",
			Comment:   "should not run",
		},
	}); err != nil {
		t.Fatalf("SetAutoTagRules failed: %v", err)
	}

	st.Add(&proxy.Flow{
		ID: 1, Method: "GET", Scheme: "https", Host: "app.example.com", Path: "/api/orders",
		StatusCode: 500,
		Response:   proxy.Message{Headers: http.Header{"Content-Type": []string{"application/json"}}},
	})
	st.Add(&proxy.Flow{
		ID: 2, Method: "GET", Scheme: "https", Host: "app.example.com", Path: "/health",
		StatusCode: 200,
	})

	f1, ok := st.Get(1)
	if !ok || f1.Highlight != "red" || f1.Comment != "5xx on API" {
		t.Fatalf("expected auto-tag applied on flow 1, got highlight=%q comment=%q", f1.Highlight, f1.Comment)
	}
	f2, ok := st.Get(2)
	if !ok || f2.Highlight != "" || f2.Comment != "" {
		t.Fatalf("expected flow 2 untagged, got highlight=%q comment=%q", f2.Highlight, f2.Comment)
	}
}
