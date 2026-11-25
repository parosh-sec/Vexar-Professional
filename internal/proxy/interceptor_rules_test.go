package proxy

import "testing"

func TestInterceptorConditionalRules(t *testing.T) {
	ic := newInterceptor()
	ic.SetEnabled(true)

	// Default static-asset pass rule skips .css files immediately without blocking.
	res := ic.hold(1, DirectionRequest, "cdn.example.com", "GET", "https://cdn.example.com/styles/app.css", []byte("GET /styles/app.css HTTP/1.1\r\n\r\n"))
	if res.Decision != DecisionForward {
		t.Fatalf("expected static css request to pass through")
	}

	// Custom intercept rule for POST requests or /api paths: non-matching GET /about passes through.
	if err := ic.SetRules([]InterceptRule{
		{ID: "api", Enabled: true, Direction: "request", Field: "path", Operator: "contains", Value: "/api/", Action: "intercept"},
	}); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	if got := ic.hold(2, DirectionRequest, "example.com", "GET", "https://example.com/about", []byte("GET /about HTTP/1.1\r\n\r\n")); got.Decision != DecisionForward {
		t.Fatalf("expected non-/api request to bypass hold")
	}

	// Matching /api/ requests hold until Resolve releases them.
	done := make(chan Resolution, 1)
	go func() {
		done <- ic.hold(3, DirectionRequest, "example.com", "POST", "https://example.com/api/login", []byte("POST /api/login HTTP/1.1\r\n\r\n"))
	}()
	for {
		if len(ic.Pending()) == 1 {
			break
		}
	}
	ic.Resolve(3, DecisionForward, []byte("POST /api/login?x=1 HTTP/1.1\r\n\r\n"))
	got := <-done
	if string(got.EditedRaw) != "POST /api/login?x=1 HTTP/1.1\r\n\r\n" {
		t.Fatalf("expected edited request bytes, got %q", got.EditedRaw)
	}
}
