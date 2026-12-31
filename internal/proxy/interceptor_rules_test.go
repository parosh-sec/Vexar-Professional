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

func TestInterceptorResponseHoldPolicy(t *testing.T) {
	ic := newInterceptor()
	ic.SetInterceptResponses(true)
	if err := ic.SetRules(nil); err != nil {
		t.Fatalf("SetRules: %v", err)
	}
	ic.SetResponseHoldPolicy(ResponseHoldPolicy{
		MaxBytes:         64,
		SkipMIMEPrefixes: []string{"image/", "application/octet-stream"},
	})

	// Binary MIME bypasses hold immediately.
	imgRaw := []byte("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nPNG")
	if res := ic.hold(10, DirectionResponse, "example.com", "GET", "https://example.com/a", imgRaw); res.Held || res.Decision != DecisionForward {
		t.Fatalf("expected image response to auto-skip hold")
	}

	// Oversized response bypasses hold immediately.
	bigRaw := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + string(make([]byte, 80)))
	if res := ic.hold(11, DirectionResponse, "example.com", "GET", "https://example.com/big", bigRaw); res.Held || res.Decision != DecisionForward {
		t.Fatalf("expected oversized response to auto-skip hold")
	}

	// Normal small JSON response is still held.
	jsonRaw := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}")
	done := make(chan Resolution, 1)
	go func() {
		done <- ic.hold(12, DirectionResponse, "example.com", "GET", "https://example.com/ok", jsonRaw)
	}()
	for len(ic.Pending()) != 1 {
	}
	ic.Resolve(12, DecisionForward, nil)
	if res := <-done; !res.Held {
		t.Fatalf("expected small JSON response to be held")
	}
}
