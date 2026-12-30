package crawler

import (
	"slices"
	"testing"
)

func TestExtractJSLinksSkipsXHRMethod(t *testing.T) {
	js := `xhr.open('GET', '/api/legacy'); fetch('/api/profile');`
	got := extractJSLinks(js)
	if slices.Contains(got, "GET") {
		t.Fatalf("HTTP method was treated as an endpoint: %v", got)
	}
	for _, want := range []string{"/api/legacy", "/api/profile"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
}

func TestExtractJSLinksTemplateLiteralPrefix(t *testing.T) {
	js := "fetch(`/api/v1/orders/${orderId}`); axios.get(`https://api.example.test/v2/users/${uid}/profile`);"
	got := extractJSLinks(js)
	for _, want := range []string{"/api/v1/orders", "https://api.example.test/v2/users"} {
		if !slices.Contains(got, want) {
			t.Errorf("expected template prefix %q in %v", want, got)
		}
	}
}
