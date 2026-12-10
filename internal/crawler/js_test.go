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
