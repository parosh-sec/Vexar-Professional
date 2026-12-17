package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func hasTitle(findings []Finding, want string) bool {
	for _, f := range findings {
		if f.Title == want {
			return true
		}
	}
	return false
}

func TestPhaseECSPGranularRules(t *testing.T) {
	s := New()
	f1 := &proxy.Flow{
		ID:         1,
		Method:     "GET",
		Host:       "example.com",
		URL:        "https://example.com/page",
		Path:       "/page",
		StatusCode: 200,
		Response: proxy.Message{
			Headers: http.Header{
				"Content-Type":                        []string{"text/html"},
				"Content-Security-Policy-Report-Only": []string{"default-src 'self'; script-src 'unsafe-inline' https://ajax.googleapis.com; style-src 'unsafe-inline'; unknown-dir self"},
			},
			Body: []byte("<html><form action='/submit'></form></html>"),
		},
	}
	s.Inspect(f1)
	all := s.Findings()
	wants := []string{
		"Content security policy: not enforced",
		"Content security policy: malformed syntax",
		"Content security policy: allows untrusted script execution",
		"Content security policy: allowlisted script resources",
		"Content security policy: allows untrusted style execution",
		"Content security policy: allows clickjacking",
		"Content security policy: allows form hijacking",
	}
	for _, w := range wants {
		if !hasTitle(all, w) {
			t.Fatalf("missing CSP finding %q in %+v", w, all)
		}
	}
}

func TestPhaseEPassiveChecksAndSecrets(t *testing.T) {
	s := New()
	f := &proxy.Flow{
		ID:         2,
		Method:     "GET",
		Host:       "example.com",
		URL:        "https://example.com/app/profile?password=hunter2",
		Path:       "/app/profile?password=hunter2",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /app/profile?password=hunter2 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		},
		Response: proxy.Message{
			Headers: http.Header{
				"Content-Type": []string{"text/html"},
			},
			Body: []byte(`<html>
				<link rel="stylesheet" href="styles/main.css">
				<script src="/static/jquery-2.1.4.min.js"></script>
				<form><input type="file" name="avatar"></form>
				<p>db=postgres://admin:secret@db.internal:5432/prod</p>
				<p>-----BEGIN RSA PRIVATE KEY-----</p>
				<p>contact: alice@example.org ip: 10.20.30.40</p>
				<p>ssn: 123-45-6789 card: 4111-1111-1111-1111</p>
				<p>token: rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==</p>
			</html>`),
		},
	}
	s.Inspect(f)

	// Missing Content-Type on a second flow
	fNoCT := &proxy.Flow{
		ID:         3,
		Method:     "GET",
		Host:       "example.com",
		URL:        "https://example.com/raw",
		Path:       "/raw",
		StatusCode: 200,
		Response: proxy.Message{
			Headers: http.Header{},
			Body:    []byte("plain body without content-type"),
		},
	}
	s.Inspect(fNoCT)

	all := s.Findings()
	wants := []string{
		"Password submitted using GET method",
		"File upload functionality",
		"Path-relative style sheet import",
		"Vulnerable JavaScript dependency",
		"Serialized object in HTTP message",
		"Database connection string disclosed",
		"Private key disclosed",
		"Email addresses disclosed",
		"Private IP addresses disclosed",
		"Social security numbers disclosed",
		"Credit card numbers disclosed",
		"Content type is not specified",
	}
	for _, w := range wants {
		if !hasTitle(all, w) {
			t.Fatalf("missing passive finding %q in %+v", w, all)
		}
	}

	// Non-Luhn number must NOT trigger Credit card numbers disclosed.
	if hasLuhnPAN("order 4111-1111-1111-1112") {
		t.Fatal("invalid Luhn number should not pass hasLuhnPAN")
	}
	if !strings.Contains(detectSerializedObject(`a=O:4:"User":1:{}`), "PHP") {
		t.Fatal("expected PHP serialize detection")
	}
}
