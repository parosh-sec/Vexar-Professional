package report

import (
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/scanner"
)

func TestFormatFindingMarkdownRedactsCredentials(t *testing.T) {
	f := scanner.Finding{
		ID:               42,
		RuleID:           "active-sqli",
		Severity:         scanner.High,
		Confidence:       "firm",
		Status:           scanner.StatusConfirmed,
		Title:            "SQL injection",
		Detail:           "Error signature returned for parameter id.",
		ConfidenceReason: "Database error elicited.",
		Host:             "api.example.test",
		URL:              "https://api.example.test/v1/orders?id=10",
		FlowID:           12,
		ScanTrafficID:    77,
		Kind:             "active",
	}
	ev := EvidenceInput{
		Scheme:      "https",
		Host:        "api.example.test",
		RawRequest:  "POST /v1/orders?id=10 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer super-secret-jwt\r\nCookie: session=abc123; theme=light\r\nX-API-Key: key-999\r\nContent-Type: application/json\r\n\r\n{\"note\":\"it's ok\"}",
		RawResponse: "HTTP/1.1 500 Internal Server Error\r\nSet-Cookie: sid=live-cookie\r\nContent-Type: text/plain\r\n\r\nSQL syntax error near id",
	}
	md := FormatFindingMarkdown(f, ev)

	for _, secret := range []string{"super-secret-jwt", "abc123", "key-999", "live-cookie"} {
		if strings.Contains(md, secret) {
			t.Fatalf("report leaked secret %q:\n%s", secret, md)
		}
	}
	for _, want := range []string{
		"# [HIGH] SQL injection",
		"Authorization: Bearer <SESSION>",
		"Cookie: <SESSION>",
		"X-API-Key: <SESSION>",
		"Set-Cookie: <SESSION>",
		"curl -i -sS",
		"https://api.example.test/v1/orders?id=10",
		"Scan Tx ID | #77",
		"it'\\''s ok",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected %q in markdown report:\n%s", want, md)
		}
	}
}

func TestFormatFindingMarkdownTruncatesLargeBodies(t *testing.T) {
	f := scanner.Finding{
		ID:       7,
		Severity: scanner.Medium,
		Title:    "Blind SSRF via OAST",
		Detail:   "OAST DNS callback correlated.",
		Host:     "app.example.test",
		URL:      "https://app.example.test/fetch?url=x",
	}
	huge := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat("A", 5000)
	md := FormatFindingMarkdown(f, EvidenceInput{RawResponse: huge})
	if !strings.Contains(md, "truncated") {
		t.Fatalf("expected large response excerpt to be truncated")
	}
	if !strings.Contains(md, "Out-of-Band Callback:") {
		t.Fatalf("expected OAST note for blind callback finding")
	}
}
