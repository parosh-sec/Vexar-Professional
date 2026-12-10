package activescan

import (
	"bytes"
	"net/http"
	"testing"
)

func rawRequest(method, path, contentType, body string) []byte {
	var b bytes.Buffer
	b.WriteString(method + " " + path + " HTTP/1.1\r\nHost: app.example\r\n")
	if contentType != "" {
		b.WriteString("Content-Type: " + contentType + "\r\n")
	}
	b.WriteString("Content-Length: ")
	b.WriteString(itoa(len(body)))
	b.WriteString("\r\n\r\n")
	b.WriteString(body)
	return b.Bytes()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func TestPlanRequestJSONBody(t *testing.T) {
	cfg := Config{
		Scheme: "https",
		Host:   "app.example",
		Raw:    rawRequest("POST", "/api/users?id=7", "application/json", `{"name":"alice","role":"user","meta":{"admin":false}}`),
	}
	plan, err := PlanRequest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	where := map[string]bool{}
	for _, p := range plan.Points {
		where[p.Where] = true
	}
	if !where["json"] || !where["query"] {
		t.Fatalf("expected query and json points, got %+v", plan.Points)
	}
	if plan.EstimatedRequests <= 0 {
		t.Fatalf("estimated requests = %d", plan.EstimatedRequests)
	}
	foundPostWarning := false
	for _, w := range plan.Warnings {
		if bytes.Contains([]byte(w), []byte("POST")) {
			foundPostWarning = true
		}
	}
	if !foundPostWarning {
		t.Errorf("expected a POST warning, got %v", plan.Warnings)
	}
}

func TestPlanRequestXMLBody(t *testing.T) {
	cfg := Config{
		Scheme: "https",
		Host:   "app.example",
		Raw: rawRequest("POST", "/soap", "text/xml",
			`<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Login><user id="9">alice</user></Login></soap:Body></soap:Envelope>`),
	}
	plan, err := PlanRequest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var attr, text bool
	for _, p := range plan.Points {
		if p.Where != "xml" {
			continue
		}
		if p.Label == "xml@id" {
			attr = true
		}
		if p.Label == "xml:text" {
			text = true
		}
	}
	if !attr || !text {
		t.Fatalf("expected xml attribute and text points, got %+v", plan.Points)
	}
}

func TestPlanRequestRawBody(t *testing.T) {
	cfg := Config{
		Scheme: "https",
		Host:   "app.example",
		Raw:    rawRequest("POST", "/ingest", "text/plain", "user=alice&action=view"),
	}
	plan, err := PlanRequest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range plan.Points {
		if p.Where == "body" && p.Label == "(body)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a raw body point, got %+v", plan.Points)
	}
}

func TestXMLSplicePreservesDocument(t *testing.T) {
	body := []byte(`<a><b x="1">text</b></a>`)
	units := xmlUnitsInBody(body)
	if len(units) < 2 {
		t.Fatalf("units = %+v", units)
	}
	for _, u := range units {
		out := spliceBytes(body, u.start, u.end, "PAYLOAD")
		if !bytes.Contains(out, []byte("PAYLOAD")) {
			t.Fatalf("splice missing payload: %s", out)
		}
		if !bytes.HasPrefix(out, []byte("<a>")) || !bytes.HasSuffix(out, []byte("</a>")) {
			t.Fatalf("splice broke the document: %s", out)
		}
	}
}

// Guard against accidental removal of the structured-body predicate.
func TestHasStructuredBody(t *testing.T) {
	for _, ct := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/xml", "application/soap+xml"} {
		if !hasStructuredBody(ct) {
			t.Errorf("%q should be structured", ct)
		}
	}
	if hasStructuredBody("text/plain") {
		t.Error("text/plain is not structured")
	}
}

var _ = http.MethodPost

func TestIsTimeoutMessage(t *testing.T) {
	for _, msg := range []string{
		"context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
		"i/o timeout",
		"request timed out",
	} {
		if !isTimeoutMessage(msg) {
			t.Errorf("%q should be retryable", msg)
		}
	}
	for _, msg := range []string{"connection refused", "tls: bad certificate", ""} {
		if isTimeoutMessage(msg) {
			t.Errorf("%q should not be retried", msg)
		}
	}
}
