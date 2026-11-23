package tamper

import (
	"net/http"
	"strings"
	"testing"
)

func TestTamperCompilation(t *testing.T) {
	eng := NewEngine()
	err := eng.SetScript("function onRequest(req) { console.log('hello'); }")
	if err != nil {
		t.Fatalf("expected clean compile, got: %v", err)
	}

	err = eng.SetScript("invalid syntax {{{")
	if err == nil {
		t.Fatal("expected syntax error on invalid script")
	}
}

func TestTamperRequestModification(t *testing.T) {
	eng := NewEngine()
	script := `
function onRequest(req) {
    if (req.getHeader("X-Custom") === "inject") {
        req.setHeader("X-Signature", crypto.sha256("test-data"));
        req.setHeader("Authorization", "Bearer " + base64.encode("token-123"));
        req.setBody("modified-body");
    }
}
`
	if err := eng.SetScript(script); err != nil {
		t.Fatalf("compile error: %v", err)
	}
	eng.SetEnabled(true)

	rawReq := []byte("POST /api/v1/test HTTP/1.1\r\nHost: example.com\r\nX-Custom: inject\r\n\r\noriginal-body")
	modified, drop, err := eng.ProcessRequest(rawReq, "https", "example.com")
	if err != nil {
		t.Fatalf("process request error: %v", err)
	}
	if drop {
		t.Fatal("request was unexpectedly dropped")
	}

	modStr := string(modified)
	if !strings.Contains(modStr, "X-Signature:") {
		t.Errorf("expected X-Signature header, got:\n%s", modStr)
	}
	if !strings.Contains(modStr, "Authorization: Bearer dG9rZW4tMTIz") {
		t.Errorf("expected Authorization header, got:\n%s", modStr)
	}
	if !strings.Contains(modStr, "modified-body") {
		t.Errorf("expected modified-body in payload, got:\n%s", modStr)
	}
}

func TestTamperRequestDrop(t *testing.T) {
	eng := NewEngine()
	script := `
function onRequest(req) {
    if (req.path === "/blocked") {
        req.drop();
    }
}
`
	if err := eng.SetScript(script); err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.SetEnabled(true)

	rawReq := []byte("GET /blocked HTTP/1.1\r\nHost: example.com\r\n\r\n")
	_, drop, err := eng.ProcessRequest(rawReq, "https", "example.com")
	if err != nil {
		t.Fatalf("process error: %v", err)
	}
	if !drop {
		t.Fatal("expected request to be dropped")
	}
}

func TestTamperResponseModification(t *testing.T) {
	eng := NewEngine()
	script := `
function onResponse(res) {
    if (res.statusCode === 200) {
        res.setHeader("X-Tampered", "true");
        res.setBody("{\"status\": \"patched\"}");
    }
}
`
	if err := eng.SetScript(script); err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.SetEnabled(true)

	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	rawResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"original\"}")

	modified, status, modHeaders, modBody, drop, err := eng.ProcessResponse(rawResp, 200, headers, []byte("{\"status\":\"original\"}"))
	if err != nil {
		t.Fatalf("process response error: %v", err)
	}
	if drop {
		t.Fatal("response was unexpectedly dropped")
	}
	if status != 200 {
		t.Errorf("status = %d, want 200", status)
	}
	if modHeaders.Get("X-Tampered") != "true" {
		t.Errorf("expected X-Tampered header")
	}
	if string(modBody) != "{\"status\": \"patched\"}" {
		t.Errorf("unexpected modBody: %s", string(modBody))
	}
	if !strings.Contains(string(modified), "X-Tampered: true") {
		t.Errorf("raw response missing X-Tampered:\n%s", string(modified))
	}
}

func TestTamperCryptoUtilities(t *testing.T) {
	eng := NewEngine()
	script := `
function onRequest(req) {
    var md5Val = crypto.md5("hello");
    var sha1Val = crypto.sha1("hello");
    var hmacVal = crypto.hmacSha256("key", "hello");
    var b64 = base64.encode("secret");
    var dec = base64.decode(b64);
    var u = uuid.v4();

    console.log("MD5:" + md5Val);
    console.log("SHA1:" + sha1Val);
    console.log("HMAC:" + hmacVal);
    console.log("B64:" + b64);
    console.log("DEC:" + dec);
    console.log("UUID:" + u);
}
`
	if err := eng.SetScript(script); err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.SetEnabled(true)

	rawReq := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_, _, err := eng.ProcessRequest(rawReq, "http", "x")
	if err != nil {
		t.Fatalf("process error: %v", err)
	}

	logs := eng.GetLogs()
	if len(logs) < 6 {
		t.Fatalf("expected at least 6 logs, got %d", len(logs))
	}
}

func TestTamperTimeoutInterruption(t *testing.T) {
	eng := NewEngine()
	// Infinite loop should trigger 50ms timeout interrupt
	script := `
function onRequest(req) {
    while (true) {}
}
`
	if err := eng.SetScript(script); err != nil {
		t.Fatalf("compile: %v", err)
	}
	eng.SetEnabled(true)

	rawReq := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_, _, err := eng.ProcessRequest(rawReq, "http", "x")
	if err == nil {
		t.Fatal("expected timeout error on infinite loop")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unexpected error message: %v", err)
	}
}
