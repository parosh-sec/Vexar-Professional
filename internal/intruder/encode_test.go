package intruder

import (
	"strings"
	"testing"
)

func TestEncodeFormPreservesXSS(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxQuery, 0)
	got := e.Encode(`<script>alert(1)</script>&x=1;id`)
	if strings.Contains(got, "&") || strings.Contains(got, "=") || strings.Contains(got, ";") {
		t.Fatalf("structural characters not encoded: %q", got)
	}
	if !strings.Contains(got, "<script>") {
		t.Fatalf("XSS payload was mangled: %q", got)
	}
}

func TestEncodeFormDoesNotDoubleEncode(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxQuery, 0)
	if got := e.Encode("%3Cscript%3E"); got != "%3Cscript%3E" {
		t.Fatalf("existing escape was double-encoded: %q", got)
	}
	if got := e.Encode("100%"); got != "100%25" {
		t.Fatalf("literal %% not encoded: %q", got)
	}
}

func TestEncodeJSONEscapesQuotes(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxJSON, 0)
	got := e.Encode(`" onmouseover=alert(1) x="`)
	want := `\" onmouseover=alert(1) x=\"`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestEncodeJSONKeepsDocument(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxJSON, 0)
	doc := `{"a":"b"}`
	if got := e.Encode(doc); got != doc {
		t.Fatalf("JSON document was escaped: %q", got)
	}
}

func TestEncodeJSONPreservesExistingEscapes(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxJSON, 0)
	if got := e.Encode(`\u0022`); got != `\u0022` {
		t.Fatalf("existing JSON escape was double-escaped: %q", got)
	}
}

func TestEncodeHeaderStripsCRLF(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxHeader, 0)
	got := e.Encode("value\r\nX-Evil: 1")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("CRLF not stripped: %q", got)
	}
}

func TestEncodeHeaderKeepsCRLFForCRLFList(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxHeader, FlagCRLF)
	got := e.Encode("value\r\nX-Evil: 1")
	if !strings.Contains(got, "\r\n") {
		t.Fatalf("CRLF should be preserved for a CRLF list: %q", got)
	}
}

func TestEncodeXMLKeepsDocument(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxXML, 0)
	doc := `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>`
	if got := e.Encode(doc); got != doc {
		t.Fatalf("XXE document was escaped: %q", got)
	}
}

func TestEncodeXMLValue(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxXML, 0)
	got := e.Encode(`a&b<c`)
	if got != "a&amp;b&lt;c" {
		t.Fatalf("got %q", got)
	}
}

func TestEncodeCookie(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxCookie, 0)
	got := e.Encode(`a=b; c`)
	if strings.ContainsAny(got, ";=") || strings.Contains(got, " ") {
		t.Fatalf("cookie-breaking characters not encoded: %q", got)
	}
}

func TestEncodePathKeepsTraversalSlashes(t *testing.T) {
	e := NewPayloadEncoder(EncoderAuto, CtxPath, 0)
	got := e.Encode(`../../etc/passwd?x#y`)
	if !strings.Contains(got, "../../etc/passwd") {
		t.Fatalf("path traversal slashes were encoded: %q", got)
	}
	if strings.Contains(got, "?") || strings.Contains(got, "#") {
		t.Fatalf("path separators not encoded: %q", got)
	}
}

func TestEncodeBase64AndHex(t *testing.T) {
	if got := NewPayloadEncoder(EncoderBase64, CtxRaw, 0).Encode("abc"); got != "YWJj" {
		t.Fatalf("base64 = %q", got)
	}
	if got := NewPayloadEncoder(EncoderHex, CtxRaw, 0).Encode("abc"); got != "616263" {
		t.Fatalf("hex = %q", got)
	}
}

func TestRequestContext(t *testing.T) {
	raw := []byte("POST /api/items?id=1 HTTP/1.1\r\nHost: t\r\nCookie: a=1\r\nContent-Type: application/json\r\n\r\n{\"name\":\"x\"}")
	cases := []struct {
		offset int
		want   PayloadContext
	}{
		{bytesIndex(raw, "items"), CtxPath},
		{bytesIndex(raw, "id=1") + 3, CtxQuery},
		{bytesIndex(raw, "a=1") + 2, CtxCookie},
		{bytesIndex(raw, `"x"`) + 1, CtxJSON},
	}
	for _, c := range cases {
		if got := RequestContext(raw, c.offset); got != c.want {
			t.Errorf("offset %d: got %s, want %s", c.offset, got, c.want)
		}
	}
}

func TestTemplatePositionContext(t *testing.T) {
	raw := []byte("GET /search?q=§one§ HTTP/1.1\r\nHost: t\r\n\r\n")
	tmpl, err := Parse(raw, DefaultMarker)
	if err != nil {
		t.Fatal(err)
	}
	if got := tmpl.PositionContext(0); got != CtxQuery {
		t.Fatalf("got %s, want query", got)
	}

	raw = []byte("POST /api HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n{\"q\":\"§two§\"}")
	tmpl, err = Parse(raw, DefaultMarker)
	if err != nil {
		t.Fatal(err)
	}
	if got := tmpl.PositionContext(0); got != CtxJSON {
		t.Fatalf("got %s, want json", got)
	}
}

func bytesIndex(b []byte, s string) int {
	return strings.Index(string(b), s)
}

func TestAttackAppliesAutoEncoderPerPosition(t *testing.T) {
	raw := []byte("GET /s?q=§one§ HTTP/1.1\r\nHost: t\r\nCookie: sid=§two§\r\n\r\n")
	tmpl, err := Parse(raw, DefaultMarker)
	if err != nil {
		t.Fatal(err)
	}
	att, err := NewAttack(tmpl, Config{
		Type:     Sniper,
		Scheme:   "http",
		Host:     "t",
		Payloads: [][]string{{"a&b", `x;y`}},
		Encoder:  EncoderAuto,
	})
	if err != nil {
		t.Fatal(err)
	}
	sent := att.sentValues([]string{"a&b", "x;y"})
	if sent[0] != "a%26b" {
		t.Errorf("query value = %q, want a%%26b", sent[0])
	}
	if sent[1] != "x%3By" {
		t.Errorf("cookie value = %q, want x%%3By", sent[1])
	}
	rendered := string(tmpl.Render(sent))
	if !strings.Contains(rendered, "q=a%26b") || !strings.Contains(rendered, "sid=x%3By") {
		t.Errorf("rendered request not encoded: %q", rendered)
	}
}

func TestAttackNoEncoderByDefault(t *testing.T) {
	raw := []byte("GET /s?q=§one§ HTTP/1.1\r\nHost: t\r\n\r\n")
	tmpl, _ := Parse(raw, DefaultMarker)
	att, err := NewAttack(tmpl, Config{Type: Sniper, Scheme: "http", Host: "t", Payloads: [][]string{{"a&b"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := att.sentValues([]string{"a&b"}); got[0] != "a&b" {
		t.Errorf("default encoding changed the payload: %q", got[0])
	}
}
