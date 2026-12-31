package har

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func TestParseBurpXMLBase64(t *testing.T) {
	rawReq := "POST /api/login HTTP/1.1\r\nHost: target.example.com\r\nContent-Type: application/json\r\n\r\n{\"u\":\"alice\"}"
	rawResp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n{\"ok\":true}"

	xmlDoc := fmt.Sprintf(`<?xml version="1.0"?>
<items burpVersion="2024.1" exportTime="Tue Dec 31 12:00:00 UTC 2026">
  <item>
    <time>Tue Dec 31 12:00:00 UTC 2026</time>
    <url>https://target.example.com/api/login</url>
    <host ip="1.2.3.4">target.example.com</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>POST</method>
    <path>/api/login</path>
    <status>200</status>
    <comment>interesting login</comment>
    <request base64="true">%s</request>
    <response base64="true">%s</response>
  </item>
</items>`,
		base64.StdEncoding.EncodeToString([]byte(rawReq)),
		base64.StdEncoding.EncodeToString([]byte(rawResp)),
	)

	flows, err := ParseBurpXML([]byte(xmlDoc))
	if err != nil {
		t.Fatalf("ParseBurpXML: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	f := flows[0]
	if f.Method != "POST" || f.Scheme != "https" || f.Host != "target.example.com" || f.StatusCode != 200 {
		t.Fatalf("unexpected flow meta: %+v", f)
	}
	if f.Comment != "interesting login" {
		t.Fatalf("comment = %q", f.Comment)
	}
	if string(f.Request.Body) != `{"u":"alice"}` {
		t.Fatalf("request body = %q", f.Request.Body)
	}
	if string(f.Response.Body) != `{"ok":true}` {
		t.Fatalf("response body = %q", f.Response.Body)
	}
	if f.Response.Headers.Get("Content-Type") != "application/json" {
		t.Fatalf("response Content-Type = %q", f.Response.Headers.Get("Content-Type"))
	}
}

func TestParseBurpXMLPlainAndNoResponse(t *testing.T) {
	xmlDoc := `<items>
  <item>
    <url>http://example.org:8080/ping</url>
    <protocol>http</protocol>
    <host>example.org</host>
    <port>8080</port>
    <method>GET</method>
    <path>/ping</path>
    <request base64="false">GET /ping HTTP/1.1&#13;&#10;Host: example.org:8080&#13;&#10;&#13;&#10;</request>
  </item>
</items>`
	flows, err := ParseBurpXML([]byte(xmlDoc))
	if err != nil {
		t.Fatalf("ParseBurpXML: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	if flows[0].Host != "example.org:8080" || flows[0].StatusCode != 0 {
		t.Fatalf("unexpected flow: %+v", flows[0])
	}
}

func TestParseBurpXMLErrors(t *testing.T) {
	if _, err := ParseBurpXML(nil); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := ParseBurpXML([]byte("<items><item>")); err == nil {
		t.Fatal("expected error for malformed XML")
	}
	if _, err := ParseBurpXML([]byte(`<items><item><request base64="true">!invalid!</request></item></items>`)); err == nil {
		t.Fatal("expected error for invalid base64")
	}
}
