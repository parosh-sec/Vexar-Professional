package main

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestImportCaptureDataAppendsHARAndBurpXML(t *testing.T) {
	a, err := NewApp()
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	a.store.Add(&proxy.Flow{
		Method: "GET", Scheme: "https", Host: "existing.test", Path: "/seed",
		URL: "https://existing.test/seed", StatusCode: 200,
	})

	harDoc := []byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://har.test/a","headers":[]},"response":{"status":200,"headers":[],"content":{"text":"ok"}}}]}}`)
	n, err := a.importCaptureData(harDoc)
	if err != nil || n != 1 {
		t.Fatalf("HAR import got n=%d err=%v, want 1 nil", n, err)
	}

	rawReq := base64.StdEncoding.EncodeToString([]byte("POST /b HTTP/1.1\r\nHost: burp.test\r\n\r\nhi"))
	rawResp := base64.StdEncoding.EncodeToString([]byte("HTTP/1.1 201 Created\r\n\r\ndone"))
	xmlDoc := []byte(fmt.Sprintf(`<items><item><url>https://burp.test/b</url><protocol>https</protocol><host>burp.test</host><port>443</port><method>POST</method><path>/b</path><status>201</status><request base64="true">%s</request><response base64="true">%s</response></item></items>`, rawReq, rawResp))
	n, err = a.importCaptureData(xmlDoc)
	if err != nil || n != 1 {
		t.Fatalf("Burp XML import got n=%d err=%v, want 1 nil", n, err)
	}

	if got := len(a.store.IDs()); got != 3 {
		t.Fatalf("expected 3 total flows after append imports, got %d", got)
	}
}
