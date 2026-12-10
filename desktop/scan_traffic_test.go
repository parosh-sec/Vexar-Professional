package main

import (
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestScanTrafficKeepsRawProbeAndBoundsPreview(t *testing.T) {
	a := testApp()
	raw := []byte("GET /probe HTTP/1.1\r\nHost: target.test\r\n\r\n")
	a.recordScanTraffic("request", 42, "Checking reflection", raw, &proxy.Flow{
		Method: "GET", URL: "http://target.test/probe", StatusCode: 200, Duration: 17,
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\nanswer")},
	})
	list := a.GetScanTraffic()
	if len(list) != 1 || list[0].FlowID != 42 || list[0].StatusCode != 200 || list[0].DurationMs != 17 {
		t.Fatalf("traffic summary: %+v", list)
	}
	entry, err := a.GetScanTrafficEntry(list[0].ID)
	if err != nil || entry.RequestRaw != string(raw) || !strings.Contains(entry.ResponseRaw, "answer") {
		t.Fatalf("raw exchange: %+v, %v", entry, err)
	}
	a.recordScanTraffic("request", 42, "large", []byte(strings.Repeat("x", scanMessageLimit+1)), nil)
	big, _ := a.GetScanTrafficEntry(a.GetScanTraffic()[0].ID)
	if !big.RequestTruncated || len(big.RequestRaw) != scanMessageLimit || big.RequestBytes != scanMessageLimit+1 {
		t.Fatalf("truncation metadata: %+v", big.ScanTrafficSummary)
	}
	for range scanTrafficLimit {
		a.recordScanTraffic("request", 42, "later", raw, nil)
	}
	if len(a.GetScanTraffic()) != scanTrafficLimit {
		t.Fatal("traffic retention limit not applied")
	}
	if _, err := a.GetScanTrafficEntry(list[0].ID); err == nil {
		t.Fatal("evicted raw exchange remained addressable")
	}
}

func TestScanTrafficCarriesJobAndOutcome(t *testing.T) {
	a := testApp()
	raw := []byte("GET /probe HTTP/1.1\r\nHost: target.test\r\n\r\n")
	a.recordScanTrafficForJob("scan-9", "request", 42, "Checking reflection", raw, &proxy.Flow{
		Method: "GET", URL: "http://target.test/probe", Duration: 50,
		Error: `Get "http://target.test/probe": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
	})
	list := a.GetScanTraffic()
	if len(list) != 1 || list[0].JobID != "scan-9" || list[0].Outcome != "timeout" {
		t.Fatalf("job/outcome attribution = %+v", list)
	}
}
