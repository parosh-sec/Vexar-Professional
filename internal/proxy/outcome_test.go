package proxy

import (
	"testing"
	"time"
)

func TestClassifyErrorMessage(t *testing.T) {
	cases := map[string]string{
		"Get \"https://example.test\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)": OutcomeTimeout,
		"dial tcp 127.0.0.1:443: connect: connection refused":                                                      OutcomeConnectionError,
		"tls: failed to verify certificate: x509: certificate signed by unknown authority":                         OutcomeTLSError,
		"unexpected EOF":                 OutcomeTransportError,
		"dropped by session/tamper rule": OutcomeSkipped,
		"request budget exhausted":       OutcomeSkipped,
	}
	for msg, want := range cases {
		if got := ClassifyErrorMessage(msg); got != want {
			t.Errorf("%q: got %q, want %q", msg, got, want)
		}
	}
	if got := ClassifyFlowOutcome(&Flow{StatusCode: 200}); got != OutcomeResponse {
		t.Errorf("successful flow outcome = %q", got)
	}
	if got := ClassifyFlowOutcome(nil); got != OutcomeTransportError {
		t.Errorf("nil flow outcome = %q", got)
	}
}

func TestBuildTransportUsesPhaseTimeouts(t *testing.T) {
	tr := buildTransport(SenderConfig{Timeout: 45 * time.Second, DialTimeout: 3 * time.Second, TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 20 * time.Second}, "http1", nil, nil)
	if tr.TLSHandshakeTimeout != 4*time.Second || tr.ResponseHeaderTimeout != 20*time.Second {
		t.Fatalf("phase timeouts not applied: tls=%s headers=%s", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
	if tr.DialContext == nil {
		t.Fatal("dial context is nil")
	}
}
