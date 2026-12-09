package intruder

import (
	"net/http"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func signalFlow(body string, headers http.Header) *proxy.Flow {
	if headers == nil {
		headers = http.Header{}
	}
	return &proxy.Flow{
		StatusCode: 200,
		Response: proxy.Message{
			Body:    []byte(body),
			Headers: headers,
		},
	}
}

func hasKind(signals []Signal, kind string) bool {
	for _, s := range signals {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

func TestAnalyzeSQLiError(t *testing.T) {
	sigs := analyzeSignals([]string{"'"}, signalFlow("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version", nil))
	if !hasKind(sigs, "sqli_error") {
		t.Fatalf("expected sqli_error, got %v", sigs)
	}
}

func TestAnalyzeCommandOutput(t *testing.T) {
	sigs := analyzeSignals([]string{"; id"}, signalFlow("uid=33(www-data) gid=33(www-data) groups=33(www-data)", nil))
	if !hasKind(sigs, "command_output") {
		t.Fatalf("expected command_output, got %v", sigs)
	}
	if sigs[0].Severity != scanner.Critical {
		t.Errorf("severity = %s, want critical", sigs[0].Severity)
	}
}

func TestAnalyzeTraversalFileRead(t *testing.T) {
	sigs := analyzeSignals([]string{"../../../../etc/passwd"}, signalFlow("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", nil))
	if !hasKind(sigs, "file_read") {
		t.Fatalf("expected file_read, got %v", sigs)
	}
}

func TestAnalyzeReflectionExecutable(t *testing.T) {
	sigs := analyzeSignals([]string{`<script>alert(1)</script>`}, signalFlow(`<html><body><script>alert(1)</script></body></html>`, nil))
	if !hasKind(sigs, "reflection") {
		t.Fatalf("expected reflection, got %v", sigs)
	}
	if sigs[0].Confidence != "high" {
		t.Errorf("confidence = %s, want high", sigs[0].Confidence)
	}
}

func TestAnalyzeReflectionBenign(t *testing.T) {
	sigs := analyzeSignals([]string{"hello-world"}, signalFlow("<p>hello-world</p>", nil))
	if !hasKind(sigs, "reflection") {
		t.Fatalf("expected reflection, got %v", sigs)
	}
	if sigs[0].Confidence != "medium" {
		t.Errorf("confidence = %s, want medium", sigs[0].Confidence)
	}
}

func TestAnalyzeOpenRedirect(t *testing.T) {
	h := http.Header{}
	h.Set("Location", "https://evil.canary.test/landing")
	sigs := analyzeSignals([]string{"https://evil.canary.test/"}, signalFlow("", h))
	if !hasKind(sigs, "open_redirect") {
		t.Fatalf("expected open_redirect, got %v", sigs)
	}
}

func TestAnalyzeCORSWithCredentials(t *testing.T) {
	h := http.Header{}
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Credentials", "true")
	sigs := analyzeSignals([]string{"x"}, signalFlow("ok", h))
	if !hasKind(sigs, "cors") {
		t.Fatalf("expected cors, got %v", sigs)
	}
}

func TestAnalyzeSSTI(t *testing.T) {
	sigs := analyzeSignals([]string{"{{1337*1337}}"}, signalFlow("result: 1787569", nil))
	if !hasKind(sigs, "ssti") {
		t.Fatalf("expected ssti, got %v", sigs)
	}
}

func TestAnalyzeDeserializationMarker(t *testing.T) {
	sigs := analyzeSignals([]string{"aced0005"}, signalFlow("java.io.InvalidClassException: local class incompatible", nil))
	if !hasKind(sigs, "deserialization") {
		t.Fatalf("expected deserialization, got %v", sigs)
	}
}

func TestAnalyzeNoSignalForBenignResponse(t *testing.T) {
	sigs := analyzeSignals([]string{"1"}, signalFlow("<html><body>welcome</body></html>", nil))
	if len(sigs) != 0 {
		t.Fatalf("expected no signals, got %v", sigs)
	}
}

func TestSummarizeConfidence(t *testing.T) {
	conf, confirmed := summarizeConfidence([]Signal{{Confidence: "medium"}, {Confidence: "high"}})
	if conf != "high" || confirmed {
		t.Errorf("got %s/%v, want high/false", conf, confirmed)
	}
	conf, confirmed = summarizeConfidence([]Signal{{Confidence: "confirmed"}})
	if conf != "confirmed" || !confirmed {
		t.Errorf("got %s/%v, want confirmed/true", conf, confirmed)
	}
}
