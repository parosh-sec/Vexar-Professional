package rules

import (
	"strings"
	"testing"
)

func TestReplaceHeader(t *testing.T) {
	s := NewSet()
	if _, err := s.Add(Rule{Name: "ua", Enabled: true, Phase: PhaseRequest, Part: PartHeaders,
		Match: `User-Agent: .*`, Replace: "User-Agent: vexar"}); err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n\r\n")
	out := string(s.Apply(PhaseRequest, "x", raw))
	if !strings.Contains(out, "User-Agent: vexar") || strings.Contains(out, "curl/8") {
		t.Fatalf("header not replaced: %q", out)
	}
}

func TestReplaceBodyFixesContentLength(t *testing.T) {
	s := NewSet()
	s.Add(Rule{Name: "b", Enabled: true, Phase: PhaseResponse, Part: PartBody,
		Match: `admin`, Replace: "user"})
	raw := []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nadmin")
	out := string(s.Apply(PhaseResponse, "x", raw))
	if !strings.Contains(out, "\r\n\r\nuser") {
		t.Fatalf("body not replaced: %q", out)
	}
	if !strings.Contains(out, "Content-Length: 4") {
		t.Fatalf("content-length not fixed: %q", out)
	}
}

func TestFirstLineAndPhaseIsolation(t *testing.T) {
	s := NewSet()
	s.Add(Rule{Name: "path", Enabled: true, Phase: PhaseRequest, Part: PartFirstLine,
		Match: `/old`, Replace: "/new"})
	raw := []byte("GET /old HTTP/1.1\r\nHost: x\r\n\r\n/old-in-body-should-stay")
	// Response phase must not touch a request-phase rule.
	if got := string(s.Apply(PhaseResponse, "x", raw)); got != string(raw) {
		t.Fatal("response phase applied a request rule")
	}
	out := string(s.Apply(PhaseRequest, "x", raw))
	if !strings.HasPrefix(out, "GET /new HTTP/1.1") {
		t.Fatalf("first line not replaced: %q", out)
	}
	if !strings.Contains(out, "/old-in-body-should-stay") {
		t.Fatalf("first-line rule leaked into body: %q", out)
	}
}

func TestHostScopingAndDisabled(t *testing.T) {
	s := NewSet()
	s.Add(Rule{Name: "h", Enabled: true, Phase: PhaseRequest, Part: PartHeaders,
		Match: `X: 1`, Replace: "X: 2", Host: "example.com"})
	s.Add(Rule{Name: "off", Enabled: false, Phase: PhaseRequest, Part: PartHeaders,
		Match: `Y: 1`, Replace: "Y: 2"})
	raw := []byte("GET / HTTP/1.1\r\nHost: x\r\nX: 1\r\nY: 1\r\n\r\n")
	// Out-of-scope host: host rule must not fire; disabled rule never fires.
	if got := string(s.Apply(PhaseRequest, "other.com", raw)); got != string(raw) {
		t.Fatalf("rule fired out of scope/disabled: %q", got)
	}
	// In-scope host: only the enabled host rule fires.
	out := string(s.Apply(PhaseRequest, "api.example.com", raw))
	if !strings.Contains(out, "X: 2") || !strings.Contains(out, "Y: 1") {
		t.Fatalf("scoped apply wrong: %q", out)
	}
}

func TestBadRegexpRejected(t *testing.T) {
	s := NewSet()
	if _, err := s.Add(Rule{Name: "bad", Enabled: true, Phase: PhaseRequest, Part: PartHeaders,
		Match: `(`, Replace: ""}); err == nil {
		t.Fatal("expected compile error for invalid regexp")
	}
}

func TestWebSocketRules(t *testing.T) {
	s := NewSet()
	if _, err := s.Add(Rule{Name: "elevate", Enabled: true, Phase: PhaseWSClient, Part: PartBody,
		Match: `"role":"user"`, Replace: `"role":"admin"`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(Rule{Name: "server-tag", Enabled: true, Phase: PhaseWSServer, Part: PartBody,
		Match: `ok`, Replace: `intercepted`}); err != nil {
		t.Fatal(err)
	}
	if got := string(s.Apply(PhaseWSClient, "ws.example.com", []byte(`{"role":"user"}`))); got != `{"role":"admin"}` {
		t.Fatalf("client ws rewrite failed: %q", got)
	}
	if got := string(s.Apply(PhaseWSServer, "ws.example.com", []byte(`status:ok`))); got != `status:intercepted` {
		t.Fatalf("server ws rewrite failed: %q", got)
	}
}

func TestLFSeparatorAndMultilineHeaderPresets(t *testing.T) {
	s := NewSet()
	if _, err := s.Add(Rule{
		Name: "BodyRole", Enabled: true, Phase: PhaseRequest, Part: PartBody,
		Match: `"role":"user"`, Replace: `"role":"administrator"`,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(Rule{
		Name: "XFF", Enabled: true, Phase: PhaseRequest, Part: PartHeaders,
		Match: `(?im)^User-Agent:[^\r\n]*`, Replace: "$0\r\nX-Forwarded-For: 127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(Rule{
		Name: "StripAE", Enabled: true, Phase: PhaseRequest, Part: PartHeaders,
		Match: `(?im)^Accept-Encoding:[^\r\n]*(?:\r?\n)?`, Replace: "",
	}); err != nil {
		t.Fatal(err)
	}

	// Browser textarea normalizes CRLF -> LF; PartBody must still split and update Content-Length.
	lfReq := "POST /api HTTP/1.1\nHost: example.com\nContent-Length: 15\n\n{\"role\":\"user\"}"
	gotLF := string(s.Apply(PhaseRequest, "example.com", []byte(lfReq)))
	if !strings.Contains(gotLF, "Content-Length: 24\n") || !strings.Contains(gotLF, `"role":"administrator"`) {
		t.Fatalf("LF body rewrite failed: %q", gotLF)
	}
	if strings.Contains(gotLF, "\r\n\r\n") {
		t.Fatalf("LF separator was unexpectedly converted to CRLF: %q", gotLF)
	}

	// CRLF headers must not produce doubled \r\r\n.
	crlfReq := "GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
	gotCRLF := string(s.Apply(PhaseRequest, "example.com", []byte(crlfReq)))
	wantCRLF := "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n"
	if gotCRLF != wantCRLF {
		t.Fatalf("CRLF header presets got:\n%q\nwant:\n%q", gotCRLF, wantCRLF)
	}
	if !HostAllowed("sub.example.com:8443", "example.com") || HostAllowed("evil.com", "example.com") {
		t.Fatal("HostAllowed mismatch")
	}
}
