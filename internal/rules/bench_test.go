package rules

import "testing"

func BenchmarkRulesApplyHeaders(b *testing.B) {
	set := NewSet()
	if _, err := set.Add(Rule{
		Name:    "Inject Header",
		Enabled: true,
		Phase:   PhaseRequest,
		Part:    PartHeaders,
		Match:   `(?m)^User-Agent:.*$`,
		Replace: "$0\r\nX-Forwarded-For: 127.0.0.1",
	}); err != nil {
		b.Fatal(err)
	}
	raw := []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\nUser-Agent: vexar-bench/1.0\r\n\r\n")

	b.ReportAllocs()
	for b.Loop() {
		out := set.Apply(PhaseRequest, "example.com", raw)
		if len(out) <= len(raw) {
			b.Fatal("expected header rewrite")
		}
	}
}

func BenchmarkRulesApplyBodyWithContentLength(b *testing.B) {
	set := NewSet()
	if _, err := set.Add(Rule{
		Name:    "Promote Role",
		Enabled: true,
		Phase:   PhaseRequest,
		Part:    PartBody,
		Match:   `"role"\s*:\s*"user"`,
		Replace: `"role":"admin"`,
	}); err != nil {
		b.Fatal(err)
	}
	raw := []byte("POST /api/role HTTP/1.1\r\nHost: example.com\r\nContent-Length: 15\r\n\r\n" + `{"role":"user"}`)

	b.ReportAllocs()
	for b.Loop() {
		out := set.Apply(PhaseRequest, "example.com", raw)
		if len(out) == 0 {
			b.Fatal("empty rule output")
		}
	}
}
