package activescan

import "testing"

func TestXSSBreakoutCandidatesAreContextSpecific(t *testing.T) {
	script := xssBreakoutCandidates("script")
	if len(script) == 0 {
		t.Fatal("script context has no candidates")
	}
	if script[0] != `';alert(1);//` {
		t.Errorf("script[0] = %q", script[0])
	}
	attr := xssBreakoutCandidates("attribute")
	if len(attr) == 0 || attr[0] != `"><svg onload=alert(1)>` {
		t.Errorf("attribute candidates = %v", attr)
	}
	html := xssBreakoutCandidates("default")
	if len(html) == 0 || html[0] != `<svg onload=alert(1)>` {
		t.Errorf("html candidates = %v", html)
	}
}

func TestPayloadSurvivedVerbatim(t *testing.T) {
	cases := []struct {
		name string
		body string
		cand string
		want bool
	}{
		{"plain reflection", `<div><svg onload=alert(1)></div>`, `<svg onload=alert(1)>`, true},
		{"entity encoded", `<div>&lt;svg onload=alert(1)&gt;</div>`, `<svg onload=alert(1)>`, false},
		{"absent", `<div>hello</div>`, `<svg onload=alert(1)>`, false},
		{"inside comment", `<!-- <svg onload=alert(1)> -->`, `<svg onload=alert(1)>`, false},
		{"after comment", `<!-- note --> <svg onload=alert(1)>`, `<svg onload=alert(1)>`, true},
		{"empty candidate", `anything`, ``, false},
		{"second occurrence live", `<!-- <svg onload=alert(1)> --> <svg onload=alert(1)>`, `<svg onload=alert(1)>`, true},
	}
	for _, c := range cases {
		if got := payloadSurvivedVerbatim(c.body, c.cand); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
