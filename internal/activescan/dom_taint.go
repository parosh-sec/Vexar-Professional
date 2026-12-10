package activescan

import (
	"regexp"
	"strings"
)

// domSourceAssignRe captures `var x = ... location.search ...`: a variable
// assigned from a URL-controlled source. DOM XSS frequently splits the sink and
// the source across statements, so matching them on one line misses real bugs.
var domSourceAssignRe = regexp.MustCompile(`(?i)\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]{0,200}?(?:window\.location\.(?:hash|search|href|pathname)|location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name)`)

// domSinkUseRe matches a dangerous sink whose argument mentions a variable.
var domSinkUseRe = regexp.MustCompile(`(?i)(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?|eval|setTimeout|srcdoc)\s*[=(]\s*[^;\n]{0,240}`)

// domXSSCandidates returns short snippets where a URL-controlled source reaches
// a dangerous sink, either directly on one line or through a variable. It is a
// heuristic lead generator, not a proof: browser_verify confirms execution.
func domXSSCandidates(body string) []string {
	var out []string
	seen := map[string]bool{}
	record := func(snippet string) {
		snippet = strings.Join(strings.Fields(snippet), " ")
		if len(snippet) > 200 {
			snippet = snippet[:200] + "…"
		}
		if snippet == "" || seen[snippet] {
			return
		}
		seen[snippet] = true
		out = append(out, snippet)
	}

	// Direct form: sink(...) with the source in the same expression.
	if m := domSinkRe.FindString(body); m != "" {
		record(m)
	}

	// Split form: var q = <source>; ... sink(q).
	for _, m := range domSourceAssignRe.FindAllStringSubmatchIndex(body, 50) {
		name := body[m[2]:m[3]]
		useRe := regexp.MustCompile(domSinkUseRe.String() + `[^;\n]{0,240}?\b` + regexp.QuoteMeta(name) + `\b`)
		if use := useRe.FindString(body); use != "" {
			record(use)
		}
	}
	return out
}
