package activescan

import (
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/scanner"
)

// domSinkRe matches a dangerous sink receiving a URL-derived source within a
// short window, e.g. el.innerHTML = location.hash.
var domSinkRe = regexp.MustCompile(`(?is)(innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?|eval|setTimeout|srcdoc)\s*[=(]\s*[^;\n]{0,120}?(location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name)`)

// cspWeaknesses inspects a Content-Security-Policy header value.
func cspWeaknesses(csp string) []string {
	low := strings.ToLower(csp)
	var out []string
	if strings.Contains(low, "'unsafe-inline'") {
		out = append(out, "script-src allows 'unsafe-inline'")
	}
	if strings.Contains(low, "'unsafe-eval'") {
		out = append(out, "script-src allows 'unsafe-eval'")
	}
	for _, directive := range []string{"script-src", "default-src"} {
		if strings.Contains(low, directive) && (strings.Contains(low, directive+" *") || strings.Contains(low, directive+" data:")) {
			out = append(out, directive+" allows a wildcard or data: source")
			break
		}
	}
	if strings.Contains(low, "script-src *") {
		out = append(out, "script-src is fully wildcarded")
	}
	return out
}

// addBaseline records a finding about the baseline exchange itself (no probe
// was sent), tied to the baseline's scan-traffic record.
func (r *runner) addBaseline(sev scanner.Severity, title, detail string) {
	r.seq++
	r.findings = append(r.findings, scanner.Finding{
		ID: r.seq, Severity: sev, Title: title, Detail: detail,
		Host: r.cfg.Host, URL: r.baseURL, Confidence: "tentative", Kind: "lead",
		ScanTrafficID: r.baselineID,
	})
}

// checkClientSide reviews the baseline response for client-side weaknesses:
// a missing or permissive CSP and DOM-XSS sink patterns. No extra traffic.
func (r *runner) checkClientSide() {
	if r.base == nil {
		return
	}
	hasScript := strings.Contains(strings.ToLower(r.baseBody), "<script") || regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(r.baseBody)
	csp := strings.TrimSpace(r.base.Response.Headers.Get("Content-Security-Policy"))
	if csp == "" {
		// Only worth reporting where scripts actually run; a static page
		// without scripts gains nothing from CSP.
		if hasScript {
			r.addBaseline(scanner.Low, "Missing Content-Security-Policy",
				"The page runs script but returned no Content-Security-Policy header, removing the last line of defence against XSS.")
		}
	} else if weak := cspWeaknesses(csp); len(weak) > 0 {
		r.addBaseline(scanner.Low, "Weak Content-Security-Policy",
			"The policy is present but weakened: "+strings.Join(weak, "; ")+". Confirm whether reflected or stored input can reach a script context.")
	}

	if m := domSinkRe.FindString(r.baseBody); m != "" {
		snippet := strings.Join(strings.Fields(m), " ")
		if len(snippet) > 160 {
			snippet = snippet[:160] + "…"
		}
		r.addBaseline(scanner.Medium, "Potential DOM XSS sink fed by a URL-controlled source",
			"The page assigns a URL-derived value into a dangerous sink: "+snippet+". Verify in a browser with a crafted fragment/query (browser_verify can confirm execution).")
	}
}
