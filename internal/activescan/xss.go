package activescan

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// xssExecRE matches an executable construct surviving reflection: a tag with
// an event handler, a script tag, or a javascript: URL. Encoded reflections
// (&lt;script&gt;) do not match, which is the main false-positive guard.
var xssExecRE = regexp.MustCompile(`(?i)(<\s*(script|svg|img|iframe|body|input|details|math|video|audio|source|select|textarea|marquee|object|embed|form|a|button)\b[^>]*\son\w+\s*=|<\s*script\b[^>]*>|(?:href|src|action|formaction)\s*=\s*["']?\s*javascript\s*:|on\w+\s*=\s*["']?\s*alert\s*\()`)

// xssCheck is the Phase-2 vertical slice: reflected XSS with variation
// probes and strict anti-false-positive analysis. Stored XSS is covered by
// registering xssCanaryToken with the passive scanner's canary tracking
// after the canary-bearing probe is sent (see Runner.OnCanary).
var xssCheck = Check{
	ID:        "xss_reflected",
	Title:     "Cross-site scripting (reflected)",
	VulnClass: "cross-site-scripting",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxPath, intruder.CtxRaw,
	},
	CanaryTokens: []string{xssCanaryToken},
	Groups: []ProbeGroup{
		{Level: 1, Role: "xss", Payloads: xssVariants()},
		{Level: 2, Role: "xss", Payloads: append(
			firstN(intruder.GetPresetWordlist("xss_basic"), 6),
			firstN(intruder.GetPresetWordlist("xss_polyglots"), 4)...,
		)},
	},
	Analyze: analyzeXSS,
}

func analyzeXSS(base *ProbeResult, defs []ProbeGroup, _ Config, groupResults [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	for g, grp := range defs {
		if grp.Role != "xss" || g >= len(groupResults) {
			continue
		}
		for i, r := range groupResults[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			if body == "" {
				continue
			}
			// Find a reflected form of the probe (verbatim, or once-decoded
			// for %20-style variants) that the baseline does not contain.
			reflected := ""
			for _, cand := range []string{r.Payload, decodeOnce(r.Payload)} {
				if cand == "" {
					continue
				}
				if strings.Contains(baseBody, cand) {
					continue // pre-existing reflection: not evidence
				}
				if strings.Contains(body, cand) {
					reflected = cand
					break
				}
			}
			if reflected == "" {
				continue
			}
			// The executable construct must survive intact. Encoded
			// reflections (&lt;svg...) fail this check by construction.
			m := xssExecRE.FindString(reflected)
			if m == "" {
				continue
			}
			ct := strings.ToLower(r.Flow.Response.Headers.Get("Content-Type"))
			conf := "firm"
			kind := "HTML"
			if !strings.Contains(ct, "html") && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "xml") {
				// Reflected verbatim outside an HTML context (e.g. JSON):
				// still a lead, but downstream rendering decides impact.
				conf = "tentative"
				kind = "non-HTML"
			}
			return &Analysis{Found: true, Confidence: conf, Evidence: flatIndex(groupResults, g, i),
				Detail: "Reflected XSS at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) +
					" reflected unencoded (" + kind + " context) with executable construct " + strconv.Quote(m) + " intact."}
		}
	}
	return nil
}

func decodeOnce(p string) string {
	if dec, err := url.QueryUnescape(p); err == nil && dec != p {
		return dec
	}
	if dec, err := url.PathUnescape(p); err == nil {
		return dec
	}
	return p
}
