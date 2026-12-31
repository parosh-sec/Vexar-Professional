package activescan

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// SSRF markers: cloud-metadata contents (certain) and internal-service
// banners (firm). All must be absent from the baseline response.
var ssrfCertainMarkers = []string{
	"ami-id",
	"instance-id",
	"iam/security-credentials",
	"AccessKeyId",
	"computeMetadata",
}

var ssrfFirmMarkers = []string{
	"cluster_name",
	"SSH-2.0-OpenSSH",
	"Welcome to Grafana",
}

// ssrfCheck is the Phase-6 slice: synchronous internal/metadata detection
// plus blind OAST probes at Deep (correlated by the launcher after the run).
var ssrfCheck = Check{
	ID:        "ssrf",
	Title:     "Server-side request forgery",
	VulnClass: "server-side-request-forgery",
	Severity:  scanner.High,
	// No path context: replacing a path segment with a full URL produces
	// routing artifacts (cleaning redirects) that differential analysis
	// cannot distinguish from fetches. Fetch parameters live in query/body.
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "ssrf", Payloads: []string{
			"http://127.0.0.1/",
			"http://localhost/",
			"http://169.254.169.254/latest/meta-data/",
			"http://[::1]/",
			"http://0.0.0.0/",
		}},
		{Level: 2, Role: "ssrf", Payloads: append(
			firstN(intruder.GetPresetWordlist("ssrf_cloud_metadata"), 6),
			append(firstN(intruder.GetPresetWordlist("ssrf_bypass"), 6),
				"http://2130706433/",
				"http://0x7f000001/",
				"http://0177.0.0.1/",
				"http://127.1/",
				"http://[::ffff:127.0.0.1]/",
				"http://metadata.google.internal/computeMetadata/v1/",
			)...,
		)},
		{Level: 2, Role: "ssrfblind", Payloads: []string{
			"http://{{OAST}}/blind-ssrf",
			"https://{{OAST}}/blind-ssrf",
		}},
	},
	Analyze: analyzeSSRF,
}

func analyzeSSRF(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	var tentative, firm *Analysis
	for g, grp := range defs {
		if grp.Role != "ssrf" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			for _, m := range ssrfCertainMarkers {
				if strings.Contains(body, m) && !strings.Contains(baseBody, m) {
					return &Analysis{Found: true, Confidence: "certain", Evidence: flatIndex(groups, g, i),
						Detail: "Cloud metadata marker " + strconv.Quote(m) + " returned for SSRF probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "' (absent from baseline)."}
				}
			}
			// Firm hits are recorded but scanning continues: a certain
			// (metadata) hit later in the group outranks the first firm one.
			for _, m := range ssrfFirmMarkers {
				if strings.Contains(body, m) && !strings.Contains(baseBody, m) && firm == nil {
					firm = &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
						Detail: "Internal service marker " + strconv.Quote(m) + " returned for SSRF probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "' (absent from baseline)."}
				}
			}
			// Differential-only evidence is tentative, and never when the
			// response merely echoes the probe URL back, returns a redirect,
			// or returns a client/WAF rejection (400/401/403/404/405/422/429).
			// Also suppress if baseline captures themselves drifted in status.
			baseStable := base.Baseline2 == nil || base.Baseline2.Flow == nil || statusOf(base) == statusOf(base.Baseline2)
			if st := statusOf(r); baseStable && tentative == nil && st != statusOf(base) && !isSSRFNonEvidenceStatus(st) && !strings.Contains(body, r.Payload) {
				bl, rl := len(baseBody), len(body)
				diff := rl - bl
				if diff < 0 {
					diff = -diff
				}
				if bl > 0 && diff > bl/2 {
					tentative = &Analysis{Found: true, Confidence: "tentative", Evidence: flatIndex(groups, g, i),
						Detail: "Possible SSRF at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " changed status " + itoa(statusOf(base)) + "→" + itoa(statusOf(r)) + " with substantially different body (no metadata/internal marker)."}
				}
			}
		}
	}
	if firm != nil {
		return firm
	}
	return tentative
}

// isSSRFNonEvidenceStatus filters out routing, validation, auth, and WAF
// statuses that commonly appear when injecting URLs into query/body params.
func isSSRFNonEvidenceStatus(st int) bool {
	if st >= 300 && st < 400 {
		return true
	}
	switch st {
	case 400, 401, 403, 404, 405, 422, 429:
		return true
	}
	return false
}

// openRedirectCheck is the Phase-6 companion: Location-header host matching
// against the (resolved) attacker host embedded in the probe.
var openRedirectCheck = Check{
	ID:        "open_redirect",
	Title:     "Open redirection",
	VulnClass: "open-redirect",
	Severity:  scanner.Medium,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxPath, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "redirect", Payloads: []string{
			"//{{ATTACKER_HOST}}",
			"https://{{ATTACKER_HOST}}",
			"https://{{ATTACKER_HOST}}/",
		}},
		{Level: 2, Role: "redirect", Payloads: append(
			[]string{"//{{ATTACKER_HOST}}%2f..", "https://{{ATTACKER_HOST}}%2f.."},
			firstN(intruder.GetPresetWordlist("open_redirect_bypasses"), 6)...,
		)},
	},
	Analyze: analyzeOpenRedirect,
}

func analyzeOpenRedirect(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	baseLoc := ""
	if base != nil && base.Flow != nil {
		baseLoc = base.Flow.Response.Headers.Get("Location")
	}
	for g, grp := range defs {
		if grp.Role != "redirect" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			loc := r.Flow.Response.Headers.Get("Location")
			if loc == "" {
				continue
			}
			want := payloadHost(r.Payload)
			if want == "" {
				continue
			}
			got := payloadHost(loc)
			if got == "" || !hostMatches(got, want) {
				continue
			}
			// Baseline already redirecting to the same attacker host is
			// not evidence (should not happen, guard anyway).
			if payloadHost(baseLoc) == got {
				continue
			}
			return &Analysis{Found: true, Confidence: "certain", Evidence: flatIndex(groups, g, i),
				Detail: "Open redirect at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " produced Location " + strconv.Quote(loc) + " pointing at attacker host " + strconv.Quote(want) + "."}
		}
	}
	return nil
}

// payloadHost extracts the hostname from an absolute or scheme-relative URL.
func payloadHost(s string) string {
	s = strings.TrimSpace(s)
	for _, prefix := range []string{"https://", "http://", "//"} {
		if strings.HasPrefix(s, prefix) {
			if u, err := url.Parse(s); err == nil {
				return u.Hostname()
			}
			return ""
		}
	}
	return ""
}

// hostMatches reports exact host equality or a true subdomain relationship
// (dot-boundaried suffix, so attacker.invalid.evil.com does not match
// attacker.invalid).
func hostMatches(got, want string) bool {
	got = strings.ToLower(got)
	want = strings.ToLower(want)
	return got == want || strings.HasSuffix(got, "."+want)
}
