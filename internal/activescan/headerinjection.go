package activescan

import (
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// crlfCheck is the Phase-15 header-injection slice: CRLF splitting via
// query/form values (percent-encoded sequences the app may decode into a
// response header) and via raw header-value injection. Confirmation is
// the injected response header actually appearing in the response.
var crlfCheck = Check{
	ID:        "crlf_injection",
	Title:     "HTTP response header injection",
	VulnClass: "crlf-injection",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxHeader, intruder.CtxQuery, intruder.CtxForm,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "crlf", Append: true, Payloads: []string{
			"%0d%0aVx-Test: vx7341",
			"%0aVx-Test: vx7341",
		}},
		{Level: 1, Role: "crlf", Append: true, Raw: true, Payloads: []string{
			"\r\nVx-Test: vx7341",
		}},
		{Level: 2, Role: "crlf", Append: true, Payloads: []string{
			"%0d%0aSet-Cookie: vx7341=1",
		}},
		{Level: 2, Role: "crlf", Append: true, Raw: true, Payloads: []string{
			"\r\nSet-Cookie: vx7341=1",
		}},
	},
	Analyze: analyzeCRLF,
}

func analyzeCRLF(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	if base.Flow.Response.Headers.Get("Vx-Test") != "" {
		return nil // baseline already emits it: not probe evidence
	}
	for g, grp := range defs {
		if grp.Role != "crlf" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			if r.Flow.Response.Headers.Get("Vx-Test") == "vx7341" {
				return &Analysis{Found: true, Confidence: "certain", Evidence: flatIndex(groups, g, i),
					Detail: "CRLF/header injection at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " split the response and injected header Vx-Test: vx7341."}
			}
			for _, sc := range r.Flow.Response.Headers.Values("Set-Cookie") {
				if strings.Contains(sc, "vx7341=") {
					return &Analysis{Found: true, Confidence: "certain", Evidence: flatIndex(groups, g, i),
						Detail: "CRLF Set-Cookie injection at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " injected response cookie " + strconv.Quote(sc) + "."}
				}
			}
		}
	}
	return nil
}

// hostHeaderCheck is the Host-header companion: absolute URLs generated
// from the attacker-controlled Host value prove host-header trust.
var hostHeaderCheck = Check{
	ID:        "host_header_injection",
	Title:     "Host header injection",
	VulnClass: "host-header-injection",
	Severity:  scanner.Medium,
	Contexts:  []intruder.PayloadContext{intruder.CtxHeader},
	Locations: []string{"header"},
	Groups: []ProbeGroup{
		{Level: 1, Role: "hosthdr", Payloads: []string{
			"vxhost.attacker.invalid",
			"vxhost.attacker.invalid:8080",
		}},
	},
	Analyze: analyzeHostHeader,
}

func analyzeHostHeader(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if !strings.EqualFold(pt.Name, "Host") || base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	baseLoc := base.Flow.Response.Headers.Get("Location")
	for g, grp := range defs {
		if grp.Role != "hosthdr" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			loc := r.Flow.Response.Headers.Get("Location")
			if (strings.Contains(body, r.Payload) && !strings.Contains(baseBody, r.Payload)) ||
				(loc != "" && strings.Contains(loc, r.Payload) && !strings.Contains(baseLoc, r.Payload)) {
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "Host header injection at " + pt.Location + " '" + pt.Name + "': injected host " + strconv.Quote(r.Payload) + " reflected into response (body or Location), indicating absolute URLs are built from the untrusted Host header."}
			}
		}
	}
	return nil
}
