package activescan

import (
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

func isResourceURLParam(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{
		"url", "uri", "src", "href", "img", "image", "avatar", "icon", "logo",
		"redirect", "next", "callback", "webhook", "import", "fetch", "feed",
		"proxy", "link", "dest", "target", "resource", "endpoint",
	} {
		if n == kw || strings.Contains(n, kw) {
			return true
		}
	}
	return false
}

// oobResourceLoadCheck injects OAST HTTP/HTTPS resource URLs into URL-bearing
// parameters for out-of-band HTTP callback correlation.
var oobResourceLoadCheck = Check{
	ID:        "oob_resource_load",
	Title:     "Out-of-band resource load (HTTP)",
	VulnClass: "oob-resource-load",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON,
	},
	PointFilter: func(pt InsertionPoint) bool {
		return isResourceURLParam(pt.Name) || strings.HasPrefix(strings.ToLower(strings.TrimSpace(pt.BaseValue)), "http")
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "oob_res_blind", Payloads: []string{
			"http://{{OAST}}/vx-oob-res.png",
			"https://{{OAST}}/vx-oob-res.svg",
		}},
		{Level: 2, Role: "oob_res_blind", Payloads: []string{
			"//{{OAST}}/vx-oob-res.js",
		}},
	},
	Analyze: nil, // Confirmed via Runner.OnBlindProbe -> OAST callback promotion.
}

var filePathManipulationCheck = Check{
	ID:        "file_path_manipulation",
	Title:     "File path manipulation",
	VulnClass: "file-path-manipulation",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "filepath", Payloads: []string{
			"/etc/passwd",
			"file:///etc/passwd",
			`C:\Windows\win.ini`,
		}},
		{Level: 2, Role: "filepath", Payloads: []string{
			"/proc/self/environ",
			"C:/Windows/win.ini",
			"php://filter/convert.base64-encode/resource=index.php",
		}},
	},
	Analyze: analyzeFilePathManipulation,
}

func analyzeFilePathManipulation(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	baseBody := bodyOf(base)
	markers := []struct {
		needle string
		label  string
	}{
		{"root:x:0:0:", "/etc/passwd"},
		{"[extensions]", "Windows win.ini"},
		{"DOCUMENT_ROOT=", "/proc/self/environ"},
		{"PD9waHA", "Base64-encoded PHP source"},
	}
	for g, grp := range defs {
		if grp.Role != "filepath" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			for _, m := range markers {
				if !strings.Contains(baseBody, m.needle) && strings.Contains(body, m.needle) {
					return &Analysis{
						Found:      true,
						Confidence: "certain",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "File path manipulation at " + pt.Location + " parameter '" + pt.Name + "': payload " + strconv.Quote(r.Payload) + " exposed " + m.label + " contents.",
					}
				}
			}
		}
	}
	return nil
}
