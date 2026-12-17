package activescan

import (
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// traversalMarkers maps a literal response signature to the target file
// whose contents prove the read. Signatures are file content, never the
// request path, so an endpoint that merely echoes the requested path
// cannot false-fire.
var traversalMarkers = []struct {
	literal string
	target  string
}{
	{"root:x:0:0:", "/etc/passwd"},
	{"[extensions]", "windows/win.ini"},
	{"for 16-bit app support", "windows/win.ini"},
	// base64("<?php") prefix: php://filter wrapper read of a PHP source file.
	{"PD9waHA", "php://filter wrapper"},
}

// traversalCheck is the Phase-3 vertical slice: directory traversal / LFI
// detection by known-file content markers, with encoded and separator
// variations at the confirmation level.
var traversalCheck = Check{
	ID:        "path_traversal",
	Title:     "File path traversal",
	VulnClass: "path-traversal",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxPath, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "traversal", Payloads: traversalProbes()},
		{Level: 2, Role: "traversal", Payloads: traversalVariants()},
	},
	Analyze: analyzeTraversal,
}

// traversalProbes is the small L1 detection set: canonical depths plus
// absolute paths, for both Unix and Windows targets.
func traversalProbes() []string {
	var out []string
	for _, unit := range []string{"../", "....//", "..;/", "%2e%2e%2f"} {
		for _, depth := range []int{2, 4} {
			out = append(out, strings.Repeat(unit, depth)+"etc/passwd")
		}
	}
	out = append(out,
		"/etc/passwd",
		`..\..\..\..\windows\win.ini`,
	)
	return out
}

// traversalVariants expands traversal units × depths × targets, plus
// absolute paths, null-byte suffixes and php://filter wrappers. Bounded:
// 6 units × 5 depths × 2 targets = 60, + shadow (5) + extras (~8),
// deduplicated against the L1 set.
func traversalVariants() []string {
	seen := map[string]bool{}
	for _, p := range traversalProbes() {
		seen[p] = true
	}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	units := []string{"../", "..\\", "....//", "..%2f", "%2e%2e%2f", "..;/"}
	depths := []int{2, 3, 4, 6, 8}
	targets := []string{"etc/passwd", "windows/win.ini"}
	for _, unit := range units {
		for _, depth := range depths {
			prefix := strings.Repeat(unit, depth)
			for _, target := range targets {
				add(prefix + target)
			}
		}
	}
	for _, depth := range depths {
		add(strings.Repeat("../", depth) + "etc/shadow")
	}
	// Double-encoded units for stacks that decode twice (passwd target only
	// to keep the set bounded).
	for _, unit := range []string{"%252e%252e%252f", "..%252f"} {
		for _, depth := range depths {
			add(strings.Repeat(unit, depth) + "etc/passwd")
		}
	}
	out = append(out,
		`C:\Windows\win.ini`,
		"/etc/hostname",
		"../../../../etc/passwd%00.jpg",
		"../../../../etc/passwd%00",
		"php://filter/convert.base64-encode/resource=index.php",
		"php://filter/read=convert.base64-encode/resource=index.php",
	)
	return out
}

func analyzeTraversal(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	baseBody := bodyOf(base)
	hits := map[string]bool{}
	evidence := -1
	detail := ""
	for g, grp := range defs {
		if grp.Role != "traversal" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			for _, m := range traversalMarkers {
				if !strings.Contains(body, m.literal) {
					continue
				}
				if strings.Contains(baseBody, m.literal) {
					continue // baseline already exposes it: not this probe's evidence
				}
				if evidence < 0 {
					evidence = flatIndex(groups, g, i)
					detail = "File content marker for " + m.target + " (" + strconv.Quote(m.literal) + ") returned for probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "'."
				}
				hits[m.target] = true
				break
			}
		}
	}
	if evidence < 0 {
		return nil
	}
	conf := "firm"
	if len(hits) >= 2 {
		conf = "certain"
	}
	return &Analysis{Found: true, Confidence: conf, Evidence: evidence, Detail: detail}
}
