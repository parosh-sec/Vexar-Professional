package activescan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// cssInjectionCheck is the Phase-19 CSS slice. Confirmation requires the
// probe reflected intact in a style-bearing context: a </style> breakout,
// or an expression()/url(javascript:) construct on a page that has a style
// element/attribute. Bare reflection elsewhere downgrades to tentative.
var cssInjectionCheck = Check{
	ID:        "css_injection",
	Title:     "CSS injection (reflected)",
	VulnClass: "css-injection",
	Severity:  scanner.Medium,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxPath, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "css", Payloads: []string{
			`</style><svg onload=alert(1)>`,
			`xss</style><img src=x onerror=alert(1)>`,
			`expression(alert(1))`,
			`url(javascript:alert(1))`,
		}},
		{Level: 2, Role: "css", Payloads: firstN(intruder.GetPresetWordlist("xss_css_context"), 8)},
	},
	Analyze: analyzeCSSInjection,
}

var cssExecRE = regexp.MustCompile(`(?i)(expression\s*\(|url\s*\(\s*["']?\s*javascript\s*:)`)

func analyzeCSSInjection(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	var tentative *Analysis
	for g, grp := range defs {
		if grp.Role != "css" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			reflected := ""
			for _, cand := range []string{r.Payload, decodeOnce(r.Payload)} {
				if cand != "" && strings.Contains(body, cand) && !strings.Contains(baseBody, cand) {
					reflected = cand
					break
				}
			}
			if reflected == "" {
				continue
			}
			lowerReflected := strings.ToLower(reflected)
			lowerBody := strings.ToLower(body)
			breakout := strings.Contains(lowerReflected, "</style")
			cssConstruct := cssExecRE.MatchString(reflected)
			hasStyleCtx := strings.Contains(lowerBody, "<style") || strings.Contains(lowerBody, "style=")
			if breakout || (cssConstruct && hasStyleCtx) {
				kind := "style breakout"
				if !breakout {
					kind = "CSS expression construct in style context"
				}
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "CSS injection at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " reflected intact as " + kind + "."}
			}
			if tentative == nil {
				tentative = &Analysis{Found: true, Confidence: "tentative", Evidence: flatIndex(groups, g, i),
					Detail: "Possible CSS injection at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " reflected unencoded but without a confirmed style context/breakout."}
			}
		}
	}
	return tentative
}
