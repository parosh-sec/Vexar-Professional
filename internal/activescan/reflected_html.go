package activescan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

var (
	linkHrefRE   = regexp.MustCompile(`(?i)<(?:a|area)\b[^>]*\bhref\s*=\s*(?:"(?:https?:)?//vx-link\.invalid[^"]*"|'(?:https?:)?//vx-link\.invalid[^']*'|(?:https?:)?//vx-link\.invalid[^\s>]*)`)
	formActionRE = regexp.MustCompile(`(?i)<(?:form|button|input)\b[^>]*\b(?:action|formaction)\s*=\s*(?:"(?:https?:)?//vx-form\.invalid[^"]*"|'(?:https?:)?//vx-form\.invalid[^']*'|(?:https?:)?//vx-form\.invalid[^\s>]*)`)
	hppAttrRE    = regexp.MustCompile(`(?i)(?:href|action)\s*=\s*(?:"[^"]*[?&][^"]*vxhpp=1[^"]*"|'[^']*[?&][^']*vxhpp=1[^']*')`)
)

func isHTMLResponse(r *ProbeResult) bool {
	if r == nil || r.Flow == nil {
		return false
	}
	st := r.Flow.StatusCode
	if st >= 300 && st < 400 {
		return false
	}
	ct := strings.ToLower(r.Flow.Response.Headers.Get("Content-Type"))
	if strings.Contains(ct, "html") {
		return true
	}
	b := strings.ToLower(bodyOf(r))
	return strings.Contains(b, "<html") || strings.Contains(b, "<a ") || strings.Contains(b, "<form")
}

var inputReturnedReflectedCheck = Check{
	ID:        "input_returned_reflected",
	Title:     "Input returned in response (reflected)",
	VulnClass: "input-returned",
	Severity:  scanner.Info,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxPath,
	},
	Groups: []ProbeGroup{
		{Level: 2, Role: "inret", Payloads: []string{"vxin_991827"}},
	},
	Analyze: func(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
		baseBody := bodyOf(base)
		if strings.Contains(baseBody, "vxin_991827") {
			return nil
		}
		for g, grp := range defs {
			if grp.Role != "inret" || g >= len(groups) {
				continue
			}
			for i, r := range groups[g] {
				if r != nil && r.Err == "" && r.Flow != nil && strings.Contains(bodyOf(r), "vxin_991827") {
					return &Analysis{
						Found:      true,
						Confidence: "certain",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "Input at " + pt.Location + " parameter '" + pt.Name + "' is reflected verbatim in the response.",
					}
				}
			}
		}
		return nil
	},
}

var inputTransformationReflectedCheck = Check{
	ID:        "input_transformation_reflected",
	Title:     "Suspicious input transformation (reflected)",
	VulnClass: "input-transformation",
	Severity:  scanner.Info,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "xform", Payloads: []string{
			"vxtr_\uff1c\uff1e",
			"vxtr_\uff07\uff02",
			"vxtr_&lt;&gt;",
			`vxtr_\'\"`,
		}},
	},
	Analyze: func(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
		baseBody := bodyOf(base)
		checks := []struct {
			needle string
			desc   string
		}{
			{"vxtr_<>", "Unicode/entity angle-bracket normalization to <>"},
			{`vxtr_'"`, "Backslash stripping or Unicode quote normalization to '\""},
		}
		for g, grp := range defs {
			if grp.Role != "xform" || g >= len(groups) {
				continue
			}
			for i, r := range groups[g] {
				if r == nil || r.Err != "" || r.Flow == nil {
					continue
				}
				body := bodyOf(r)
				for _, c := range checks {
					if !strings.Contains(baseBody, c.needle) && strings.Contains(body, c.needle) {
						return &Analysis{
							Found:      true,
							Confidence: "firm",
							Evidence:   flatIndex(groups, g, i),
							Detail:     "Suspicious input transformation at " + pt.Location + " parameter '" + pt.Name + "': " + c.desc + " (probe " + strconv.Quote(r.Payload) + " -> " + strconv.Quote(c.needle) + ").",
						}
					}
				}
			}
		}
		return nil
	},
}

var linkManipulationReflectedCheck = Check{
	ID:        "link_manipulation_reflected",
	Title:     "Link manipulation (reflected)",
	VulnClass: "link-manipulation",
	Severity:  scanner.Info,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxPath,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "link", Payloads: []string{
			"https://vx-link.invalid/vx",
			"//vx-link.invalid/vx",
		}},
	},
	Analyze: func(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
		baseBody := bodyOf(base)
		if linkHrefRE.MatchString(baseBody) {
			return nil
		}
		for g, grp := range defs {
			if grp.Role != "link" || g >= len(groups) {
				continue
			}
			for i, r := range groups[g] {
				if isHTMLResponse(r) && linkHrefRE.MatchString(bodyOf(r)) {
					return &Analysis{
						Found:      true,
						Confidence: "firm",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "Reflected link manipulation at " + pt.Location + " parameter '" + pt.Name + "': external URL landed in an <a href> attribute.",
					}
				}
			}
		}
		return nil
	},
}

var formActionHijackingReflectedCheck = Check{
	ID:        "form_action_hijacking_reflected",
	Title:     "Form action hijacking (reflected)",
	VulnClass: "form-action-hijacking",
	Severity:  scanner.Medium,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxPath,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "formact", Payloads: []string{
			"https://vx-form.invalid/vx",
		}},
	},
	Analyze: func(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
		baseBody := bodyOf(base)
		if formActionRE.MatchString(baseBody) {
			return nil
		}
		for g, grp := range defs {
			if grp.Role != "formact" || g >= len(groups) {
				continue
			}
			for i, r := range groups[g] {
				if isHTMLResponse(r) && formActionRE.MatchString(bodyOf(r)) {
					return &Analysis{
						Found:      true,
						Confidence: "firm",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "Reflected form action hijacking at " + pt.Location + " parameter '" + pt.Name + "': external URL landed in a <form action> attribute.",
					}
				}
			}
		}
		return nil
	},
}

var hppReflectedCheck = Check{
	ID:        "hpp_reflected",
	Title:     "Client-side HTTP parameter pollution (reflected)",
	VulnClass: "http-parameter-pollution",
	Severity:  scanner.Low,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxPath,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "hpp", Payloads: []string{
			"a&vxhpp=1",
		}},
	},
	Analyze: func(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
		baseBody := bodyOf(base)
		if hppAttrRE.MatchString(baseBody) {
			return nil
		}
		for g, grp := range defs {
			if grp.Role != "hpp" || g >= len(groups) {
				continue
			}
			for i, r := range groups[g] {
				if isHTMLResponse(r) && hppAttrRE.MatchString(bodyOf(r)) {
					return &Analysis{
						Found:      true,
						Confidence: "firm",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "Reflected client-side HPP at " + pt.Location + " parameter '" + pt.Name + "': unencoded '&vxhpp=1' injected into link/form attribute.",
					}
				}
			}
		}
		return nil
	},
}
