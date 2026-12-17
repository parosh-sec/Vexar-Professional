package activescan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

const (
	elMarker   = "vxel_991827"
	elProd     = "982081" // 991 * 991
	cstiMarker = "vxcsti_991827"
)

var elSleepRE = regexp.MustCompile(`sleep\((\d+)\)`)

var elInjectionCheck = Check{
	ID:        "el_injection",
	Title:     "Expression Language injection",
	VulnClass: "el-injection",
	Severity:  scanner.High,
	Contexts:  codeInjContexts,
	Groups: []ProbeGroup{
		{Level: 1, Role: "eval", Payloads: []string{
			"${991*991}",
			"#{991*991}",
			"*{991*991}",
			"%{991*991}",
			"${'vxel_'+'991827'}",
			"#{'vxel_'+'991827'}",
		}},
		{Level: 2, Role: "eval", Payloads: []string{
			`${"vxel_".concat("991827")}`,
			`#{T(java.lang.String).valueOf(991*991)}`,
			`[[${991*991}]]`,
		}},
		{Level: 2, Role: "error", Payloads: []string{
			"${vx_el_err(}",
			"#{vx_spel_err(}",
		}},
		{Level: 3, Role: "time", Payloads: []string{
			"${T(java.lang.Thread).sleep(3000)}",
			"#{T(java.lang.Thread).sleep(3000)}",
			"${@java.lang.Thread@sleep(3000)}",
			"@java.lang.Thread@sleep(3000)",
		}},
		{Level: 3, Role: "blind", Payloads: []string{
			"${T(java.net.InetAddress).getByName('{{OAST}}')}",
			"#{T(java.net.InetAddress).getByName('{{OAST}}')}",
		}},
	},
	Analyze: analyzeELInjection,
}

func analyzeELInjection(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	baseBody := bodyOf(base)

	for g, grp := range defs {
		if grp.Role != "eval" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			if !strings.Contains(baseBody, elMarker) && strings.Contains(body, elMarker) {
				return &Analysis{
					Found:      true,
					Confidence: "certain",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "Expression Language injection at " + pt.Location + " parameter '" + pt.Name + "': payload " + strconv.Quote(r.Payload) + " evaluated to " + elMarker + ".",
				}
			}
			if !productPresent(baseBody, elProd) && productPresent(body, elProd) {
				return &Analysis{
					Found:      true,
					Confidence: "certain",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "Expression Language injection at " + pt.Location + " parameter '" + pt.Name + "': payload " + strconv.Quote(r.Payload) + " evaluated 991*991 to " + elProd + ".",
				}
			}
		}
	}

	elErrors := []string{
		"ELException",
		"SpelEvaluationException",
		"SpelParseException",
		"OgnlException",
		"JexlException",
		"org.mvel2.",
	}
	for g, grp := range defs {
		if grp.Role != "error" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			for _, sig := range elErrors {
				if !strings.Contains(baseBody, sig) && strings.Contains(body, sig) {
					return &Analysis{
						Found:      true,
						Confidence: "firm",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "Expression Language parser error at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " triggered " + sig + ".",
					}
				}
			}
		}
	}

	for g, grp := range defs {
		if grp.Role != "time" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" {
				continue
			}
			secs := extractSleepSeconds(elSleepRE, r.Payload)
			if timingConfirmed(base, r, secs) {
				return &Analysis{
					Found:      true,
					Confidence: "firm",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "Time-based Expression Language injection at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " delayed the response to " + r.Duration.String() + ".",
				}
			}
		}
	}
	return nil
}

// cstiCheck detects client-side template injection (AngularJS / Vue / client
// template engines) where unescaped template delimiters are reflected into an
// HTML response that hosts a client-side template framework.
var cstiCheck = Check{
	ID:        "csti",
	Title:     "Client-side template injection",
	VulnClass: "csti",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxPath, intruder.CtxHeader,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "csti", Payloads: []string{
			"{{991*991}}",
			"{{$on.constructor('vxcsti')()}}",
			"{{constructor.constructor('vxcsti')()}}",
			"{{$eval.constructor('vxcsti')()}}",
			"{{'vx'+'csti'}}",
		}},
		{Level: 2, Role: "csti", Payloads: []string{
			"[[991*991]]",
			"{{_openBlock.constructor('vxcsti')()}}",
			"{{_c.constructor('vxcsti')()}}",
		}},
	},
	Analyze: analyzeCSTI,
}

func analyzeCSTI(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	baseBody := bodyOf(base)

	for g, grp := range defs {
		if grp.Role != "csti" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			ct := strings.ToLower(r.Flow.Response.Headers.Get("Content-Type"))
			body := bodyOf(r)
			if !strings.Contains(ct, "html") && !strings.Contains(strings.ToLower(body), "<html") {
				continue
			}
			if !hasClientTemplateFramework(body) && !hasClientTemplateFramework(baseBody) {
				continue
			}
			// If the server already evaluated 991*991 -> 982081, that is SSTI, not CSTI.
			if strings.Contains(r.Payload, "991*991") && productPresent(body, elProd) {
				continue
			}
			if !strings.Contains(baseBody, r.Payload) && strings.Contains(body, r.Payload) {
				return &Analysis{
					Found:      true,
					Confidence: "firm",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "Client-side template injection at " + pt.Location + " parameter '" + pt.Name + "': unescaped template expression " + strconv.Quote(r.Payload) + " is reflected into a client-template HTML document.",
				}
			}
		}
	}
	return nil
}

func hasClientTemplateFramework(body string) bool {
	lower := strings.ToLower(body)
	markers := []string{
		"ng-app",
		"data-ng-app",
		"ng-controller",
		"ng-bind",
		"data-ng-bind",
		"ng-init",
		"angular.js",
		"angular.min.js",
		"vue.js",
		"vue.min.js",
		"vue.global",
		"v-cloak",
		"v-html",
		"data-v-",
		"x-data=",
		"x-init=",
		"alpine",
		"handlebars",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}
