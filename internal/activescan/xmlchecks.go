package activescan

import (
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

var xmlInjectionCheck = Check{
	ID:        "xml_injection",
	Title:     "XML injection",
	VulnClass: "xml-injection",
	Severity:  scanner.Medium,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxXML,
	},
	Locations: []string{"query", "form", "json", "xml"},
	Groups: []ProbeGroup{
		{Level: 1, Role: "xml_breakout", Payloads: []string{
			"<vxtag/>",
			"</vxtag><vxtag>vx</vxtag>",
			"]]>vx<vxtag/><![CDATA[",
			"vx&vxbadent;",
		}},
		{Level: 2, Role: "xml_control", Payloads: []string{
			"vx_xml_safe_ctrl",
		}},
	},
	Analyze: analyzeXMLInjection,
}

func analyzeXMLInjection(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	baseBody := bodyOf(base)

	var ctrlBody string
	var ctrlErr string
	for g, grp := range defs {
		if grp.Role == "xml_control" && g < len(groups) {
			for _, r := range groups[g] {
				if r != nil && r.Err == "" && r.Flow != nil {
					ctrlBody = bodyOf(r)
					ctrlErr = xmlErrorSignature(ctrlBody)
					break
				}
			}
		}
	}

	xmlErrors := []string{
		"XMLSyntaxError",
		"SAXParseException",
		"XmlException",
		"xmlParseEntityRef",
		"not well-formed",
		"mismatched tag",
		"unclosed token",
		"DOMDocument::loadXML",
		"EntityRef: expecting ';'",
	}

	for g, grp := range defs {
		if grp.Role != "xml_breakout" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			ct := strings.ToLower(r.Flow.Response.Headers.Get("Content-Type"))
			if (strings.Contains(ct, "xml") || strings.Contains(body, "<?xml")) &&
				!strings.Contains(baseBody, "<vxtag/>") && strings.Contains(body, "<vxtag/>") {
				return &Analysis{
					Found:      true,
					Confidence: "firm",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "XML injection at " + pt.Location + " parameter '" + pt.Name + "': unescaped XML tag " + strconv.Quote(r.Payload) + " was reflected into an XML response.",
				}
			}
			for _, sig := range xmlErrors {
				if !strings.Contains(baseBody, sig) && strings.Contains(body, sig) && sig != ctrlErr {
					return &Analysis{
						Found:      true,
						Confidence: "firm",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "XML injection at " + pt.Location + " parameter '" + pt.Name + "': breakout payload " + strconv.Quote(r.Payload) + " triggered XML parser error " + strconv.Quote(sig) + ".",
					}
				}
			}
		}
	}
	return nil
}

func xmlErrorSignature(body string) string {
	for _, sig := range []string{
		"XMLSyntaxError", "SAXParseException", "XmlException", "xmlParseEntityRef",
		"not well-formed", "mismatched tag", "unclosed token", "DOMDocument::loadXML",
	} {
		if strings.Contains(body, sig) {
			return sig
		}
	}
	return ""
}

// xmlEntityExpansionCheck verifies bounded, safe local XML entity expansion
// without exponential memory amplification (2 levels, 4x expansion).
var xmlEntityExpansionCheck = Check{
	ID:        "xml_entity_expansion",
	Title:     "XML entity expansion",
	VulnClass: "xml-entity-expansion",
	Severity:  scanner.Medium,
	Contexts:  []intruder.PayloadContext{intruder.CtxXML},
	Locations: []string{"body"},
	Groups: []ProbeGroup{
		{Level: 1, Role: "xml_entity", Raw: true, Dynamic: xmlEntityPayloads},
		{Level: 2, Role: "xml_entity", Raw: true, Payloads: []string{
			`<?xml version="1.0"?><!DOCTYPE vx [<!ENTITY vx0 "vexar"><!ENTITY vx1 "&vx0;_&vx0;"><!ENTITY vx2 "&vx1;_&vx1;">]><vx>&vx2;</vx>`,
		}},
	},
	Analyze: analyzeXMLEntityExpansion,
}

func xmlEntityPayloads(base string, _ Config) []string {
	const dtd = `<!DOCTYPE vx [<!ENTITY vx0 "vexar"><!ENTITY vx1 "&vx0;_&vx0;">]>`
	out := []string{
		`<?xml version="1.0"?>` + dtd + `<vx>&vx1;_&vx1;</vx>`,
	}
	// Preserve the baseline XML structure/root element when present so strict
	// schema/SOAP parsers still reach entity expansion.
	trimmed := strings.TrimSpace(base)
	if strings.HasPrefix(trimmed, "<") && !strings.Contains(trimmed, "<!DOCTYPE") {
		body := trimmed
		decl := `<?xml version="1.0"?>`
		if strings.HasPrefix(body, "<?xml") {
			if end := strings.Index(body, "?>"); end >= 0 {
				decl = body[:end+2]
				body = strings.TrimSpace(body[end+2:])
			}
		}
		for _, m := range xmlTextRE.FindAllStringSubmatchIndex(body, -1) {
			if strings.TrimSpace(body[m[2]:m[3]]) == "" {
				continue
			}
			mutated := body[:m[2]] + "&vx1;_&vx1;" + body[m[3]:]
			out = append([]string{decl + dtd + mutated}, out...)
			break
		}
	}
	return out
}

func analyzeXMLEntityExpansion(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	const expanded = "vexar_vexar_vexar_vexar"
	baseBody := bodyOf(base)
	if strings.Contains(baseBody, expanded) {
		return nil
	}
	for g, grp := range defs {
		if grp.Role != "xml_entity" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			if strings.Contains(body, expanded) {
				return &Analysis{
					Found:      true,
					Confidence: "certain",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "XML entity expansion enabled on XML body: nested local DTD entities expanded to " + strconv.Quote(expanded) + ".",
				}
			}
			lower := strings.ToLower(body)
			if !strings.Contains(strings.ToLower(baseBody), "entity expansion") &&
				(strings.Contains(lower, "entity expansion limit") || strings.Contains(lower, "entity reference loop")) {
				return &Analysis{
					Found:      true,
					Confidence: "firm",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "XML parser processed DTD entity expansion in XML body (parser reported entity expansion/loop constraint).",
				}
			}
		}
	}
	return nil
}
