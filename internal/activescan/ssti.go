package activescan

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// sstiFamilies are the template delimiter families probed, with the
// engines they represent. Detection uses arithmetic pairs with large,
// distinctive products: a page that merely echoes the expression contains
// the operands but never the product, and the baseline guard rejects
// products that were already present before probing.
var sstiFamilies = []struct {
	name   string
	format string // fmt with two %d operands
}{
	{"double-curly (Jinja2/Twig/Nunjucks)", "{{%d*%d}}"},
	{"dollar-brace (Freemarker/EL/SpEL)", "${%d*%d}"},
	{"hash-brace (Ruby/Thymeleaf)", "#{%d*%d}"},
	{"erb (ERB/JSP)", "<%%=%d*%d%%>"},
}

// renderSSTIPair renders one arithmetic probe for a family. The %% escapes
// in the ERB format yield a literal %= ... %>.
func renderSSTIPair(familyFormat string, a, b int) string {
	return fmt.Sprintf(familyFormat, a, b)
}

// sstiCheck is the Phase-4 vertical slice.
var sstiCheck = Check{
	ID:        "ssti",
	Title:     "Server-side template injection",
	VulnClass: "server-side-template-injection",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxPath, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "ssti", Payloads: sstiProbes(false)},
		{Level: 2, Role: "ssti", Payloads: sstiProbes(true)},
	},
	Analyze: analyzeSSTI,
}

// sstiProbes returns operand pairs per family. spaced=true renders the
// whitespace variants used at the confirmation level.
func sstiProbes(spaced bool) []string {
	pairs := [][2]int{{31337, 31337}, {27183, 27183}}
	var out []string
	for _, fam := range sstiFamilies {
		for _, pr := range pairs {
			p := renderSSTIPair(fam.format, pr[0], pr[1])
			if spaced {
				p = strings.Replace(p, "*", " * ", 1)
			}
			out = append(out, p)
		}
	}
	return out
}

var sstiOperandRE = regexp.MustCompile(`(\d+)\s*\*\s*(\d+)`)

// sstiFamilyOf identifies the delimiter family from a probe payload.
func sstiFamilyOf(payload string) string {
	switch {
	case strings.HasPrefix(payload, "{{"):
		return "double-curly"
	case strings.HasPrefix(payload, "${"):
		return "dollar-brace"
	case strings.HasPrefix(payload, "#{"):
		return "hash-brace"
	case strings.HasPrefix(payload, "<%="):
		return "erb"
	}
	return ""
}

func analyzeSSTI(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	// family -> set of distinct products observed evaluated
	hits := map[string]map[string]int{} // family -> product -> evidence index (flattened)
	var firstDetail string
	for g, grp := range defs {
		if grp.Role != "ssti" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			fam := sstiFamilyOf(r.Payload)
			if fam == "" {
				continue
			}
			m := sstiOperandRE.FindStringSubmatch(r.Payload)
			if m == nil {
				continue
			}
			a, err1 := strconv.ParseInt(m[1], 10, 64)
			b, err2 := strconv.ParseInt(m[2], 10, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			product := strconv.FormatInt(a*b, 10)
			body := bodyOf(r)
			if !productPresent(body, product) {
				continue
			}
			if productPresent(baseBody, product) {
				continue // product already on the page: not our evaluation
			}
			if hits[fam] == nil {
				hits[fam] = map[string]int{}
			}
			if _, dup := hits[fam][product]; !dup {
				hits[fam][product] = flatIndex(groups, g, i)
				if firstDetail == "" {
					firstDetail = "Template evaluation at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " (" + fam + ") evaluated to " + product + ", absent from baseline."
				}
			}
		}
	}
	// Conclusive: two distinct operand pairs evaluating in one family.
	for fam, products := range hits {
		if len(products) >= 2 {
			ev := -1
			for _, idx := range products {
				ev = idx
				break
			}
			return &Analysis{Found: true, Confidence: "firm", Evidence: ev,
				Detail: "SSTI (" + fam + ") at " + pt.Location + " parameter '" + pt.Name + "': two distinct arithmetic probes evaluated server-side (products " + joinProducts(products) + "). " + firstDetail}
		}
	}
	// Single distinctive product: report as tentative rather than dropping
	// a strong lead, but never firm on one probe.
	for fam, products := range hits {
		for product, idx := range products {
			return &Analysis{Found: true, Confidence: "tentative", Evidence: idx,
				Detail: "Possible SSTI (" + fam + ") at " + pt.Location + " parameter '" + pt.Name + "': single arithmetic probe evaluated to " + product + " (unconfirmed by second pair)."}
		}
	}
	return nil
}

// productPresent reports whether body contains the product in any common
// numeric rendering: plain, comma-grouped (982,007,569) or float (982007569.0).
// Engines differ in formatting; accepting only the plain form would miss
// real evaluations on formatted output.
func productPresent(body, product string) bool {
	for _, f := range productForms(product) {
		if strings.Contains(body, f) {
			return true
		}
	}
	return false
}

func productForms(product string) []string {
	forms := []string{product, product + ".0"}
	if grouped := commaGroup(product); grouped != product {
		forms = append(forms, grouped)
	}
	return forms
}

func commaGroup(digits string) string {
	neg := strings.HasPrefix(digits, "-")
	if neg {
		digits = digits[1:]
	}
	if len(digits) <= 3 {
		return digits
	}
	var b strings.Builder
	first := len(digits) % 3
	if first == 0 {
		first = 3
	}
	b.WriteString(digits[:first])
	for i := first; i < len(digits); i += 3 {
		b.WriteByte(',')
		b.WriteString(digits[i : i+3])
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func joinProducts(m map[string]int) string {
	var parts []string
	for p := range m {
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}
