package activescan

import (
	"context"
	"encoding/xml"
	"net/http"
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

// xmlUnits records byte spans inside an XML body that can take a payload: text
// nodes and quoted attribute values. Offsets let a probe splice one value
// without re-serialising (and therefore reordering) the document.
type xmlUnit struct {
	label string
	start int
	end   int
}

var (
	xmlAttrRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_:.\-]*)\s*=\s*"([^"]{1,200})"`)
	xmlTextRe = regexp.MustCompile(`>([^<>]{1,200})<`)
)

// xmlUnitsInBody finds injectable values in an XML/SOAP body.
func xmlUnitsInBody(body []byte) []xmlUnit {
	s := string(body)
	var units []xmlUnit
	for _, m := range xmlAttrRe.FindAllStringSubmatchIndex(s, 100) {
		name := strings.ToLower(s[m[2]:m[3]])
		// Namespace/version declarations are structural, not application input.
		if strings.HasPrefix(name, "xmlns") || name == "version" || name == "encoding" || name == "standalone" {
			continue
		}
		start, end := m[4], m[5]
		units = append(units, xmlUnit{label: "xml@" + s[m[2]:m[3]], start: start, end: end})
	}
	for _, m := range xmlTextRe.FindAllStringSubmatchIndex(s, 100) {
		start, end := m[2], m[3]
		val := strings.TrimSpace(s[start:end])
		if val == "" {
			continue
		}
		units = append(units, xmlUnit{label: "xml:text", start: start, end: end})
	}
	return units
}

// escapeXMLValue keeps the injected value well-formed so the parser still
// reaches the vulnerable code path instead of rejecting the document.
func escapeXMLValue(v string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(v))
	return b.String()
}

// spliceBytes replaces body[start:end] with repl.
func spliceBytes(body []byte, start, end int, repl string) []byte {
	out := make([]byte, 0, len(body)-(end-start)+len(repl))
	out = append(out, body[:start]...)
	out = append(out, repl...)
	out = append(out, body[end:]...)
	return out
}

// collectXMLPoints builds insertion points for an XML or SOAP body.
func collectXMLPoints(baseReq *http.Request, baseBody []byte) []insertionPoint {
	units := xmlUnitsInBody(baseBody)
	pts := make([]insertionPoint, 0, len(units))
	for _, u := range units {
		u := u
		pts = append(pts, insertionPoint{
			label: u.label,
			where: "xml",
			orig:  string(baseBody[u.start:u.end]),
			build: func(value string) []byte {
				return proxy.SerializeRequest(baseReq.Clone(context.Background()), spliceBytes(baseBody, u.start, u.end, escapeXMLValue(value)))
			},
		})
	}
	return pts
}

// rawBodyPoint lets checks probe bodies that have no structured parser: plain
// text, GraphQL documents, proprietary payloads and unknown content types.
func rawBodyPoint(baseReq *http.Request, baseBody []byte) insertionPoint {
	return insertionPoint{
		label: "(body)",
		where: "body",
		orig:  string(baseBody),
		build: func(value string) []byte {
			return proxy.SerializeRequest(baseReq.Clone(context.Background()), []byte(value))
		},
	}
}

// isXMLContentType reports whether the request body should be treated as XML.
func isXMLContentType(ct string) bool {
	return strings.Contains(ct, "xml") || strings.Contains(ct, "soap")
}

// hasStructuredBody reports whether an existing parser already covers the body,
// so a raw whole-body point would only duplicate it.
func hasStructuredBody(ct string) bool {
	return strings.Contains(ct, "x-www-form-urlencoded") ||
		strings.Contains(ct, "multipart/form-data") ||
		strings.Contains(ct, "json") ||
		isXMLContentType(ct)
}
