package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"
)

// ExportReport formats findings into "html", "markdown", or "sarif" (v2.1.0).
func ExportReport(findings []Finding, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "markdown", "md":
		var b strings.Builder
		b.WriteString("# VEXAR Security Assessment Report\n\n")
		fmt.Fprintf(&b, "Generated: %s | Total Findings: %d\n\n", time.Now().UTC().Format(time.RFC3339), len(findings))
		b.WriteString("| # | Severity | Title | Host | URL | Status |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, f := range findings {
			st := string(f.Status)
			if st == "" {
				st = "new"
			}
			fmt.Fprintf(&b, "| %d | %s | %s | %s | `%s` | %s |\n",
				f.ID, strings.ToUpper(string(f.Severity)), escapePipe(f.Title), escapePipe(f.Host), escapePipe(f.URL), st)
		}
		b.WriteString("\n## Finding Details\n\n")
		for _, f := range findings {
			fmt.Fprintf(&b, "### [%s] %s\n- **Host**: `%s`\n- **URL**: `%s`\n- **Flow ID**: #%d\n\n%s\n\n",
				strings.ToUpper(string(f.Severity)), f.Title, f.Host, f.URL, f.FlowID, f.Detail)
		}
		return b.String(), nil

	case "html":
		var b strings.Builder
		b.WriteString("<!doctype html><html><head><meta charset='utf-8'><title>VEXAR Report</title>")
		b.WriteString("<style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#1f2328}table{width:100%;border-collapse:collapse;margin:16px 0}th,td{border:1px solid #d0d7de;padding:8px;text-align:left;font-size:13px}th{background:#f6f8fa}.high{color:#cf222e;font-weight:700}.medium{color:#9a6700;font-weight:700}</style></head><body>")
		b.WriteString("<h1>VEXAR Security Assessment Report</h1>")
		fmt.Fprintf(&b, "<p>Generated: %s &middot; Findings: %d</p>", html.EscapeString(time.Now().UTC().Format(time.RFC3339)), len(findings))
		b.WriteString("<table><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>URL</th><th>Detail</th></tr></thead><tbody>")
		for _, f := range findings {
			fmt.Fprintf(&b, "<tr><td>#%d</td><td class='%s'>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>",
				f.ID, html.EscapeString(string(f.Severity)), html.EscapeString(strings.ToUpper(string(f.Severity))),
				html.EscapeString(f.Title), html.EscapeString(f.URL), html.EscapeString(f.Detail))
		}
		b.WriteString("</tbody></table></body></html>")
		return b.String(), nil

	case "sarif":
		type sarifRule struct {
			ID               string `json:"id"`
			Name             string `json:"name"`
			ShortDescription struct {
				Text string `json:"text"`
			} `json:"shortDescription"`
			DefaultConfiguration struct {
				Level string `json:"level"`
			} `json:"defaultConfiguration"`
			Properties struct {
				Tags             []string `json:"tags,omitempty"`
				SecuritySeverity string   `json:"security-severity,omitempty"`
			} `json:"properties"`
		}
		type sarifLoc struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
			} `json:"physicalLocation"`
		}
		type sarifResult struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations           []sarifLoc        `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
			Properties          map[string]any    `json:"properties,omitempty"`
		}
		ruleSeen := make(map[string]bool)
		rules := make([]sarifRule, 0)
		results := make([]sarifResult, 0, len(findings))
		for _, f := range findings {
			ruleID := f.RuleID
			if ruleID == "" {
				ruleID = fmt.Sprintf("VEXAR-%d", f.ID)
			}
			cwe := inferCWE(ruleID, f.Title)
			lvl := "note"
			secScore := "1.0"
			switch f.Severity {
			case Critical:
				lvl = "error"
				secScore = "9.5"
			case High:
				lvl = "error"
				secScore = "8.0"
			case Medium:
				lvl = "warning"
				secScore = "5.5"
			case Low:
				secScore = "3.0"
			}
			if !ruleSeen[ruleID] {
				ruleSeen[ruleID] = true
				var sr sarifRule
				sr.ID = ruleID
				sr.Name = f.Title
				sr.ShortDescription.Text = f.Title
				sr.DefaultConfiguration.Level = lvl
				sr.Properties.Tags = []string{"security"}
				sr.Properties.SecuritySeverity = secScore
				if cwe != "" {
					sr.Properties.Tags = append(sr.Properties.Tags, cwe)
				}
				rules = append(rules, sr)
			}
			var r sarifResult
			r.RuleID = ruleID
			r.Level = lvl
			r.Message.Text = fmt.Sprintf("%s: %s", f.Title, f.Detail)
			var loc sarifLoc
			loc.PhysicalLocation.ArtifactLocation.URI = f.URL
			r.Locations = []sarifLoc{loc}
			r.PartialFingerprints = map[string]string{
				"vexar/v1": fmt.Sprintf("%s|%s|%s", ruleID, f.Host, f.URL),
			}
			props := map[string]any{
				"severity": f.Severity,
				"host":     f.Host,
				"flowId":   f.FlowID,
			}
			if cwe != "" {
				props["cwe"] = cwe
			}
			if f.Confidence != "" {
				props["confidence"] = f.Confidence
			}
			if f.ScanTrafficID > 0 {
				props["scanTrafficId"] = f.ScanTrafficID
			}
			if len(f.EvidenceIDs) > 0 {
				props["evidenceIds"] = f.EvidenceIDs
			}
			if f.Status != "" {
				props["status"] = f.Status
			}
			if f.Occurrences > 1 {
				props["occurrences"] = f.Occurrences
			}
			r.Properties = props
			results = append(results, r)
		}
		doc := map[string]any{
			"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
			"version": "2.1.0",
			"runs": []any{
				map[string]any{
					"tool": map[string]any{
						"driver": map[string]any{
							"name":    "VEXAR Professional",
							"version": "2.2.0",
							"rules":   rules,
						},
					},
					"results": results,
				},
			},
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return "", err
		}
		return buf.String(), nil

	default:
		return "", fmt.Errorf("unsupported export format %q (use html, markdown, or sarif)", format)
	}
}

func inferCWE(ruleID, title string) string {
	s := strings.ToLower(ruleID + " " + title)
	switch {
	case strings.Contains(s, "sql"):
		return "CWE-89"
	case strings.Contains(s, "nosql"):
		return "CWE-943"
	case strings.Contains(s, "xss") || strings.Contains(s, "reflected"):
		return "CWE-79"
	case strings.Contains(s, "command") || strings.Contains(s, "rce"):
		return "CWE-78"
	case strings.Contains(s, "template") || strings.Contains(s, "ssti"):
		return "CWE-1336"
	case strings.Contains(s, "traversal") || strings.Contains(s, "lfi"):
		return "CWE-22"
	case strings.Contains(s, "ssrf"):
		return "CWE-918"
	case strings.Contains(s, "xxe") || strings.Contains(s, "xml"):
		return "CWE-611"
	case strings.Contains(s, "crlf"):
		return "CWE-113"
	case strings.Contains(s, "cors"):
		return "CWE-942"
	case strings.Contains(s, "redirect"):
		return "CWE-601"
	case strings.Contains(s, "jwt"):
		return "CWE-347"
	case strings.Contains(s, "oauth"):
		return "CWE-352"
	case strings.Contains(s, "smuggl"):
		return "CWE-444"
	case strings.Contains(s, "cache"):
		return "CWE-444"
	case strings.Contains(s, "idor") || strings.Contains(s, "bola"):
		return "CWE-639"
	case strings.Contains(s, "prototype"):
		return "CWE-1321"
	case strings.Contains(s, "cswsh") || strings.Contains(s, "websocket"):
		return "CWE-1385"
	case strings.Contains(s, "host"):
		return "CWE-640"
	case strings.Contains(s, "session") || strings.Contains(s, "entropy"):
		return "CWE-330"
	case strings.Contains(s, "query string") || strings.Contains(s, "url"):
		return "CWE-598"
	default:
		return ""
	}
}

func escapePipe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
