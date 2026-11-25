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
			Locations []sarifLoc `json:"locations"`
		}
		results := make([]sarifResult, 0, len(findings))
		for _, f := range findings {
			ruleID := f.RuleID
			if ruleID == "" {
				ruleID = fmt.Sprintf("VEXAR-%d", f.ID)
			}
			lvl := "note"
			switch f.Severity {
			case High:
				lvl = "error"
			case Medium:
				lvl = "warning"
			}
			var r sarifResult
			r.RuleID = ruleID
			r.Level = lvl
			r.Message.Text = fmt.Sprintf("%s: %s", f.Title, f.Detail)
			var loc sarifLoc
			loc.PhysicalLocation.ArtifactLocation.URI = f.URL
			r.Locations = []sarifLoc{loc}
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
							"version": "2.0.0",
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

func escapePipe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
