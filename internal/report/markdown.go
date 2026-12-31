// Package report formats captured security findings and HTTP evidence into
// redacted, submission-ready Markdown reports for bug-bounty triage.
package report

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/scanner"
)

const maxExcerptBytes = 2000

// EvidenceInput holds optional HTTP artifacts associated with a finding.
type EvidenceInput struct {
	Scheme          string
	Host            string
	RawRequest      string
	RawResponse     string
	BaselineExcerpt string
}

// FormatFindingMarkdown renders a HackerOne/Bugcrowd-ready Markdown PoC report
// for f with credentials and session headers redacted to <SESSION>.
func FormatFindingMarkdown(f scanner.Finding, ev EvidenceInput) string {
	sev := strings.ToUpper(string(f.Severity))
	if sev == "" {
		sev = "INFO"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", sev, safeOneLine(f.Title))

	b.WriteString("## Summary\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Severity | %s |\n", sev)
	if f.Confidence != "" {
		fmt.Fprintf(&b, "| Confidence | %s |\n", safeOneLine(f.Confidence))
	}
	status := string(f.Status)
	if status == "" {
		status = "new"
	}
	fmt.Fprintf(&b, "| Status | %s |\n", safeOneLine(status))
	if f.RuleID != "" {
		fmt.Fprintf(&b, "| Rule ID | `%s` |\n", safeOneLine(f.RuleID))
	}
	if f.Host != "" {
		fmt.Fprintf(&b, "| Host | `%s` |\n", safeOneLine(f.Host))
	}
	if f.URL != "" {
		fmt.Fprintf(&b, "| URL | `%s` |\n", safeOneLine(f.URL))
	}
	if param := extractParamHint(f.URL); param != "" {
		fmt.Fprintf(&b, "| Parameter(s) | `%s` |\n", safeOneLine(param))
	}
	if f.Kind != "" {
		fmt.Fprintf(&b, "| Source / Kind | %s |\n", safeOneLine(f.Kind))
	}
	if f.FlowID > 0 {
		fmt.Fprintf(&b, "| Flow ID | #%d |\n", f.FlowID)
	}
	if f.ScanTrafficID > 0 {
		fmt.Fprintf(&b, "| Scan Tx ID | #%d |\n", f.ScanTrafficID)
	}
	if f.Occurrences > 1 {
		fmt.Fprintf(&b, "| Occurrences | %d |\n", f.Occurrences)
	}
	b.WriteString("\n")

	b.WriteString("## Description\n\n")
	if strings.TrimSpace(f.Detail) != "" {
		b.WriteString(strings.TrimSpace(f.Detail))
		b.WriteString("\n\n")
	} else {
		b.WriteString("Issue recorded by VEXAR Professional; add concise business-impact context before submitting.\n\n")
	}
	if strings.TrimSpace(f.ConfidenceReason) != "" && strings.TrimSpace(f.ConfidenceReason) != strings.TrimSpace(f.Detail) {
		fmt.Fprintf(&b, "**Confidence Rationale:** %s\n\n", strings.TrimSpace(f.ConfidenceReason))
	}
	if isOASTFinding(f) {
		b.WriteString("**Out-of-Band Callback:** This finding references an OAST interaction. Attach the correlated DNS/HTTP callback log entry and timestamp from the OAST panel before submission.\n\n")
	}

	b.WriteString("## Steps to Reproduce\n\n")
	redactedReq := RedactHTTPMessage(ev.RawRequest)
	scheme := strings.TrimSpace(ev.Scheme)
	host := strings.TrimSpace(ev.Host)
	if host == "" {
		host = f.Host
	}
	if scheme == "" {
		if u, err := url.Parse(f.URL); err == nil && u.Scheme != "" {
			scheme = u.Scheme
		} else {
			scheme = "https"
		}
	}
	if curl := buildRedactedCurl(redactedReq, scheme, host, f.URL); curl != "" {
		b.WriteString("Replace `<SESSION>` with a valid authorized test session and run:\n\n")
		b.WriteString("```bash\n")
		b.WriteString(curl)
		b.WriteString("\n```\n\n")
	} else if f.URL != "" {
		fmt.Fprintf(&b, "Send an authorized request to `%s` and verify the response matches the evidence below.\n\n", safeOneLine(f.URL))
	} else {
		b.WriteString("No HTTP request evidence is attached to this finding.\n\n")
	}

	if strings.TrimSpace(ev.BaselineExcerpt) != "" {
		b.WriteString("## Baseline Excerpt\n\n```text\n")
		b.WriteString(truncateExcerpt(strings.TrimSpace(RedactHTTPMessage(ev.BaselineExcerpt))))
		b.WriteString("\n```\n\n")
	}

	if redactedReq != "" {
		b.WriteString("## HTTP Request (Redacted)\n\n```http\n")
		b.WriteString(truncateExcerpt(strings.TrimSpace(redactedReq)))
		b.WriteString("\n```\n\n")
	}

	if strings.TrimSpace(ev.RawResponse) != "" {
		b.WriteString("## HTTP Response Excerpt (Redacted)\n\n```http\n")
		b.WriteString(truncateExcerpt(strings.TrimSpace(RedactHTTPMessage(ev.RawResponse))))
		b.WriteString("\n```\n\n")
	}

	b.WriteString("## Remediation\n\n")
	b.WriteString(remediationHint(f))
	b.WriteString("\n")
	return b.String()
}

// RedactHTTPMessage masks authentication headers, cookies, Set-Cookie, and
// common API token headers inside a raw HTTP request or response.
func RedactHTTPMessage(raw string) string {
	if raw == "" {
		return ""
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, hasBody := strings.Cut(norm, "\n\n")
	lines := strings.Split(head, "\n")
	for i, ln := range lines {
		if i == 0 {
			continue
		}
		name, val, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(name))
		switch low {
		case "authorization", "proxy-authorization":
			trimmed := strings.TrimSpace(val)
			if sp := strings.IndexByte(trimmed, ' '); sp > 0 {
				lines[i] = fmt.Sprintf("%s: %s <SESSION>", name, trimmed[:sp])
			} else {
				lines[i] = fmt.Sprintf("%s: <SESSION>", name)
			}
		case "cookie", "set-cookie", "x-api-key", "x-auth-token", "api-key", "x-csrf-token", "x-xsrf-token":
			lines[i] = fmt.Sprintf("%s: <SESSION>", name)
		}
	}
	if hasBody {
		return strings.Join(lines, "\n") + "\n\n" + body
	}
	return strings.Join(lines, "\n")
}

func buildRedactedCurl(redactedReq, scheme, host, fallbackURL string) string {
	if strings.TrimSpace(redactedReq) == "" {
		if fallbackURL == "" {
			return ""
		}
		return "curl -i -sS " + shellQuote(fallbackURL)
	}
	head, body, _ := strings.Cut(strings.ReplaceAll(redactedReq, "\r\n", "\n"), "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return ""
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return ""
	}
	method := strings.ToUpper(parts[0])
	target := parts[1]
	reqHost := host
	var hdrLines []string
	for _, ln := range lines[1:] {
		name, val, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(name)
		v := strings.TrimSpace(val)
		low := strings.ToLower(key)
		if low == "host" {
			if v != "" {
				reqHost = v
			}
			continue
		}
		if low == "content-length" || low == "connection" || low == "accept-encoding" {
			continue
		}
		hdrLines = append(hdrLines, fmt.Sprintf("-H %s", shellQuote(key+": "+v)))
	}
	fullURL := target
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		if reqHost == "" {
			fullURL = fallbackURL
		} else {
			if scheme == "" {
				scheme = "https"
			}
			if !strings.HasPrefix(target, "/") {
				target = "/" + target
			}
			fullURL = scheme + "://" + reqHost + target
		}
	}
	if fullURL == "" {
		return ""
	}
	args := []string{"curl -i -sS"}
	if method != "GET" {
		args = append(args, "-X "+shellQuote(method))
	}
	args = append(args, hdrLines...)
	if strings.TrimSpace(body) != "" {
		args = append(args, "--data-raw "+shellQuote(strings.TrimSpace(body)))
	}
	args = append(args, shellQuote(fullURL))
	return strings.Join(args, " \\\n  ")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func truncateExcerpt(s string) string {
	if len(s) <= maxExcerptBytes {
		return s
	}
	return s[:maxExcerptBytes] + fmt.Sprintf("\n\n... [truncated; %d more bytes]", len(s)-maxExcerptBytes)
}

func safeOneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}

func extractParamHint(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

func isOASTFinding(f scanner.Finding) bool {
	s := strings.ToLower(f.RuleID + " " + f.Title + " " + f.Detail + " " + f.ConfidenceReason)
	return strings.Contains(s, "oast") || strings.Contains(s, "out-of-band") || strings.Contains(s, "blind callback")
}

func remediationHint(f scanner.Finding) string {
	s := strings.ToLower(f.RuleID + " " + f.Title)
	switch {
	case strings.Contains(s, "sqli") || strings.Contains(s, "sql"):
		return "- Use parameterized queries / prepared statements and strict server-side input validation."
	case strings.Contains(s, "xss"):
		return "- Contextually encode untrusted output, avoid dangerous DOM sinks, and enforce a strict Content Security Policy."
	case strings.Contains(s, "ssrf"):
		return "- Enforce an explicit allowlist of destination schemes/hosts and block loopback, link-local, and cloud metadata IPs after DNS resolution."
	case strings.Contains(s, "cmd") || strings.Contains(s, "command") || strings.Contains(s, "code"):
		return "- Avoid invoking a shell or dynamic code evaluator with user input; pass arguments directly via safe APIs and validate against an allowlist."
	case strings.Contains(s, "bola") || strings.Contains(s, "idor") || strings.Contains(s, "auth"):
		return "- Enforce object-level and role-level authorization checks server-side on every request using the authenticated principal."
	case strings.Contains(s, "redirect"):
		return "- Validate redirect targets against a strict allowlist of relative paths or approved origins."
	case strings.Contains(s, "cors"):
		return "- Explicitly allowlist trusted origins and never reflect arbitrary `Origin` headers with `Access-Control-Allow-Credentials: true`."
	default:
		return "- Validate and enforce security controls server-side, apply least privilege, and add a regression test covering this behavior."
	}
}
