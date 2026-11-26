package scanner

import (
	"fmt"
	"strings"
)

// OASTCallback describes an out-of-band DNS/HTTP/SMTP interaction correlated
// with a scan probe.
type OASTCallback struct {
	FlowID        int64
	RuleID        string
	Protocol      string
	RemoteAddr    string
	CorrelationID string
	QName         string
	RawQuery      string
}

// PromoteOASTCallback promotes a verified out-of-band callback into a
// high-severity Finding with "certain" confidence when it correlates with an
// active scan probe (via FlowID or RuleID).
func PromoteOASTCallback(sc *Scanner, flowHost, flowURL string, cb OASTCallback) bool {
	if sc == nil || (cb.FlowID <= 0 && cb.RuleID == "") {
		return false
	}
	ruleLower := strings.ToLower(cb.RuleID)
	sev := High
	title := "Confirmed out-of-band interaction (" + strings.ToUpper(cb.Protocol) + ")"
	switch {
	case strings.Contains(ruleLower, "xxe"):
		title = "Confirmed blind XXE via OAST callback"
	case strings.Contains(ruleLower, "ssrf"):
		title = "Confirmed blind SSRF via OAST callback"
	case strings.Contains(ruleLower, "sqli") || strings.Contains(ruleLower, "sql"):
		title = "Confirmed out-of-band SQL injection via OAST callback"
	case strings.Contains(ruleLower, "cmd") || strings.Contains(ruleLower, "rce"):
		title = "Confirmed out-of-band command execution via OAST callback"
	case cb.RuleID != "":
		title = fmt.Sprintf("Confirmed OAST interaction (%s)", cb.RuleID)
	}
	targetDesc := cb.QName
	if targetDesc == "" {
		targetDesc = cb.RawQuery
	}
	if targetDesc == "" {
		targetDesc = cb.CorrelationID
	}
	detail := fmt.Sprintf(
		"Received %s out-of-band callback from %s for correlation %q (%s).",
		strings.ToUpper(cb.Protocol), cb.RemoteAddr, cb.CorrelationID, targetDesc,
	)
	ruleID := cb.RuleID
	if ruleID == "" {
		ruleID = "oast-callback"
	} else if !strings.HasPrefix(ruleID, "oast-") {
		ruleID = "oast-" + ruleID
	}
	return sc.Add(Finding{
		RuleID:           ruleID,
		Severity:         sev,
		Confidence:       "certain",
		ConfidenceReason: fmt.Sprintf("Verified %s callback reached VEXAR OAST listener (%s).", strings.ToUpper(cb.Protocol), cb.RemoteAddr),
		Kind:             "issue",
		Title:            title,
		Detail:           detail,
		Host:             flowHost,
		URL:              flowURL,
		FlowID:           cb.FlowID,
	})
}
