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
	title := "Observed out-of-band OAST interaction (" + strings.ToUpper(cb.Protocol) + ")"
	switch {
	case strings.Contains(ruleLower, "xxe"):
		title = "Observed OAST interaction from blind XXE probe"
	case strings.Contains(ruleLower, "ssrf"):
		title = "Observed OAST interaction from blind SSRF probe"
	case strings.Contains(ruleLower, "sqli") || strings.Contains(ruleLower, "sql"):
		title = "Observed OAST interaction from out-of-band SQL injection probe"
	case strings.Contains(ruleLower, "cmd") || strings.Contains(ruleLower, "rce"):
		title = "Observed OAST interaction from out-of-band command probe"
	case cb.RuleID != "":
		title = fmt.Sprintf("Observed OAST interaction (%s probe context)", cb.RuleID)
	}
	targetDesc := cb.QName
	if targetDesc == "" {
		targetDesc = cb.RawQuery
	}
	if targetDesc == "" {
		targetDesc = cb.CorrelationID
	}
	detail := fmt.Sprintf(
		"Observed %s out-of-band callback from %s for correlation %q (%s). Callback reception proves out-of-band egress or DNS resolution; inferred cause depends on probe context %q.",
		strings.ToUpper(cb.Protocol), cb.RemoteAddr, cb.CorrelationID, targetDesc, cb.RuleID,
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
		ConfidenceReason: fmt.Sprintf("Observed %s callback at VEXAR OAST listener (%s); inferred probe context %q.", strings.ToUpper(cb.Protocol), cb.RemoteAddr, cb.RuleID),
		Kind:             "issue",
		Title:            title,
		Detail:           detail,
		Host:             flowHost,
		URL:              flowURL,
		FlowID:           cb.FlowID,
	})
}
