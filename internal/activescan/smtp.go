package activescan

import (
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

var smtpHeaderInjectionCheck = Check{
	ID:        "smtp_header_injection",
	Title:     "SMTP header injection",
	VulnClass: "smtp-header-injection",
	Severity:  scanner.Medium,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON,
	},
	PointFilter: func(pt InsertionPoint) bool {
		return isMailParam(pt.Name)
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "smtp_crlf", Payloads: []string{
			"vx@example.invalid%0d%0aBcc: vxsmtp_991827@{{OAST}}",
			"vx@example.invalid%0aBcc: vxsmtp_991827@{{OAST}}",
			"vx@example.invalid%0d%0aX-Vexar-SMTP: vxsmtp_991827",
		}},
		{Level: 1, Role: "smtp_crlf", Append: true, Payloads: []string{
			"%0d%0aBcc: vxsmtp_991827@{{OAST}}",
			"%0aX-Vexar-SMTP: vxsmtp_991827",
		}},
		{Level: 2, Role: "smtp_crlf", Raw: true, Payloads: []string{
			"vx@example.invalid\r\nBcc: vxsmtp_991827@{{OAST}}",
			"vx@example.invalid\nBcc: vxsmtp_991827@{{OAST}}",
			"vx@example.invalid\r\nSubject: vxsmtp_991827",
		}},
	},
	Analyze: analyzeSMTPHeaderInjection,
}

func isMailParam(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{
		"email", "mail", "to", "from", "cc", "bcc",
		"reply", "subject", "sender", "recipient", "contact", "feedback",
	} {
		if n == kw || strings.Contains(n, kw) {
			return true
		}
	}
	return false
}

func analyzeSMTPHeaderInjection(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if !isMailParam(pt.Name) {
		return nil
	}
	baseBody := bodyOf(base)

	smtpErrors := []string{
		"SMTPRecipientsRefused",
		"SMTPException",
		"SMTPDataError",
		"PHPMailer",
		"550 ",
		"553 ",
		"554 ",
		"header injection",
		"newline in header",
	}

	for g, grp := range defs {
		if grp.Role != "smtp_crlf" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			if !strings.Contains(baseBody, "X-Vexar-SMTP: vxsmtp_991827") &&
				(strings.Contains(body, "X-Vexar-SMTP: vxsmtp_991827") ||
					strings.Contains(body, "Subject: vxsmtp_991827") ||
					strings.Contains(body, "Bcc: vxsmtp_991827")) {
				return &Analysis{
					Found:      true,
					Confidence: "firm",
					Evidence:   flatIndex(groups, g, i),
					Detail:     "SMTP header injection signal at " + pt.Location + " parameter '" + pt.Name + "': injected mail header appeared in mail/debug output.",
				}
			}
			for _, sig := range smtpErrors {
				if !strings.Contains(baseBody, sig) && strings.Contains(body, sig) {
					return &Analysis{
						Found:      true,
						Confidence: "tentative",
						Evidence:   flatIndex(groups, g, i),
						Detail:     "Potential SMTP header injection at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " triggered mail error " + strconv.Quote(sig) + ".",
					}
				}
			}
		}
	}
	return nil
}
