package main

import (
	"net"
	"strings"
)

// PassiveAuditResult reports counts produced by an on-demand passive scan pass.
type PassiveAuditResult struct {
	FlowsInspected int `json:"flowsInspected"`
	FindingsBefore int `json:"findingsBefore"`
	FindingsAfter  int `json:"findingsAfter"`
	NewFindings    int `json:"newFindings"`
}

func sameAuditHost(authority, targetHost string) bool {
	if strings.EqualFold(authority, targetHost) {
		return true
	}
	aHost, aPort := hostOnlyApp(authority), ""
	tHost, tPort := hostOnlyApp(targetHost), ""
	if _, p, err := net.SplitHostPort(authority); err == nil {
		aPort = p
	}
	if _, p, err := net.SplitHostPort(targetHost); err == nil {
		tPort = p
	}
	if aPort != "" && tPort != "" && aPort != tPort {
		return false
	}
	return strings.EqualFold(strings.TrimPrefix(strings.ToLower(aHost), "www."), strings.TrimPrefix(strings.ToLower(tHost), "www."))
}

// RunPassiveAudit executes passive checks and custom matching rules across
// captured flows matching seedOrHost (or configured targets if blank) without
// sending any network requests.
func (a *App) RunPassiveAudit(seedOrHost string) (PassiveAuditResult, error) {
	if a.store == nil || a.scanner == nil {
		return PassiveAuditResult{}, nil
	}
	host := strings.TrimSpace(seedOrHost)
	if strings.Contains(host, "://") {
		if idx := strings.Index(host, "://"); idx >= 0 {
			rest := host[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			host = rest
		}
	}
	before := len(a.scanner.Findings())
	flows := a.store.Snapshot()
	matcher := a.targetMatcher()
	inspected := 0
	a.resetCrawlTaskLog("scanner-passive", seedOrHost, "passive-audit")
	for _, f := range flows {
		if f == nil {
			continue
		}
		if host != "" {
			if !sameAuditHost(f.Host, host) {
				continue
			}
		} else if matcher != nil {
			h := hostOnlyApp(f.Host)
			if !matcher(h) && !matcher(strings.TrimPrefix(strings.ToLower(h), "www.")) {
				continue
			}
		}
		prevN := len(a.scanner.Findings())
		a.scanner.Inspect(f)
		added := max(0, len(a.scanner.Findings())-prevN)
		a.recordCrawlTaskEntry("scanner-passive", "passive", f, added)
		inspected++
	}
	after := len(a.scanner.Findings())
	res := PassiveAuditResult{
		FlowsInspected: inspected,
		FindingsBefore: before,
		FindingsAfter:  after,
		NewFindings:    max(0, after-before),
	}
	a.finishCrawlTaskProgress("scanner-passive", "completed", "passive-audit", inspected, res.NewFindings)
	a.emit("scanner:changed", nil)
	return res, nil
}
