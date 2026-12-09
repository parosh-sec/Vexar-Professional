package main

import (
	"context"
	"fmt"

	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// AuthRoleSpec specifies credentials/headers representing one authorization role for access-control comparison.
type AuthRoleSpec struct {
	Name            string            `json:"name"`
	Cookie          string            `json:"cookie,omitempty"`
	Authorization   string            `json:"authorization,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	StripHeaders    []string          `json:"stripHeaders,omitempty"`
	Unauthenticated bool              `json:"unauthenticated,omitempty"`
}

// RoleOutcome captures one role's replay result for a given flow.
type RoleOutcome struct {
	RoleName        string `json:"roleName"`
	StatusCode      int    `json:"statusCode"`
	Length          int    `json:"length"`
	DeltaLen        int    `json:"deltaLen"`
	Verdict         string `json:"verdict"` // "SAME_ACCESS" | "DENIED" | "DIFF" | "ERROR"
	Reason          string `json:"reason,omitempty"`
	ResponsePreview string `json:"responsePreview,omitempty"`
	Error           string `json:"error,omitempty"`
}

// AuthCompareRow compares baseline access against one or more credentialed roles.
type AuthCompareRow struct {
	FlowID          int64         `json:"flowId"`
	Method          string        `json:"method"`
	URL             string        `json:"url"`
	BaselineStatus  int           `json:"baselineStatus"`
	BaselineLen     int           `json:"baselineLen"`
	BaselinePreview string        `json:"baselinePreview,omitempty"`
	Outcomes        []RoleOutcome `json:"outcomes"`
}

// RunAuthCompare replays selected flows under alternative auth contexts to surface BOLA/BAC discrepancies.
func (a *App) RunAuthCompare(roles []AuthRoleSpec, flowIDs []int64) ([]AuthCompareRow, error) {
	net := a.GetNetworkSettings()
	sender := proxy.NewSender(proxy.SenderConfig{
		Tool:             "authcompare",
		InsecureUpstream: net.InsecureUpstream,
		UpstreamProxy:    net.UpstreamProxy,
		Middleware:       a.outboundMiddleware(),
	})
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	coreRoles := make([]authcompare.RoleSpec, len(roles))
	for i, r := range roles {
		coreRoles[i] = authcompare.RoleSpec{
			Name:            r.Name,
			Cookie:          r.Cookie,
			Authorization:   r.Authorization,
			Headers:         r.Headers,
			StripHeaders:    r.StripHeaders,
			Unauthenticated: r.Unauthenticated,
		}
	}

	coreRows, err := authcompare.Run(ctx, authcompare.Options{
		Sender:      sender,
		LookupFlow:  a.store.Get,
		CheckTarget: a.checkTarget,
	}, coreRoles, flowIDs)
	if err != nil {
		return nil, err
	}

	rows := make([]AuthCompareRow, len(coreRows))
	for i, r := range coreRows {
		outcomes := make([]RoleOutcome, len(r.Outcomes))
		for j, o := range r.Outcomes {
			outcomes[j] = RoleOutcome{
				RoleName:        o.RoleName,
				StatusCode:      o.StatusCode,
				Length:          o.Length,
				DeltaLen:        o.DeltaLen,
				Verdict:         o.Verdict,
				Reason:          o.Reason,
				ResponsePreview: o.ResponsePreview,
				Error:           o.Error,
			}
		}
		rows[i] = AuthCompareRow{
			FlowID:          r.FlowID,
			Method:          r.Method,
			URL:             r.URL,
			BaselineStatus:  r.BaselineStatus,
			BaselineLen:     r.BaselineLen,
			BaselinePreview: r.BaselinePreview,
			Outcomes:        outcomes,
		}
	}
	if a.scanner != nil {
		for _, lead := range authcompare.RowsToLeads(coreRows, func(id int64) string {
			if fl, ok := a.store.Get(id); ok {
				return fl.Host
			}
			return ""
		}) {
			a.scanner.Add(scanner.Finding{
				RuleID:           "authcompare.bola",
				Severity:         scanner.High,
				Confidence:       "firm",
				ConfidenceReason: lead.Reason,
				Kind:             "issue",
				Title:            lead.Title,
				Detail:           lead.Detail,
				Host:             lead.Host,
				URL:              lead.URL,
				FlowID:           lead.FlowID,
			})
		}
	}
	return rows, nil
}

// RunIDORProbe checks selected flows for IDOR/BOLA by perturbing numeric identifiers
// and automatically records verified leads in the scanner findings table.
func (a *App) RunIDORProbe(flowIDs []int64) (int, error) {
	if len(flowIDs) == 0 {
		return 0, fmt.Errorf("select at least one flow ID to probe for IDOR")
	}
	net := a.GetNetworkSettings()
	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: net.InsecureUpstream,
		UpstreamProxy:    net.UpstreamProxy,
		Middleware:       a.outboundMiddleware(),
	})
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	leads, err := authcompare.DetectIDOR(ctx, authcompare.Options{
		Sender:      sender,
		LookupFlow:  a.store.Get,
		CheckTarget: a.checkTarget,
	}, flowIDs)
	if err != nil {
		return 0, err
	}
	added := 0
	if a.scanner != nil {
		for _, lead := range leads {
			if a.scanner.Add(scanner.Finding{
				RuleID:           "authcompare.idor",
				Severity:         scanner.High,
				Confidence:       "firm",
				ConfidenceReason: lead.Reason,
				Kind:             "issue",
				Title:            lead.Title,
				Detail:           lead.Detail,
				Host:             lead.Host,
				URL:              lead.URL,
				FlowID:           lead.FlowID,
			}) {
				added++
			}
		}
	}
	if added > 0 {
		a.emit("scanner:changed", int64(0))
	}
	return added, nil
}
