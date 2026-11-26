package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

// AuthRoleSpec specifies credentials/headers representing one authorization role for access-control comparison.
type AuthRoleSpec struct {
	Name          string `json:"name"`
	Cookie        string `json:"cookie,omitempty"`
	Authorization string `json:"authorization,omitempty"`
}

// RoleOutcome captures one role's replay result for a given flow.
type RoleOutcome struct {
	RoleName   string `json:"roleName"`
	StatusCode int    `json:"statusCode"`
	Length     int    `json:"length"`
	DeltaLen   int    `json:"deltaLen"`
	Verdict    string `json:"verdict"` // "SAME_ACCESS" | "DENIED" | "DIFF" | "ERROR"
	Error      string `json:"error,omitempty"`
}

// AuthCompareRow compares baseline access against one or more credentialed roles.
type AuthCompareRow struct {
	FlowID         int64         `json:"flowId"`
	Method         string        `json:"method"`
	URL            string        `json:"url"`
	BaselineStatus int           `json:"baselineStatus"`
	BaselineLen    int           `json:"baselineLen"`
	Outcomes       []RoleOutcome `json:"outcomes"`
}

// RunAuthCompare replays selected flows under alternative auth contexts to surface BOLA/BAC discrepancies.
func (a *App) RunAuthCompare(roles []AuthRoleSpec, flowIDs []int64) ([]AuthCompareRow, error) {
	if len(roles) == 0 {
		return nil, fmt.Errorf("specify at least one role to compare")
	}
	if len(flowIDs) == 0 {
		return nil, fmt.Errorf("select at least one flow ID")
	}
	net := a.GetNetworkSettings()
	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: net.InsecureUpstream,
		UpstreamProxy:    net.UpstreamProxy,
	})

	rows := make([]AuthCompareRow, 0, len(flowIDs))
	for _, id := range flowIDs {
		f, ok := a.store.Get(id)
		if !ok {
			continue
		}
		if err := a.checkTarget(f.Host); err != nil {
			return nil, err
		}
		row := AuthCompareRow{
			FlowID:         f.ID,
			Method:         f.Method,
			URL:            f.URL,
			BaselineStatus: f.StatusCode,
			BaselineLen:    len(f.Response.Body),
		}
		for _, role := range roles {
			modRaw := applyRoleHeaders(f.Request.Raw, role)
			resFlow := sender.Send(context.Background(), modRaw, f.Scheme, f.Host)
			if resFlow.Error != "" {
				row.Outcomes = append(row.Outcomes, RoleOutcome{
					RoleName: role.Name,
					Verdict:  "ERROR",
					Error:    resFlow.Error,
				})
				continue
			}
			rLen := len(resFlow.Response.Body)
			verdict := classifyAccessOutcome(f.StatusCode, len(f.Response.Body), resFlow.StatusCode, rLen)
			row.Outcomes = append(row.Outcomes, RoleOutcome{
				RoleName:   role.Name,
				StatusCode: resFlow.StatusCode,
				Length:     rLen,
				DeltaLen:   rLen - len(f.Response.Body),
				Verdict:    verdict,
			})
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func classifyAccessOutcome(baseStatus, baseLen, testStatus, testLen int) string {
	if testStatus == 401 || testStatus == 403 {
		return "DENIED"
	}
	if testStatus == baseStatus && absInt(testLen-baseLen) <= max(32, baseLen/20) {
		return "SAME_ACCESS"
	}
	return "DIFF"
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func applyRoleHeaders(raw []byte, role AuthRoleSpec) []byte {
	before, after, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	head, body := string(raw), []byte(nil)
	if ok {
		head = string(before)
		body = after
	}
	lines := strings.Split(head, "\r\n")
	var out strings.Builder
	if len(lines) > 0 {
		out.WriteString(lines[0])
		out.WriteString("\r\n")
	}
	for i := 1; i < len(lines); i++ {
		low := strings.ToLower(lines[i])
		if strings.HasPrefix(low, "cookie:") || strings.HasPrefix(low, "authorization:") {
			continue
		}
		if lines[i] != "" {
			out.WriteString(lines[i])
			out.WriteString("\r\n")
		}
	}
	if role.Cookie != "" {
		out.WriteString("Cookie: ")
		out.WriteString(role.Cookie)
		out.WriteString("\r\n")
	}
	if role.Authorization != "" {
		out.WriteString("Authorization: ")
		out.WriteString(role.Authorization)
		out.WriteString("\r\n")
	}
	out.WriteString("\r\n")
	b := []byte(out.String())
	return append(b, body...)
}
