// Package authcompare replays captured HTTP flows under alternative
// authentication contexts to surface BOLA, IDOR, and broken access control.
package authcompare

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/vexar/vexar/internal/proxy"
)

const previewMaxBytes = 2048

// defaultAuthHeaders are stripped automatically for unauthenticated roles or
// whenever they are omitted without explicit custom overrides.
var defaultAuthHeaders = map[string]bool{
	"cookie":              true,
	"cookie2":             true,
	"authorization":       true,
	"x-api-key":           true,
	"api-key":             true,
	"x-auth-token":        true,
	"x-access-token":      true,
	"x-session-token":     true,
	"x-token":             true,
	"x-csrf-token":        true,
	"x-xsrf-token":        true,
	"proxy-authorization": true,
}

// RoleSpec defines one authorization role used when replaying flows.
type RoleSpec struct {
	Name            string            `json:"name"`
	Cookie          string            `json:"cookie,omitempty"`
	Authorization   string            `json:"authorization,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	StripHeaders    []string          `json:"stripHeaders,omitempty"`
	Unauthenticated bool              `json:"unauthenticated,omitempty"`
}

// Outcome captures one role's replay result for a given flow.
type Outcome struct {
	RoleName        string `json:"roleName"`
	StatusCode      int    `json:"statusCode"`
	Length          int    `json:"length"`
	DeltaLen        int    `json:"deltaLen"`
	Verdict         string `json:"verdict"` // "SAME_ACCESS" | "DENIED" | "DIFF" | "ERROR"
	Reason          string `json:"reason,omitempty"`
	ResponsePreview string `json:"responsePreview,omitempty"`
	Error           string `json:"error,omitempty"`
}

// Row compares baseline access against one or more credentialed/unauthenticated roles.
type Row struct {
	FlowID          int64     `json:"flowId"`
	Method          string    `json:"method"`
	URL             string    `json:"url"`
	BaselineStatus  int       `json:"baselineStatus"`
	BaselineLen     int       `json:"baselineLen"`
	BaselinePreview string    `json:"baselinePreview,omitempty"`
	Outcomes        []Outcome `json:"outcomes"`
}

// Options configures a batch Auth Compare run.
type Options struct {
	Sender      *proxy.Sender
	LookupFlow  func(id int64) (*proxy.Flow, bool)
	CheckTarget func(host string) error
	OnReplay    func(role RoleSpec, baseline *proxy.Flow, result *proxy.Flow)
	// RefreshRole, when set, is called once per role if a replay receives 401/403
	// so rotating tokens or CSRF headers can be refreshed cleanly.
	RefreshRole func(ctx context.Context, role RoleSpec) (RoleSpec, error)
}

// Run replays the specified flow IDs across each role and compares responses.
func Run(ctx context.Context, opts Options, roles []RoleSpec, flowIDs []int64) ([]Row, error) {
	if len(roles) == 0 {
		return nil, fmt.Errorf("specify at least one role to compare")
	}
	if len(flowIDs) == 0 {
		return nil, fmt.Errorf("select at least one flow ID")
	}
	if opts.LookupFlow == nil {
		return nil, fmt.Errorf("flow lookup function is required")
	}
	if opts.Sender == nil {
		opts.Sender = proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true})
	}
	if ctx == nil {
		ctx = context.Background()
	}

	rows := make([]Row, 0, len(flowIDs))
	for _, id := range flowIDs {
		if err := ctx.Err(); err != nil {
			return rows, err
		}
		f, ok := opts.LookupFlow(id)
		if !ok || f == nil {
			continue
		}
		if opts.CheckTarget != nil {
			if err := opts.CheckTarget(f.Host); err != nil {
				return nil, err
			}
		}
		baseBody := f.Response.Body
		row := Row{
			FlowID:          f.ID,
			Method:          f.Method,
			URL:             f.URL,
			BaselineStatus:  f.StatusCode,
			BaselineLen:     len(baseBody),
			BaselinePreview: truncatePreview(f.Response.DecodedBody()),
			Outcomes:        make([]Outcome, 0, len(roles)),
		}
		for _, role := range roles {
			if err := ctx.Err(); err != nil {
				return rows, err
			}
			activeRole := role
			modRaw := ApplyRoleHeaders(f.Request.Raw, activeRole)
			resFlow := opts.Sender.SendWithOptions(ctx, modRaw, f.Scheme, f.Host, proxy.SendOptions{
				SkipSession: true,
			})
			if opts.RefreshRole != nil && !activeRole.Unauthenticated && resFlow != nil && (resFlow.StatusCode == 401 || resFlow.StatusCode == 403) {
				if refreshed, rerr := opts.RefreshRole(ctx, activeRole); rerr == nil {
					activeRole = refreshed
					modRaw = ApplyRoleHeaders(f.Request.Raw, activeRole)
					resFlow = opts.Sender.SendWithOptions(ctx, modRaw, f.Scheme, f.Host, proxy.SendOptions{
						SkipSession: true,
					})
				}
			}
			if opts.OnReplay != nil {
				opts.OnReplay(activeRole, f, resFlow)
			}
			if resFlow == nil || resFlow.Error != "" {
				errMsg := "request failed"
				if resFlow != nil {
					errMsg = resFlow.Error
				}
				row.Outcomes = append(row.Outcomes, Outcome{
					RoleName: role.Name,
					Verdict:  "ERROR",
					Reason:   errMsg,
					Error:    errMsg,
				})
				continue
			}
			rBody := resFlow.Response.Body
			verdict, reason := ClassifyCrossRoleOutcome(f.StatusCode, f.Response.DecodedBody(), resFlow.StatusCode, resFlow.Response.DecodedBody())
			row.Outcomes = append(row.Outcomes, Outcome{
				RoleName:        role.Name,
				StatusCode:      resFlow.StatusCode,
				Length:          len(rBody),
				DeltaLen:        len(rBody) - len(baseBody),
				Verdict:         verdict,
				Reason:          reason,
				ResponsePreview: truncatePreview(resFlow.Response.DecodedBody()),
			})
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// ClassifyOutcome compares a replay status/body against baseline status/body.
// When both bodies are valid JSON, structural schema equivalence is preferred over raw byte length.
func ClassifyOutcome(baseStatus int, baseBody []byte, testStatus int, testBody []byte) (verdict string, reason string) {
	if testStatus == 401 || testStatus == 403 {
		return "DENIED", fmt.Sprintf("HTTP %d rejected access", testStatus)
	}
	if testStatus != baseStatus {
		return "DIFF", fmt.Sprintf("status changed %d -> %d", baseStatus, testStatus)
	}

	var baseJSON, testJSON any
	baseIsJSON := len(bytes.TrimSpace(baseBody)) > 0 && json.Unmarshal(baseBody, &baseJSON) == nil
	testIsJSON := len(bytes.TrimSpace(testBody)) > 0 && json.Unmarshal(testBody, &testJSON) == nil
	if baseIsJSON && testIsJSON {
		baseSig := jsonShape(baseJSON)
		testSig := jsonShape(testJSON)
		if baseSig == testSig {
			return "SAME_ACCESS", fmt.Sprintf("HTTP %d and JSON schema match baseline", testStatus)
		}
		return "DIFF", fmt.Sprintf("HTTP %d matches, but JSON structure differs", testStatus)
	}
	if baseIsJSON != testIsJSON {
		return "DIFF", fmt.Sprintf("HTTP %d matches, but content format changed (JSON vs non-JSON)", testStatus)
	}

	baseLen := len(baseBody)
	testLen := len(testBody)
	if absInt(testLen-baseLen) <= max(32, baseLen/20) {
		return "SAME_ACCESS", fmt.Sprintf("HTTP %d and body size within tolerance (%d vs %d B)", testStatus, testLen, baseLen)
	}
	return "DIFF", fmt.Sprintf("HTTP %d matches, body length shifted (%d vs %d B)", testStatus, testLen, baseLen)
}

// ClassifyCrossRoleOutcome compares a different role's replay of the SAME
// endpoint against the baseline role's response. Unlike same-user IDOR probing
// (where differing object IDs prove horizontal access), cross-role BOLA requires
// checking for soft-200 denials and verifying whether baseline owner/identity
// values actually leaked instead of the caller's own record.
func ClassifyCrossRoleOutcome(baseStatus int, baseBody []byte, testStatus int, testBody []byte) (verdict string, reason string) {
	if testStatus == 401 || testStatus == 403 {
		return "DENIED", fmt.Sprintf("HTTP %d rejected access", testStatus)
	}
	if testStatus != baseStatus {
		return "DIFF", fmt.Sprintf("status changed %d -> %d", baseStatus, testStatus)
	}

	var baseJSON, testJSON any
	baseIsJSON := len(bytes.TrimSpace(baseBody)) > 0 && json.Unmarshal(baseBody, &baseJSON) == nil
	testIsJSON := len(bytes.TrimSpace(testBody)) > 0 && json.Unmarshal(testBody, &testJSON) == nil
	if baseIsJSON && testIsJSON {
		if reason := softDenialReason(baseJSON, testJSON); reason != "" {
			return "DENIED", reason
		}
		baseSig := jsonShape(baseJSON)
		testSig := jsonShape(testJSON)
		if baseSig == testSig {
			matched, differed := compareJSONIdentityFields(baseJSON, testJSON)
			if len(matched) == 0 && len(differed) > 0 {
				return "DIFF", fmt.Sprintf("HTTP %d schema matches, but identity fields differ (%s) — likely caller's own record", testStatus, strings.Join(differed, ", "))
			}
			if len(matched) > 0 {
				return "SAME_ACCESS", fmt.Sprintf("HTTP %d, JSON schema, and owner fields match baseline (%s)", testStatus, strings.Join(matched, ", "))
			}
			return "SAME_ACCESS", fmt.Sprintf("HTTP %d and JSON schema match baseline", testStatus)
		}
		return "DIFF", fmt.Sprintf("HTTP %d matches, but JSON structure differs", testStatus)
	}
	return ClassifyOutcome(baseStatus, baseBody, testStatus, testBody)
}

// ApplyRoleHeaders rewrites raw HTTP/1.1 request bytes to apply a role's cookies,
// Authorization, custom headers, and explicit or default auth stripping.
func ApplyRoleHeaders(raw []byte, role RoleSpec) []byte {
	before, after, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	head, body := string(raw), []byte(nil)
	if ok {
		head = string(before)
		body = after
	}

	strip := make(map[string]bool)
	for _, h := range role.StripHeaders {
		if k := strings.ToLower(strings.TrimSpace(h)); k != "" {
			strip[k] = true
		}
	}
	maps.Copy(strip, defaultAuthHeaders)

	custom := make(map[string]string, len(role.Headers))
	customKeys := make([]string, 0, len(role.Headers))
	for k, v := range role.Headers {
		cleanK := sanitizeHeaderName(k)
		if cleanK == "" {
			continue
		}
		lowerK := strings.ToLower(cleanK)
		strip[lowerK] = true
		custom[cleanK] = sanitizeHeaderValue(v)
		customKeys = append(customKeys, cleanK)
	}
	sort.Strings(customKeys)

	lines := strings.Split(head, "\r\n")
	var out strings.Builder
	for i, line := range lines {
		if i == 0 {
			out.WriteString(line)
			out.WriteString("\r\n")
			continue
		}
		name, _, hasColon := strings.Cut(line, ":")
		if hasColon && strip[strings.ToLower(strings.TrimSpace(name))] {
			continue
		}
		out.WriteString(line)
		out.WriteString("\r\n")
	}

	if !role.Unauthenticated {
		if role.Cookie != "" {
			out.WriteString("Cookie: ")
			out.WriteString(sanitizeHeaderValue(role.Cookie))
			out.WriteString("\r\n")
		}
		if role.Authorization != "" {
			out.WriteString("Authorization: ")
			out.WriteString(sanitizeHeaderValue(role.Authorization))
			out.WriteString("\r\n")
		}
		for _, k := range customKeys {
			if strings.EqualFold(k, "Cookie") && role.Cookie != "" {
				continue
			}
			if strings.EqualFold(k, "Authorization") && role.Authorization != "" {
				continue
			}
			out.WriteString(k)
			out.WriteString(": ")
			out.WriteString(custom[k])
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	b := []byte(out.String())
	return append(b, body...)
}

func softDenialReason(baseJSON, testJSON any) string {
	tMap, ok := testJSON.(map[string]any)
	if !ok {
		return ""
	}
	bMap, _ := baseJSON.(map[string]any)
	// GraphQL errors array absent from baseline.
	if tErrs, ok := tMap["errors"].([]any); ok && len(tErrs) > 0 {
		bErrs, _ := bMap["errors"].([]any)
		if len(bErrs) == 0 {
			return "HTTP 200 returned GraphQL errors absent from baseline"
		}
	}
	// Explicit boolean false flag on success/ok absent from baseline.
	for _, k := range []string{"success", "ok", "authorized"} {
		if tv, ok := tMap[k].(bool); ok && !tv {
			if bv, bok := bMap[k].(bool); !bok || bv {
				return fmt.Sprintf("HTTP 200 returned %s=false", k)
			}
		}
	}
	denyPhrases := []string{"unauthorized", "forbidden", "access denied", "permission denied", "not authorized", "authentication required", "invalid token", "login required", "insufficient permissions"}
	for _, k := range []string{"error", "message", "detail", "reason"} {
		sv, ok := tMap[k].(string)
		if !ok || sv == "" {
			continue
		}
		bs, _ := bMap[k].(string)
		low := strings.ToLower(sv)
		bLow := strings.ToLower(bs)
		for _, p := range denyPhrases {
			if strings.Contains(low, p) && !strings.Contains(bLow, p) {
				return fmt.Sprintf("HTTP 200 soft denial (%s contains %q)", k, p)
			}
		}
	}
	return ""
}

func isIdentityKey(k string) bool {
	low := strings.ToLower(strings.TrimSpace(k))
	switch low {
	case "id", "uuid", "guid", "sub", "email", "username", "user", "login", "phone", "account", "owner", "org", "tenant", "customer":
		return true
	}
	return strings.HasSuffix(low, "_id") || strings.HasSuffix(low, "id") ||
		strings.HasSuffix(low, "_uuid") || strings.HasSuffix(low, "email") ||
		strings.HasSuffix(low, "_email") || strings.HasSuffix(low, "username")
}

func compareJSONIdentityFields(baseJSON, testJSON any) (matched []string, differed []string) {
	bIds := map[string]string{}
	tIds := map[string]string{}
	var collect func(prefix string, v any, out map[string]string)
	collect = func(prefix string, v any, out map[string]string) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				pathKey := k
				if prefix != "" {
					pathKey = prefix + "." + k
				}
				val := x[k]
				switch sv := val.(type) {
				case string:
					if isIdentityKey(k) && len(strings.TrimSpace(sv)) >= 3 {
						out[pathKey] = sv
					}
				case float64:
					if isIdentityKey(k) && sv != 0 {
						out[pathKey] = fmt.Sprintf("%v", sv)
					}
				case map[string]any, []any:
					collect(pathKey, val, out)
				}
			}
		case []any:
			limit := min(len(x), 3)
			for i := 0; i < limit; i++ {
				collect(fmt.Sprintf("%s[%d]", prefix, i), x[i], out)
			}
		}
	}
	collect("", baseJSON, bIds)
	collect("", testJSON, tIds)
	keys := make([]string, 0, len(bIds))
	for k := range bIds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		tv, ok := tIds[k]
		if !ok {
			continue
		}
		if bIds[k] == tv {
			matched = append(matched, k)
		} else {
			differed = append(differed, k)
		}
	}
	if len(matched) > 4 {
		matched = matched[:4]
	}
	if len(differed) > 4 {
		differed = differed[:4]
	}
	return matched, differed
}

func jsonShape(v any) string {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k)
			b.WriteByte(':')
			b.WriteString(jsonShape(x[k]))
		}
		b.WriteByte('}')
		return b.String()
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		// Summarize distinct element shapes while noting non-empty vs empty.
		seen := make(map[string]struct{}, len(x))
		shapes := make([]string, 0, len(x))
		for _, el := range x {
			s := jsonShape(el)
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				shapes = append(shapes, s)
			}
		}
		sort.Strings(shapes)
		return "[" + strings.Join(shapes, "|") + "]"
	case string:
		return "str"
	case float64:
		return "num"
	case bool:
		return "bool"
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func truncatePreview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if !utf8.Valid(b) {
		return fmt.Sprintf("[binary %d bytes]", len(b))
	}
	if len(b) <= previewMaxBytes {
		return string(b)
	}
	return string(b[:previewMaxBytes]) + "\n…[truncated]"
}

func sanitizeHeaderName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ':' {
			return -1
		}
		return r
	}, s)
	return s
}

func sanitizeHeaderValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
