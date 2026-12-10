package mcp

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
)

// planScanTool previews exactly what start_active_scan would do: the insertion
// points it would touch, the checks that apply, and the request cost. It sends
// nothing, so it is safe to call before approval.
func (s *Server) planScanTool(args json.RawMessage) toolResult {
	var a struct {
		FlowID        int64    `json:"flow_id"`
		Raw           string   `json:"raw"`
		Scheme        string   `json:"scheme"`
		Host          string   `json:"host"`
		Aggressive    bool     `json:"aggressive"`
		Plus          bool     `json:"plus"`
		SkipQuery     bool     `json:"skip_query"`
		SkipBody      bool     `json:"skip_body"`
		SkipJSON      bool     `json:"skip_json"`
		MaxParams     int      `json:"max_params"`
		EnabledChecks []string `json:"enabled_checks"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}

	cfg := activescan.Config{
		Aggressive:    a.Aggressive,
		Plus:          a.Plus,
		SkipQuery:     a.SkipQuery,
		SkipBody:      a.SkipBody,
		SkipJSON:      a.SkipJSON,
		MaxParams:     a.MaxParams,
		EnabledChecks: a.EnabledChecks,
	}

	switch {
	case a.FlowID > 0:
		if s.deps.Store == nil {
			return errorResult("history store unavailable")
		}
		f, ok := s.deps.Store.Get(a.FlowID)
		if !ok || f == nil {
			return errorResult("flow #%d not found", a.FlowID)
		}
		if msg, ok := s.allowedURL(f.Scheme, f.Host, f.Path); !ok {
			return errorResult("%s", msg)
		}
		cfg.Raw = append([]byte(nil), f.Request.Raw...)
		cfg.Scheme = f.Scheme
		cfg.Host = f.Host
	case strings.TrimSpace(a.Raw) != "":
		if a.Scheme == "" || a.Host == "" {
			return errorResult("scheme and host are required with a raw request")
		}
		if msg, ok := s.allowedURL(a.Scheme, a.Host, "/"); !ok {
			return errorResult("%s", msg)
		}
		cfg.Raw = []byte(a.Raw)
		cfg.Scheme = a.Scheme
		cfg.Host = a.Host
	default:
		return errorResult("provide flow_id, or raw with scheme and host")
	}

	if err := activescan.ValidateCheckSelection(a.EnabledChecks, a.Aggressive, a.Plus); err != nil {
		return errorResult("%s", err.Error())
	}

	plan, err := activescan.PlanRequest(cfg)
	if err != nil {
		return errorResult("%s", err.Error())
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", plan.Method, s.maskTarget(plan.URL))
	fmt.Fprintf(&b, "%d insertion point(s), %d check(s), about %d request(s)\n", plan.PointCount, len(plan.Checks), plan.EstimatedRequests)
	for _, p := range plan.Points {
		fmt.Fprintf(&b, "  - [%s] %s (original: %q)\n", p.Where, p.Label, p.Original)
	}
	fmt.Fprintf(&b, "Checks: %s\n", strings.Join(plan.Checks, ", "))
	for _, w := range plan.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}

	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{"plan": plan},
	}
}
