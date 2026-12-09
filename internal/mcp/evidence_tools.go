package mcp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// maxEvidenceContext bounds the surrounding text returned per match.
const maxEvidenceContext = 120

// evidenceMatch is one occurrence of the pattern with surrounding context.
type evidenceMatch struct {
	Offset  int    `json:"offset"`
	Matched string `json:"matched"`
	Context string `json:"context"`
}

// confirmDifferentialTool answers one question: is this string real evidence,
// or does it appear in the unmodified baseline too? A marker that is present
// either way proves nothing - the classic failure is matching "solved" inside
// the page's own "is-notsolved" class.
func (s *Server) confirmDifferentialTool(args json.RawMessage) toolResult {
	if s.deps.Store == nil {
		return errorResult("flow storage is unavailable in this session")
	}
	var a struct {
		BaselineFlowID int64  `json:"baseline_flow_id"`
		ProbeFlowID    int64  `json:"probe_flow_id"`
		Pattern        string `json:"pattern"`
		Part           string `json:"part"`
		IgnoreCase     *bool  `json:"ignore_case"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if strings.TrimSpace(a.Pattern) == "" {
		return errorResult("pattern is required")
	}
	expr := a.Pattern
	if a.IgnoreCase != nil && *a.IgnoreCase {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return errorResult("invalid pattern: %v", err)
	}
	part := strings.ToLower(strings.TrimSpace(a.Part))
	if part == "" {
		part = "response"
	}

	textOf := func(id int64) (string, error) {
		fl, ok := s.deps.Store.Get(id)
		if !ok {
			return "", fmt.Errorf("flow #%d not found", id)
		}
		switch part {
		case "request":
			if len(fl.Request.Raw) > 0 {
				return string(fl.Request.Raw), nil
			}
			return string(fl.Request.Body), nil
		case "response":
			return string(fl.Response.DecodedBody()), nil
		default:
			return "", fmt.Errorf("part must be request or response")
		}
	}

	baselineText, err := textOf(a.BaselineFlowID)
	if err != nil {
		return errorResult("%v", err)
	}
	probeText, err := textOf(a.ProbeFlowID)
	if err != nil {
		return errorResult("%v", err)
	}

	collect := func(text string) []evidenceMatch {
		locs := re.FindAllStringIndex(text, 4)
		out := make([]evidenceMatch, 0, len(locs))
		for _, loc := range locs {
			start := max(0, loc[0]-maxEvidenceContext/2)
			end := min(len(text), loc[1]+maxEvidenceContext/2)
			out = append(out, evidenceMatch{
				Offset:  loc[0],
				Matched: text[loc[0]:loc[1]],
				Context: strings.Join(strings.Fields(text[start:end]), " "),
			})
		}
		return out
	}
	baseline := collect(baselineText)
	probe := collect(probeText)

	verdict := ""
	explanation := ""
	switch {
	case len(probe) > 0 && len(baseline) == 0:
		verdict = "differential"
		explanation = "The pattern appears only in the probe response; it is usable evidence."
	case len(probe) > 0 && len(baseline) > 0:
		verdict = "not_differential"
		explanation = "The pattern also appears in the baseline, so it does not distinguish the probe. Use a more specific marker (exact class/token boundaries, not a substring)."
	case len(probe) == 0:
		verdict = "probe_missing"
		explanation = "The pattern does not appear in the probe response at all."
	}

	return toolResult{
		Content: []map[string]string{{"type": "text", "text": fmt.Sprintf(
			"verdict: %s\n%s\nbaseline matches: %d\nprobe matches: %d",
			verdict, explanation, len(baseline), len(probe))}},
		StructuredContent: map[string]any{
			"verdict":          verdict,
			"explanation":      explanation,
			"pattern":          a.Pattern,
			"part":             part,
			"baseline_flow_id": a.BaselineFlowID,
			"probe_flow_id":    a.ProbeFlowID,
			"baseline_matches": baseline,
			"probe_matches":    probe,
		},
	}
}
