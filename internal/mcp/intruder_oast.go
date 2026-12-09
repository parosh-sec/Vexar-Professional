package mcp

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vexar/vexar/internal/oast"
)

// oastMatch records one result that a callback can be attributed to.
type oastMatch struct {
	Index         int      `json:"index"`
	Payloads      []string `json:"payloads"`
	SentPayloads  []string `json:"sentPayloads,omitempty"`
	MatchedOn     string   `json:"matchedOn"`
	InteractionID string   `json:"interactionId"`
	Protocol      string   `json:"protocol"`
	RemoteAddr    string   `json:"remoteAddr,omitempty"`
	QName         string   `json:"qName,omitempty"`
	DecodedData   string   `json:"decodedData,omitempty"`
	Confidence    string   `json:"confidence"`
	Confirmed     bool     `json:"confirmed"`
}

// correlateIntruderOASTTool joins an Intruder run's payloads with collected
// OAST interactions. A callback whose unique host or correlation ID appears in
// a payload proves that the target executed that payload out of band, which is
// the strongest signal a blind SSRF/XXE/SQLi/Log4Shell probe can produce.
func (s *Server) correlateIntruderOASTTool(args json.RawMessage) toolResult {
	if s.deps.OASTGetInteractions == nil {
		return errorResult("OAST interactions are unavailable in this session")
	}
	var a struct {
		RunID   string `json:"run_id"`
		MaxScan int    `json:"max_results"`
		OnlyNew bool   `json:"only_new"`
	}
	_ = json.Unmarshal(args, &a)
	if a.MaxScan <= 0 || a.MaxScan > 10000 {
		a.MaxScan = 5000
	}

	fetchPage := func(off, lim int) (string, int, []IntruderResultSummary) {
		if s.deps.GetIntruderRunResult != nil && strings.TrimSpace(a.RunID) != "" {
			return s.deps.GetIntruderRunResult(strings.TrimSpace(a.RunID), off, lim)
		}
		if s.deps.GetIntruderResults == nil {
			return "", 0, nil
		}
		return s.deps.GetIntruderResults(off, lim)
	}

	status := ""
	total := 0
	var results []IntruderResultSummary
	for off := 0; off < a.MaxScan; {
		st, tot, page := fetchPage(off, 500)
		status, total = st, tot
		if len(page) == 0 {
			break
		}
		results = append(results, page...)
		off += len(page)
		if tot > 0 && off >= tot {
			break
		}
	}

	interactions := s.deps.OASTGetInteractions("")
	matches := make([]oastMatch, 0, len(interactions))
	seen := map[string]bool{}
	for _, inter := range interactions {
		if a.OnlyNew && inter.ID != "" && seen[inter.ID] {
			continue
		}
		if inter.ID != "" {
			seen[inter.ID] = true
		}
		needle := bestOASTNeedle(inter)
		if needle == "" {
			continue
		}
		for _, r := range results {
			on := matchPayload(r, needle)
			if on == "" {
				continue
			}
			matches = append(matches, oastMatch{
				Index:         r.Index,
				Payloads:      r.Payloads,
				SentPayloads:  r.SentPayloads,
				MatchedOn:     on,
				InteractionID: inter.ID,
				Protocol:      string(inter.Protocol),
				RemoteAddr:    inter.RemoteAddr,
				QName:         inter.QName,
				DecodedData:   inter.DecodedData,
				Confidence:    "confirmed",
				Confirmed:     true,
			})
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Intruder run status=%s results=%d interactions=%d correlated=%d\n",
		status, len(results), len(interactions), len(matches))
	for _, m := range matches {
		fmt.Fprintf(&b, "- result #%d payloads=%v matched=%q interaction=%s protocol=%s from=%s\n",
			m.Index, m.Payloads, m.MatchedOn, m.InteractionID, m.Protocol, m.RemoteAddr)
	}
	if len(matches) == 0 && len(interactions) > 0 {
		b.WriteString("Interactions exist but none match this run's payloads; they may belong to another flow or run.\n")
	}
	if len(interactions) == 0 {
		b.WriteString("No OAST interactions collected yet. Poll OAST and retry.\n")
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": b.String()}},
		StructuredContent: map[string]any{
			"run_id":       strings.TrimSpace(a.RunID),
			"status":       status,
			"total":        total,
			"scanned":      len(results),
			"interactions": len(interactions),
			"matches":      matches,
		},
	}
}

// bestOASTNeedle picks the most specific substring that identifies an
// interaction. The unique callback host is preferred; the correlation ID is a
// useful fallback when the host was rewritten by the target.
func bestOASTNeedle(inter oast.Interaction) string {
	for _, cand := range []string{
		strings.TrimSpace(inter.QName),
		strings.TrimSpace(inter.CorrelationID),
		strings.TrimSpace(inter.RemoteAddr),
	} {
		if len(cand) >= 6 {
			return cand
		}
	}
	return ""
}

// matchPayload reports which payload contains the needle. Sent (encoded)
// payloads are checked first because that is what the target received.
func matchPayload(r IntruderResultSummary, needle string) string {
	for _, p := range r.SentPayloads {
		if strings.Contains(p, needle) {
			return p
		}
	}
	for _, p := range r.Payloads {
		if strings.Contains(p, needle) {
			return p
		}
	}
	return ""
}
