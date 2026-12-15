package mcp

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
)

// payloadSummary is the compact catalog shape returned to agents.
type payloadSummary struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	Category      string   `json:"category"`
	Subcategory   string   `json:"subcategory"`
	VulnClass     string   `json:"vulnClass"`
	Description   string   `json:"description"`
	Contexts      []string `json:"contexts"`
	Safety        string   `json:"safety"`
	Flags         uint32   `json:"flags"`
	Placeholders  []string `json:"placeholders,omitempty"`
	DefaultEnable bool     `json:"defaultEnabled"`
	Count         int      `json:"count"`
}

func summariseMeta(m intruder.WordlistMeta, count int) payloadSummary {
	ctxs := make([]string, 0, len(m.Contexts))
	for _, c := range m.Contexts {
		ctxs = append(ctxs, string(c))
	}
	return payloadSummary{
		ID:            m.ID,
		Label:         m.Label,
		Category:      m.Category,
		Subcategory:   m.Subcategory,
		VulnClass:     m.VulnClass,
		Description:   m.Description,
		Contexts:      ctxs,
		Safety:        m.Safety.String(),
		Flags:         uint32(m.Flags),
		Placeholders:  m.Placeholders,
		DefaultEnable: m.DefaultEnable,
		Count:         count,
	}
}

// parseSafetyLimit maps a safety string to a concrete tier. The second return
// indicates an invalid value.
func parseSafetyLimit(s string, allowDestructive, allowDOS bool) (intruder.SafetyClass, bool) {
	allowed := intruder.SafetyAggressive
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "aggressive":
		allowed = intruder.SafetyAggressive
	case "safe":
		allowed = intruder.SafetySafe
	case "intrusive":
		allowed = intruder.SafetyIntrusive
	case "destructive":
		allowed = intruder.SafetyDestructive
	case "dos":
		allowed = intruder.SafetyDOS
	default:
		return allowed, false
	}
	if !allowDestructive && allowed > intruder.SafetyAggressive {
		allowed = intruder.SafetyAggressive
	}
	if !allowDOS && allowed > intruder.SafetyDestructive {
		allowed = intruder.SafetyDestructive
	}
	return allowed, true
}

// resolveVarsFromRequest builds ResolveVars from the MCP request plus target.
func resolveVarsFromRequest(v *IntruderVars, scheme, host string) intruder.ResolveVars {
	rv := intruder.NewResolveVars()
	rv.TargetScheme = scheme
	rv.TargetHost = host
	rv.TargetDomain = host
	rv.TargetPort = "443"
	if scheme == "http" {
		rv.TargetPort = "80"
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		rv.TargetDomain = h
		rv.TargetPort = p
	}
	if v != nil {
		rv.OASTDomain = v.OASTDomain
		rv.OASTURL = v.OASTURL
		rv.AttackerHost = v.AttackerHost
		rv.TargetOrg = v.TargetOrg
		rv.TargetEmail = v.TargetEmail
		rv.Extra = v.Extra
	}
	return rv
}

// expandPayloadRefs resolves catalog refs into concrete payload sets, applying
// safety limits and placeholder substitution.
func expandPayloadRefs(refs []PayloadRef, vars *IntruderVars, scheme, host, safetyMax string, allowDestructive, allowDOS bool) (sets [][]string, flags []intruder.PayloadFlag, warnings []string, skipped int) {
	allowed, ok := parseSafetyLimit(safetyMax, allowDestructive, allowDOS)
	if !ok {
		warnings = append(warnings, fmt.Sprintf("unknown safety_max %q; defaulting to aggressive", safetyMax))
	}
	rv := resolveVarsFromRequest(vars, scheme, host)
	for _, ref := range refs {
		id := strings.TrimSpace(ref.ID)
		if id == "" {
			continue
		}
		meta, ok := intruder.GetWordlistMeta(id)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("unknown payload list %q", id))
			continue
		}
		if meta.Safety > allowed {
			warnings = append(warnings, fmt.Sprintf("skipped %q: safety %s exceeds limit %s", id, meta.Safety, allowed))
			continue
		}
		list := intruder.GetPresetWordlist(id)
		if ref.Offset > 0 {
			if ref.Offset >= len(list) {
				warnings = append(warnings, fmt.Sprintf("%s: offset %d beyond list length %d", id, ref.Offset, len(list)))
				continue
			}
			list = list[ref.Offset:]
		}
		if ref.Limit > 0 && len(list) > ref.Limit {
			list = list[:ref.Limit]
		}
		res := intruder.ResolveList(list, rv)
		payloads := res.Payloads
		if len(payloads) > 0 && (len(ref.Processors) > 0 || len(ref.ProcessorSteps) > 0) {
			payloads = (intruder.PayloadSpec{List: payloads, Processors: ref.Processors, ProcessorSteps: ref.ProcessorSteps}).Generate()
		}
		if len(payloads) > 0 {
			sets = append(sets, payloads)
			flags = append(flags, meta.Flags)
		}
		if res.Skipped > 0 {
			skipped += res.Skipped
			warnings = append(warnings, fmt.Sprintf("%s: skipped %d payload(s) for unresolved placeholders %v", id, res.Skipped, sortedKeys(res.Unresolved)))
		}
	}
	return sets, flags, warnings, skipped
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// listIntruderPayloadsTool browses the payload catalog without dumping bodies.
func (s *Server) listIntruderPayloadsTool(args json.RawMessage) toolResult {
	var a struct {
		Category         string `json:"category"`
		Subcategory      string `json:"subcategory"`
		Context          string `json:"context"`
		SafetyMax        string `json:"safety_max"`
		AllowDestructive bool   `json:"allow_destructive"`
		AllowDOS         bool   `json:"allow_dos"`
		Query            string `json:"query"`
		Limit            int    `json:"limit"`
	}
	_ = json.Unmarshal(args, &a)
	allowed, _ := parseSafetyLimit(a.SafetyMax, a.AllowDestructive, a.AllowDOS)
	ctx := intruder.CtxAny
	if strings.TrimSpace(a.Context) != "" {
		ctx = intruder.PayloadContext(strings.ToLower(strings.TrimSpace(a.Context)))
	}
	q := strings.ToLower(strings.TrimSpace(a.Query))
	cat := strings.ToLower(strings.TrimSpace(a.Category))
	sub := strings.ToLower(strings.TrimSpace(a.Subcategory))

	catalog := intruder.GetWordlistCatalog()
	out := make([]payloadSummary, 0, len(catalog))
	for id, m := range catalog {
		if m.Safety > allowed {
			continue
		}
		if ctx != intruder.CtxAny && !m.Supports(ctx) {
			continue
		}
		if cat != "" && !strings.Contains(strings.ToLower(m.Category), cat) {
			continue
		}
		if sub != "" && !strings.Contains(strings.ToLower(m.Subcategory), sub) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(m.ID + " " + m.Label + " " + m.Category + " " + m.Subcategory + " " + m.VulnClass + " " + m.Description)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, summariseMeta(m, len(intruder.GetPresetWordlist(id))))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	total := len(out)
	if a.Limit > 0 && len(out) > a.Limit {
		out = out[:a.Limit]
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("Returned %d of %d payload lists (context=%s, safety<=%s).", len(out), total, ctx, allowed)}},
		StructuredContent: map[string]any{
			"lists":      out,
			"total":      total,
			"returned":   len(out),
			"context":    string(ctx),
			"safety_max": allowed.String(),
		},
	}
}

// getIntruderPayloadListTool returns one catalog list, optionally resolved.
func (s *Server) getIntruderPayloadListTool(args json.RawMessage) toolResult {
	var a struct {
		ID      string        `json:"id"`
		Resolve bool          `json:"resolve"`
		Vars    *IntruderVars `json:"vars"`
		Limit   int           `json:"limit"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	id := strings.TrimSpace(a.ID)
	meta, ok := intruder.GetWordlistMeta(id)
	if !ok {
		return errorResult("unknown payload list %q", id)
	}
	list := intruder.GetPresetWordlist(id)
	total := len(list)
	if a.Limit > 0 && len(list) > a.Limit {
		list = list[:a.Limit]
	}
	skipped := 0
	var unresolved []string
	if a.Resolve {
		res := intruder.ResolveList(list, resolveVarsFromRequest(a.Vars, "https", ""))
		list = res.Payloads
		skipped = res.Skipped
		unresolved = sortedKeys(res.Unresolved)
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("%s: %d payload(s) (total %d, skipped %d).", id, len(list), total, skipped)}},
		StructuredContent: map[string]any{
			"id":         id,
			"meta":       summariseMeta(meta, total),
			"payloads":   list,
			"total":      total,
			"skipped":    skipped,
			"unresolved": unresolved,
		},
	}
}

// previewPayloadResolutionTool shows exactly what would be sent before launch.
func (s *Server) previewPayloadResolutionTool(args json.RawMessage) toolResult {
	var a struct {
		Refs             []PayloadRef  `json:"refs"`
		Vars             *IntruderVars `json:"vars"`
		Context          string        `json:"context"`
		SafetyMax        string        `json:"safety_max"`
		AllowDestructive bool          `json:"allow_destructive"`
		AllowDOS         bool          `json:"allow_dos"`
		Scheme           string        `json:"scheme"`
		Host             string        `json:"host"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	if len(a.Refs) == 0 {
		return errorResult("provide at least one ref ({id, limit})")
	}
	if a.Scheme == "" {
		a.Scheme = "https"
	}
	sets, _, warnings, skipped := expandPayloadRefs(a.Refs, a.Vars, a.Scheme, a.Host, a.SafetyMax, a.AllowDestructive, a.AllowDOS)
	total := 0
	samples := make([]map[string]any, 0, len(sets))
	for i, set := range sets {
		total += len(set)
		sample := set
		if len(sample) > 5 {
			sample = sample[:5]
		}
		samples = append(samples, map[string]any{
			"set_index": i,
			"count":     len(set),
			"sample":    sample,
		})
	}
	return toolResult{
		Content: []map[string]string{{"type": "text", "text": fmt.Sprintf("Preview: %d set(s), %d payload(s), %d skipped.", len(sets), total, skipped)}},
		StructuredContent: map[string]any{
			"sets":     samples,
			"total":    total,
			"skipped":  skipped,
			"warnings": warnings,
			"oast":     a.Vars != nil && a.Vars.OASTDomain != "",
		},
	}
}
