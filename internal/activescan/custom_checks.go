package activescan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/scanner"
)

// CustomCheckTemplate is a declarative JSON-based active check template that
// can be loaded at runtime without recompiling Go.
type CustomCheckTemplate struct {
	ID                   string            `json:"id"`
	Title                string            `json:"title"`
	Severity             scanner.Severity  `json:"severity"`
	Description          string            `json:"description,omitempty"`
	Remediation          string            `json:"remediation,omitempty"`
	CWE                  string            `json:"cwe,omitempty"`
	Level                int               `json:"level,omitempty"` // 1..3 (default 1)
	MatchLocations       []string          `json:"match_locations,omitempty"`
	RequireNotInBaseline bool              `json:"require_not_in_baseline,omitempty"`
	Probes               []CustomProbeSpec `json:"probes"`
}

// CustomProbeSpec describes one payload and its detection matchers.
type CustomProbeSpec struct {
	Payload          string `json:"payload"`
	Append           bool   `json:"append,omitempty"`
	ExpectStatus     int    `json:"expect_status,omitempty"`
	BodyContains     string `json:"body_contains,omitempty"`
	BodyRegex        string `json:"body_regex,omitempty"`
	HeaderRegex      string `json:"header_regex,omitempty"`
	NegativeContains string `json:"negative_contains,omitempty"`
	MinDelayMs       int    `json:"min_delay_ms,omitempty"`
}

// CompileCustomCheck validates and compiles a CustomCheckTemplate into a runnable Check.
func CompileCustomCheck(tpl CustomCheckTemplate) (Check, error) {
	id := strings.TrimSpace(tpl.ID)
	if id == "" {
		return Check{}, fmt.Errorf("custom check missing id")
	}
	title := strings.TrimSpace(tpl.Title)
	if title == "" {
		return Check{}, fmt.Errorf("custom check %q missing title", id)
	}
	if len(tpl.Probes) == 0 {
		return Check{}, fmt.Errorf("custom check %q has no probes", id)
	}
	sev := tpl.Severity
	if sev == "" {
		sev = scanner.Medium
	}
	lvl := tpl.Level
	if lvl < 1 || lvl > 3 {
		lvl = 1
	}

	type compiledProbe struct {
		spec     CustomProbeSpec
		bodyRE   *regexp.Regexp
		headerRE *regexp.Regexp
	}
	compiled := make([]compiledProbe, 0, len(tpl.Probes))
	var groups []ProbeGroup
	for i, p := range tpl.Probes {
		if p.Payload == "" {
			return Check{}, fmt.Errorf("custom check %q probe[%d] has empty payload", id, i)
		}
		var bRE, hRE *regexp.Regexp
		var err error
		if p.BodyRegex != "" {
			if bRE, err = regexp.Compile(p.BodyRegex); err != nil {
				return Check{}, fmt.Errorf("custom check %q probe[%d] body_regex: %w", id, i, err)
			}
		}
		if p.HeaderRegex != "" {
			if hRE, err = regexp.Compile(p.HeaderRegex); err != nil {
				return Check{}, fmt.Errorf("custom check %q probe[%d] header_regex: %w", id, i, err)
			}
		}
		if p.ExpectStatus == 0 && p.BodyContains == "" && bRE == nil && hRE == nil && p.MinDelayMs == 0 {
			return Check{}, fmt.Errorf("custom check %q probe[%d] has no matcher", id, i)
		}
		compiled = append(compiled, compiledProbe{spec: p, bodyRE: bRE, headerRE: hRE})
		groups = append(groups, ProbeGroup{
			Level:    lvl,
			Append:   p.Append,
			Payloads: []string{p.Payload},
		})
	}

	allowedLocs := map[string]bool{}
	for _, loc := range tpl.MatchLocations {
		if k := strings.ToLower(strings.TrimSpace(loc)); k != "" {
			allowedLocs[k] = true
		}
	}

	chk := Check{
		ID:        id,
		Title:     title,
		VulnClass: id,
		Severity:  sev,
		Locations: tpl.MatchLocations,
		Groups:    groups,
	}
	if len(allowedLocs) > 0 {
		chk.PointFilter = func(pt InsertionPoint) bool {
			return allowedLocs[strings.ToLower(pt.Location)]
		}
	}
	chk.Analyze = func(base *ProbeResult, defs []ProbeGroup, cfg Config, groupResults [][]*ProbeResult, pt InsertionPoint) *Analysis {
		baseBody := bodyOf(base)
		baseHeaders := ""
		if base != nil && base.Flow != nil {
			baseHeaders = formatHeaders(base.Flow.Response.Headers)
		}
		for i, cp := range compiled {
			if i >= len(groupResults) || len(groupResults[i]) == 0 {
				continue
			}
			res := groupResults[i][0]
			if res == nil || res.Flow == nil || res.Err != "" {
				continue
			}
			body := bodyOf(res)
			hdrs := formatHeaders(res.Flow.Response.Headers)
			if cp.spec.NegativeContains != "" && strings.Contains(body, cp.spec.NegativeContains) {
				continue
			}
			if cp.spec.ExpectStatus > 0 && statusOf(res) != cp.spec.ExpectStatus {
				continue
			}
			if cp.spec.MinDelayMs > 0 && res.Duration < time.Duration(cp.spec.MinDelayMs)*time.Millisecond {
				continue
			}
			if cp.spec.BodyContains != "" {
				if !strings.Contains(body, cp.spec.BodyContains) {
					continue
				}
				if tpl.RequireNotInBaseline && strings.Contains(baseBody, cp.spec.BodyContains) {
					continue
				}
			}
			if cp.bodyRE != nil {
				if !cp.bodyRE.MatchString(body) {
					continue
				}
				if tpl.RequireNotInBaseline && cp.bodyRE.MatchString(baseBody) {
					continue
				}
			}
			if cp.headerRE != nil {
				if !cp.headerRE.MatchString(hdrs) {
					continue
				}
				if tpl.RequireNotInBaseline && cp.headerRE.MatchString(baseHeaders) {
					continue
				}
			}
			detail := fmt.Sprintf("Custom check %s matched on %s %q with payload %q.", id, pt.Location, pt.Name, cp.spec.Payload)
			if tpl.Description != "" {
				detail = tpl.Description + " " + detail
			}
			if tpl.Remediation != "" {
				detail += " Remediation: " + tpl.Remediation
			}
			return &Analysis{
				Found:      true,
				Confidence: "firm",
				Detail:     detail,
				Evidence:   flatIndex(groupResults, i, 0),
			}
		}
		return nil
	}
	return chk, nil
}

// LoadCustomChecksDir loads all *.json custom check templates from dir in sorted order.
func LoadCustomChecksDir(dir string) ([]CustomCheckTemplate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out []CustomCheckTemplate
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var tpl CustomCheckTemplate
		if err := json.Unmarshal(data, &tpl); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if _, err := CompileCustomCheck(tpl); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, tpl)
	}
	return out, nil
}

func formatHeaders(hdr map[string][]string) string {
	var b strings.Builder
	for k, vs := range hdr {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
