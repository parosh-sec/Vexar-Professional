package scanner

import (
	"fmt"
	"regexp"

	"github.com/vexar/vexar/internal/proxy"
)

// CustomRule defines an analyst-authored passive matching rule evaluated on responses.
type CustomRule struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Severity   Severity `json:"severity"`
	BodyRegex  string   `json:"bodyRegex"`
	HeaderName string   `json:"headerName,omitempty"`
	Detail     string   `json:"detail,omitempty"`
	compiled   *regexp.Regexp
}

// SetCustomRules compiles and stores custom passive rules on this Scanner instance.
func (s *Scanner) SetCustomRules(rules []CustomRule) error {
	if s == nil {
		return nil
	}
	compiled := make([]CustomRule, 0, len(rules))
	for _, r := range rules {
		if r.BodyRegex == "" {
			return fmt.Errorf("custom rule %q has empty bodyRegex", r.Name)
		}
		re, err := regexp.Compile("(?i)" + r.BodyRegex)
		if err != nil {
			return fmt.Errorf("custom rule %q: %w", r.Name, err)
		}
		r.compiled = re
		compiled = append(compiled, r)
	}
	s.mu.Lock()
	s.customRules = compiled
	s.mu.Unlock()
	return nil
}

// CustomRules returns a copy of currently configured custom passive rules on this Scanner.
func (s *Scanner) CustomRules() []CustomRule {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]CustomRule, len(s.customRules))
	copy(out, s.customRules)
	return out
}

func evaluateCustomRules(f *proxy.Flow, rules []CustomRule) []candidate {
	if len(rules) == 0 {
		return nil
	}
	body := string(f.Response.DecodedBody())
	var out []candidate
	for _, r := range rules {
		if !r.Enabled || r.compiled == nil {
			continue
		}
		target := body
		if r.HeaderName != "" {
			target = f.Response.Headers.Get(r.HeaderName)
		}
		if match := r.compiled.FindString(target); match != "" {
			sev := r.Severity
			if sev == "" {
				sev = Medium
			}
			detail := r.Detail
			if detail == "" {
				detail = "Matched custom rule pattern: " + match
			}
			out = append(out, candidate{sev: sev, title: r.Name, detail: detail})
		}
	}
	return out
}
