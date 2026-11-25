package scanner

import (
	"fmt"
	"regexp"
	"sync"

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

type customRuleRegistry struct {
	mu    sync.RWMutex
	rules []CustomRule
}

var defaultCustomRules = &customRuleRegistry{}

// SetCustomRules compiles and stores custom passive rules applied by Scanner.Inspect.
func (s *Scanner) SetCustomRules(rules []CustomRule) error {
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
	defaultCustomRules.mu.Lock()
	defaultCustomRules.rules = compiled
	defaultCustomRules.mu.Unlock()
	return nil
}

// CustomRules returns a copy of currently configured custom passive rules.
func (s *Scanner) CustomRules() []CustomRule {
	defaultCustomRules.mu.RLock()
	defer defaultCustomRules.mu.RUnlock()
	out := make([]CustomRule, len(defaultCustomRules.rules))
	copy(out, defaultCustomRules.rules)
	return out
}

func evaluateCustomRules(f *proxy.Flow) []candidate {
	defaultCustomRules.mu.RLock()
	rules := append([]CustomRule(nil), defaultCustomRules.rules...)
	defaultCustomRules.mu.RUnlock()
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
