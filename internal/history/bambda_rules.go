package history

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/proxy"
)

// BambdaRule defines a passive JavaScript auto-tagging rule evaluated on newly
// captured HTTP flows to highlight rows or attach analyst notes automatically.
type BambdaRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Script    string `json:"script"`
	Highlight string `json:"highlight,omitempty"` // "", "red", "orange", "yellow", "green", "blue", "purple"
	Comment   string `json:"comment,omitempty"`
}

type compiledAutoRule struct {
	rule     BambdaRule
	compiled *CompiledBambda
}

// AutoTagger evaluates compiled Bambda auto-tag rules against new proxy flows.
type AutoTagger struct {
	mu    sync.RWMutex
	rules []compiledAutoRule
}

// NewAutoTagger returns an empty Bambda AutoTagger.
func NewAutoTagger() *AutoTagger {
	return &AutoTagger{}
}

// SetRules validates, compiles, and replaces the active Bambda auto-tag rules.
func (a *AutoTagger) SetRules(in []BambdaRule) error {
	compiled := make([]compiledAutoRule, 0, len(in))
	for i, r := range in {
		if strings.TrimSpace(r.Script) == "" {
			return fmt.Errorf("bambda rule %d (%q) missing script", i+1, r.Name)
		}
		if !validHighlight(r.Highlight) {
			return fmt.Errorf("bambda rule %q invalid highlight color %q", r.Name, r.Highlight)
		}
		cb, err := CompileBambda(r.Script, "")
		if err != nil {
			return fmt.Errorf("bambda rule %q: %w", r.Name, err)
		}
		cp := r
		if cp.ID == "" {
			cp.ID = fmt.Sprintf("bambda-%d", i+1)
		}
		compiled = append(compiled, compiledAutoRule{rule: cp, compiled: cb})
	}
	a.mu.Lock()
	a.rules = compiled
	a.mu.Unlock()
	return nil
}

// Rules returns a copy of configured Bambda auto-tag rules.
func (a *AutoTagger) Rules() []BambdaRule {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]BambdaRule, len(a.rules))
	for i, cr := range a.rules {
		out[i] = cr.rule
	}
	return out
}

// Apply evaluates enabled Bambda auto-tag rules against f and updates Highlight/Comment
// on matching flows. Returns true if f was modified.
func (a *AutoTagger) Apply(f *proxy.Flow) bool {
	if a == nil || f == nil {
		return false
	}
	a.mu.RLock()
	active := make([]compiledAutoRule, 0, len(a.rules))
	for _, cr := range a.rules {
		if cr.rule.Enabled && cr.compiled != nil {
			active = append(active, cr)
		}
	}
	a.mu.RUnlock()
	if len(active) == 0 {
		return false
	}

	changed := false
	for _, cr := range active {
		matched, _ := cr.compiled.Eval(f)
		if !matched {
			continue
		}
		if cr.rule.Highlight != "" && f.Highlight == "" {
			f.Highlight = cr.rule.Highlight
			changed = true
		}
		if note := strings.TrimSpace(cr.rule.Comment); note != "" {
			if f.Comment == "" {
				f.Comment = note
				changed = true
			} else if !strings.Contains(f.Comment, note) {
				f.Comment += "; " + note
				changed = true
			}
		}
	}
	return changed
}

func validHighlight(color string) bool {
	return slices.Contains([]string{"", "red", "orange", "yellow", "green", "blue", "purple"}, color)
}
