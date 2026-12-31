package main

import (
	"bytes"
	"errors"

	"github.com/vexar/vexar/internal/rules"
)

type RulePreviewStep struct {
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Changed       bool   `json:"changed"`
	SkippedReason string `json:"skippedReason,omitempty"`
}

type RulePreview struct {
	Output string            `json:"output"`
	Steps  []RulePreviewStep `json:"steps"`
}

// PreviewRules applies the unsaved editor order to a sample without changing
// the live proxy rules. Disabled and opposite-phase entries remain visible.
func (a *App) PreviewRules(phase, host, raw string, proposed []rules.Rule) (RulePreview, error) {
	if len(raw) > 1<<20 || len(proposed) > 100 {
		return RulePreview{}, errors.New("preview limit: 1 MiB sample and 100 rules")
	}
	if phase != string(rules.PhaseRequest) && phase != string(rules.PhaseResponse) &&
		phase != string(rules.PhaseWSClient) && phase != string(rules.PhaseWSServer) {
		return RulePreview{}, errors.New("choose request, response, ws_client, or ws_server phase")
	}
	out := []byte(raw)
	preview := RulePreview{Steps: make([]RulePreviewStep, 0, len(proposed))}
	for _, rule := range proposed {
		step := RulePreviewStep{Name: rule.Name}
		switch {
		case !rule.Enabled:
			step.SkippedReason = "disabled"
		case string(rule.Phase) != phase:
			step.SkippedReason = "phase"
		case !rules.HostAllowed(host, rule.Host):
			step.SkippedReason = "host"
		default:
			step.Enabled = true
			set := rules.NewSet()
			if err := set.Replace([]rules.Rule{rule}); err != nil {
				return RulePreview{}, err
			}
			next := set.Apply(rules.Phase(phase), host, out)
			step.Changed = !bytes.Equal(next, out)
			out = next
		}
		preview.Steps = append(preview.Steps, step)
	}
	preview.Output = string(out)
	return preview, nil
}
