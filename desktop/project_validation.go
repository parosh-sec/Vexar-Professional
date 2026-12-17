package main

import (
	"fmt"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/project"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/session"
	"github.com/vexar/vexar/internal/tamper"
)

// Run every fallible metadata validator on detached state before changing
// the live project. Script setters only compile, they never enable execution.
func validateProject(f project.File) error {
	if err := f.ValidateVersion(); err != nil {
		return err
	}
	ids := make(map[int64]struct{}, len(f.Flows))
	for i, flow := range f.Flows {
		if flow.ID <= 0 || flow.ID > proxy.MaxSafeFlowID {
			return fmt.Errorf("unsupported history ID at row %d", i+1)
		}
		if _, ok := ids[flow.ID]; ok {
			return fmt.Errorf("duplicate history ID at row %d", i+1)
		}
		ids[flow.ID] = struct{}{}
	}
	editor := tamper.NewEngine()
	checks := []struct {
		name  string
		check func() error
	}{
		{"project rules", func() error { return rules.NewSet().Replace(f.Rules) }},
		{"intercept rules", func() error { return new(proxy.Interceptor).SetRules(f.InterceptRules) }},
		{"custom rules", func() error { return scanner.New().SetCustomRules(f.CustomScanRules) }},
		{"history rules", func() error { return history.NewAutoTagger().SetRules(f.BambdaRules) }},
		{"script", func() error { return editor.SetScript(f.TamperScript) }},
		{"script library", func() error { return editor.SetLibrary(f.TamperLibrary) }},
		{"session rules", func() error { return new(session.Engine).SetRules(f.SessionRules) }},
	}
	for _, c := range checks {
		if err := c.check(); err != nil {
			return fmt.Errorf("load %s: %w", c.name, err)
		}
	}
	return nil
}

// A chooser can remain open for minutes. Do not silently discard changes
// made after the user approved the switch.
func (a *App) checkTransition(before *[32]byte, rows int) error {
	if rows > a.store.Stats().MaxFlows {
		return fmt.Errorf("project has %d rows, above the current history limit. Increase it before opening", rows)
	}
	if before != nil {
		now, err := a.projectFingerprint()
		if err != nil {
			return err
		}
		if now != *before {
			return fmt.Errorf("workspace changed while opening the file. Save your changes and try again")
		}
	}
	return nil
}
