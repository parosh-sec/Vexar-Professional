package mcp

import (
	"encoding/json"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
)

func evidenceFlow(id int64, body string) *proxy.Flow {
	return &proxy.Flow{
		ID:     id,
		Scheme: "https",
		Host:   "app.target.com",
		Path:   "/",
		Response: proxy.Message{
			Body: []byte(body),
		},
	}
}

func evidenceServer(t *testing.T, baseline, probe string) *Server {
	t.Helper()
	store := history.New(10)
	store.Add(evidenceFlow(1, baseline))
	store.Add(evidenceFlow(2, probe))
	return NewServer(Deps{Version: "test", Store: store}, func() Options { return Options{Level: LevelRead} })
}

func evidenceVerdict(t *testing.T, s *Server, pattern string) string {
	t.Helper()
	args, _ := json.Marshal(map[string]any{
		"baseline_flow_id": 1,
		"probe_flow_id":    2,
		"pattern":          pattern,
	})
	res, ok := s.callTool("confirm_differential", args)
	if !ok || res.IsError {
		t.Fatalf("confirm_differential failed: %+v", res)
	}
	return res.StructuredContent["verdict"].(string)
}

// TestConfirmDifferentialCatchesSubstringTrap reproduces the exact mistake that
// produced the false "lab solved" claim: "is-solved" is a substring of
// "is-notsolved", so it matches the baseline too and is not evidence.
func TestConfirmDifferentialCatchesSubstringTrap(t *testing.T) {
	s := evidenceServer(t,
		`<div class='widgetcontainer-lab-status is-notsolved'>Not solved</div>`,
		`<section class='academyLabBanner is-solved'>Solved</section>`)

	// The original false positive was a bare "solved" match: it hits
	// "is-notsolved" and the "Not solved" label in the baseline.
	if got := evidenceVerdict(t, s, "solved"); got != "not_differential" {
		t.Errorf("substring marker verdict = %s, want not_differential", got)
	}
	if got := evidenceVerdict(t, s, "academyLabBanner is-solved"); got != "differential" {
		t.Errorf("exact marker verdict = %s, want differential", got)
	}
	if got := evidenceVerdict(t, s, "no-such-marker"); got != "probe_missing" {
		t.Errorf("absent marker verdict = %s, want probe_missing", got)
	}
}

func TestConfirmDifferentialReportsContext(t *testing.T) {
	s := evidenceServer(t, "nothing here", "prefix UNIQUE-MARKER suffix")
	args := json.RawMessage(`{"baseline_flow_id":1,"probe_flow_id":2,"pattern":"UNIQUE-MARKER"}`)
	res, ok := s.callTool("confirm_differential", args)
	if !ok || res.IsError {
		t.Fatalf("call failed: %+v", res)
	}
	matches, _ := res.StructuredContent["probe_matches"].([]evidenceMatch)
	if len(matches) != 1 || matches[0].Matched != "UNIQUE-MARKER" {
		t.Fatalf("unexpected probe matches: %+v", matches)
	}
	if matches[0].Context == "" {
		t.Error("expected surrounding context")
	}
}

func TestConfirmDifferentialValidatesInput(t *testing.T) {
	s := evidenceServer(t, "a", "b")
	for _, args := range []string{
		`{"baseline_flow_id":1,"probe_flow_id":2}`,
		`{"baseline_flow_id":1,"probe_flow_id":2,"pattern":"["}`,
		`{"baseline_flow_id":99,"probe_flow_id":2,"pattern":"a"}`,
	} {
		res, ok := s.callTool("confirm_differential", json.RawMessage(args))
		if !ok || !res.IsError {
			t.Errorf("args %s should be rejected, got %+v", args, res)
		}
	}
}
