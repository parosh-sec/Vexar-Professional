package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
)

func TestParseSafetyLimitCapsDestructive(t *testing.T) {
	got, ok := parseSafetyLimit("dos", false, false)
	if !ok {
		t.Fatal("dos should parse")
	}
	if got != intruder.SafetyAggressive {
		t.Errorf("without allow_destructive/dos, got %s want aggressive", got)
	}
	got, _ = parseSafetyLimit("destructive", true, false)
	if got != intruder.SafetyDestructive {
		t.Errorf("with allow_destructive, got %s want destructive", got)
	}
	got, _ = parseSafetyLimit("dos", true, true)
	if got != intruder.SafetyDOS {
		t.Errorf("with allow_dos, got %s want dos", got)
	}
}

func TestExpandPayloadRefsResolvesOAST(t *testing.T) {
	sets, _, warnings, _ := expandPayloadRefs(
		[]PayloadRef{{ID: "xxe_payloads"}},
		&IntruderVars{OASTDomain: "abc.oast.pro"},
		"https", "app.target.com", "aggressive", false, false,
	)
	if len(sets) != 1 || len(sets[0]) == 0 {
		t.Fatalf("expected resolved set, got sets=%d warnings=%v", len(sets), warnings)
	}
	found := false
	for _, p := range sets[0] {
		if strings.Contains(p, "{{OAST}}") {
			t.Errorf("unresolved token in %q", p)
		}
		if strings.Contains(p, "abc.oast.pro") {
			found = true
		}
	}
	if !found {
		t.Error("no payload contained the resolved OAST host")
	}
}

func TestExpandPayloadRefsSkipsWhenOASTMissing(t *testing.T) {
	_, _, warnings, skipped := expandPayloadRefs(
		[]PayloadRef{{ID: "xxe_payloads"}},
		nil,
		"https", "app.target.com", "aggressive", false, false,
	)
	if skipped == 0 {
		t.Error("expected skipped payloads without OAST")
	}
	if len(warnings) == 0 {
		t.Error("expected a warning explaining the skip")
	}
}

func TestExpandPayloadRefsBlocksDestructive(t *testing.T) {
	_, _, warnings, _ := expandPayloadRefs(
		[]PayloadRef{{ID: "dos_payloads"}},
		nil,
		"https", "app.target.com", "aggressive", false, false,
	)
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "dos_payloads") && strings.Contains(w, "exceeds") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected destructive block warning, got %v", warnings)
	}
}

func TestExpandPayloadRefsOffsetAndProcessors(t *testing.T) {
	sets, _, warnings, _ := expandPayloadRefs(
		[]PayloadRef{{ID: "xss_basic", Offset: 1, Limit: 2, Processors: []intruder.Processor{intruder.ProcUpper}}},
		nil, "https", "app.target.com", "aggressive", false, false,
	)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(sets) != 1 || len(sets[0]) != 2 {
		t.Fatalf("expected 1 set of 2 payloads, got %v", sets)
	}
	src := intruder.GetPresetWordlist("xss_basic")
	for i, want := range src[1:3] {
		if sets[0][i] != strings.ToUpper(want) {
			t.Errorf("payload %d = %q, want upper(%q)", i, sets[0][i], want)
		}
	}
}

func TestStartIntruderFullControlPassthrough(t *testing.T) {
	var captured IntruderAttackRequest
	s := NewServer(Deps{
		Store: history.New(10),
		StartIntruderRun: func(req IntruderAttackRequest) (string, int, error) {
			captured = req
			return "7", 1, nil
		},
	}, func() Options { return Options{Level: LevelReadWrite, UnlimitedBudget: true, AllowAllScope: true} })

	args := `{"type":"sniper","scheme":"https","host":"app.target.com","name":"my run",` +
		`"template":"GET /?q=§1§ HTTP/1.1\r\nHost: app.target.com\r\n\r\n",` +
		`"payloads":[["a","b"]],"threads":3,"delay_ms":50,"pool_id":"gentle","preserve_cl":true,` +
		`"encoder":"url","insertion_context":"json","max_redirects":99,` +
		`"extract_rules":[{"name":"tok","type":"regex","regex":"tok=([a-z0-9]+)"},{"name":"sess","type":"delim","startDelim":"s=","endDelim":";"}],` +
		`"chaining":{"enabled":true,"extractIndex":1,"targetPos":0,"initialValue":"init"},` +
		`"match_replace":[{"name":"hdr","match":"X-A: 1","replace":"X-A: 2"}]}`
	res, ok := s.callTool("start_intruder_attack", json.RawMessage(args))
	if !ok || res.IsError {
		t.Fatalf("attack failed: %+v", res)
	}
	if captured.Name != "my run" || captured.PoolID != "gentle" || !captured.PreserveCL {
		t.Errorf("name/pool_id/preserve_cl not captured: %+v", captured)
	}
	if captured.Encoder != "url" || captured.InsertionContext != "json" {
		t.Errorf("encoder/insertion_context not captured: %+v", captured)
	}
	if len(captured.ExtractRules) != 2 || captured.ExtractRules[1].StartDelim != "s=" {
		t.Errorf("extract_rules not captured: %+v", captured.ExtractRules)
	}
	if captured.Chaining == nil || !captured.Chaining.Enabled || captured.Chaining.ExtractIndex != 1 {
		t.Errorf("chaining not captured: %+v", captured.Chaining)
	}
	if captured.MaxRedirects != 25 {
		t.Errorf("max_redirects should clamp to 25, got %d", captured.MaxRedirects)
	}
	if len(captured.MatchReplace) != 1 {
		t.Fatalf("match_replace not captured: %+v", captured.MatchReplace)
	}
	rule := captured.MatchReplace[0].ToRule()
	if !rule.Enabled || rule.Phase != "request" || rule.Part != "body" {
		t.Errorf("match_replace defaults wrong: %+v", rule)
	}

	// Invalid regex in a per-attack rule must be rejected before launch.
	res, ok = s.callTool("start_intruder_attack", json.RawMessage(
		`{"scheme":"https","host":"app.target.com","template":"GET /?q=§1§ HTTP/1.1\r\nHost: app.target.com\r\n\r\n","payloads":[["a"]],"match_replace":[{"match":"[","replace":"x"}]}`))
	if !ok || !res.IsError {
		t.Fatalf("expected invalid match_replace regex to be rejected, got %+v", res)
	}
}

func TestStartIntruderWithOnlyPayloadRefs(t *testing.T) {
	var captured IntruderAttackRequest
	s := NewServer(Deps{
		Store: history.New(10),
		StartIntruderRun: func(req IntruderAttackRequest) (string, int, error) {
			captured = req
			return "1", 2, nil
		},
	}, func() Options { return Options{Level: LevelReadWrite, UnlimitedBudget: true, AllowAllScope: true} })

	res, ok := s.callTool("start_intruder_attack", json.RawMessage(`{"type":"sniper","scheme":"https","host":"app.target.com","template":"GET /?q=§1§ HTTP/1.1\r\nHost: app.target.com\r\n\r\n","payload_refs":[{"id":"sqli_boolean","limit":2}]}`))
	if !ok || res.IsError {
		t.Fatalf("attack failed: %+v", res)
	}
	if len(captured.Payloads) == 0 || len(captured.Payloads[0]) == 0 {
		t.Fatalf("payload refs were not expanded into Payloads: %+v", captured.Payloads)
	}
	if captured.Encoder == "" {
		t.Error("encoder should default to auto when payload refs are used")
	}
}
