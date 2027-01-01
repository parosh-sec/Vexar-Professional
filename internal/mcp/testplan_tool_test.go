package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManageTestPlanLifecycle(t *testing.T) {
	s := NewServer(Deps{Version: "test"}, func() Options { return Options{Level: LevelReadWrite} })

	// Set initial plan with mixed priorities.
	res := s.manageTestPlanTool(json.RawMessage(`{"action":"set","items":[{"target":"/comment","vuln_class":"stored_xss","hypothesis":"comment field unescaped","priority":"low","tool":"browser_interact"},{"target":"/api/me","vuln_class":"idor","hypothesis":"numeric id param","priority":"high","fallback":"try UUID/GraphQL alias","tool":"run_auth_compare"}]}`))
	if res.IsError {
		t.Fatalf("set failed: %+v", res)
	}
	if !strings.Contains(res.Content[0]["text"], "Next pending: T2") {
		t.Fatalf("expected high-priority T2 next, got %q", res.Content[0]["text"])
	}

	// Blocked without spawn_items emits pivot hint with fallback.
	res = s.manageTestPlanTool(json.RawMessage(`{"action":"update","id":"T2","status":"blocked","flow_ids":[42],"note":"403 WAF"}`))
	if res.IsError {
		t.Fatalf("update blocked failed: %+v", res)
	}
	if !strings.Contains(res.Content[0]["text"], "pivot to fallback: try UUID/GraphQL alias") {
		t.Fatalf("expected fallback pivot hint, got %q", res.Content[0]["text"])
	}

	// Update and expand tree atomically with spawn_items.
	res = s.manageTestPlanTool(json.RawMessage(`{"action":"update","id":"T1","status":"clean","note":"HTML escaped","spawn_items":[{"target":"/my-account?email=","vuln_class":"dangling_markup","hypothesis":"test query param reflection","priority":"high","tool":"browser_navigate"}]}`))
	if res.IsError {
		t.Fatalf("update+spawn failed: %+v", res)
	}
	txt := res.Content[0]["text"]
	if !strings.Contains(txt, "↳ [T1] - T3") || !strings.Contains(txt, "Next pending: T3") {
		t.Fatalf("expected child T3 prioritized next, got %q", txt)
	}

	// Clear plan.
	res = s.manageTestPlanTool(json.RawMessage(`{"action":"clear"}`))
	if res.IsError || !strings.Contains(res.Content[0]["text"], "cleared") {
		t.Fatalf("clear failed: %+v", res)
	}
}
