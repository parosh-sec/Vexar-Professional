package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/scope"
)

func TestGetEngagementSummaryReportsTrafficFindingsAndSessionHealth(t *testing.T) {
	deps := fullFakeDeps()
	// Inject 401/403 responses to verify session_health warning/expired detection.
	for i := 0; i < 6; i++ {
		deps.Store.Add(&proxy.Flow{
			ID:         int64(10 + i),
			Scheme:     "https",
			Host:       "app.target.com",
			Path:       "/api/admin",
			StatusCode: 401,
		})
	}
	deps.GetScopeConfig = func() scope.Config { return scope.Config{Enabled: true, Hosts: []string{"app.target.com"}} }
	deps.Scanner.Add(scanner.Finding{Severity: scanner.High, Title: "IDOR", Host: "app.target.com", URL: "https://app.target.com/api/admin"})

	s := NewServer(deps, func() Options { return Options{Level: LevelRead} })
	res, ok := s.callToolCtx(context.Background(), "get_engagement_summary", nil)
	if !ok || res.IsError {
		t.Fatalf("get_engagement_summary failed: ok=%v res=%+v", ok, res)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0]["text"]), &out); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	sh, _ := out["session_health"].(map[string]any)
	if sh["status"] == "healthy" {
		t.Fatalf("expected non-healthy session_health with 6x 401s, got %+v", sh)
	}
}

func TestReplayWithRoleDiffsJSONAndStripsAuth(t *testing.T) {
	deps := fullFakeDeps()
	var sentRaw string
	deps.SendWithOptionsCtx = nil
	deps.SendCtx = func(ctx context.Context, raw []byte, scheme, host string) *proxy.Flow {
		sentRaw = string(raw)
		return &proxy.Flow{
			ID:         99,
			Scheme:     scheme,
			Host:       host,
			StatusCode: 200,
			Response: proxy.Message{
				Raw:     []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"name\":\"Test User\",\"admin\":true}"),
				Headers: http.Header{"Content-Type": []string{"application/json"}},
			},
		}
	}
	s := NewServer(deps, func() Options { return Options{Level: LevelReadWrite} })
	res, ok := s.callToolCtx(context.Background(), "replay_with_role", json.RawMessage(`{"flow_id":1,"strip_auth":true}`))
	if !ok || res.IsError {
		t.Fatalf("replay_with_role failed: ok=%v res=%+v", ok, res)
	}
	if strings.Contains(sentRaw, "Cookie:") {
		t.Fatalf("expected Cookie header stripped, got:\n%s", sentRaw)
	}
	if !strings.Contains(res.Content[0]["text"], `"admin"`) {
		t.Fatalf("expected json_keys_added to report admin, got:\n%s", res.Content[0]["text"])
	}
}

func TestFuzzParameterMarksTargetAndStartsIntruder(t *testing.T) {
	deps := fullFakeDeps()
	var captured intruder.PayloadSpec
	_ = captured
	var gotTemplate string
	deps.StartIntruderRun = func(req IntruderAttackRequest) (string, int, error) {
		gotTemplate = req.Template
		return "run-99", 5, nil
	}
	s := NewServer(deps, func() Options { return Options{Level: LevelReadWrite} })
	res, ok := s.callToolCtx(context.Background(), "fuzz_parameter", json.RawMessage(`{"flow_id":1,"location":"query","param_name":"id","vuln_classes":["sql-injection"]}`))
	if !ok || res.IsError {
		t.Fatalf("fuzz_parameter failed: ok=%v res=%+v", ok, res)
	}
	if !strings.Contains(gotTemplate, "?id=§1§") {
		t.Fatalf("expected §1§ marker on query param id, got:\n%s", gotTemplate)
	}
}
