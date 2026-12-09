package mcp

import (
	"context"
	"encoding/json"
	"testing"
)

func TestParityToolsFailGracefullyWithoutDeps(t *testing.T) {
	s := NewServer(Deps{Version: "test"}, func() Options { return Options{Level: LevelReadWrite} })
	names := []string{
		"start_crawl_audit", "control_crawl_audit", "get_crawl_audit_state", "run_idor_probe",
		"jwt_crack_hmac", "jwks_to_pem", "send_ws_batch", "site_scan_from_schema",
	}
	args := json.RawMessage(`{"action":"pause","seed_url":"https://x","flow_ids":[1],"token":"a.b.c","candidates":["x"],"input":"{}","raw_request":"GET / HTTP/1.1","config":{},"samples":"a","format":"json","session_id":1,"payloads":["a"],"flow_id":1,"host":"h","path":"/","schema_json":"{}"}`)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			res, ok := s.callToolCtx(context.Background(), name, args)
			if !ok {
				t.Fatalf("%s was not dispatched", name)
			}
			if !res.IsError {
				t.Fatalf("%s should report a missing dependency, got %+v", name, res.Content)
			}
		})
	}
}

func TestParityControlCrawlAuditValidatesAction(t *testing.T) {
	s := NewServer(Deps{
		Version:         "test",
		PauseCrawlAudit: func(paused bool) CrawlAuditState { return CrawlAuditState{Stage: "paused"} },
	}, func() Options { return Options{Level: LevelReadWrite} })

	res, ok := s.callToolCtx(context.Background(), "control_crawl_audit", json.RawMessage(`{"action":"explode"}`))
	if !ok || !res.IsError {
		t.Fatalf("unknown action should be rejected, got ok=%v res=%+v", ok, res)
	}
	res, _ = s.callToolCtx(context.Background(), "control_crawl_audit", json.RawMessage(`{"action":"pause"}`))
	if res.IsError {
		t.Fatalf("pause should succeed: %+v", res.Content)
	}
}
