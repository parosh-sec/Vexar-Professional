package mcp

import (
	"encoding/json"
	"testing"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/history"
)

func TestLiveScanTargetTools(t *testing.T) {
	var saved activescan.LiveScanTarget
	s := NewServer(Deps{
		Store: history.New(10),
		SetLiveScanTarget: func(tg activescan.LiveScanTarget) error {
			saved = tg
			return nil
		},
		RemoveLiveScanTarget: func(host string) error { return nil },
		ListLiveScanTargets: func() []activescan.LiveScanTarget {
			return []activescan.LiveScanTarget{saved}
		},
	}, func() Options { return Options{Level: LevelReadWrite, UnlimitedBudget: true, AllowAllScope: true} })

	res, ok := s.callTool("set_live_scan_target", json.RawMessage(`{"host":"App.Example.com:443","preset":"deep","pool_id":"gentle","requests_per_sec":7}`))
	if !ok || res.IsError {
		t.Fatalf("set_live_scan_target failed: %+v", res)
	}
	if saved.Host != "App.Example.com:443" || saved.PoolID != "gentle" || saved.RequestsPerSec != 7 || saved.Preset != "deep" {
		t.Errorf("live target mapping wrong: %+v", saved)
	}
	if res, ok := s.callTool("list_live_scan_targets", json.RawMessage(`{}`)); !ok || res.IsError {
		t.Fatalf("list_live_scan_targets failed: %+v", res)
	}
	if res, ok := s.callTool("remove_live_scan_target", json.RawMessage(`{"host":"App.Example.com"}`)); !ok || res.IsError {
		t.Fatalf("remove_live_scan_target failed: %+v", res)
	}
}

func TestScanConfigTools(t *testing.T) {
	store := map[string]activescan.Config{}
	s := NewServer(Deps{
		Store: history.New(10),
		SaveScanConfig: func(name string, cfg activescan.Config) (activescan.SavedConfig, error) {
			store[name] = cfg
			return activescan.SavedConfig{Name: name, Config: cfg}, nil
		},
		ListScanConfigs: func() ([]activescan.SavedConfig, error) {
			out := []activescan.SavedConfig{}
			for n, c := range store {
				out = append(out, activescan.SavedConfig{Name: n, Config: c})
			}
			return out, nil
		},
		DeleteScanConfig: func(name string) error { delete(store, name); return nil },
	}, func() Options { return Options{Level: LevelReadWrite, UnlimitedBudget: true, AllowAllScope: true} })

	res, ok := s.callTool("save_scan_config", json.RawMessage(`{"name":"nightly","preset":"deep","checks":["sqli"],"forced_points":["q=hello"],"concurrency":3,"jwks_url":"https://idp.example/.well-known/jwks.json"}`))
	if !ok || res.IsError {
		t.Fatalf("save_scan_config failed: %+v", res)
	}
	cfg := store["nightly"]
	if cfg.Preset != "deep" || len(cfg.ForcedPoints) != 1 || cfg.ForcedPoints[0] != "q=hello" || cfg.Concurrency != 3 || cfg.JWKSURL == "" {
		t.Errorf("saved config mapping wrong: %+v", cfg)
	}
	if res, ok := s.callTool("list_scan_configs", json.RawMessage(`{}`)); !ok || res.IsError {
		t.Fatalf("list_scan_configs failed: %+v", res)
	}
	if res, ok := s.callTool("delete_scan_config", json.RawMessage(`{"name":"nightly"}`)); !ok || res.IsError {
		t.Fatalf("delete_scan_config failed: %+v", res)
	}
	if len(store) != 0 {
		t.Errorf("config not deleted: %+v", store)
	}
}

func TestStartActiveScanToolSnakeCase(t *testing.T) {
	var captured activescan.Config
	var pausedCalls []bool
	s := NewServer(Deps{
		Store: history.New(10),
		StartActiveScan: func(cfg activescan.Config) (string, error) {
			captured = cfg
			return "3", nil
		},
		ListActiveScans: func() []activescan.Task { return []activescan.Task{{ID: "3", Status: "running"}} },
		PauseActiveScan: func(runID string, paused bool) error {
			pausedCalls = append(pausedCalls, paused)
			return nil
		},
		StopActiveScan: func(runID string) error { return nil },
	}, func() Options { return Options{Level: LevelReadWrite, UnlimitedBudget: true, AllowAllScope: true} })

	res, ok := s.callTool("start_active_scan", json.RawMessage(`{"flow_ids":[11,12],"preset":"deep","checks":["sqli"],"pool_id":"gentle","concurrency":3,"requests_per_sec":5,"name":"n1"}`))
	if !ok || res.IsError {
		t.Fatalf("start_active_scan failed: %+v", res)
	}
	if len(captured.FlowIDs) != 2 || captured.FlowIDs[0] != 11 {
		t.Errorf("flow_ids not mapped: %+v", captured)
	}
	if captured.Preset != "deep" || captured.PoolID != "gentle" || captured.Concurrency != 3 || captured.RequestsPerSec != 5 || captured.Name != "n1" {
		t.Errorf("config fields not mapped: %+v", captured)
	}
	if len(captured.Checks) != 1 || captured.Checks[0] != "sqli" {
		t.Errorf("checks not mapped: %+v", captured.Checks)
	}

	if res, ok := s.callTool("list_active_scan_checks", json.RawMessage(`{}`)); !ok || res.IsError {
		t.Fatalf("list_active_scan_checks failed: %+v", res)
	}
	if res, ok := s.callTool("list_active_scans", json.RawMessage(`{}`)); !ok || res.IsError {
		t.Fatalf("list_active_scans failed: %+v", res)
	}
	if res, ok := s.callTool("stop_active_scan", json.RawMessage(`{"run_id":"3","action":"pause"}`)); !ok || res.IsError {
		t.Fatalf("pause via stop_active_scan failed: %+v", res)
	}
	if res, ok := s.callTool("stop_active_scan", json.RawMessage(`{"run_id":"3","action":"resume"}`)); !ok || res.IsError {
		t.Fatalf("resume via stop_active_scan failed: %+v", res)
	}
	if len(pausedCalls) != 2 || !pausedCalls[0] || pausedCalls[1] {
		t.Errorf("expected [true, false] pause calls, got %+v", pausedCalls)
	}
	if res, ok := s.callTool("stop_active_scan", json.RawMessage(`{"run_id":"3"}`)); !ok || res.IsError {
		t.Fatalf("stop_active_scan failed: %+v", res)
	}
	// crawl_task_id mapping.
	res, ok = s.callTool("start_active_scan", json.RawMessage(`{"crawl_task_id":"t9","max_seeds":25,"oast_domain":"cb.test"}`))
	if !ok || res.IsError {
		t.Fatalf("crawl-seeded start failed: %+v", res)
	}
	if captured.CrawlTaskID != "t9" || captured.MaxSeeds != 25 || captured.OASTDomain != "cb.test" {
		t.Errorf("crawl/oast fields not mapped: %+v", captured)
	}

	// No seed at all must be rejected before launch.
	if res, ok := s.callTool("start_active_scan", json.RawMessage(`{}`)); !ok || !res.IsError {
		t.Fatalf("expected missing-seed rejection, got %+v", res)
	}
}
