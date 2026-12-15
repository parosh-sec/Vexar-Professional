package main

import (
	"testing"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/mcp"
)

// TestMCPIntruderConfigCarriesEveryField guards the desktop bridge: every
// MCP-settable Intruder field must reach IntruderConfig (buildAttack),
// including the ones added for full MCP control.
func TestMCPIntruderConfigCarriesEveryField(t *testing.T) {
	enabled := false
	req := mcp.IntruderAttackRequest{
		Type:             "sniper",
		Scheme:           "https",
		Host:             "app.example.com",
		Template:         "GET /?q=§1§ HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		Payloads:         [][]string{{"a"}},
		PayloadFlags:     []intruder.PayloadFlag{intruder.FlagSQLi},
		ExtractRules:     []intruder.ExtractRule{{Name: "tok", Type: "regex", Regex: "t=([0-9]+)"}},
		Chaining:         &intruder.RecursiveChain{Enabled: true, ExtractIndex: 1, TargetPos: 0, InitialValue: "x"},
		PoolID:           "gentle",
		PreserveCL:       true,
		Name:             "mcp run",
		Encoder:          "url",
		InsertionContext: "json",
		MatchReplace: []mcp.MatchReplaceRule{
			{Name: "r1", Match: "A: 1", Replace: "A: 2"},
			{Name: "r2", Phase: "response", Part: "headers", Match: "B", Replace: "C", Enabled: &enabled},
		},
	}
	cfg := mcpIntruderConfig(req)
	if cfg.Encoder != "url" || cfg.InsertionContext != "json" || len(cfg.PayloadFlags) != 1 {
		t.Errorf("encoder/context/flags dropped: %+v", cfg)
	}
	if len(cfg.ExtractRules) != 1 || cfg.ExtractRules[0].Name != "tok" {
		t.Errorf("extract_rules dropped: %+v", cfg.ExtractRules)
	}
	if cfg.Chaining == nil || cfg.Chaining.ExtractIndex != 1 {
		t.Errorf("chaining dropped: %+v", cfg.Chaining)
	}
	if cfg.PoolID != "gentle" || !cfg.PreserveCL || cfg.Name != "mcp run" {
		t.Errorf("pool/preserve_cl/name dropped: %+v", cfg)
	}
	if len(cfg.MatchReplace) != 2 {
		t.Fatalf("match_replace dropped: %+v", cfg.MatchReplace)
	}
	if !cfg.MatchReplace[0].Enabled || cfg.MatchReplace[0].Phase != "request" || cfg.MatchReplace[0].Part != "body" {
		t.Errorf("match_replace defaults wrong on rule 1: %+v", cfg.MatchReplace[0])
	}
	if cfg.MatchReplace[1].Enabled {
		t.Errorf("explicit enabled=false must be honored: %+v", cfg.MatchReplace[1])
	}
	if got := deriveAttackName(3, cfg); got != "mcp run" {
		t.Errorf("deriveAttackName = %q, want cfg.Name", got)
	}
}
