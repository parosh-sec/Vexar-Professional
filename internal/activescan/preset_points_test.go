package activescan

import (
	"testing"
)

func TestPresetByIDThoroughAlias(t *testing.T) {
	p := PresetByID("thorough")
	if p.ID != "deep" || p.MaxLevel != 3 {
		t.Fatalf("PresetByID(thorough) = %+v, want ID=deep MaxLevel=3", p)
	}
	if got := PresetByID(" Thorough "); got.ID != "deep" {
		t.Fatalf("PresetByID trimmed thorough = %+v, want deep", got)
	}
	if got := PresetByID("nonexistent"); got.ID != "balanced" {
		t.Fatalf("PresetByID nonexistent = %+v, want balanced", got)
	}
}

func TestDiscoverPointsForSeedFlowScoping(t *testing.T) {
	rawA := []byte("GET /items?a=1 HTTP/1.1\r\nHost: example.test\r\n\r\n")
	rawB := []byte("GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\n\r\n")
	// Mark "1" in rawA (index 13..14).
	cfg := Config{
		SelectedPoints: []PointSelector{{
			FlowID:   10,
			Name:     "a_val",
			Location: "forced",
			Start:    13,
			End:      14,
		}},
	}
	ptsA := DiscoverPointsForSeed(rawA, 10, cfg)
	if len(ptsA) != 1 || ptsA[0].BaseValue != "1" || ptsA[0].Name != "a_val" {
		t.Fatalf("flow 10 points = %+v, want single forced mark '1'", ptsA)
	}
	ptsB := DiscoverPointsForSeed(rawB, 20, cfg)
	var foundQ bool
	for _, pt := range ptsB {
		if pt.Location == "forced" {
			t.Fatalf("flow 20 must not inherit flow 10's forced mark: %+v", ptsB)
		}
		if pt.Location == "query" && pt.Name == "q" && pt.Selected {
			foundQ = true
		}
	}
	if !foundQ {
		t.Fatalf("flow 20 should fall back to auto-discovered query param q, got %+v", ptsB)
	}

	// Unscoped raw mark (FlowID: 0) still applies to raw seeds (flowID == 0).
	rawCfg := Config{
		SelectedPoints: []PointSelector{{Name: "q_val", Location: "forced", Start: 14, End: 19}},
	}
	rawPts := DiscoverPointsForSeed(rawB, 0, rawCfg)
	if len(rawPts) != 1 || rawPts[0].BaseValue != "hello" {
		t.Fatalf("raw unscoped points = %+v, want 'hello'", rawPts)
	}
}
