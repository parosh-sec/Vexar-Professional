package main

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/vexar/vexar/internal/oast"
)

func TestOASTConfigureDeduplicatesSubscribersAndIsRaceSafe(t *testing.T) {
	a := testApp()
	store := oast.NewStore(100)
	client, err := oast.NewClient(oast.DefaultConfig(), store)
	if err != nil {
		t.Fatal(err)
	}
	a.oastClient = client

	var hits atomic.Int64
	for range 4 {
		store.SubscribeKey("test-dedup", func(oast.Interaction) {
			hits.Add(1)
		})
	}
	store.Add(oast.Interaction{ID: "i1", CorrelationID: "c1"})
	if hits.Load() != 1 {
		t.Fatalf("expected keyed subscriber to fire once, got %d", hits.Load())
	}

	for range 3 {
		if err := a.OASTConfigure("oast.live", "", false); err != nil {
			t.Fatalf("OASTConfigure: %v", err)
		}
	}

	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = a.OASTGetStatus()
			_ = a.OASTGetInteractions()
			_, _ = a.OASTGeneratePayload("ssrf.rule")
			if idx%2 == 0 {
				_ = a.OASTConfigure("oast.live", "", false)
			}
		}(i)
	}
	wg.Wait()

	// Configure local OAST and verify correlation populates FlowID/RuleID through App.
	pl := a.getOASTClient().GeneratePayload(91, "oast.ssrf")
	st, err := a.StartOASTLocal(oast.ResponderConfig{HTTPAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("StartOASTLocal: %v", err)
	}
	defer a.StopOASTLocal()

	req, _ := http.NewRequest(http.MethodGet, "http://"+st.HTTPAddr+"/"+pl, nil)
	req.Host = pl
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("local OAST callback: %v", err)
	}
	_ = resp.Body.Close()

	all := a.OASTGetInteractions()
	if len(all) < 1 || all[0].FlowID != 91 || all[0].RuleID != "oast.ssrf" {
		t.Fatalf("expected latest correlated local interaction FlowID=91 RuleID=oast.ssrf, got %+v", all)
	}
}
