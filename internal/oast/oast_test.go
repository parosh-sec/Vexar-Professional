package oast

import (
	"strings"
	"testing"
	"time"
)

func TestStoreAddAndEviction(t *testing.T) {
	store := NewStore(3)

	store.Add(Interaction{ID: "1", FlowID: 10, Protocol: ProtocolDNS, ClientIP: "1.1.1.1"})
	store.Add(Interaction{ID: "2", FlowID: 10, Protocol: ProtocolHTTP, ClientIP: "1.1.1.2"})
	store.Add(Interaction{ID: "3", FlowID: 20, Protocol: ProtocolDNS, ClientIP: "1.1.1.3"})

	if store.Count() != 3 {
		t.Fatalf("expected 3 items, got %d", store.Count())
	}

	by10 := store.ByFlow(10)
	if len(by10) != 2 {
		t.Fatalf("expected 2 items for flow 10, got %d", len(by10))
	}

	// Add 4th item, should evict item 1 (which had flow 10)
	store.Add(Interaction{ID: "4", FlowID: 30, Protocol: ProtocolDNS, ClientIP: "1.1.1.4"})
	if store.Count() != 3 {
		t.Fatalf("expected 3 items after eviction, got %d", store.Count())
	}

	by10After := store.ByFlow(10)
	if len(by10After) != 1 || by10After[0].ID != "2" {
		t.Fatalf("expected 1 remaining item for flow 10 with ID 2, got %v", by10After)
	}
}

func TestClientPayloadGenerationAndCorrelation(t *testing.T) {
	client, err := NewClient(Config{ServerURL: "oast.live"}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	payload := client.GeneratePayload(42, "blind-ssrf")
	if !strings.Contains(payload, "oast.live") {
		t.Fatalf("payload should contain oast.live, got %s", payload)
	}

	flowID, ruleID, found := client.Correlate(payload)
	if !found {
		t.Fatalf("failed to correlate generated payload")
	}
	if flowID != 42 || ruleID != "blind-ssrf" {
		t.Fatalf("expected flow 42 and rule blind-ssrf, got flow %d rule %s", flowID, ruleID)
	}
}

func TestClientPollWithMockServer(t *testing.T) {
	mock := NewMockServer()
	defer mock.Close()

	store := NewStore(100)
	client, err := NewClient(Config{ServerURL: mock.URL(), PollPeriod: 100 * time.Millisecond}, store)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if err := client.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer client.Stop()

	payload := client.GeneratePayload(77, "blind-rce")
	mock.SimulateInteraction(payload, "dns", "198.51.100.1", "A "+payload)

	if err := client.PollOnce(); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	items := store.ByFlow(77)
	if len(items) != 1 {
		t.Fatalf("expected 1 interaction for flow 77, got %d", len(items))
	}
	if items[0].Protocol != ProtocolDNS || items[0].ClientIP != "198.51.100.1" {
		t.Fatalf("unexpected interaction data: %+v", items[0])
	}
}
