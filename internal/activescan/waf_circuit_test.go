package activescan

import "testing"

func TestTransportHealthWAFBlockCircuitBreaker(t *testing.T) {
	h := newTransportHealth(5)
	for i := 0; i < 9; i++ {
		if h.recordWAFBlock(403, 1234) {
			t.Fatalf("tripped too early at 403 #%d", i+1)
		}
	}
	if !h.recordWAFBlock(403, 1234) {
		t.Fatal("expected 10th identical-size 403 to trip circuit breaker")
	}
	if !h.isOpen() {
		t.Fatal("expected health breaker to be open")
	}

	h2 := newTransportHealth(5)
	for i := 0; i < 3; i++ {
		if h2.recordWAFBlock(429, 200) {
			t.Fatalf("tripped too early at 429 #%d", i+1)
		}
	}
	h2.recordSuccess()
	if h2.recordWAFBlock(429, 200) {
		t.Fatal("expected recordSuccess to reset WAF consecutive counter")
	}
}
