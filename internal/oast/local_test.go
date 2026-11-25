package oast

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestLocalListenerResponderAndCapture(t *testing.T) {
	store := NewStore(50)
	ll := NewLocalListener(store)
	st, err := ll.Start(ResponderConfig{
		HTTPAddr:   "127.0.0.1:0",
		StatusCode: 201,
		Headers:    map[string]string{"X-Custom-OAST": "yes"},
		Body:       `{"canary":"caught"}`,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ll.Stop()

	resp, err := http.Get("http://" + st.HTTPAddr + "/ssrf-probe")
	if err != nil {
		t.Fatalf("GET local OAST: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("X-Custom-OAST") != "yes" || !strings.Contains(string(b), "canary") {
		t.Fatalf("unexpected custom response: status=%d hdr=%q body=%s", resp.StatusCode, resp.Header.Get("X-Custom-OAST"), string(b))
	}
	items := store.List()
	if len(items) != 1 || items[0].Protocol != ProtocolHTTP || !strings.Contains(items[0].RawRequest, "/ssrf-probe") {
		t.Fatalf("expected 1 captured interaction, got %+v", items)
	}
}
