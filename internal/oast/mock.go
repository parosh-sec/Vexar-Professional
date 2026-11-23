package oast

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

// MockServer provides an in-memory HTTP/DNS callback simulator for offline testing.
type MockServer struct {
	server       *httptest.Server
	mu           sync.Mutex
	interactions []map[string]any
}

// NewMockServer spins up a local httptest server simulating the Interactsh polling API.
func NewMockServer() *MockServer {
	m := &MockServer{}
	mux := http.NewServeMux()

	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": "registration successful",
		})
	})

	mux.HandleFunc("/poll", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		records := make([]string, 0, len(m.interactions))
		for _, item := range m.interactions {
			data, _ := json.Marshal(item)
			records = append(records, string(data))
		}
		m.interactions = m.interactions[:0]

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": records,
		})
	})

	m.server = httptest.NewServer(mux)
	return m
}

// URL returns the mock server's listener endpoint.
func (m *MockServer) URL() string {
	return m.server.URL
}

// Close shuts down the local test server.
func (m *MockServer) Close() {
	m.server.Close()
}

// SimulateInteraction registers an out-of-band callback into the mock server's poll queue.
func (m *MockServer) SimulateInteraction(uniqueID, protocol, remoteAddr, rawReq string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.interactions = append(m.interactions, map[string]any{
		"protocol":       protocol,
		"unique-id":      uniqueID,
		"q-type":         "A",
		"raw-request":    rawReq,
		"raw-response":   "",
		"remote-address": remoteAddr,
		"timestamp":      time.Now(),
	})
}
