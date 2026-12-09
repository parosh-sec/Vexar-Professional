package oast

import (
	"sync"
	"time"
)

// Store manages captured out-of-band interactions in a bounded thread-safe structure.
type Store struct {
	mu             sync.RWMutex
	maxEntries     int
	interactions   []Interaction
	byFlowID       map[int64][]Interaction
	listeners      []func(Interaction)
	keyedListeners map[string]func(Interaction)
}

// NewStore initializes a new Interaction store with a maximum capacity.
func NewStore(maxEntries int) *Store {
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	return &Store{
		maxEntries:   maxEntries,
		interactions: make([]Interaction, 0, 64),
		byFlowID:     make(map[int64][]Interaction),
	}
}

// Add appends a new interaction, notifies listeners, and maintains capacity constraints.
func (s *Store) Add(item Interaction) {
	s.mu.Lock()
	if item.Timestamp.IsZero() {
		item.Timestamp = time.Now()
	}

	s.interactions = append(s.interactions, item)
	if item.FlowID > 0 {
		s.byFlowID[item.FlowID] = append(s.byFlowID[item.FlowID], item)
	}

	for len(s.interactions) > s.maxEntries {
		evicted := s.interactions[0]
		s.interactions = s.interactions[1:]
		if evicted.FlowID > 0 {
			filtered := s.byFlowID[evicted.FlowID][:0]
			for _, current := range s.byFlowID[evicted.FlowID] {
				if current.ID != evicted.ID {
					filtered = append(filtered, current)
				}
			}
			if len(filtered) == 0 {
				delete(s.byFlowID, evicted.FlowID)
			} else {
				s.byFlowID[evicted.FlowID] = filtered
			}
		}
	}

	callbacks := make([]func(Interaction), 0, len(s.listeners)+len(s.keyedListeners))
	callbacks = append(callbacks, s.listeners...)
	for _, fn := range s.keyedListeners {
		callbacks = append(callbacks, fn)
	}
	s.mu.Unlock()

	for _, fn := range callbacks {
		fn(item)
	}
}

// List returns a copy of all retained interactions, newest first.
func (s *Store) List() []Interaction {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Interaction, len(s.interactions))
	for i, item := range s.interactions {
		out[len(s.interactions)-1-i] = item
	}
	return out
}

// ByFlow returns all interactions correlated with the specified flow ID.
func (s *Store) ByFlow(flowID int64) []Interaction {
	s.mu.RLock()
	defer s.mu.RUnlock()

	items := s.byFlowID[flowID]
	if len(items) == 0 {
		return nil
	}
	out := make([]Interaction, len(items))
	copy(out, items)
	return out
}

// Clear purges all retained interactions.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.interactions = s.interactions[:0]
	s.byFlowID = make(map[int64][]Interaction)
}

// Subscribe registers a notification callback for new incoming interactions.
func (s *Store) Subscribe(fn func(Interaction)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, fn)
}

// SubscribeKey registers or replaces a named notification callback, preventing
// duplicate listeners across reconfigurations.
func (s *Store) SubscribeKey(key string, fn func(Interaction)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keyedListeners == nil {
		s.keyedListeners = make(map[string]func(Interaction))
	}
	if fn == nil {
		delete(s.keyedListeners, key)
		return
	}
	s.keyedListeners[key] = fn
}

// Count returns the total number of retained interactions.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.interactions)
}
