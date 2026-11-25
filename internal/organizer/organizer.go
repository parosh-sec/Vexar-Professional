// Package organizer stores bookmarked HTTP findings, notes, tags, and
// remediation/testing status in an analyst's triage board.
package organizer

import (
	"sync"
	"time"
)

// Item is a queued item in the Analyst Organizer board.
type Item struct {
	ID         int64     `json:"id"`
	FlowID     int64     `json:"flowId,omitempty"`
	Method     string    `json:"method"`
	URL        string    `json:"url"`
	StatusCode int       `json:"statusCode"`
	Title      string    `json:"title"`
	Notes      string    `json:"notes"`
	Tags       []string  `json:"tags,omitempty"`
	Priority   string    `json:"priority"` // info | low | medium | high | critical
	Status     string    `json:"status"`   // todo | in-progress | done
	CreatedAt  time.Time `json:"createdAt"`
}

// Store holds organizer items thread-safely.
type Store struct {
	mu    sync.RWMutex
	next  int64
	items []Item
}

// New constructs an empty Organizer Store.
func New() *Store {
	return &Store{next: 1}
}

func normalizeDefaults(it Item) Item {
	if it.Priority == "" {
		it.Priority = "medium"
	}
	if it.Status == "" {
		it.Status = "todo"
	}
	if it.CreatedAt.IsZero() {
		it.CreatedAt = time.Now().UTC()
	}
	return it
}

// Add inserts a new item and returns its persisted copy with an assigned ID.
func (s *Store) Add(it Item) Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	it.ID = s.next
	s.next++
	it = normalizeDefaults(it)
	s.items = append(s.items, it)
	return it
}

// List returns items newest-first.
func (s *Store) List() []Item {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Item, len(s.items))
	for i := range s.items {
		out[i] = s.items[len(s.items)-1-i]
	}
	return out
}

// Update modifies title, notes, tags, priority, and status of an existing item.
func (s *Store) Update(it Item) (Item, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items {
		if s.items[i].ID == it.ID {
			if it.Title != "" {
				s.items[i].Title = it.Title
			}
			s.items[i].Notes = it.Notes
			s.items[i].Tags = append([]string(nil), it.Tags...)
			if it.Priority != "" {
				s.items[i].Priority = it.Priority
			}
			if it.Status != "" {
				s.items[i].Status = it.Status
			}
			return s.items[i], true
		}
	}
	return Item{}, false
}

// Delete removes an item by ID.
func (s *Store) Delete(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items {
		if s.items[i].ID == id {
			s.items = append(s.items[:i], s.items[i+1:]...)
			return true
		}
	}
	return false
}

// Clear removes all organizer items.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = nil
}

// Snapshot exports items in insertion order for project persistence.
func (s *Store) Snapshot() []Item {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Item, len(s.items))
	copy(out, s.items)
	return out
}

// Restore replaces items from a loaded project snapshot.
func (s *Store) Restore(items []Item) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = make([]Item, 0, len(items))
	var maxID int64
	for _, it := range items {
		it = normalizeDefaults(it)
		if it.ID <= 0 {
			maxID++
			it.ID = maxID
		} else if it.ID > maxID {
			maxID = it.ID
		}
		s.items = append(s.items, it)
	}
	s.next = maxID + 1
}
