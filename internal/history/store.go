// Package history keeps a searchable, bounded log of captured proxy flows.
// It is safe for concurrent use by the proxy (writer) and the UI (reader).
package history

import (
	"sort"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/proxy"
)

// Entry is a lightweight projection of a Flow for list rendering. The full
// Flow (with bodies) is fetched separately by ID.
type Entry struct {
	ID         int64  `json:"id"`
	Method     string `json:"method"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	StatusCode int    `json:"statusCode"`
	Length     int    `json:"length"`
	MIME       string `json:"mime"`
	DurationMs int64  `json:"durationMs"`
	Listener   string `json:"listener,omitempty"`
	Edited     bool   `json:"edited,omitempty"`
	Comment    string `json:"comment,omitempty"`
	Highlight  string `json:"highlight,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Store is a ring buffer of flows keyed by ID with a fast index for retrieval.
type Store struct {
	mu    sync.RWMutex
	max   int
	order []int64
	byID  map[int64]*proxy.Flow
	// monotonicIDs lets paged reads avoid sorting normal capture traffic.
	monotonicIDs bool

	// listeners are notified (id) whenever a flow is added.
	listeners []func(int64)
}

// New returns a store that retains at most max flows (0 or negative means an
// effectively unbounded 100k cap to avoid unbounded memory growth).
func New(max int) *Store {
	if max <= 0 {
		max = 100_000
	}
	return &Store{
		max: max, byID: make(map[int64]*proxy.Flow, 1024), monotonicIDs: true,
	}
}

// Subscribe registers fn to be called with the ID of each newly added flow.
func (s *Store) Subscribe(fn func(int64)) {
	s.mu.Lock()
	s.listeners = append(s.listeners, fn)
	s.mu.Unlock()
}

// Add records a flow, evicting the oldest when at capacity.
func (s *Store) Add(f *proxy.Flow) {
	s.mu.Lock()
	if _, exists := s.byID[f.ID]; !exists {
		if len(s.order) > 0 && f.ID < s.order[len(s.order)-1] {
			s.monotonicIDs = false
		}
		s.order = append(s.order, f.ID)
	}
	s.byID[f.ID] = f
	for len(s.order) > s.max {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.byID, oldest)
	}
	listeners := make([]func(int64), len(s.listeners))
	copy(listeners, s.listeners)
	s.mu.Unlock()

	for _, fn := range listeners {
		fn(f.ID)
	}
}

// Snapshot returns all retained flows in capture order (oldest first). The
// slice is a fresh copy; the flows themselves are shared, so callers must not
// mutate them.
func (s *Store) Snapshot() []*proxy.Flow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*proxy.Flow, 0, len(s.order))
	for _, id := range s.order {
		if f := s.byID[id]; f != nil {
			out = append(out, f)
		}
	}
	return out
}

// Get returns the full flow for id.
func (s *Store) Get(id int64) (*proxy.Flow, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	return f, ok
}

// Len reports the number of retained flows.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

// Clear discards all retained flows.
func (s *Store) Clear() {
	s.mu.Lock()
	s.order = nil
	s.byID = make(map[int64]*proxy.Flow, 1024)
	s.monotonicIDs = true
	s.mu.Unlock()
}

// Annotate sets a flow's user comment and highlight colour. Empty strings
// clear the field. It returns false for unknown IDs.
func (s *Store) Annotate(id int64, comment, highlight string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byID[id]
	if !ok {
		return false
	}
	f.Comment, f.Highlight = comment, highlight
	return true
}

// Annotation returns the current comment and highlight under the store lock.
func (s *Store) Annotation(id int64) (comment, highlight string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	if !ok {
		return "", "", false
	}
	return f.Comment, f.Highlight, true
}

// Filter narrows which entries List returns.
type Filter struct {
	// Text matches (case-insensitive) against host, path and method.
	Text string
	// Methods, when non-empty, restricts to these HTTP methods.
	Methods []string
	// Scope, when set, hides out-of-scope hosts; URLScope evaluates full URLs when present.
	Scope    func(host string) bool
	URLScope func(scheme, authority, path string) bool
	// HideStatus lists status codes to omit (e.g. 404s).
	HideStatus map[int]bool
	// SearchBodies, when true, also matches Text against the request and
	// response bodies (slower over a large history, so it is opt-in).
	SearchBodies             bool
	MinStatus, MaxStatus     int
	MinLength, MaxLength     int
	MaxLengthSet             bool
	MinDuration, MaxDuration int64
	MaxDurationSet           bool
	MIME                     string
	Extension                string
	HasParameters            bool
	Annotated                bool
	Edited                   bool
	Listener                 string
}

func (f Filter) matches(e *proxy.Flow) bool {
	if len(f.Methods) > 0 {
		ok := false
		for _, m := range f.Methods {
			if strings.EqualFold(m, e.Method) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.HideStatus != nil && f.HideStatus[e.StatusCode] {
		return false
	}
	length := len(e.Response.Body)
	if (f.MinStatus > 0 && e.StatusCode < f.MinStatus) || (f.MaxStatus > 0 && e.StatusCode > f.MaxStatus) ||
		(f.MinLength > 0 && length < f.MinLength) || (f.MaxLengthSet && length > f.MaxLength) ||
		(f.MinDuration > 0 && e.Duration < f.MinDuration) || (f.MaxDurationSet && e.Duration > f.MaxDuration) {
		return false
	}
	if f.MIME != "" && !strings.Contains(strings.ToLower(mimeOf(e)), strings.ToLower(strings.TrimSpace(f.MIME))) {
		return false
	}
	if f.Annotated && e.Comment == "" && e.Highlight == "" {
		return false
	}
	if f.Edited && !e.Edited {
		return false
	}
	if f.Listener != "" && !strings.Contains(strings.ToLower(e.Listener), strings.ToLower(strings.TrimSpace(f.Listener))) {
		return false
	}
	if f.HasParameters && !strings.Contains(e.Path, "?") && !(len(e.Request.Body) > 0 && (strings.Contains(e.Request.Headers.Get("Content-Type"), "application/x-www-form-urlencoded") || strings.Contains(e.Request.Headers.Get("Content-Type"), "application/json"))) {
		return false
	}
	if ext := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f.Extension)), "."); ext != "" {
		path := e.Path
		if q := strings.IndexByte(path, '?'); q >= 0 {
			path = path[:q]
		}
		if !strings.HasSuffix(strings.ToLower(path), "."+ext) {
			return false
		}
	}
	if f.URLScope != nil {
		if !f.URLScope(e.Scheme, e.Host, e.Path) {
			return false
		}
	} else if f.Scope != nil && !f.Scope(hostOnly(e.Host)) {
		return false
	}
	if f.Text != "" {
		needle := strings.ToLower(f.Text)
		hay := strings.ToLower(e.Method + " " + e.Host + " " + e.Path)
		if strings.Contains(hay, needle) {
			return true
		}
		if f.SearchBodies {
			if bytesContainsFold(e.Request.Body, needle) || bytesContainsFold(e.Response.DecodedBody(), needle) {
				return true
			}
		}
		return false
	}
	return true
}

// bytesContainsFold reports whether b contains the lowercased needle,
// case-insensitively, without allocating a full lowercased copy of b.
func bytesContainsFold(b []byte, lowerNeedle string) bool {
	return strings.Contains(strings.ToLower(string(b)), lowerNeedle)
}

// List returns matching entries newest-first. A zero Filter returns all.
func (s *Store) List(filter Filter) []Entry {
	s.mu.RLock()
	flows := make([]*proxy.Flow, 0, len(s.order))
	for _, id := range s.order {
		if f := s.byID[id]; f != nil && filter.matches(f) {
			flows = append(flows, f)
		}
	}
	s.mu.RUnlock()

	sort.Slice(flows, func(i, j int) bool { return flows[i].ID > flows[j].ID })

	out := make([]Entry, 0, len(flows))
	for _, f := range flows {
		out = append(out, toEntry(f))
	}
	return out
}

// Page is a bounded projection of matching history plus the total match count.
type Page struct {
	Entries []Entry `json:"entries"`
	Total   int     `json:"total"`
}

// ListPage applies filters before paging and never projects more than 500 entries.
// The matching pointer slice is transient; raw request/response bodies never cross
// the UI bridge through this method.
func (s *Store) ListPage(filter Filter, offset, limit int) Page {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	s.mu.RLock()
	if s.monotonicIDs {
		page := Page{Entries: make([]Entry, 0, limit)}
		for i := len(s.order) - 1; i >= 0; i-- {
			if f := s.byID[s.order[i]]; f != nil && filter.matches(f) {
				if page.Total >= offset && len(page.Entries) < limit {
					page.Entries = append(page.Entries, toEntry(f))
				}
				page.Total++
			}
		}
		s.mu.RUnlock()
		return page
	}
	flows := make([]*proxy.Flow, 0, len(s.order))
	for _, id := range s.order {
		if f := s.byID[id]; f != nil && filter.matches(f) {
			flows = append(flows, f)
		}
	}
	s.mu.RUnlock()
	sort.Slice(flows, func(i, j int) bool { return flows[i].ID > flows[j].ID })
	page := Page{Entries: make([]Entry, 0, limit), Total: len(flows)}
	if offset >= len(flows) {
		return page
	}
	end := offset + limit
	if end > len(flows) {
		end = len(flows)
	}
	for _, f := range flows[offset:end] {
		page.Entries = append(page.Entries, toEntry(f))
	}
	return page
}

// ListSitePage returns retained exchanges for one site-map path, newest first.
// Directories include descendants; leaf endpoints match the exact path.
func (s *Store) ListSitePage(scheme, host, path string, descendants bool, offset, limit int) Page {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	if path == "" {
		path = "/"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	page := Page{Entries: make([]Entry, 0, limit)}
	for i := len(s.order) - 1; i >= 0; i-- {
		f := s.byID[s.order[i]]
		if f == nil || !strings.EqualFold(f.Scheme, scheme) || !strings.EqualFold(f.Host, host) {
			continue
		}
		flowPath := f.Path
		if q := strings.IndexByte(flowPath, '?'); q >= 0 {
			flowPath = flowPath[:q]
		}
		matches := flowPath == path || (descendants && (path == "/" || strings.HasPrefix(flowPath, strings.TrimSuffix(path, "/")+"/")))
		if !matches {
			continue
		}
		if page.Total >= offset && len(page.Entries) < limit {
			page.Entries = append(page.Entries, toEntry(f))
		}
		page.Total++
	}
	return page
}

// EntriesByID returns lightweight entries for an explicit selection.
func (s *Store) EntriesByID(ids []int64) []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, 0, len(ids))
	for _, id := range ids {
		if f := s.byID[id]; f != nil {
			out = append(out, toEntry(f))
		}
	}
	return out
}

func toEntry(f *proxy.Flow) Entry {
	return Entry{
		ID:         f.ID,
		Method:     f.Method,
		Scheme:     f.Scheme,
		Host:       f.Host,
		Path:       f.Path,
		StatusCode: f.StatusCode,
		Length:     len(f.Response.Body),
		MIME:       mimeOf(f),
		DurationMs: f.Duration,
		Listener:   f.Listener,
		Edited:     f.Edited,
		Comment:    f.Comment,
		Highlight:  f.Highlight,
		Error:      f.Error,
	}
}

func mimeOf(f *proxy.Flow) string {
	ct := f.Response.Headers.Get("Content-Type")
	if ct == "" {
		return ""
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		return strings.TrimSpace(ct[:i])
	}
	return ct
}

func hostOnly(authority string) string {
	if i := strings.LastIndexByte(authority, ':'); i > 0 {
		// Avoid stripping the colon in an IPv6 literal without a port.
		if !strings.Contains(authority[i+1:], "]") {
			return authority[:i]
		}
	}
	return authority
}
