// Package history keeps a searchable, bounded log of captured proxy flows.
// It is safe for concurrent use by the proxy (writer) and the UI (reader).
package history

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"slices"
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
	CustomCol  string `json:"customCol,omitempty"`
}

// flowRecord wraps a captured flow with cached list metadata and optional
// compressed/disk-spooled cold payloads so massive histories stay fast and
// memory-bounded on low-RAM machines.
type flowRecord struct {
	flow        *proxy.Flow
	entry       Entry
	hasParams   bool
	coldChecked bool   // true once evaluated outside hotLimit (avoids O(N^2) rescan of small flows)
	backedOnly  bool   // true when loaded lazily from FlowBackend without RAM payloads
	compGZ      []byte // gzipped packed payloads when demoted from hot cache
	spoolOff    int64  // >= 0 when written to temp disk spool
	spoolLen    int32
}

type StoreStats struct {
	Total      int   `json:"total"`
	MaxFlows   int   `json:"maxFlows"`
	HotFlows   int   `json:"hotFlows"`
	Compressed int   `json:"compressed"`
	Spooled    int   `json:"spooled"`
	SpoolBytes int64 `json:"spoolBytes"`
}

// Store is a ring buffer of flows keyed by ID with a fast index for retrieval.
type Store struct {
	revision uint64
	mu       sync.RWMutex
	max      int
	order    []int64
	records  []*flowRecord
	byID     map[int64]*flowRecord
	// monotonicIDs lets paged reads avoid sorting normal capture traffic.
	monotonicIDs bool

	hotLimit       int
	spoolDir       string
	spoolFile      *os.File
	spoolSize      int64
	spoolDeadBytes int64
	compressedN    int
	spooledN       int
	backend        FlowBackend

	// listeners are notified (id) whenever a flow is added.
	listeners  []func(int64)
	autoTagger *AutoTagger
}

// Backend returns the underlying FlowBackend, if configured.
func (s *Store) Backend() FlowBackend {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.backend
}

// New returns a store that retains at most max flows (0 or negative defaults
// to 100k flows) with automatic payload compression for older entries.
func New(max int) *Store {
	if max <= 0 {
		max = 100_000
	}
	return &Store{
		max:          max,
		hotLimit:     2000,
		byID:         make(map[int64]*flowRecord, 1024),
		monotonicIDs: true,
		autoTagger:   NewAutoTagger(),
	}
}

// AttachBackend binds a persistent storage backend (such as storage.DB).
func (s *Store) AttachBackend(b FlowBackend) {
	s.mu.Lock()
	s.backend = b
	s.mu.Unlock()
}

// Configure updates retention and payload spooling policy at runtime.
func (s *Store) Configure(maxFlows, hotFlows int, spoolDir string) {
	if maxFlows <= 0 {
		maxFlows = 100_000
	}
	if maxFlows > 500_000 {
		maxFlows = 500_000
	}
	if hotFlows < 100 {
		hotFlows = 100
	}
	if hotFlows > maxFlows {
		hotFlows = maxFlows
	}
	s.mu.Lock()
	s.max = maxFlows
	s.hotLimit = hotFlows
	if spoolDir != s.spoolDir {
		s.rehydrateSpooledToCompLocked()
		s.closeSpoolLocked()
		s.spoolDir = spoolDir
		if spoolDir != "" {
			go CleanupOrphanSpools(spoolDir, 0)
		}
	}
	pruned := false
	for len(s.order) > s.max {
		oldest := s.order[0]
		s.order = s.order[1:]
		s.records[0] = nil
		s.records = s.records[1:]
		if rec := s.byID[oldest]; rec != nil {
			s.unaccountLocked(rec)
		}
		delete(s.byID, oldest)
		pruned = true
		s.revision++
	}
	s.demoteColdLocked()
	s.compactSpoolLocked()
	b := s.backend
	limit := s.max
	s.mu.Unlock()
	if pruned && b != nil {
		_ = b.PruneOldest(limit)
	}
}

// Stats returns live counts of total, hot, compressed, and disk-spooled flows.
func (s *Store) Stats() StoreStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := len(s.order)
	hot := max(total-s.compressedN-s.spooledN, 0)
	return StoreStats{
		Total:      total,
		MaxFlows:   s.max,
		HotFlows:   hot,
		Compressed: s.compressedN,
		Spooled:    s.spooledN,
		SpoolBytes: s.spoolSize,
	}
}

// Close closes and removes any temporary disk spool file owned by this store,
// flushing any attached persistent backend.
func (s *Store) Close() {
	s.mu.Lock()
	s.closeSpoolLocked()
	b := s.backend
	s.mu.Unlock()
	if b != nil {
		b.Flush()
	}
}

func (s *Store) closeSpoolLocked() {
	if s.spoolFile != nil {
		name := s.spoolFile.Name()
		_ = s.spoolFile.Close()
		_ = os.Remove(name)
		s.spoolFile = nil
		s.spoolSize = 0
		s.spoolDeadBytes = 0
	}
}

func (s *Store) rehydrateSpooledToCompLocked() {
	if s.spoolFile == nil {
		return
	}
	for _, id := range s.order {
		rec := s.byID[id]
		if rec == nil || rec.spoolLen <= 0 || rec.spoolOff < 0 {
			continue
		}
		buf := make([]byte, rec.spoolLen)
		if _, err := s.spoolFile.ReadAt(buf, rec.spoolOff); err == nil {
			rec.compGZ = buf
			s.compressedN++
		}
		rec.spoolOff = -1
		rec.spoolLen = 0
		s.spooledN--
	}
	s.spoolDeadBytes = 0
}

func (s *Store) compactSpoolLocked() {
	if s.spoolFile == nil || s.spoolDir == "" {
		return
	}
	if s.spoolDeadBytes < 32<<20 || s.spoolDeadBytes*2 < s.spoolSize {
		return
	}
	next, err := os.CreateTemp(s.spoolDir, "vexar-spool-*.bin")
	if err != nil {
		return
	}
	var newSize int64
	buf := make([]byte, 0, 64<<10)
	for _, id := range s.order {
		rec := s.byID[id]
		if rec == nil || rec.spoolLen <= 0 || rec.spoolOff < 0 {
			continue
		}
		if cap(buf) < int(rec.spoolLen) {
			buf = make([]byte, rec.spoolLen)
		} else {
			buf = buf[:rec.spoolLen]
		}
		if _, err := s.spoolFile.ReadAt(buf, rec.spoolOff); err != nil {
			continue
		}
		n, err := next.Write(buf)
		if err != nil || n != len(buf) {
			_ = next.Close()
			_ = os.Remove(next.Name())
			return
		}
		rec.spoolOff = newSize
		newSize += int64(n)
	}
	old := s.spoolFile
	oldName := old.Name()
	s.spoolFile = next
	s.spoolSize = newSize
	s.spoolDeadBytes = 0
	_ = old.Close()
	_ = os.Remove(oldName)
}

func (s *Store) unaccountLocked(rec *flowRecord) {
	if rec == nil {
		return
	}
	if rec.spoolLen > 0 {
		s.spooledN--
		s.spoolDeadBytes += int64(rec.spoolLen)
	} else if len(rec.compGZ) > 0 {
		s.compressedN--
	}
}

// Subscribe registers fn to be called with the ID of each newly added flow.
func (s *Store) Subscribe(fn func(int64)) {
	s.mu.Lock()
	s.listeners = append(s.listeners, fn)
	s.mu.Unlock()
}

func flowHasParams(f *proxy.Flow) bool {
	if strings.Contains(f.Path, "?") {
		return true
	}
	if len(f.Request.Body) > 0 || f.Request.ContentLength > 0 {
		ct := strings.ToLower(f.Request.Headers.Get("Content-Type"))
		return strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(ct, "application/json")
	}
	return false
}

// SetAutoTagRules compiles and installs passive Bambda auto-tagging rules
// evaluated whenever new flows are recorded.
func (s *Store) SetAutoTagRules(rules []BambdaRule) error {
	if s.autoTagger == nil {
		s.autoTagger = NewAutoTagger()
	}
	return s.autoTagger.SetRules(rules)
}

// AutoTagRules returns configured Bambda auto-tagging rules.
func (s *Store) AutoTagRules() []BambdaRule {
	if s.autoTagger == nil {
		return nil
	}
	return s.autoTagger.Rules()
}

// AddBacked registers a lazily-backed flow restored from persistent SQLite without re-enqueuing it.
func (s *Store) AddBacked(f *proxy.Flow) {
	if f == nil {
		return
	}
	hasBodies := len(f.Request.Raw) > 0 || len(f.Response.Raw) > 0
	entry := toEntry(f)
	if !hasBodies && f.Response.ContentLength > 0 {
		entry.Length = int(f.Response.ContentLength)
	}
	rec := &flowRecord{
		flow:       f,
		entry:      entry,
		hasParams:  flowHasParams(f) || f.Request.ContentLength > 0,
		backedOnly: !hasBodies,
		spoolOff:   -1,
	}
	s.mu.Lock()
	s.revision++
	if prev, exists := s.byID[f.ID]; !exists {
		if len(s.order) > 0 && f.ID < s.order[len(s.order)-1] {
			s.monotonicIDs = false
		}
		s.order = append(s.order, f.ID)
		s.records = append(s.records, rec)
	} else {
		s.unaccountLocked(prev)
		for i := len(s.records) - 1; i >= 0; i-- {
			if s.records[i] != nil && s.records[i].flow != nil && s.records[i].flow.ID == f.ID {
				s.records[i] = rec
				break
			}
		}
	}
	s.byID[f.ID] = rec
	for len(s.order) > s.max {
		oldest := s.order[0]
		s.order = s.order[1:]
		s.records[0] = nil
		s.records = s.records[1:]
		if old := s.byID[oldest]; old != nil {
			s.unaccountLocked(old)
		}
		delete(s.byID, oldest)
	}
	s.demoteColdLocked()
	s.mu.Unlock()
}

// Add records a flow, evicting the oldest when at capacity and compressing/
// spooling aged payloads beyond the hot RAM window.
func (s *Store) Add(f *proxy.Flow) {
	if f == nil {
		return
	}
	if s.autoTagger != nil {
		s.autoTagger.Apply(f)
	}
	var pruned bool
	var maxCap int
	var snap *proxy.Flow
	s.mu.Lock()
	s.revision++
	// IDs must stay positive and JS-safe: the desktop UI receives them as
	// JSON numbers and silently fails to select a row whose ID was rounded.
	// Reassigning here protects the store from any producer that mints its
	// own IDs (race bursts used to use nanosecond timestamps).
	if f.ID <= 0 || f.ID > proxy.MaxSafeFlowID {
		id := proxy.AllocateFlowID()
		for _, exists := s.byID[id]; exists; _, exists = s.byID[id] {
			id = proxy.AllocateFlowID()
		}
		f.ID = id
	}
	rec := &flowRecord{
		flow:      f,
		entry:     toEntry(f),
		hasParams: flowHasParams(f),
		spoolOff:  -1,
	}
	if s.backend != nil {
		snap = cloneFlow(f)
	}
	if prev, exists := s.byID[f.ID]; !exists {
		if len(s.order) > 0 && f.ID < s.order[len(s.order)-1] {
			s.monotonicIDs = false
		}
		s.order = append(s.order, f.ID)
		s.records = append(s.records, rec)
	} else {
		s.unaccountLocked(prev)
		for i := len(s.records) - 1; i >= 0; i-- {
			if s.records[i] != nil && s.records[i].flow != nil && s.records[i].flow.ID == f.ID {
				s.records[i] = rec
				break
			}
		}
	}
	s.byID[f.ID] = rec
	for len(s.order) > s.max {
		oldest := s.order[0]
		s.order = s.order[1:]
		s.records[0] = nil
		s.records = s.records[1:]
		if old := s.byID[oldest]; old != nil {
			s.unaccountLocked(old)
		}
		delete(s.byID, oldest)
		pruned = true
	}
	s.demoteColdLocked()
	if pruned {
		s.compactSpoolLocked()
	}
	b := s.backend
	maxCap = s.max
	listeners := make([]func(int64), len(s.listeners))
	copy(listeners, s.listeners)
	s.mu.Unlock()

	if b != nil && snap != nil {
		b.EnqueueFlow(snap)
		if pruned {
			_ = b.PruneOldest(maxCap)
		}
	}
	for _, fn := range listeners {
		fn(f.ID)
	}
}

func (s *Store) demoteColdLocked() {
	if s.hotLimit <= 0 || len(s.order) <= s.hotLimit {
		return
	}
	cutoff := len(s.order) - s.hotLimit
	// Demote flows just sliding out of the hot window; stop at any already-processed record.
	for i := cutoff - 1; i >= 0; i-- {
		rec := s.byID[s.order[i]]
		if rec == nil || rec.coldChecked || rec.backedOnly || len(rec.compGZ) > 0 || rec.spoolLen > 0 {
			break
		}
		rec.coldChecked = true
		f := rec.flow
		if f == nil {
			continue
		}
		rawBytes := len(f.Request.Raw) + len(f.Request.Body) + len(f.Response.Raw) + len(f.Response.Body)
		if rawBytes <= 512 {
			continue
		}
		packed := packPayloads(f)
		if len(packed) == 0 {
			continue
		}
		if s.spoolDir != "" {
			if s.spoolFile == nil {
				_ = os.MkdirAll(s.spoolDir, 0o700)
				if fh, err := os.CreateTemp(s.spoolDir, "vexar-spool-*.bin"); err == nil {
					s.spoolFile = fh
					s.spoolSize = 0
				}
			}
			if s.spoolFile != nil {
				if n, err := s.spoolFile.Write(packed); err == nil && n == len(packed) {
					rec.spoolOff = s.spoolSize
					rec.spoolLen = int32(len(packed))
					s.spoolSize += int64(len(packed))
					s.spooledN++
					stripPayloads(f)
					continue
				}
			}
		}
		rec.compGZ = packed
		s.compressedN++
		stripPayloads(f)
	}
}

func stripPayloads(f *proxy.Flow) {
	f.Request.Raw = nil
	f.Request.Body = nil
	f.Response.Raw = nil
	f.Response.Body = nil
}

func packPayloads(f *proxy.Flow) []byte {
	var raw bytes.Buffer
	writePart := func(p []byte) {
		var hdr [4]byte
		binary.LittleEndian.PutUint32(hdr[:], uint32(len(p)))
		raw.Write(hdr[:])
		raw.Write(p)
	}
	writePart(f.Request.Raw)
	writePart(f.Request.Body)
	writePart(f.Response.Raw)
	writePart(f.Response.Body)

	var gz bytes.Buffer
	w, _ := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	_, _ = w.Write(raw.Bytes())
	_ = w.Close()
	return gz.Bytes()
}

func unpackPayloads(gz []byte) (reqRaw, reqBody, respRaw, respBody []byte, ok bool) {
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, nil, nil, nil, false
	}
	plain, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		return nil, nil, nil, nil, false
	}
	pos := 0
	readPart := func() ([]byte, bool) {
		if pos+4 > len(plain) {
			return nil, false
		}
		ln := int(binary.LittleEndian.Uint32(plain[pos : pos+4]))
		pos += 4
		if ln < 0 || pos+ln > len(plain) {
			return nil, false
		}
		if ln == 0 {
			return []byte{}, true
		}
		out := make([]byte, ln)
		copy(out, plain[pos:pos+ln])
		pos += ln
		return out, true
	}
	var ok1, ok2, ok3, ok4 bool
	reqRaw, ok1 = readPart()
	reqBody, ok2 = readPart()
	respRaw, ok3 = readPart()
	respBody, ok4 = readPart()
	return reqRaw, reqBody, respRaw, respBody, ok1 && ok2 && ok3 && ok4
}

func cloneFlow(f *proxy.Flow) *proxy.Flow {
	if f == nil {
		return nil
	}
	cp := *f
	cp.Request.Headers = f.Request.Headers.Clone()
	cp.Request.Raw = append([]byte(nil), f.Request.Raw...)
	cp.Request.Body = append([]byte(nil), f.Request.Body...)
	cp.Response.Headers = f.Response.Headers.Clone()
	cp.Response.Raw = append([]byte(nil), f.Response.Raw...)
	cp.Response.Body = append([]byte(nil), f.Response.Body...)
	return &cp
}

func (s *Store) materializeLocked(rec *flowRecord) *proxy.Flow {
	if rec == nil || rec.flow == nil {
		return nil
	}
	if rec.backedOnly && s.backend != nil {
		if full, ok := s.backend.GetFlow(rec.flow.ID); ok && full != nil {
			return full
		}
	}
	if len(rec.compGZ) == 0 && rec.spoolLen <= 0 {
		return cloneFlow(rec.flow)
	}
	var gz []byte
	if rec.spoolLen > 0 && s.spoolFile != nil {
		buf := make([]byte, rec.spoolLen)
		if _, err := s.spoolFile.ReadAt(buf, rec.spoolOff); err == nil {
			gz = buf
		}
	} else if len(rec.compGZ) > 0 {
		gz = rec.compGZ
	}
	if len(gz) == 0 {
		return rec.flow
	}
	reqRaw, reqBody, respRaw, respBody, ok := unpackPayloads(gz)
	if !ok {
		return rec.flow
	}
	cp := *rec.flow
	cp.Request.Raw = reqRaw
	cp.Request.Body = reqBody
	cp.Response.Raw = respRaw
	cp.Response.Body = respBody
	return &cp
}

// Snapshot returns all retained flows in capture order (oldest first).
func (s *Store) Snapshot() []*proxy.Flow {
	type backedSlot struct {
		idx int
		id  int64
	}
	s.mu.RLock()
	b := s.backend
	out := make([]*proxy.Flow, 0, len(s.order))
	var backed []backedSlot
	for _, id := range s.order {
		if rec := s.byID[id]; rec != nil && rec.flow != nil {
			if rec.backedOnly && b != nil {
				backed = append(backed, backedSlot{idx: len(out), id: rec.flow.ID})
				out = append(out, cloneFlow(rec.flow))
				continue
			}
			if f := s.materializeLocked(rec); f != nil {
				out = append(out, f)
			}
		}
	}
	s.mu.RUnlock()
	for _, slot := range backed {
		if full, ok := b.GetFlow(slot.id); ok && full != nil {
			out[slot.idx] = full
		}
	}
	return out
}

// Get returns the full flow for id, transparently rehydrating compressed or spooled bodies.
func (s *Store) Get(id int64) (*proxy.Flow, bool) {
	s.mu.RLock()
	rec, ok := s.byID[id]
	b := s.backend
	var f *proxy.Flow
	if ok && rec != nil {
		f = s.materializeLocked(rec)
	}
	s.mu.RUnlock()
	if f != nil {
		return f, true
	}
	if b != nil {
		return b.GetFlow(id)
	}
	return nil, false
}

// Len reports the number of retained flows.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

// Clear discards all retained flows and resets disk spool storage.
func (s *Store) Clear() {
	s.mu.Lock()
	s.revision++
	s.order = nil
	s.records = nil
	s.byID = make(map[int64]*flowRecord, 1024)
	s.monotonicIDs = true
	s.compressedN = 0
	s.spooledN = 0
	s.closeSpoolLocked()
	b := s.backend
	s.mu.Unlock()
	if b != nil {
		_ = b.ClearFlows()
	}
}

// Annotate sets a flow's user comment and highlight colour. Empty strings
// clear the field. It returns false for unknown IDs.
func (s *Store) Annotate(id int64, comment, highlight string) bool {
	s.mu.Lock()
	rec, ok := s.byID[id]
	if !ok || rec == nil || rec.flow == nil {
		s.mu.Unlock()
		return false
	}
	if rec.flow.Comment != comment || rec.flow.Highlight != highlight {
		s.revision++
	}
	rec.flow.Comment, rec.flow.Highlight = comment, highlight
	rec.entry.Comment, rec.entry.Highlight = comment, highlight
	b := s.backend
	s.mu.Unlock()
	if b != nil {
		b.UpdateAnnotation(id, comment, highlight)
	}
	return true
}

// Annotation returns the current comment and highlight under the store lock.
func (s *Store) Annotation(id int64) (comment, highlight string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.byID[id]
	if !ok || rec == nil || rec.flow == nil {
		return "", "", false
	}
	return rec.entry.Comment, rec.entry.Highlight, true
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
	Host                     string
	Path                     string
	Query                    string
	Bambda                   string
	CustomColScript          string
	Deduplicate              bool
	SortBy                   string
	SortDir                  string
	parsedQuery              QueryPredicate
	compiledBambda           *CompiledBambda
}

// Compile validates Filter.Query and Bambda scripts once before scanning flows.
func (f Filter) Compile() (Filter, error) {
	if strings.TrimSpace(f.Query) != "" {
		pred, err := ParseQuery(f.Query)
		if err != nil {
			return f, err
		}
		f.parsedQuery = pred
	}
	if strings.TrimSpace(f.Bambda) != "" || strings.TrimSpace(f.CustomColScript) != "" {
		cb, err := CompileBambda(f.Bambda, f.CustomColScript)
		if err != nil {
			return f, err
		}
		f.compiledBambda = cb
	}
	return f, nil
}

func (f Filter) matches(e *proxy.Flow) bool {
	return f.matchesMeta(e, len(e.Response.Body), mimeOf(e), flowHasParams(e)) && f.matchesFull(e)
}

func (f Filter) matchesMeta(e *proxy.Flow, respLen int, mime string, hasParams bool) bool {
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
	if (f.MinStatus > 0 && e.StatusCode < f.MinStatus) || (f.MaxStatus > 0 && e.StatusCode > f.MaxStatus) ||
		(f.MinLength > 0 && respLen < f.MinLength) || (f.MaxLengthSet && respLen > f.MaxLength) ||
		(f.MinDuration > 0 && e.Duration < f.MinDuration) || (f.MaxDurationSet && e.Duration > f.MaxDuration) {
		return false
	}
	if f.MIME != "" && !strings.Contains(strings.ToLower(mime), strings.ToLower(strings.TrimSpace(f.MIME))) {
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
	if hostQ := strings.ToLower(strings.TrimSpace(f.Host)); hostQ != "" && !containsFold(e.Host, hostQ) {
		return false
	}
	if pathQ := strings.ToLower(strings.TrimSpace(f.Path)); pathQ != "" && !containsFold(e.Path, pathQ) {
		return false
	}
	if f.HasParameters && !hasParams {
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
	if f.Text != "" && !f.SearchBodies {
		needle := strings.ToLower(f.Text)
		if !containsFold(e.Method, needle) && !containsFold(e.Host, needle) && !containsFold(e.Path, needle) {
			// Fall back to space-joined header search if needle spans method/host/path (e.g. "GET api")
			if !strings.Contains(strings.ToLower(e.Method+" "+e.Host+" "+e.Path), needle) {
				return false
			}
		}
	}
	return true
}

func (f Filter) matchesFull(e *proxy.Flow) bool {
	if f.parsedQuery != nil {
		if !f.parsedQuery(e) {
			return false
		}
	} else if f.Query != "" {
		if pred, err := ParseQuery(f.Query); err == nil && pred != nil && !pred(e) {
			return false
		}
	}
	if f.Text != "" && f.SearchBodies {
		needle := strings.ToLower(f.Text)
		if containsFold(e.Method, needle) || containsFold(e.Host, needle) || containsFold(e.Path, needle) ||
			strings.Contains(strings.ToLower(e.Method+" "+e.Host+" "+e.Path), needle) {
			return true
		}
		if bytesContainsFold(e.Request.Body, needle) || bytesContainsFold(e.Response.DecodedBody(), needle) {
			return true
		}
		return false
	}
	return true
}

func containsFold(hay, lowerNeedle string) bool {
	return bytesContainsFold([]byte(hay), lowerNeedle)
}

// bytesContainsFold reports whether b contains the lowercased needle,
// case-insensitively, without allocating a lowercased copy of b for ASCII needles.
func bytesContainsFold(b []byte, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if n > len(b) {
		return false
	}
	for i := range n {
		if lowerNeedle[i] >= 0x80 {
			return strings.Contains(strings.ToLower(string(b)), lowerNeedle)
		}
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	limit := len(b) - n
	for i := 0; i <= limit; i++ {
		c := b[i]
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			bc := b[i+j]
			if bc >= 'A' && bc <= 'Z' {
				bc += 'a' - 'A'
			}
			if bc != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func (f Filter) ensureCompiled() Filter {
	if (f.Query != "" && f.parsedQuery == nil) || ((f.Bambda != "" || f.CustomColScript != "") && f.compiledBambda == nil) {
		if compiled, err := f.Compile(); err == nil {
			return compiled
		}
	}
	return f
}

func fmtInt(v int) string {
	return string([]byte{byte('0' + v/100%10), byte('0' + v/10%10), byte('0' + v%10)})
}

func dedupKey(f *proxy.Flow) string {
	pathPart := f.Path
	if q := strings.IndexByte(pathPart, '?'); q >= 0 {
		pathPart = pathPart[:q]
	}
	return strings.ToUpper(f.Method) + "|" + strings.ToLower(f.Host) + "|" + pathPart + "|" + fmtInt(f.StatusCode)
}

func (s *Store) evalRecord(rec *flowRecord, filter Filter, bambdaEval func(*proxy.Flow, bool) (bool, string), wantEntry bool, seenDedup map[string]bool, hydrated ...map[int64]*proxy.Flow) (Entry, bool) {
	if rec == nil || rec.flow == nil {
		return Entry{}, false
	}
	if !filter.matchesMeta(rec.flow, rec.entry.Length, rec.entry.MIME, rec.hasParams) {
		return Entry{}, false
	}
	var mat *proxy.Flow
	hydrate := func() *proxy.Flow {
		if mat != nil {
			return mat
		}
		if len(hydrated) > 0 && hydrated[0] != nil {
			if hf := hydrated[0][rec.flow.ID]; hf != nil {
				mat = hf
				return mat
			}
		}
		mat = s.materializeNoBackendLocked(rec)
		return mat
	}
	if filter.SearchBodies || filter.parsedQuery != nil || filter.Query != "" {
		m := hydrate()
		if !filter.matchesFull(m) {
			return Entry{}, false
		}
	}
	var customCol string
	if filter.compiledBambda != nil {
		wantFilter := filter.compiledBambda.NeedsFilter()
		wantCol := wantEntry && filter.compiledBambda.NeedsColumn()
		if wantFilter || wantCol {
			ok, colVal := bambdaEval(hydrate(), wantCol)
			if !ok {
				return Entry{}, false
			}
			customCol = colVal
		}
	}
	if filter.Deduplicate {
		key := dedupKey(rec.flow)
		if seenDedup[key] {
			return Entry{}, false
		}
		seenDedup[key] = true
	}
	if !wantEntry {
		return Entry{}, true
	}
	e := rec.entry
	e.CustomCol = customCol
	return e, true
}

func (s *Store) materializeNoBackendLocked(rec *flowRecord) *proxy.Flow {
	if rec == nil || rec.flow == nil {
		return nil
	}
	if len(rec.compGZ) == 0 && rec.spoolLen <= 0 {
		return cloneFlow(rec.flow)
	}
	return s.materializeLocked(rec)
}

func (f Filter) isZero() bool {
	return f.Text == "" &&
		len(f.Methods) == 0 &&
		f.Scope == nil &&
		f.URLScope == nil &&
		len(f.HideStatus) == 0 &&
		f.MinStatus == 0 && f.MaxStatus == 0 &&
		f.MinLength == 0 && !f.MaxLengthSet &&
		f.MinDuration == 0 && !f.MaxDurationSet &&
		f.MIME == "" && f.Extension == "" &&
		!f.HasParameters && !f.Annotated && !f.Edited &&
		f.Listener == "" && f.Host == "" && f.Path == "" &&
		f.Query == "" && f.parsedQuery == nil &&
		f.Bambda == "" && f.CustomColScript == "" && f.compiledBambda == nil &&
		!f.Deduplicate
}

func (f Filter) matchesMetaText(e *proxy.Flow) bool {
	if f.Text == "" || e == nil {
		return false
	}
	needle := strings.ToLower(f.Text)
	if containsFold(e.Method, needle) || containsFold(e.Host, needle) || containsFold(e.Path, needle) {
		return true
	}
	return strings.Contains(strings.ToLower(e.Method+" "+e.Host+" "+e.Path), needle)
}

func (s *Store) hydrateBacked(filter Filter, ftsSet map[int64]bool) map[int64]*proxy.Flow {
	needFull := filter.SearchBodies || filter.parsedQuery != nil || filter.Query != ""
	needBambda := filter.compiledBambda != nil && (filter.compiledBambda.NeedsFilter() || filter.compiledBambda.NeedsColumn())
	if !needFull && !needBambda {
		return nil
	}
	s.mu.RLock()
	b := s.backend
	if b == nil {
		s.mu.RUnlock()
		return nil
	}
	var ids []int64
	for _, rec := range slices.Backward(s.records) {
		if rec == nil || rec.flow == nil || !rec.backedOnly {
			continue
		}
		if ftsSet != nil && !ftsSet[rec.flow.ID] && !filter.matchesMetaText(rec.flow) {
			continue
		}
		if !filter.matchesMeta(rec.flow, rec.entry.Length, rec.entry.MIME, rec.hasParams) {
			continue
		}
		ids = append(ids, rec.flow.ID)
	}
	s.mu.RUnlock()
	if len(ids) == 0 {
		return nil
	}
	if batcher, ok := b.(FlowBatchBackend); ok {
		return batcher.GetFlows(ids)
	}
	hydrated := make(map[int64]*proxy.Flow, len(ids))
	for _, id := range ids {
		if full, ok := b.GetFlow(id); ok && full != nil {
			hydrated[id] = full
		}
	}
	return hydrated
}

// List returns matching entries newest-first. A zero Filter returns all.
func (s *Store) List(filter Filter) []Entry {
	filter = filter.ensureCompiled()
	var bambdaEval func(*proxy.Flow, bool) (bool, string)
	if filter.compiledBambda != nil {
		bambdaEval = filter.compiledBambda.NewEvaluator()
	}
	var seenDedup map[string]bool
	if filter.Deduplicate {
		seenDedup = make(map[string]bool)
	}
	hydrated := s.hydrateBacked(filter, nil)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.monotonicIDs {
		out := make([]Entry, 0, minInt(len(s.records), 1024))
		for _, rec := range slices.Backward(s.records) {
			if e, ok := s.evalRecord(rec, filter, bambdaEval, true, seenDedup, hydrated); ok {
				out = append(out, e)
			}
		}
		return out
	}
	recs := make([]*flowRecord, 0, len(s.records))
	for _, rec := range s.records {
		if rec != nil && rec.flow != nil {
			recs = append(recs, rec)
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].flow.ID > recs[j].flow.ID })
	out := make([]Entry, 0, len(recs))
	for _, rec := range recs {
		if e, ok := s.evalRecord(rec, filter, bambdaEval, true, seenDedup, hydrated); ok {
			out = append(out, e)
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// Page is a bounded projection of matching history plus the total match count.
type Page struct {
	Entries []Entry `json:"entries"`
	Total   int     `json:"total"`
}

// ListPage applies filters before paging and projects up to 10,000 entries per page.
func (s *Store) ListPage(filter Filter, offset, limit int) Page {
	filter = filter.ensureCompiled()
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 200
	} else if limit > 10000 {
		limit = 10000
	}
	var bambdaEval func(*proxy.Flow, bool) (bool, string)
	if filter.compiledBambda != nil {
		bambdaEval = filter.compiledBambda.NewEvaluator()
	}
	var seenDedup map[string]bool
	if filter.Deduplicate {
		seenDedup = make(map[string]bool)
	}

	var ftsSet map[int64]bool
	s.mu.RLock()
	b := s.backend
	s.mu.RUnlock()
	if b != nil && filter.SearchBodies && len([]rune(strings.TrimSpace(filter.Text))) >= 3 {
		if ids, err := b.SearchFlowIDsFTS(filter.Text, 0); err == nil && ids != nil {
			ftsSet = make(map[int64]bool, len(ids))
			for _, id := range ids {
				ftsSet[id] = true
			}
			// Always include flows whose body exceeded FTS maxFTSTextBytes so tail searches remain 100% complete.
			if truncIDs, err2 := b.TruncatedFTSFlowIDs(); err2 == nil {
				for _, tid := range truncIDs {
					ftsSet[tid] = true
				}
			}
		}
	}

	hydrated := s.hydrateBacked(filter, ftsSet)

	s.mu.RLock()
	defer s.mu.RUnlock()
	sortBy := strings.ToLower(strings.TrimSpace(filter.SortBy))
	sortDir := strings.ToLower(strings.TrimSpace(filter.SortDir))
	customSort := (sortBy != "" && sortBy != "id") || sortDir == "asc"
	if s.monotonicIDs && !customSort && filter.isZero() {
		total := len(s.records)
		start := total - 1 - offset
		if start < 0 {
			return Page{Entries: []Entry{}, Total: total}
		}
		end := max(start-limit+1, 0)
		entries := make([]Entry, 0, start-end+1)
		for i := start; i >= end; i-- {
			if rec := s.records[i]; rec != nil && rec.flow != nil {
				entries = append(entries, rec.entry)
			}
		}
		return Page{Entries: entries, Total: total}
	}
	if s.monotonicIDs && !customSort {
		page := Page{Entries: make([]Entry, 0, limit)}
		for _, rec := range slices.Backward(s.records) {
			if rec == nil || rec.flow == nil {
				continue
			}
			if ftsSet != nil && !ftsSet[rec.flow.ID] && !filter.matchesMetaText(rec.flow) {
				continue
			}
			wantEntry := page.Total >= offset && len(page.Entries) < limit
			if e, ok := s.evalRecord(rec, filter, bambdaEval, wantEntry, seenDedup, hydrated); ok {
				if wantEntry {
					page.Entries = append(page.Entries, e)
				}
				page.Total++
			}
		}
		return page
	}
	if customSort {
		matched := make([]Entry, 0, minInt(limit*4, len(s.records)))
		for _, rec := range slices.Backward(s.records) {
			if rec == nil || rec.flow == nil {
				continue
			}
			if ftsSet != nil && !ftsSet[rec.flow.ID] && !filter.matchesMetaText(rec.flow) {
				continue
			}
			if e, ok := s.evalRecord(rec, filter, bambdaEval, true, seenDedup, hydrated); ok {
				matched = append(matched, e)
			}
		}
		asc := sortDir == "asc"
		sort.SliceStable(matched, func(i, j int) bool {
			a, b := matched[i], matched[j]
			var cmp int
			switch sortBy {
			case "method":
				cmp = strings.Compare(strings.ToUpper(a.Method), strings.ToUpper(b.Method))
			case "host":
				cmp = strings.Compare(strings.ToLower(a.Host), strings.ToLower(b.Host))
			case "path":
				cmp = strings.Compare(a.Path, b.Path)
			case "status", "statuscode", "status_code":
				cmp = cmpInt64(int64(a.StatusCode), int64(b.StatusCode))
			case "length":
				cmp = cmpInt64(int64(a.Length), int64(b.Length))
			case "time", "duration", "durationms":
				cmp = cmpInt64(a.DurationMs, b.DurationMs)
			default:
				cmp = cmpInt64(a.ID, b.ID)
			}
			if cmp == 0 {
				cmp = cmpInt64(a.ID, b.ID)
			}
			if asc {
				return cmp < 0
			}
			return cmp > 0
		})
		end := minInt(offset+limit, len(matched))
		var slice []Entry
		if offset < len(matched) {
			slice = matched[offset:end]
		} else {
			slice = []Entry{}
		}
		return Page{Entries: slice, Total: len(matched)}
	}
	recs := make([]*flowRecord, 0, len(s.records))
	for _, rec := range s.records {
		if rec == nil || rec.flow == nil {
			continue
		}
		if ftsSet != nil && !ftsSet[rec.flow.ID] && !filter.matchesMetaText(rec.flow) {
			continue
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].flow.ID > recs[j].flow.ID })
	page := Page{Entries: make([]Entry, 0, limit)}
	for _, rec := range recs {
		wantEntry := page.Total >= offset && len(page.Entries) < limit
		if e, ok := s.evalRecord(rec, filter, bambdaEval, wantEntry, seenDedup, hydrated); ok {
			if wantEntry {
				page.Entries = append(page.Entries, e)
			}
			page.Total++
		}
	}
	return page
}

// ListSitePage returns retained exchanges for one site-map path, newest first.
// Directories include descendants; leaf endpoints match the exact path.
func (s *Store) ListSitePage(scheme, host, path string, descendants bool, offset, limit int) Page {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if path == "" {
		path = "/"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	page := Page{Entries: make([]Entry, 0, limit)}
	for _, v := range slices.Backward(s.order) {
		rec := s.byID[v]
		if rec == nil || rec.flow == nil {
			continue
		}
		f := rec.flow
		if !strings.EqualFold(f.Scheme, scheme) || !strings.EqualFold(f.Host, host) {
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
			page.Entries = append(page.Entries, rec.entry)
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
		if rec := s.byID[id]; rec != nil {
			out = append(out, rec.entry)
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
	if before, _, ok := strings.Cut(ct, ";"); ok {
		return strings.TrimSpace(before)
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

// Revision tracks persisted history mutations without enumerating rows or
// reading message bodies. Display filters and storage tier changes are neutral.
func (s *Store) Revision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revision
}

// IDs captures export order without materializing any response bodies.
func (s *Store) IDs() []int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.order)
}
