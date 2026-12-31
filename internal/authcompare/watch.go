package authcompare

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/vexar/vexar/internal/proxy"
)

// ExtractRoleFromFlow builds a RoleSpec by extracting auth cookies, Authorization,
// and token/CSRF headers from a captured proxy flow.
func ExtractRoleFromFlow(f *proxy.Flow, name string) RoleSpec {
	role := RoleSpec{
		Name: strings.TrimSpace(name),
	}
	if role.Name == "" {
		role.Name = "Captured Role"
	}
	if f == nil {
		return role
	}
	headers := make(map[string]string)
	for k, vals := range f.Request.Headers {
		if len(vals) == 0 {
			continue
		}
		val := strings.Join(vals, "; ")
		low := strings.ToLower(strings.TrimSpace(k))
		switch low {
		case "cookie":
			role.Cookie = val
		case "authorization":
			role.Authorization = val
		default:
			if defaultAuthHeaders[low] || strings.Contains(low, "token") || strings.Contains(low, "auth") || strings.Contains(low, "csrf") || strings.Contains(low, "xsrf") {
				headers[k] = vals[0]
			}
		}
	}
	if len(headers) > 0 {
		role.Headers = headers
	}
	return role
}

// WatchConfig controls live background authorization comparison on captured flows.
type WatchConfig struct {
	Enabled        bool       `json:"enabled"`
	InScopeOnly    bool       `json:"inScopeOnly"`
	SkipStatic     bool       `json:"skipStatic"`
	Roles          []RoleSpec `json:"roles"`
	MaxResults     int        `json:"maxResults,omitempty"`
	MaxConcurrency int        `json:"maxConcurrency,omitempty"`
}

// WatchStatus summarizes the live AuthWatch state and verdict counts.
type WatchStatus struct {
	Enabled     bool `json:"enabled"`
	InScopeOnly bool `json:"inScopeOnly"`
	SkipStatic  bool `json:"skipStatic"`
	RoleCount   int  `json:"roleCount"`
	TotalRows   int  `json:"totalRows"`
	SameAccess  int  `json:"sameAccess"`
	DiffCount   int  `json:"diffCount"`
	DeniedCount int  `json:"deniedCount"`
	ErrorCount  int  `json:"errorCount"`
	QueueDepth  int  `json:"queueDepth"`
}

// WatchOptions supplies runtime dependencies for Watcher.
type WatchOptions struct {
	Sender      *proxy.Sender
	InScope     func(scheme, host, reqPath string) bool
	CheckTarget func(host string) error
	OnReplay    func(role RoleSpec, baseline *proxy.Flow, result *proxy.Flow)
	OnResult    func(row Row)
}

// Watcher asynchronously replays unique captured 2xx endpoints against configured roles.
type Watcher struct {
	mu      sync.RWMutex
	cfg     WatchConfig
	opts    WatchOptions
	seen    map[string]struct{}
	results []Row
	sem     chan struct{}
	queued  atomic.Int64
}

// NewWatcher creates a live authorization comparison watcher.
func NewWatcher(opts WatchOptions) *Watcher {
	return &Watcher{
		cfg: WatchConfig{
			InScopeOnly:    true,
			SkipStatic:     true,
			MaxResults:     500,
			MaxConcurrency: 3,
		},
		opts: opts,
		seen: make(map[string]struct{}),
		sem:  make(chan struct{}, 3),
	}
}

// Configure updates live watch settings without blocking active replays.
func (w *Watcher) Configure(cfg WatchConfig) WatchStatus {
	w.mu.Lock()
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = 500
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = 3
	}
	if cfg.MaxConcurrency > 12 {
		cfg.MaxConcurrency = 12
	}
	roles := make([]RoleSpec, len(cfg.Roles))
	copy(roles, cfg.Roles)
	cfg.Roles = roles
	w.cfg = cfg
	if cap(w.sem) != cfg.MaxConcurrency {
		w.sem = make(chan struct{}, cfg.MaxConcurrency)
	}
	w.mu.Unlock()
	return w.Status()
}

// Config returns a copy of the current WatchConfig.
func (w *Watcher) Config() WatchConfig {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := w.cfg
	out.Roles = append([]RoleSpec(nil), w.cfg.Roles...)
	return out
}

// Clear resets recorded results and the endpoint deduplication cache.
func (w *Watcher) Clear() {
	w.mu.Lock()
	w.seen = make(map[string]struct{})
	w.results = nil
	w.mu.Unlock()
}

// Results returns a copy of collected live comparison rows, newest first.
func (w *Watcher) Results() []Row {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]Row, len(w.results))
	for i := range w.results {
		out[i] = w.results[len(w.results)-1-i]
	}
	return out
}

// Status returns live watcher counts and configuration flags.
func (w *Watcher) Status() WatchStatus {
	w.mu.RLock()
	defer w.mu.RUnlock()
	st := WatchStatus{
		Enabled:     w.cfg.Enabled,
		InScopeOnly: w.cfg.InScopeOnly,
		SkipStatic:  w.cfg.SkipStatic,
		RoleCount:   len(w.cfg.Roles),
		TotalRows:   len(w.results),
		QueueDepth:  int(w.queued.Load()),
	}
	for _, r := range w.results {
		for _, o := range r.Outcomes {
			switch o.Verdict {
			case "SAME_ACCESS":
				st.SameAccess++
			case "DIFF":
				st.DiffCount++
			case "DENIED":
				st.DeniedCount++
			case "ERROR":
				st.ErrorCount++
			}
		}
	}
	return st
}

// Observe inspects a captured flow and schedules an async auth comparison if eligible.
func (w *Watcher) Observe(ctx context.Context, f *proxy.Flow) bool {
	if f == nil || f.ID <= 0 || f.Error != "" {
		return false
	}
	if strings.EqualFold(f.Method, "OPTIONS") || strings.EqualFold(f.Method, "HEAD") {
		return false
	}
	if f.StatusCode < 200 || f.StatusCode >= 300 {
		return false
	}
	// Never recursively replay authcompare's own generated flows.
	if strings.HasPrefix(f.Comment, "AuthWatch:") || strings.HasPrefix(f.Comment, "MCP Auth Compare") {
		return false
	}

	w.mu.Lock()
	cfg := w.cfg
	if !cfg.Enabled || len(cfg.Roles) == 0 {
		w.mu.Unlock()
		return false
	}
	if cfg.InScopeOnly && w.opts.InScope != nil && !w.opts.InScope(f.Scheme, f.Host, f.Path) {
		w.mu.Unlock()
		return false
	}
	if cfg.SkipStatic && isStaticPath(f.Path) {
		w.mu.Unlock()
		return false
	}
	sig := flowSignature(f)
	if _, dup := w.seen[sig]; dup {
		w.mu.Unlock()
		return false
	}
	w.seen[sig] = struct{}{}
	sem := w.sem
	w.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	w.queued.Add(1)
	go func() {
		defer w.queued.Add(-1)
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-ctx.Done():
			return
		}
		rows, err := Run(ctx, Options{
			Sender:      w.opts.Sender,
			LookupFlow:  func(id int64) (*proxy.Flow, bool) { return f, id == f.ID },
			CheckTarget: w.opts.CheckTarget,
			OnReplay:    w.opts.OnReplay,
		}, cfg.Roles, []int64{f.ID})
		if err != nil || len(rows) == 0 {
			return
		}
		row := rows[0]
		w.mu.Lock()
		w.results = append(w.results, row)
		if len(w.results) > cfg.MaxResults {
			w.results = append([]Row(nil), w.results[len(w.results)-cfg.MaxResults:]...)
		}
		w.mu.Unlock()
		if w.opts.OnResult != nil {
			w.opts.OnResult(row)
		}
	}()
	return true
}

func flowSignature(f *proxy.Flow) string {
	base := endpointSignature(f.Method, f.Host, f.Path)
	if f == nil || !strings.EqualFold(f.Method, "POST") {
		return base
	}
	// Distinguish GraphQL operations sharing POST /graphql.
	if op := graphQLOperationKey(f.Request.Body); op != "" {
		return base + "#gql:" + op
	}
	return base
}

func graphQLOperationKey(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var payload struct {
		OperationName string `json:"operationName"`
		Query         string `json:"query"`
	}
	if json.Unmarshal(body, &payload) != nil || strings.TrimSpace(payload.Query) == "" {
		return ""
	}
	if op := strings.TrimSpace(payload.OperationName); op != "" {
		return op
	}
	norm := strings.Join(strings.Fields(payload.Query), " ")
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:6])
}

func normalizeIDSegments(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if uuidSegmentRe.MatchString(seg) {
			parts[i] = "{uuid}"
		} else if numericSegmentRe.MatchString(seg) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func endpointSignature(method, host, rawPath string) string {
	u, err := url.Parse(rawPath)
	p := rawPath
	var keys []string
	if err == nil {
		p = u.Path
		for k := range u.Query() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
	}
	p = normalizeIDSegments(p)
	return strings.ToUpper(method) + "|" + strings.ToLower(host) + "|" + p + "?" + strings.Join(keys, "&")
}

func isStaticPath(rawPath string) bool {
	p := rawPath
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot":
		return true
	default:
		return false
	}
}
