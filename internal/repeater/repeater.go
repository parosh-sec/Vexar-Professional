// Package repeater lets an operator take a captured request, edit it freely
// and resend it as many times as needed, keeping the response history per tab.
package repeater

import (
	"context"
	"fmt"
	"sync"

	"github.com/vexar/vexar/internal/proxy"
)

// Tab is a single repeater workspace: an editable request bound to a target,
// plus the flows produced by sending it.
type Tab struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Scheme          string `json:"scheme"`
	Host            string `json:"host"`
	Raw             []byte `json:"raw"`
	Group           string `json:"group,omitempty"`
	Notes           string `json:"notes,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	FollowRedirects bool   `json:"followRedirects,omitempty"`
	RedirectPolicy  string `json:"redirectPolicy,omitempty"`
	MaxRedirects    int    `json:"maxRedirects,omitempty"`
	PreserveCL      bool   `json:"preserveCL,omitempty"`

	// History holds past sends, newest last.
	History []*proxy.Flow `json:"history"`
}

// Repeater owns a set of tabs and a shared sender.
type Repeater struct {
	mu            sync.Mutex
	seq           int64
	tabs          map[int64]*Tab
	insecure      bool
	upstreamProxy string
	mw            *proxy.SenderMiddleware
	sender        *proxy.Sender
}

// New builds a Repeater. insecure controls upstream TLS verification.
func New(insecure bool) *Repeater {
	return &Repeater{
		tabs:     make(map[int64]*Tab),
		insecure: insecure,
		sender:   proxy.NewSender(proxy.SenderConfig{InsecureUpstream: insecure}),
	}
}

func (r *Repeater) rebuildSenderLocked() {
	r.sender = proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: r.insecure,
		UpstreamProxy:    r.upstreamProxy,
		Middleware:       r.mw,
	})
}

// SetMiddleware installs shared request/response hooks (Tamper, Rules, Session).
func (r *Repeater) SetMiddleware(mw *proxy.SenderMiddleware) {
	r.mu.Lock()
	r.mw = mw
	r.rebuildSenderLocked()
	r.mu.Unlock()
}

// SetInsecureUpstream changes TLS verification for future sends.
func (r *Repeater) SetInsecureUpstream(insecure bool) {
	r.mu.Lock()
	r.insecure = insecure
	r.rebuildSenderLocked()
	r.mu.Unlock()
}

// SetUpstreamProxy routes future Repeater sends through upstream.
func (r *Repeater) SetUpstreamProxy(upstream string) {
	r.mu.Lock()
	r.upstreamProxy = upstream
	r.rebuildSenderLocked()
	r.mu.Unlock()
}

// NewTab creates a tab seeded with the given request. name may be empty.
func (r *Repeater) NewTab(name, scheme, host string, raw []byte) *Tab {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	if name == "" {
		name = defaultName(r.seq)
	}
	t := &Tab{ID: r.seq, Name: name, Scheme: scheme, Host: host, Raw: append([]byte(nil), raw...), Group: "Default"}
	r.tabs[t.ID] = t
	return t
}

// FromFlow seeds a new tab from a captured flow.
func (r *Repeater) FromFlow(f *proxy.Flow) *Tab {
	return r.NewTab("", f.Scheme, f.Host, f.Request.Raw)
}

// Update replaces a tab's editable request bytes and target.
func (r *Repeater) Update(id int64, scheme, host string, raw []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tabs[id]
	if !ok {
		return false
	}
	t.Scheme, t.Host, t.Raw = scheme, host, raw
	return true
}

// UpdateMeta updates tab metadata and per-tab send options.
func (r *Repeater) UpdateMeta(id int64, name, group, notes, protocol string, followRedirects, preserveCL bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tabs[id]
	if !ok {
		return false
	}
	if name != "" {
		t.Name = name
	}
	if group != "" {
		t.Group = group
	}
	t.Notes = notes
	t.Protocol = protocol
	t.FollowRedirects = followRedirects
	t.RedirectPolicy = proxy.NormalizeRedirectPolicy("", followRedirects)
	t.PreserveCL = preserveCL
	return true
}

// UpdateMetaConfig updates tab metadata and full transport/redirect policy options.
func (r *Repeater) UpdateMetaConfig(id int64, name, group, notes, protocol, redirectPolicy string, maxRedirects int, preserveCL bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tabs[id]
	if !ok {
		return false
	}
	if name != "" {
		t.Name = name
	}
	if group != "" {
		t.Group = group
	}
	policy := proxy.NormalizeRedirectPolicy(redirectPolicy, false)
	t.Notes = notes
	t.Protocol = protocol
	t.RedirectPolicy = policy
	t.MaxRedirects = proxy.EffectiveMaxRedirects(maxRedirects)
	t.FollowRedirects = policy != proxy.RedirectPolicyNever
	t.PreserveCL = preserveCL
	return true
}

// Send dispatches the tab's current request and appends the resulting flow to
// its history, returning that flow.
func (r *Repeater) Send(ctx context.Context, id int64) (*proxy.Flow, bool) {
	r.mu.Lock()
	t, ok := r.tabs[id]
	if !ok {
		r.mu.Unlock()
		return nil, false
	}
	policy := proxy.NormalizeRedirectPolicy(t.RedirectPolicy, t.FollowRedirects)
	opts := proxy.SendOptions{
		Protocol:        t.Protocol,
		FollowRedirects: policy != proxy.RedirectPolicyNever,
		RedirectPolicy:  policy,
		MaxRedirects:    proxy.EffectiveMaxRedirects(t.MaxRedirects),
		PreserveCL:      t.PreserveCL,
		Tool:            "repeater",
	}
	r.mu.Unlock()
	return r.SendWithOptions(ctx, id, opts)
}

// FollowRedirectHop converts the tab to the next redirect target indicated by
// its latest 3xx response (updating scheme, host, method, and headers safely)
// and dispatches one single-hop request.
func (r *Repeater) FollowRedirectHop(ctx context.Context, id int64, opts proxy.SendOptions) (*Tab, *proxy.Flow, error) {
	r.mu.Lock()
	t, ok := r.tabs[id]
	if !ok {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("repeater tab %d not found", id)
	}
	if len(t.History) == 0 {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("no response available to follow")
	}
	last := t.History[len(t.History)-1]
	if !proxy.IsRedirectStatus(last.StatusCode) {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("last status %d is not a redirect", last.StatusCode)
	}
	loc := ""
	if last.Response.Headers != nil {
		loc = last.Response.Headers.Get("Location")
	}
	baseRaw := t.Raw
	if len(last.Request.Raw) > 0 {
		baseRaw = last.Request.Raw
	}
	target, err := proxy.BuildRedirectTarget(baseRaw, last.Scheme, last.Host, last.StatusCode, loc)
	if err != nil {
		r.mu.Unlock()
		return nil, nil, err
	}
	if allowed, reason := proxy.RedirectAllowed(proxy.RedirectPolicyAlways, last.Scheme, last.Host, target.Scheme, target.Host, target.Path, opts.ScopeCheck); !allowed {
		r.mu.Unlock()
		return nil, nil, fmt.Errorf("%s", reason)
	}
	opts.Protocol = t.Protocol
	opts.PreserveCL = t.PreserveCL
	opts.FollowRedirects = false
	opts.RedirectPolicy = proxy.RedirectPolicyNever
	if opts.Tool == "" {
		opts.Tool = "repeater"
	}
	sender := r.sender
	r.mu.Unlock()

	f := sender.SendWithOptions(ctx, target.Raw, target.Scheme, target.Host, opts)
	r.mu.Lock()
	var copyTab *Tab
	if cur, ok := r.tabs[id]; ok {
		if f != nil && f.Error == "" {
			cur.Scheme = target.Scheme
			cur.Host = target.Host
			cur.Raw = target.Raw
		}
		appendTabHistory(cur, f)
		cp := *cur
		cp.Raw = append([]byte(nil), cur.Raw...)
		cp.History = append([]*proxy.Flow(nil), cur.History...)
		copyTab = &cp
	}
	r.mu.Unlock()
	if copyTab == nil {
		return nil, f, fmt.Errorf("repeater tab %d closed", id)
	}
	return copyTab, f, nil
}

const MaxTabHistory = 200

func appendTabHistory(t *Tab, f *proxy.Flow) {
	t.History = append(t.History, f)
	if over := len(t.History) - MaxTabHistory; over > 0 {
		t.History = append([]*proxy.Flow(nil), t.History[over:]...)
	}
}

// SendWithOptions dispatches the tab's request using explicit send options.
func (r *Repeater) SendWithOptions(ctx context.Context, id int64, opts proxy.SendOptions) (*proxy.Flow, bool) {
	if opts.Tool == "" {
		opts.Tool = "repeater"
	}
	r.mu.Lock()
	t, ok := r.tabs[id]
	if !ok {
		r.mu.Unlock()
		return nil, false
	}
	scheme, host, raw := t.Scheme, t.Host, append([]byte(nil), t.Raw...)
	sender := r.sender
	r.mu.Unlock()

	f := sender.SendWithOptions(ctx, raw, scheme, host, opts)

	r.mu.Lock()
	if t, ok := r.tabs[id]; ok {
		appendTabHistory(t, f)
	}
	r.mu.Unlock()
	return f, true
}

// AddHistory records an externally generated flow into a tab's history.
func (r *Repeater) AddHistory(id int64, f *proxy.Flow) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tabs[id]
	if !ok || f == nil {
		return false
	}
	appendTabHistory(t, f)
	return true
}

// Tabs returns a snapshot of all tabs.
func (r *Repeater) Tabs() []*Tab {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Tab, 0, len(r.tabs))
	for _, t := range r.tabs {
		copyTab := *t
		copyTab.Raw = append([]byte(nil), t.Raw...)
		hist := t.History
		if len(hist) > MaxTabHistory {
			hist = hist[len(hist)-MaxTabHistory:]
		}
		copyTab.History = append([]*proxy.Flow(nil), hist...)
		out = append(out, &copyTab)
	}
	return out
}

// History returns a snapshot of one tab's completed sends, oldest first.
func (r *Repeater) History(id int64) []*proxy.Flow {
	r.mu.Lock()
	defer r.mu.Unlock()
	if tab := r.tabs[id]; tab != nil {
		return append([]*proxy.Flow(nil), tab.History...)
	}
	return nil
}

// HistoryAt retrieves one recorded exchange without copying all response data.
func (r *Repeater) HistoryAt(id int64, index int) (*proxy.Flow, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if tab := r.tabs[id]; tab != nil && index >= 0 && index < len(tab.History) {
		return tab.History[index], true
	}
	return nil, false
}

// Restore replaces the open workspace, including send history. The caller
// must provide valid, unique IDs; invalid entries are skipped.
func (r *Repeater) Restore(tabs []*Tab) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tabs = make(map[int64]*Tab, len(tabs))
	r.seq = 0
	for _, t := range tabs {
		if t == nil || t.ID <= 0 || r.tabs[t.ID] != nil {
			continue
		}
		copyTab := *t
		copyTab.Raw = append([]byte(nil), t.Raw...)
		hist := t.History
		if len(hist) > MaxTabHistory {
			hist = hist[len(hist)-MaxTabHistory:]
		}
		copyTab.History = append([]*proxy.Flow(nil), hist...)
		if copyTab.Group == "" {
			copyTab.Group = "Default"
		}
		r.tabs[t.ID] = &copyTab
		if t.ID > r.seq {
			r.seq = t.ID
		}
	}
}

// Sync applies the current editor state while retaining each tab's send
// history. It is called immediately before a project save.
func (r *Repeater) Sync(tabs []*Tab) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[int64]*Tab, len(tabs))
	for _, t := range tabs {
		if t == nil || t.ID <= 0 || next[t.ID] != nil {
			continue
		}
		copyTab := *t
		copyTab.Raw = append([]byte(nil), t.Raw...)
		if old := r.tabs[t.ID]; old != nil {
			copyTab.History = append([]*proxy.Flow(nil), old.History...)
		}
		if copyTab.Group == "" {
			copyTab.Group = "Default"
		}
		next[t.ID] = &copyTab
		if t.ID > r.seq {
			r.seq = t.ID
		}
	}
	r.tabs = next
}

// Close removes a tab.
func (r *Repeater) Close(id int64) {
	r.mu.Lock()
	delete(r.tabs, id)
	r.mu.Unlock()
}

func defaultName(n int64) string {
	return "Tab " + itoa(n)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
