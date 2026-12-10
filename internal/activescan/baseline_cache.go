package activescan

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// baselineCacheEntry is one cached baseline exchange.
type baselineCacheEntry struct {
	flow     *proxy.Flow
	expires  time.Time
	baseB    string
	hasBaseB bool
}

// BaselineCache memoizes baseline responses per (scheme, host, raw request)
// for a short TTL, so repeat scans of the same request skip the baseline
// round-trip. Only successful, non-WAF, non-5xx-gateway baselines are stored.
type BaselineCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]baselineCacheEntry
}

// NewBaselineCache creates a cache; ttl <= 0 means 5 minutes.
func NewBaselineCache(ttl time.Duration) *BaselineCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &BaselineCache{ttl: ttl, entries: make(map[string]baselineCacheEntry)}
}

func baselineCacheKey(scheme, host string, raw []byte) string {
	h := sha256.New()
	h.Write([]byte(scheme))
	h.Write([]byte{0})
	h.Write([]byte(host))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func cloneBaselineFlow(f *proxy.Flow) *proxy.Flow {
	if f == nil {
		return nil
	}
	cp := *f
	cp.Request.Raw = append([]byte(nil), f.Request.Raw...)
	cp.Request.Body = append([]byte(nil), f.Request.Body...)
	if f.Request.Headers != nil {
		cp.Request.Headers = f.Request.Headers.Clone()
	}
	cp.Response.Raw = append([]byte(nil), f.Response.Raw...)
	cp.Response.Body = append([]byte(nil), f.Response.Body...)
	if f.Response.Headers != nil {
		cp.Response.Headers = f.Response.Headers.Clone()
	}
	if f.Timings != nil {
		t := *f.Timings
		cp.Timings = &t
	}
	return &cp
}

func (c *BaselineCache) get(key string) (*proxy.Flow, string, bool) {
	if c == nil {
		return nil, "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return nil, "", false
	}
	if time.Now().After(e.expires) {
		delete(c.entries, key)
		return nil, "", false
	}
	return cloneBaselineFlow(e.flow), e.baseB, e.hasBaseB
}

// setBaseB records the boolean-stability baseline body with the entry.
func (c *BaselineCache) setBaseB(key, body string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		e.baseB, e.hasBaseB = body, true
		c.entries[key] = e
	}
}

func (c *BaselineCache) put(key string, f *proxy.Flow) {
	if c == nil || f == nil || f.Error != "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]baselineCacheEntry)
	}
	c.entries[key] = baselineCacheEntry{flow: cloneBaselineFlow(f), expires: time.Now().Add(c.ttl)}
}
