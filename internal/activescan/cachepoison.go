package activescan

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

// cachePoisonCheck is the Phase-11 slice: unkeyed-header cache poisoning
// with two-step verification. A clean victim request receiving the
// poisoned body is certain evidence; reflection into a cacheable response
// without poisoning is tentative; uncacheable responses are not reported.
var cachePoisonCheck = Check{
	ID:          "web_cache_poisoning",
	Title:       "Web cache poisoning",
	VulnClass:   "web-cache-poisoning",
	Severity:    scanner.High,
	CachePoison: true,
	Contexts:    []intruder.PayloadContext{intruder.CtxRaw},
	Groups: []ProbeGroup{
		{Level: 1, Role: "cachepoison", Payloads: []string{"X-Forwarded-Host", "X-Host"}},
		{Level: 2, Role: "cachepoison", Payloads: []string{"X-Forwarded-Server", "X-Original-Host", "x-forwarded-host"}},
	},
	Analyze: nil,
}

// withCacheBuster appends a unique query parameter to the request target.
func withCacheBuster(raw []byte, bust string) []byte {
	s := string(raw)
	parts := strings.SplitN(s, "\n", 2)
	if len(parts) < 2 {
		return raw
	}
	line := strings.TrimRight(parts[0], "\r")
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return raw
	}
	target := fields[1]
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	target += sep + bust + "=1"
	fields[1] = target
	return []byte(strings.Join(fields, " ") + "\r\n" + parts[1])
}

// injectHeader returns raw with the named header set to value, replacing
// any existing header of the same name (proxied captures often already
// carry one, and servers read the first occurrence).
func injectHeader(raw []byte, name, value string) []byte {
	s := string(raw)
	head, rest, found := strings.Cut(s, "\r\n\r\n")
	sep := "\r\n\r\n"
	if !found {
		head, rest, found = strings.Cut(s, "\n\n")
		sep = "\n\n"
		if !found {
			return nil
		}
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines)+1)
	kept = append(kept, lines[0])
	for _, line := range lines[1:] {
		key, _, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), name) {
			continue
		}
		kept = append(kept, line)
	}
	kept = append(kept, name+": "+value)
	sepCRLF := sep
	if sepCRLF == "\n\n" {
		sepCRLF = "\r\n\r\n"
	}
	return []byte(strings.Join(kept, "\r\n") + sepCRLF + rest)
}

// cacheableResponse reports whether response headers suggest shared caching.
func cacheableResponse(r *ProbeResult) bool {
	if r == nil || r.Flow == nil {
		return false
	}
	cc := strings.ToLower(r.Flow.Response.Headers.Get("Cache-Control"))
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") || strings.Contains(cc, "private") {
		return false
	}
	if strings.Contains(cc, "public") || strings.Contains(cc, "max-age") || strings.Contains(cc, "s-maxage") {
		return true
	}
	if r.Flow.Response.Headers.Get("Age") != "" || r.Flow.Response.Headers.Get("X-Cache") != "" {
		return true
	}
	return false
}

func (r *Runner) runCachePoisonCheck(ctx context.Context, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int) {
	pt := InsertionPoint{Location: "request", Name: "request", Context: intruder.CtxRaw}
	var tentativeDetail string
	for _, g := range chk.Groups {
		if g.Level > maxLevel {
			continue
		}
		for _, header := range g.Payloads {
			if ctx.Err() != nil {
				return
			}
			token := randToken("cp") + ".attacker.invalid"
			// Per-variant cache buster: the baseline request may already
			// have cached the clean body under the plain URL, which would
			// mask the poison attempt entirely. Poison and victim share
			// the busted URL; the baseline entry is a different key.
			bustedRaw := withCacheBuster(plan.seed.Raw, randToken("cb"))
			poisoned := injectHeader(bustedRaw, header, token)
			if poisoned == nil {
				continue
			}
			presp := r.send(ctx, limiter, plan.seed, poisoned, token)
			mu.Lock()
			task.Done++
			mu.Unlock()
			r.progress(task)
			if presp == nil || presp.Err != "" || presp.Flow == nil {
				continue
			}
			body := bodyOf(presp)
			reflected := strings.Contains(body, token)
			// Victim request: same busted URL, no poison header.
			vresp := r.send(ctx, limiter, plan.seed, bustedRaw, "")
			if vresp != nil && vresp.Flow != nil && strings.Contains(bodyOf(vresp), token) {
				r.emitConfidence(task, mu, plan, pt, chk,
					"Web cache poisoning via unkeyed header "+strconv.Quote(header)+": poison token "+strconv.Quote(token)+" reflected in first response and served to a subsequent clean request from cache.", "certain")
				return
			}
			if reflected && tentativeDetail == "" && cacheableResponse(presp) {
				tentativeDetail = "Possible web cache poisoning via unkeyed header " + strconv.Quote(header) + ": token " + strconv.Quote(token) +
					" reflected in a cacheable response, but a clean follow-up request did not receive the poisoned body (cache may be keyed, purged, or short-lived)."
				// One retry after a brief settle in case of async fill.
				time.Sleep(300 * time.Millisecond)
				vresp2 := r.send(ctx, limiter, plan.seed, bustedRaw, "")
				if vresp2 != nil && vresp2.Flow != nil && strings.Contains(bodyOf(vresp2), token) {
					r.emitConfidence(task, mu, plan, pt, chk,
						"Web cache poisoning via unkeyed header "+strconv.Quote(header)+": poison token "+strconv.Quote(token)+" served to a clean follow-up request from cache (retry).", "certain")
					return
				}
			}
		}
	}
	if tentativeDetail != "" {
		r.emitConfidence(task, mu, plan, pt, chk, tentativeDetail, "tentative")
	}
}
