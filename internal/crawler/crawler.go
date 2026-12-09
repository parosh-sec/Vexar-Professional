// Package crawler implements an autonomous target spider that discovers URLs,
// HTML forms, script endpoints, and dynamically rendered links within Scope,
// feeding discovered exchanges into VEXAR's history and site map.
package crawler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scope"
	"golang.org/x/net/html"
)

// Config configures a crawl job.
type Config struct {
	SeedURL          string                     `json:"seedUrl"`
	MaxDepth         int                        `json:"maxDepth"`
	MaxPages         int                        `json:"maxPages"`
	Concurrency      int                        `json:"concurrency"`
	RateLimitMs      int                        `json:"rateLimitMs,omitempty"`
	AutoThrottle     bool                       `json:"autoThrottle,omitempty"`
	ExcludePatterns  []string                   `json:"excludePatterns,omitempty"`
	SkipStatic       bool                       `json:"skipStatic,omitempty"`
	ParseRobots      bool                       `json:"parseRobots,omitempty"`
	PassiveOnly      bool                       `json:"passiveOnly,omitempty"`
	UseBrowser       bool                       `json:"useBrowser"`
	AutoBrowser      bool                       `json:"autoBrowser,omitempty"`
	DisableDOMTaint  bool                       `json:"disableDomTaint,omitempty"`
	InsecureUpstream bool                       `json:"insecureUpstream"`
	UpstreamProxy    string                     `json:"upstreamProxy,omitempty"`
	ProxyAddr        string                     `json:"proxyAddr,omitempty"` // needed for headless Chromium mode
	CA               *cert.Authority            `json:"-"`
	Middleware       *proxy.SenderMiddleware    `json:"-"`
	ScopeInclude     []scope.Rule               `json:"-"`
	ScopeExclude     []scope.Rule               `json:"-"`
	AllowedHost      string                     `json:"-"` // fallback same-host bound if no scope rules
	SeedFlows        []*proxy.Flow              `json:"-"` // captured flows used when PassiveOnly is true
	BeforeSend       func() bool                `json:"-"`
	WaitIfPaused     func(context.Context) bool `json:"-"`
	OnVisit          func(VisitEvent)           `json:"-"`
}

// VisitEvent reports one completed crawler fetch or passive inspection with its full flow.
type VisitEvent struct {
	URL        string
	Method     string
	Kind       string // "page", "robots", "sitemap", "redirect", "error", "passive", "cdp"
	LinksFound int
	Flow       *proxy.Flow
}

// Progress reports live crawler state.
type Progress struct {
	Visited     int    `json:"visited"`
	Queued      int    `json:"queued"`
	Found       int    `json:"found"`
	RateLimited int    `json:"rateLimited,omitempty"`
	Current     string `json:"current"`
	Status      string `json:"status"` // "running", "paused", "completed", "stopped", "error"
	Mode        string `json:"mode"`   // "browser-cdp", "http-spider", or "passive-history"
	Error       string `json:"error,omitempty"`
}

var staticCrawlExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
	".webp": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".zip": true, ".tar": true, ".gz": true, ".pdf": true,
}

// Result summarizes a completed crawl.
type Result struct {
	Visited  int          `json:"visited"`
	URLs     []string     `json:"urls"`
	Mode     string       `json:"mode"`
	Findings []DOMFinding `json:"findings,omitempty"`
}

var jsEndpointRe = regexp.MustCompile(`(?:["'\x60])((?:https?://|/)[^"'\x60\s<>]{2,140})(?:["'\x60])`)

// Crawl walks target endpoints starting from cfg.SeedURL up to MaxDepth and MaxPages.
func Crawl(ctx context.Context, cfg Config, onFlow func(*proxy.Flow), onProgress func(Progress)) (Result, error) {
	seed, err := url.Parse(strings.TrimSpace(cfg.SeedURL))
	if err != nil || seed.Host == "" || (seed.Scheme != "http" && seed.Scheme != "https") {
		return Result{}, errors.New("crawler: valid http(s) seed URL is required")
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 2
	}
	if cfg.MaxPages <= 0 || cfg.MaxPages > 1000 {
		cfg.MaxPages = 100
	}
	if cfg.Concurrency <= 0 || cfg.Concurrency > 10 {
		cfg.Concurrency = 4
	}
	if cfg.RateLimitMs < 0 {
		cfg.RateLimitMs = 0
	}
	if cfg.RateLimitMs > 10000 {
		cfg.RateLimitMs = 10000
	}
	if cfg.AllowedHost == "" {
		cfg.AllowedHost = strings.ToLower(seed.Hostname())
	}

	var normalizedExcludes []string
	for _, pat := range cfg.ExcludePatterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p != "" {
			normalizedExcludes = append(normalizedExcludes, p)
		}
	}

	sameSiteSeedHost := func(h string) bool {
		h = strings.ToLower(strings.TrimSpace(h))
		ah := strings.ToLower(strings.TrimSpace(cfg.AllowedHost))
		if h == "" || ah == "" {
			return false
		}
		if h == ah {
			return true
		}
		return strings.TrimPrefix(h, "www.") == strings.TrimPrefix(ah, "www.")
	}

	// If global Scope Include rules are set, honor them unless the operator explicitly
	// launched a crawl whose SeedURL isn't covered by those include rules — in that case
	// fall back to same-site matching around SeedURL while still enforcing ScopeExclude.
	useScopeInclude := false
	if len(cfg.ScopeInclude) > 0 {
		if m := scope.URLMatcher(cfg.ScopeInclude, nil); m != nil {
			useScopeInclude = m(seed.Scheme, seed.Host, seed.RequestURI())
		}
	}

	urlMatcher := func(rawURL string) bool {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			return false
		}
		if cfg.SkipStatic && staticCrawlExt[strings.ToLower(path.Ext(u.Path))] {
			return false
		}
		lowerFull := strings.ToLower(rawURL)
		for _, pat := range normalizedExcludes {
			if strings.Contains(lowerFull, pat) {
				return false
			}
		}
		if len(cfg.ScopeExclude) > 0 {
			if ex := scope.MatchDetail(scope.Config{
				Include: []scope.Rule{{Enabled: true, Protocol: "any", Host: u.Hostname()}},
				Exclude: cfg.ScopeExclude,
			}, rawURL); !ex.InScope {
				return false
			}
		}
		if useScopeInclude {
			if m := scope.URLMatcher(cfg.ScopeInclude, cfg.ScopeExclude); m != nil {
				if m(u.Scheme, u.Host, u.RequestURI()) {
					return true
				}
				// Treat same-site www. <-> apex redirects as in-scope unless explicitly excluded above.
				return sameSiteSeedHost(u.Hostname())
			}
		}
		return sameSiteSeedHost(u.Hostname())
	}

	// Passive-only crawl: extract endpoints, links, forms, and JS routes strictly
	// from already-captured traffic without sending any outbound HTTP requests.
	if cfg.PassiveOnly {
		seen := map[string]bool{seed.String(): true}
		discovered := []string{seed.String()}
		visited := 0
		for _, f := range cfg.SeedFlows {
			if ctx.Err() != nil {
				return Result{Visited: visited, URLs: discovered, Mode: "passive-history"}, ctx.Err()
			}
			if cfg.WaitIfPaused != nil && !cfg.WaitIfPaused(ctx) {
				return Result{Visited: visited, URLs: discovered, Mode: "passive-history"}, ctx.Err()
			}
			if f == nil || f.URL == "" || !urlMatcher(f.URL) {
				continue
			}
			visited++
			if !seen[f.URL] {
				seen[f.URL] = true
				discovered = append(discovered, f.URL)
			}
			baseU, err := url.Parse(f.URL)
			if err != nil {
				continue
			}
			extracted := extractLinksFromFlow(f)
			added := 0
			for _, rawLink := range extracted {
				resolved := resolveCandidateURL(baseU, rawLink)
				if resolved != "" && !seen[resolved] && urlMatcher(resolved) {
					seen[resolved] = true
					discovered = append(discovered, resolved)
					added++
				}
			}
			if cfg.OnVisit != nil {
				cfg.OnVisit(VisitEvent{URL: f.URL, Method: f.Method, Kind: "passive", LinksFound: added, Flow: f})
			}
		}
		curNote := ""
		if visited == 0 {
			curNote = "No captured proxy/crawl flows matched " + seed.Hostname()
		}
		if onProgress != nil {
			onProgress(Progress{Visited: visited, Queued: 0, Found: len(discovered), Current: curNote, Status: "completed", Mode: "passive-history"})
		}
		return Result{Visited: visited, URLs: discovered, Mode: "passive-history"}, nil
	}

	mode := "http-spider"
	var cdpSession *cdpBrowser
	var cdpMu sync.Mutex
	var browserCookies string
	var browserUA string
	closeCDP := func() {
		cdpMu.Lock()
		b := cdpSession
		cdpSession = nil
		cdpMu.Unlock()
		if b != nil {
			b.close()
		}
	}
	defer closeCDP()

	if cfg.UseBrowser {
		if b, bErr := startHeadlessCDP(cfg.CA, cfg.ProxyAddr, !cfg.DisableDOMTaint); bErr == nil {
			if cfg.Middleware != nil && cfg.Middleware.PrepareRequest != nil {
				probeReq := []byte("GET " + seed.RequestURI() + " HTTP/1.1\r\nHost: " + seed.Host + "\r\n\r\n")
				if prepared, _, _ := cfg.Middleware.PrepareRequest("crawler", seed.Scheme, seed.Host, probeReq); len(prepared) > 0 {
					for _, ln := range strings.Split(string(prepared), "\n") {
						ln = strings.TrimRight(ln, "\r")
						if ln == "" {
							break
						}
						if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Cookie") {
							b.setCookieHeader(ctx, seed.String(), strings.TrimSpace(v))
						}
					}
				}
			}
			cdpSession = b
			mode = "browser-cdp"
		}
	}

	sender := proxy.NewSender(proxy.SenderConfig{
		Tool:             "crawler",
		Middleware:       cfg.Middleware,
		InsecureUpstream: cfg.InsecureUpstream,
		UpstreamProxy:    cfg.UpstreamProxy,
		FollowRedirects:  false,
		Timeout:          12 * time.Second,
	})

	type item struct {
		url   string
		depth int
	}

	var mu sync.Mutex
	seen := map[string]bool{seed.String(): true}
	templateCounts := map[string]int{}
	queue := []item{{url: seed.String(), depth: 0}}
	discovered := []string{seed.String()}
	visited := 0

	canEnqueue := func(cand string) bool {
		if cand == "" || seen[cand] || !urlMatcher(cand) {
			return false
		}
		if key := crawlTemplateKey(cand); key != "" {
			if templateCounts[key] >= 5 {
				return false
			}
			templateCounts[key]++
		}
		seen[cand] = true
		return true
	}

	var rateMu sync.Mutex
	var nextSend time.Time
	var backoffUntil time.Time
	var rateLimited atomic.Int64
	var consecutive429 atomic.Int64
	effectiveDelay := time.Duration(cfg.RateLimitMs) * time.Millisecond
	waitTurn := func() bool {
		for {
			if ctx.Err() != nil {
				return false
			}
			if cfg.WaitIfPaused != nil && !cfg.WaitIfPaused(ctx) {
				return false
			}
			rateMu.Lock()
			now := time.Now()
			ready := nextSend
			if backoffUntil.After(ready) {
				ready = backoffUntil
			}
			if !now.Before(ready) {
				if effectiveDelay > 0 {
					nextSend = now.Add(effectiveDelay)
				}
				rateMu.Unlock()
				return true
			}
			wait := ready.Sub(now)
			rateMu.Unlock()
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return false
			case <-t.C:
			}
		}
	}
	recordFlowStatus := func(f *proxy.Flow) {
		if f == nil || f.Error != "" {
			return
		}
		if f.StatusCode == 429 || (f.StatusCode == 503 && f.Response.Headers.Get("Retry-After") != "") {
			rateLimited.Add(1)
			c429 := consecutive429.Add(1)
			if cfg.AutoThrottle || cfg.RateLimitMs > 0 {
				delay := time.Duration(min(int(c429)*2, 12)) * time.Second
				if secs, err := strconv.Atoi(strings.TrimSpace(f.Response.Headers.Get("Retry-After"))); err == nil && secs > 0 {
					if secs > 15 {
						secs = 15
					}
					delay = time.Duration(secs) * time.Second
				}
				rateMu.Lock()
				until := time.Now().Add(delay)
				if until.After(backoffUntil) {
					backoffUntil = until
				}
				if effectiveDelay < 300*time.Millisecond {
					effectiveDelay = 300 * time.Millisecond
				} else if effectiveDelay < 2500*time.Millisecond {
					effectiveDelay = effectiveDelay * 2
				}
				rateMu.Unlock()
			}
		} else {
			consecutive429.Store(0)
		}
	}

	if cfg.ParseRobots && cdpSession == nil {
		for _, extraPath := range []string{"/robots.txt", "/sitemap.xml"} {
			if !waitTurn() {
				break
			}
			uExtra := &url.URL{Scheme: seed.Scheme, Host: seed.Host, Path: extraPath}
			finalURL := uExtra.String()
			var extraFlow *proxy.Flow
			for hop := 0; hop < 3; hop++ {
				extraFlow = fetchSingleURLWithHeaders(ctx, sender, finalURL, "", "", nil)
				recordFlowStatus(extraFlow)
				if extraFlow == nil || extraFlow.Error != "" || extraFlow.StatusCode < 300 || extraFlow.StatusCode >= 400 {
					break
				}
				loc := strings.TrimSpace(extraFlow.Response.Headers.Get("Location"))
				if loc == "" {
					break
				}
				baseU, _ := url.Parse(finalURL)
				resolved := resolveCandidateURL(baseU, loc)
				if resolved == "" || !urlMatcher(resolved) {
					break
				}
				finalURL = resolved
			}
			if extraFlow != nil {
				added := 0
				if extraFlow.Error == "" && extraFlow.StatusCode == 200 {
					if onFlow != nil {
						onFlow(extraFlow)
					}
					finalBase, _ := url.Parse(finalURL)
					if finalBase == nil {
						finalBase = seed
					}
					mu.Lock()
					for _, cand := range extractRobotsSitemapLinks(extraFlow.Response.DecodedBodyString(), finalBase) {
						if canEnqueue(cand) {
							discovered = append(discovered, cand)
							queue = append(queue, item{url: cand, depth: 1})
							added++
						}
					}
					mu.Unlock()
				}
				if cfg.OnVisit != nil {
					kind := "robots"
					if strings.HasSuffix(extraPath, "sitemap.xml") {
						kind = "sitemap"
					}
					if extraFlow.Error != "" {
						kind = "error"
					}
					cfg.OnVisit(VisitEvent{URL: finalURL, Method: "GET", Kind: kind, LinksFound: added, Flow: extraFlow})
				}
			}
		}
	}

	emit := func(cur, status string) {
		if onProgress == nil {
			return
		}
		mu.Lock()
		p := Progress{
			Visited:     visited,
			Queued:      len(queue),
			Found:       len(discovered),
			RateLimited: int(rateLimited.Load()),
			Current:     cur,
			Status:      status,
			Mode:        mode,
		}
		mu.Unlock()
		onProgress(p)
	}

	drainDOMFindings := func() []DOMFinding {
		cdpMu.Lock()
		finalCDP := cdpSession
		cdpMu.Unlock()
		if finalCDP == nil {
			return nil
		}
		return finalCDP.drainFindings()
	}

	emit(seed.String(), "running")

	for len(queue) > 0 && visited < cfg.MaxPages {
		if ctx.Err() != nil {
			emit("", "stopped")
			return Result{Visited: visited, URLs: discovered, Mode: mode, Findings: drainDOMFindings()}, ctx.Err()
		}
		if cfg.WaitIfPaused != nil && !cfg.WaitIfPaused(ctx) {
			emit("", "stopped")
			return Result{Visited: visited, URLs: discovered, Mode: mode, Findings: drainDOMFindings()}, ctx.Err()
		}
		if cfg.AutoThrottle && consecutive429.Load() >= 8 {
			emit("", "stopped")
			return Result{Visited: visited, URLs: discovered, Mode: mode, Findings: drainDOMFindings()}, nil
		}

		cdpMu.Lock()
		activeCDP := cdpSession
		cdpMu.Unlock()

		// Pull next batch up to Concurrency when HTTP spidering (sequential when single CDP tab).
		batchSize := cfg.Concurrency
		if activeCDP != nil {
			batchSize = 1
		}
		mu.Lock()
		if batchSize > len(queue) {
			batchSize = len(queue)
		}
		if visited+batchSize > cfg.MaxPages {
			batchSize = cfg.MaxPages - visited
		}
		batch := make([]item, batchSize)
		copy(batch, queue[:batchSize])
		queue = queue[batchSize:]
		mu.Unlock()

		var wg sync.WaitGroup
		for _, it := range batch {
			wg.Add(1)
			go func(target item) {
				defer wg.Done()
				if !waitTurn() {
					return
				}
				if cfg.AutoThrottle && consecutive429.Load() >= 8 {
					return
				}
				if cfg.BeforeSend != nil && !cfg.BeforeSend() {
					return
				}

				emit(target.url, "running")

				var links []string
				var visitedFlow *proxy.Flow
				usedCDP := false

				cdpMu.Lock()
				session := cdpSession
				ck := browserCookies
				ua := browserUA
				cdpMu.Unlock()

				if session != nil {
					usedCDP = true
					cRes := session.visitRich(ctx, target.url)
					if cRes.Cookies != "" || cRes.UserAgent != "" {
						cdpMu.Lock()
						if cRes.Cookies != "" {
							browserCookies = cRes.Cookies
							ck = cRes.Cookies
						}
						if cRes.UserAgent != "" {
							browserUA = cRes.UserAgent
							ua = cRes.UserAgent
						}
						cdpMu.Unlock()
					}
					fetchTarget := target.url
					if cRes.FinalURL != "" && strings.HasPrefix(cRes.FinalURL, "http") && urlMatcher(cRes.FinalURL) {
						fetchTarget = cRes.FinalURL
					}
					httpLinks, f := visitViaSenderWithHeaders(ctx, sender, fetchTarget, ck, ua, nil)
					if f != nil && (f.StatusCode == 403 || f.StatusCode == 503 || f.Error != "") && cRes.HTML != "" && !isWAFChallengeHTML(cRes.HTML) {
						// Preserve real rendered page in store when CDP cleared WAF even if raw TLS client still got 403.
						f = buildCDPSyntheticFlow(fetchTarget, cRes.HTML, ck, ua)
					}
					if onFlow != nil && f != nil {
						onFlow(f)
					}
					visitedFlow = f
					recordFlowStatus(visitedFlow)
					links = append(links, cRes.Links...)
					links = append(links, httpLinks...)
					if cRes.HTML != "" {
						links = append(links, extractHTMLLinks(cRes.HTML)...)
						links = append(links, extractJSLinks(cRes.HTML)...)
					}
				} else {
					links, visitedFlow = visitViaSenderWithHeaders(ctx, sender, target.url, ck, ua, nil)
					// Auto-escalate depth-0 HTTP challenges or empty SPA shells to headless Chromium when enabled.
					if cfg.AutoBrowser && target.depth == 0 && needsBrowserEscalation(visitedFlow, links) {
						cdpMu.Lock()
						if cdpSession == nil {
							if b, bErr := startHeadlessCDP(cfg.CA, cfg.ProxyAddr, !cfg.DisableDOMTaint); bErr == nil {
								cdpSession = b
								mode = "browser-cdp"
							}
						}
						escSession := cdpSession
						cdpMu.Unlock()
						if escSession != nil {
							usedCDP = true
							escURL := target.url
							if visitedFlow != nil && visitedFlow.StatusCode >= 300 && visitedFlow.StatusCode < 400 {
								if loc := visitedFlow.Response.Headers.Get("Location"); loc != "" {
									baseU, _ := url.Parse(target.url)
									if resolved := resolveCandidateURL(baseU, loc); resolved != "" && urlMatcher(resolved) {
										escURL = resolved
									}
								}
							}
							cRes := escSession.visitRich(ctx, escURL)
							if cRes.Cookies != "" || cRes.UserAgent != "" {
								cdpMu.Lock()
								if cRes.Cookies != "" {
									browserCookies = cRes.Cookies
									ck = cRes.Cookies
								}
								if cRes.UserAgent != "" {
									browserUA = cRes.UserAgent
									ua = cRes.UserAgent
								}
								cdpMu.Unlock()
							}
							fetchTarget := escURL
							if cRes.FinalURL != "" && strings.HasPrefix(cRes.FinalURL, "http") && urlMatcher(cRes.FinalURL) {
								fetchTarget = cRes.FinalURL
							}
							httpLinks, f2 := visitViaSenderWithHeaders(ctx, sender, fetchTarget, ck, ua, nil)
							if f2 != nil && (f2.StatusCode == 403 || f2.StatusCode == 503 || f2.Error != "") && cRes.HTML != "" && !isWAFChallengeHTML(cRes.HTML) {
								f2 = buildCDPSyntheticFlow(fetchTarget, cRes.HTML, ck, ua)
							}
							if f2 != nil {
								visitedFlow = f2
							}
							links = append(links, cRes.Links...)
							links = append(links, httpLinks...)
							if cRes.HTML != "" {
								links = append(links, extractHTMLLinks(cRes.HTML)...)
								links = append(links, extractJSLinks(cRes.HTML)...)
							}
						}
					}
					if onFlow != nil && visitedFlow != nil {
						onFlow(visitedFlow)
					}
					recordFlowStatus(visitedFlow)
				}

				added := 0
				isRedirect := visitedFlow != nil && visitedFlow.Error == "" && visitedFlow.StatusCode >= 300 && visitedFlow.StatusCode < 400
				mu.Lock()
				visited++
				baseU, _ := url.Parse(target.url)
				if visitedFlow != nil && visitedFlow.URL != "" {
					if vu, perr := url.Parse(visitedFlow.URL); perr == nil && vu.Host != "" {
						baseU = vu
					}
				}
				if isRedirect {
					if loc := visitedFlow.Response.Headers.Get("Location"); loc != "" {
						resolved := resolveCandidateURL(baseU, loc)
						if canEnqueue(resolved) {
							discovered = append(discovered, resolved)
							queue = append(queue, item{url: resolved, depth: target.depth})
							added++
						}
					}
				}
				if target.depth < cfg.MaxDepth {
					for _, rawLink := range links {
						resolved := resolveCandidateURL(baseU, rawLink)
						if !canEnqueue(resolved) {
							continue
						}
						discovered = append(discovered, resolved)
						queue = append(queue, item{url: resolved, depth: target.depth + 1})
						added++
					}
				}
				mu.Unlock()
				if cfg.OnVisit != nil {
					kind := "page"
					if usedCDP {
						kind = "cdp"
					} else if visitedFlow == nil || visitedFlow.Error != "" {
						kind = "error"
					} else if isRedirect {
						kind = "redirect"
					}
					cfg.OnVisit(VisitEvent{URL: target.url, Method: "GET", Kind: kind, LinksFound: added, Flow: visitedFlow})
				}
				emit(target.url, "running")
			}(it)
		}
		wg.Wait()
	}

	emit("", "completed")
	return Result{Visited: visited, URLs: discovered, Mode: mode, Findings: drainDOMFindings()}, nil
}

func fetchSingleURLWithHeaders(ctx context.Context, sender *proxy.Sender, targetURL, cookieHeader, userAgent string, onFlow func(*proxy.Flow)) *proxy.Flow {
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" {
		return nil
	}
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	if userAgent == "" {
		userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	}
	var hdrs strings.Builder
	fmt.Fprintf(&hdrs, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\n", uri, u.Host, userAgent)
	if cookieHeader != "" {
		fmt.Fprintf(&hdrs, "Cookie: %s\r\n", cookieHeader)
	}
	hdrs.WriteString("Connection: close\r\n\r\n")
	f := sender.Send(ctx, []byte(hdrs.String()), u.Scheme, u.Host)
	if onFlow != nil && f != nil {
		onFlow(f)
	}
	return f
}

func visitViaSenderWithHeaders(ctx context.Context, sender *proxy.Sender, targetURL, cookieHeader, userAgent string, onFlow func(*proxy.Flow)) ([]string, *proxy.Flow) {
	f := fetchSingleURLWithHeaders(ctx, sender, targetURL, cookieHeader, userAgent, onFlow)
	return extractLinksFromFlow(f), f
}

func extractLinksFromFlow(f *proxy.Flow) []string {
	if f == nil || f.Error != "" {
		return nil
	}
	body := f.Response.DecodedBodyString()
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	var links []string
	if strings.Contains(ct, "html") || strings.Contains(strings.ToLower(body), "<html") || strings.Contains(strings.ToLower(body), "<a ") {
		links = append(links, extractHTMLLinks(body)...)
	}
	links = append(links, extractJSLinks(body)...)
	if loc := f.Response.Headers.Get("Location"); loc != "" {
		links = append(links, loc)
	}
	return links
}

func needsBrowserEscalation(f *proxy.Flow, links []string) bool {
	if f == nil || f.Error != "" {
		return false
	}
	body := f.Response.DecodedBodyString()
	if f.StatusCode == 403 || f.StatusCode == 429 || f.StatusCode == 503 {
		if strings.EqualFold(f.Response.Headers.Get("Cf-Mitigated"), "challenge") || isWAFChallengeHTML(body) {
			return true
		}
		if strings.Contains(strings.ToLower(f.Response.Headers.Get("Server")), "cloudflare") {
			return true
		}
	}
	if f.StatusCode == 200 && len(links) == 0 && strings.Contains(strings.ToLower(body), "<script") {
		return true
	}
	return false
}

func buildCDPSyntheticFlow(targetURL, htmlBody, cookieHeader, userAgent string) *proxy.Flow {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil
	}
	if userAgent == "" {
		userAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	}
	var reqBuf strings.Builder
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n", uri, u.Host, userAgent)
	if cookieHeader != "" {
		fmt.Fprintf(&reqBuf, "Cookie: %s\r\n", cookieHeader)
	}
	reqBuf.WriteString("\r\n")
	respRaw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Vexar-Source: browser-cdp\r\nContent-Length: %d\r\n\r\n%s", len(htmlBody), htmlBody)
	return &proxy.Flow{
		Scheme:     u.Scheme,
		Method:     "GET",
		Host:       u.Host,
		Path:       uri,
		URL:        u.String(),
		Started:    time.Now(),
		Proto:      "HTTP/1.1",
		StatusCode: 200,
		Request: proxy.Message{
			Raw:     []byte(reqBuf.String()),
			Headers: http.Header{"User-Agent": []string{userAgent}},
		},
		Response: proxy.Message{
			Raw:           []byte(respRaw),
			Headers:       http.Header{"Content-Type": []string{"text/html; charset=utf-8"}, "X-Vexar-Source": []string{"browser-cdp"}},
			Body:          []byte(htmlBody),
			ContentLength: int64(len(htmlBody)),
		},
	}
}

var (
	uuidSegmentRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSegmentRe  = regexp.MustCompile(`^[0-9a-fA-F]{12,}$`)
	numSegmentRe  = regexp.MustCompile(`^\d+$`)
)

func crawlTemplateKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) < 2 {
		return ""
	}
	hasDynamic := false
	norm := make([]string, len(segs))
	for i, s := range segs {
		switch {
		case numSegmentRe.MatchString(s):
			norm[i] = "{id}"
			hasDynamic = true
		case uuidSegmentRe.MatchString(s), hexSegmentRe.MatchString(s):
			norm[i] = "{uuid}"
			hasDynamic = true
		case i == len(segs)-1 && i > 0 && isTemplateCollection(segs[i-1]):
			norm[i] = "{slug}"
			hasDynamic = true
		default:
			norm[i] = s
		}
	}
	if !hasDynamic {
		return ""
	}
	return strings.ToLower(u.Host) + "/" + strings.Join(norm, "/")
}

func isTemplateCollection(seg string) bool {
	switch strings.ToLower(seg) {
	case "blog", "blogs", "post", "posts", "article", "articles", "news", "product", "products", "item", "items", "tag", "tags", "category", "categories", "user", "users":
		return true
	}
	return false
}

func extractRobotsSitemapLinks(body string, seed *url.URL) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		trim := strings.TrimSpace(line)
		lower := strings.ToLower(trim)
		if strings.HasPrefix(lower, "disallow:") || strings.HasPrefix(lower, "allow:") || strings.HasPrefix(lower, "sitemap:") {
			if _, rhs, ok := strings.Cut(trim, ":"); ok {
				if r := resolveCandidateURL(seed, strings.TrimSpace(rhs)); r != "" {
					out = append(out, r)
				}
			}
		}
		if strings.Contains(trim, "<loc>") {
			for _, seg := range strings.Split(trim, "<loc>")[1:] {
				if loc, _, ok := strings.Cut(seg, "</loc>"); ok {
					if r := resolveCandidateURL(seed, strings.TrimSpace(loc)); r != "" {
						out = append(out, r)
					}
				}
			}
		}
	}
	return out
}

func extractHTMLLinks(body string) []string {
	var out []string
	var inForm bool
	var formAction string
	var formMethod string
	var formParams []string

	flushForm := func() {
		if !inForm {
			return
		}
		if len(formParams) > 0 && (formMethod == "" || formMethod == "get") {
			act := formAction
			if act == "" {
				act = "?"
			}
			q := url.Values{}
			for _, name := range formParams {
				q.Set(name, "1")
			}
			sep := "?"
			if strings.Contains(act, "?") {
				sep = "&"
			}
			if act == "?" {
				out = append(out, "?"+q.Encode())
			} else {
				out = append(out, act+sep+q.Encode())
			}
		}
		inForm = false
		formAction = ""
		formMethod = ""
		formParams = nil
	}

	tok := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := tok.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.EndTagToken {
			t := tok.Token()
			if strings.EqualFold(t.Data, "form") {
				flushForm()
			}
			continue
		}
		if tt == html.StartTagToken || tt == html.SelfClosingTagToken {
			t := tok.Token()
			tagName := strings.ToLower(t.Data)
			if tagName == "form" {
				flushForm()
				inForm = true
			}
			var isMetaRefresh bool
			var metaContent string
			var fieldName string
			var fieldType string
			for _, a := range t.Attr {
				key := strings.ToLower(a.Key)
				val := strings.TrimSpace(a.Val)
				if val == "" {
					continue
				}
				switch key {
				case "href", "src", "action", "data-url", "data-href", "formaction":
					out = append(out, val)
					if tagName == "form" && key == "action" {
						formAction = val
					}
				case "method":
					if tagName == "form" {
						formMethod = strings.ToLower(val)
					}
				case "name":
					fieldName = val
				case "type":
					fieldType = strings.ToLower(val)
				case "srcset":
					for _, part := range strings.Split(val, ",") {
						if u, _, _ := strings.Cut(strings.TrimSpace(part), " "); u != "" {
							out = append(out, u)
						}
					}
				case "http-equiv":
					if tagName == "meta" && strings.EqualFold(val, "refresh") {
						isMetaRefresh = true
					}
				case "content":
					if tagName == "meta" {
						metaContent = val
					}
				}
			}
			if inForm && fieldName != "" && (tagName == "input" || tagName == "select" || tagName == "textarea") {
				if fieldType != "submit" && fieldType != "button" && fieldType != "reset" && fieldType != "image" {
					formParams = append(formParams, fieldName)
				}
			}
			if isMetaRefresh && metaContent != "" {
				lower := strings.ToLower(metaContent)
				if idx := strings.Index(lower, "url="); idx >= 0 {
					u := strings.Trim(strings.TrimSpace(metaContent[idx+4:]), `"'`)
					if u != "" {
						out = append(out, u)
					}
				}
			}
		}
	}
	flushForm()
	return out
}

func extractJSLinks(body string) []string {
	var out []string
	for _, m := range jsEndpointRe.FindAllStringSubmatch(body, 200) {
		if len(m) >= 2 {
			out = append(out, m[1])
		}
	}
	return out
}

func resolveCandidateURL(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "javascript:") || strings.HasPrefix(strings.ToLower(raw), "mailto:") || strings.HasPrefix(strings.ToLower(raw), "data:") {
		return ""
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	if resolved.Scheme == "http" && strings.HasSuffix(resolved.Host, ":80") {
		resolved.Host = strings.TrimSuffix(resolved.Host, ":80")
	} else if resolved.Scheme == "https" && strings.HasSuffix(resolved.Host, ":443") {
		resolved.Host = strings.TrimSuffix(resolved.Host, ":443")
	}
	resolved.Fragment = ""
	return resolved.String()
}
