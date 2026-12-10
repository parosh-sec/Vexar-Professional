package activescan

import (
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

// SitePlan is what a site scan would probe on one host: the captured requests
// that have parameters to inject into (with Plus, any request), one per method,
// path and parameter set, without static files.
type SitePlan struct {
	// Safe holds GET and HEAD requests, which only read.
	Safe []*proxy.Flow
	// Unsafe holds requests that change state (POST, PUT, PATCH and, when
	// opted in, DELETE). Probing one repeats its action for every payload
	// (e.g. sends a contact form again), so callers include them only when
	// asked.
	Unsafe []*proxy.Flow
}

// SiteOptions tunes PlanSite.
type SiteOptions struct {
	// IncludeDelete plans DELETE requests (as unsafe). Off by default: a
	// probe never deletes anything unless the operator explicitly asks.
	IncludeDelete bool
	// IncludeBlocked includes 401/403/404/429/502/503 responses and robots/sitemap
	// paths when explicitly opted in. Off by default so site scans focus on live endpoints.
	IncludeBlocked bool
	// SkipQuery/SkipBody/SkipJSON drop those insertion points from planning.
	SkipQuery bool
	SkipBody  bool
	SkipJSON  bool
	// Plus also plans requests without parameters, for the request- and
	// host-level Plus checks.
	Plus bool
}

// staticExt are file types whose parameters are cache busters, not input.
var staticExt = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".pdf": true,
}

// PlanSite picks the requests worth probing among flows whose authority
// (host:port, as flows record it) include accepts, oldest first.
func PlanSite(flows []*proxy.Flow, include func(authority string) bool, opts SiteOptions) SitePlan {
	var plan SitePlan
	seen := map[string]bool{}
	for _, f := range flows {
		if !include(f.Host) || f.Error != "" || f.StatusCode == 0 {
			continue
		}
		if !opts.IncludeBlocked && isBlockedOrNoiseStatus(f.StatusCode) {
			continue
		}
		method := strings.ToUpper(f.Method)
		if method == http.MethodOptions || method == http.MethodConnect || method == http.MethodTrace {
			continue
		}
		if method == http.MethodDelete && !opts.IncludeDelete {
			continue
		}
		req, err := proxy.ParseRawRequest(f.Request.Raw, f.Scheme, f.Host)
		if err != nil || staticExt[strings.ToLower(path.Ext(req.URL.Path))] {
			continue
		}
		if !opts.IncludeBlocked {
			lowerPath := strings.ToLower(req.URL.Path)
			if lowerPath == "/robots.txt" || lowerPath == "/sitemap.xml" {
				continue
			}
		}
		points := filterPoints(collectPoints(req, readBody(req), 50), opts.SkipQuery, opts.SkipBody, opts.SkipJSON)
		// Headers, cookies and path segments exist on every request, so they
		// never qualify a flow for scanning on their own - otherwise a site
		// scan would hit every asset and every authenticated page
		// indiscriminately. Once a flow is planned, all of its points
		// (headers, cookies and path included) are still tested.
		qualifying := 0
		for _, p := range points {
			switch p.where {
			case "query", "body", "json", "multipart", "xml":
				qualifying++
			}
		}
		if qualifying == 0 && !opts.Plus && f.StatusCode != 401 && f.StatusCode != 403 {
			continue
		}
		// Shape key: only real parameters distinguish endpoints. Header,
		// cookie and path labels mirror the concrete request (a slug, an id)
		// and would defeat the slug/id collapsing done by normalizeSitePath.
		names := make([]string, 0, len(points))
		for _, p := range points {
			switch p.where {
			case "query", "body", "json", "multipart", "xml":
				names = append(names, p.where+":"+p.label)
			}
		}
		sort.Strings(names)
		key := strings.ToLower(f.Host) + " " + method + " " + normalizeSitePath(req.URL.Path) + " " + strings.Join(names, ",")
		if seen[key] {
			continue
		}
		seen[key] = true
		if method == http.MethodGet || method == http.MethodHead {
			plan.Safe = append(plan.Safe, f)
		} else {
			plan.Unsafe = append(plan.Unsafe, f)
		}
	}
	return plan
}

func isBlockedOrNoiseStatus(code int) bool {
	switch code {
	case 401, 403, 404, 429, 502, 503:
		return true
	}
	return false
}

var (
	siteUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	siteHexRe  = regexp.MustCompile(`^[0-9a-fA-F]{12,}$`)
	siteNumRe  = regexp.MustCompile(`^\d+$`)
)

func normalizeSitePath(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) < 2 {
		return p
	}
	for i, s := range segs {
		switch {
		case siteNumRe.MatchString(s):
			segs[i] = "{id}"
		case siteUUIDRe.MatchString(s), siteHexRe.MatchString(s):
			segs[i] = "{uuid}"
		case i == len(segs)-1 && i > 0:
			switch strings.ToLower(segs[i-1]) {
			case "blog", "blogs", "post", "posts", "article", "articles", "news", "product", "products", "item", "items", "tag", "tags", "category", "categories", "user", "users":
				segs[i] = "{slug}"
			}
		}
	}
	return "/" + strings.Join(segs, "/")
}
