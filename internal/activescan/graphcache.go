package activescan

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

// --- GraphQL active probes -------------------------------------------------

var graphqlCheck = Check{
	ID:        "graphql",
	Title:     "GraphQL introspection enabled",
	VulnClass: "graphql-misconfiguration",
	Severity:  scanner.Low,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxGraphQL, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "graphql", Payloads: []string{
			`{__schema{types{name}}}`,
			`{__schema{queryType{name} types{name fields{name}}}}`,
			`{__type(name:"Query"){fields{name}}}`,
		}},
		{Level: 2, Role: "graphqlsuggest", Payloads: []string{
			`{__schemaa}`,
			`{userz{id}}`,
		}},
	},
	Analyze: analyzeGraphQL,
}

func analyzeGraphQL(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	var suggest *Analysis
	for g, grp := range defs {
		if g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			switch grp.Role {
			case "graphql":
				if strings.Contains(body, "__schema") && strings.Contains(body, `"types"`) && !strings.Contains(baseBody, "__schema") {
					return &Analysis{Found: true, Confidence: "certain", Evidence: flatIndex(groups, g, i),
						Detail: "GraphQL introspection enabled at " + pt.Location + " parameter '" + pt.Name + "': introspection probe " + strconv.Quote(r.Payload) + " returned schema types (absent from baseline)."}
				}
			case "graphqlsuggest":
				if strings.Contains(body, "Did you mean") && !strings.Contains(baseBody, "Did you mean") && suggest == nil {
					suggest = &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
						Detail: "GraphQL field suggestions enabled at " + pt.Location + " parameter '" + pt.Name + "': misspelled-field probe " + strconv.Quote(r.Payload) + " elicited a 'Did you mean' suggestion (field-name oracle)."}
				}
			}
		}
	}
	return suggest
}

var graphqlSuggestionsCheck = Check{
	ID:        "graphql_suggestions",
	Title:     "GraphQL suggestions enabled",
	VulnClass: "graphql-misconfiguration",
	Severity:  scanner.Low,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxGraphQL, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "graphqlsuggest", Payloads: []string{
			`{__schemaa}`,
			`{userz{id}}`,
		}},
	},
	Analyze: analyzeGraphQL,
}

var graphqlContentTypeCheck = Check{
	ID:        "graphql_content_type",
	Title:     "GraphQL content type not validated",
	VulnClass: "graphql-misconfiguration",
	Severity:  scanner.Low,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		rawStr := string(plan.seed.Raw)
		headEnd := strings.Index(rawStr, "\r\n\r\n")
		bodyOffset := 4
		if headEnd < 0 {
			headEnd = strings.Index(rawStr, "\n\n")
			bodyOffset = 2
		}
		if headEnd < 0 || headEnd+bodyOffset >= len(rawStr) {
			return
		}
		body := strings.TrimSpace(rawStr[headEnd+bodyOffset:])
		if !strings.HasPrefix(body, "{") || !strings.Contains(body, `"query"`) {
			return
		}
		var payload struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil || strings.TrimSpace(payload.Query) == "" {
			return
		}
		target := seedPath(plan.seed)
		variants := []struct {
			ct   string
			body string
		}{
			{"text/plain", body},
			{"application/x-www-form-urlencoded", "query=" + url.QueryEscape(payload.Query)},
		}
		for _, v := range variants {
			if ctx.Err() != nil {
				return
			}
			req := replaceMethodTargetBody(plan.seed.Raw, "POST", target, v.ct, v.body)
			res := r.send(ctx, limiter, plan.seed, req, v.ct)
			if res == nil || res.Err != "" || res.Flow == nil || res.Flow.StatusCode != 200 {
				continue
			}
			rb := bodyOf(res)
			if strings.Contains(rb, `"data"`) || strings.Contains(rb, `"errors"`) {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.Low, "certain",
					"GraphQL endpoint accepted "+v.ct+" without returning 415 Unsupported Media Type (CSRF-reachable).", res)
				return
			}
		}
	},
}

// --- Web cache deception ---------------------------------------------------

// cacheDeceptionCheck appends static-looking suffixes to path segments; if
// the authenticated baseline page is still served (200, similar body), a
// cache keyed on the extension may cache authenticated content.
var cacheDeceptionCheck = Check{
	ID:        "web_cache_deception",
	Title:     "Web cache deception",
	VulnClass: "web-cache-deception",
	Severity:  scanner.Medium,
	Contexts:  []intruder.PayloadContext{intruder.CtxPath},
	Locations: []string{"path"},
	Groups: []ProbeGroup{
		{Level: 1, Role: "cachedec", Append: true, Payloads: []string{
			";.css", ";.js", ";.png", "/x.css", "/x.js",
		}},
	},
	Analyze: analyzeCacheDeception,
}

func analyzeCacheDeception(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil || statusOf(base) != 200 {
		return nil // pattern only applies to successfully served pages
	}
	for g, grp := range defs {
		if grp.Role != "cachedec" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			if statusOf(r) == 200 && similarMasked(base, r, base) {
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "Web cache deception pattern at " + pt.Location + " segment '" + pt.Name + "': suffix probe " + strconv.Quote(r.Payload) + " still returned the authenticated baseline page (200, similar body); caches keying on extension may cache it."}
			}
		}
	}
	return nil
}
