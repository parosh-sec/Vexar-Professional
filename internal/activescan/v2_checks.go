package activescan

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// checkCachePoisoning probes unkeyed cache poisoning headers alongside a
// unique cache-buster parameter so real shared caches are never polluted, and
// verifies against a cache-busted negative control without forwarding headers.
func (r *runner) checkCachePoisoning() {
	canary := fmt.Sprintf("vxcp-%d", time.Now().UnixNano()%1000000)
	req := r.req.Clone(context.Background())
	q := req.URL.Query()
	q.Set("vexar_cb", canary)
	req.URL.RawQuery = q.Encode()
	req.Header.Set("X-Forwarded-Host", canary+".invalid")
	req.Header.Set("X-Original-URL", "/"+canary)
	req.Header.Set("X-Rewrite-URL", "/"+canary)
	req.Header.Set("X-Forwarded-Scheme", "nothttps")

	raw := proxy.SerializeRequest(req, r.reqBody)
	f := r.dispatch(raw, false)
	if f == nil || f.Error != "" {
		return
	}
	probeID := *r.evidenceID
	bodyLower := strings.ToLower(f.Response.DecodedBodyString())
	loc := strings.ToLower(f.Response.Headers.Get("Location"))
	inBody := strings.Contains(bodyLower, canary) && !strings.Contains(r.baseLower, canary)
	inLoc := strings.Contains(loc, canary)
	if !inBody && !inLoc {
		return
	}

	// Negative control: send a DIFFERENT fresh cache-buster WITHOUT poisoned headers.
	ctrlReq := r.req.Clone(context.Background())
	ctrlQ := ctrlReq.URL.Query()
	ctrlQ.Set("vexar_cb", canary+"-ctrl")
	ctrlReq.URL.RawQuery = ctrlQ.Encode()
	ctrlFlow := r.dispatch(proxy.SerializeRequest(ctrlReq, r.reqBody), false)
	ctrlID := *r.evidenceID
	if ctrlFlow == nil {
		return
	}
	ctrlBodyReflected := strings.Contains(strings.ToLower(ctrlFlow.Response.DecodedBodyString()), canary)
	ctrlLocReflected := strings.Contains(strings.ToLower(ctrlFlow.Response.Headers.Get("Location")), canary)
	if (inBody && ctrlBodyReflected) || (!inBody && inLoc && ctrlLocReflected) {
		return
	}

	// Cache-hit persistence confirmation: replay SAME cache-buster key cleanly WITHOUT poisoned headers.
	hitReq := r.req.Clone(context.Background())
	hitQ := hitReq.URL.Query()
	hitQ.Set("vexar_cb", canary)
	hitReq.URL.RawQuery = hitQ.Encode()
	hitFlow := r.dispatch(proxy.SerializeRequest(hitReq, r.reqBody), false)
	hitID := *r.evidenceID
	persisted := false
	if hitFlow != nil && hitFlow.Error == "" {
		hitBody := strings.ToLower(hitFlow.Response.DecodedBodyString())
		hitLoc := strings.ToLower(hitFlow.Response.Headers.Get("Location"))
		persisted = strings.Contains(hitBody, canary) || strings.Contains(hitLoc, canary)
	}

	if persisted {
		r.add(scanner.High, "Verified Web Cache Poisoning (persisted in cache)",
			"Unkeyed forwarding headers poisoned cached response for cache-buster "+canary+" and persisted into a subsequent clean request without forwarding headers.")
		r.confirm("Follow-up clean request returned cached canary injected only via unkeyed headers.", r.baselineID, probeID, ctrlID, hitID)
		return
	}
	if inBody {
		r.add(scanner.Medium, "Unkeyed header reflected with cache-buster (not persisted in cache)",
			"One or more unkeyed forwarding headers ("+canary+") reflected into the response body on a cache-busted request while absent from the clean control; clean cache-hit check did not serve poisoned content.")
		r.confirm("Unique marker reflected when unkeyed forwarding headers were sent and absent from the clean control.", r.baselineID, ctrlID, probeID)
		return
	}
	if inLoc {
		r.add(scanner.Medium, "Unkeyed header reflected in Location redirect (not persisted in cache)",
			"Forwarded host/URL header reflected in the Location response header ("+loc+") and not on the clean control.")
		r.confirm("Redirect Location reflected unkeyed forwarding header while clean control did not.", r.baselineID, ctrlID, probeID)
	}
}

// checkGraphQL runs non-destructive introspection & suggestion detection when target
// path or payload indicates a GraphQL endpoint.
func (r *runner) checkGraphQL() {
	lowerPath := strings.ToLower(r.req.URL.Path)
	lowerBody := strings.ToLower(string(r.reqBody))
	if !strings.Contains(lowerPath, "graphql") && !strings.Contains(lowerBody, `"query"`) {
		return
	}
	req := r.req.Clone(context.Background())
	req.Method = http.MethodPost
	req.Header.Set("Content-Type", "application/json")
	introspectionBody := []byte(`{"query":"{__schema{queryType{name}}}"}`)
	raw := proxy.SerializeRequest(req, introspectionBody)
	f := r.dispatch(raw, false)
	if f == nil || f.Error != "" {
		return
	}
	body := f.Response.DecodedBodyString()
	if strings.Contains(body, `"__schema"`) || strings.Contains(body, `"queryType"`) {
		r.add(scanner.Low, "GraphQL introspection enabled",
			"The GraphQL endpoint responded to an introspection query revealing schema metadata (__schema).")
		r.confirm("Introspection query returned schema structure.", r.baselineID, *r.evidenceID)
	}

	// Probe batching / array query execution (potential DoS / rate-limit bypass vector).
	batchReq := r.req.Clone(context.Background())
	batchReq.Method = http.MethodPost
	batchReq.Header.Set("Content-Type", "application/json")
	batchBody := []byte(`[{"query":"{__typename}"},{"query":"{__typename}"}]`)
	if bf := r.dispatch(proxy.SerializeRequest(batchReq, batchBody), false); bf != nil && bf.Error == "" {
		bStr := bf.Response.DecodedBodyString()
		if bf.StatusCode >= 200 && bf.StatusCode < 300 && strings.Count(bStr, `"__typename"`) >= 2 {
			r.add(scanner.Medium, "GraphQL query batching accepted",
				"The GraphQL endpoint executed a batched array of multiple operations in a single HTTP request, which can enable rate-limit/auth brute-force bypass or DoS.")
			r.confirm("Batched GraphQL array returned multiple __typename objects.", r.baselineID, *r.evidenceID)
		}
	}

	// Probe field-suggestion leakage in error messages.
	hintReq := r.req.Clone(context.Background())
	hintReq.Method = http.MethodPost
	hintReq.Header.Set("Content-Type", "application/json")
	hintBody := []byte(`{"query":"{ __vexarProbeMissingField }"}`)
	if hf := r.dispatch(proxy.SerializeRequest(hintReq, hintBody), false); hf != nil && hf.Error == "" {
		if strings.Contains(strings.ToLower(hf.Response.DecodedBodyString()), "did you mean") {
			r.add(scanner.Low, "GraphQL field suggestion hints enabled",
				"The GraphQL server returned 'Did you mean' schema field hints on an invalid query, allowing field enumeration even with introspection disabled.")
			r.confirm("Invalid field probe returned schema suggestion hints.", r.baselineID, *r.evidenceID)
		}
	}

	// Probe GraphQL query alias batching (rate-limit/cost-limit bypass vector).
	aliasReq := r.req.Clone(context.Background())
	aliasReq.Method = http.MethodPost
	aliasReq.Header.Set("Content-Type", "application/json")
	aliasBody := []byte(`{"query":"{ vx0:__typename vx1:__typename vx2:__typename }"}`)
	if af := r.dispatch(proxy.SerializeRequest(aliasReq, aliasBody), false); af != nil && af.Error == "" {
		ab := af.Response.DecodedBodyString()
		if af.StatusCode >= 200 && af.StatusCode < 300 && strings.Contains(ab, `"vx0"`) && strings.Contains(ab, `"vx2"`) {
			r.add(scanner.Low, "GraphQL alias batching accepted",
				"The GraphQL endpoint executed multiple aliased fields inside a single query without alias limits.")
			r.confirm("Aliased GraphQL query returned vx0..vx2 results.", r.baselineID, *r.evidenceID)
		}
	}
}

// checkOAuth inspects OAuth/OIDC authorization endpoints for CSRF state omission,
// unvalidated external redirect_uri redirection, and legacy implicit token downgrade.
func (r *runner) checkOAuth() {
	lowerPath := strings.ToLower(r.req.URL.Path)
	q := r.req.URL.Query()
	hasOAuthParam := q.Has("redirect_uri") || q.Has("response_type") || q.Has("client_id")
	if !hasOAuthParam && !strings.Contains(lowerPath, "oauth") && !strings.Contains(lowerPath, "authorize") {
		return
	}

	if q.Has("client_id") && q.Has("redirect_uri") && strings.TrimSpace(q.Get("state")) == "" {
		r.add(scanner.Low, "OAuth authorization request missing state parameter",
			"The OAuth request includes client_id and redirect_uri without a CSRF 'state' token; check whether the authorization flow enforces CSRF protection.")
		r.confirm("Captured OAuth authorize URL omitted the state query parameter.", r.baselineID, r.baselineID)
	}

	if q.Has("redirect_uri") {
		probeReq := r.req.Clone(context.Background())
		pq := probeReq.URL.Query()
		pq.Set("redirect_uri", "https://"+oobHost+"/oauth-cb")
		probeReq.URL.RawQuery = pq.Encode()
		if pf := r.dispatch(proxy.SerializeRequest(probeReq, r.reqBody), false); pf != nil && pf.Error == "" {
			loc := strings.ToLower(pf.Response.Headers.Get("Location"))
			if pf.StatusCode >= 300 && pf.StatusCode < 400 && strings.Contains(loc, oobHost) {
				r.add(scanner.High, "OAuth redirect_uri accepted external domain",
					fmt.Sprintf("Authorization endpoint redirected (%d) to supplied unvalidated redirect_uri (%s).", pf.StatusCode, loc))
				r.confirm("Location header redirected to "+oobHost+" on OAuth redirect_uri probe.", r.baselineID, *r.evidenceID)
			}
		}
	}

	if strings.EqualFold(q.Get("response_type"), "code") {
		if strings.TrimSpace(q.Get("code_challenge")) == "" {
			r.add(scanner.Low, "OAuth authorization_code request missing PKCE code_challenge",
				"Authorization code flow request omitted code_challenge; verify whether PKCE is enforced server-side.")
			r.confirm("OAuth code flow lacked PKCE code_challenge parameter.", r.baselineID, r.baselineID)
		}
		tokReq := r.req.Clone(context.Background())
		tq := tokReq.URL.Query()
		tq.Set("response_type", "token")
		tq.Del("code_challenge")
		tq.Del("code_challenge_method")
		tokReq.URL.RawQuery = tq.Encode()
		if tf := r.dispatch(proxy.SerializeRequest(tokReq, r.reqBody), false); tf != nil && tf.Error == "" {
			loc := strings.ToLower(tf.Response.Headers.Get("Location"))
			if (tf.StatusCode >= 200 && tf.StatusCode < 400) && (strings.Contains(loc, "access_token=") || strings.Contains(strings.ToLower(tf.Response.DecodedBodyString()), "access_token")) {
				r.add(scanner.Medium, "OAuth endpoint accepted implicit response_type=token downgrade",
					"Replacing response_type=code with response_type=token without PKCE returned an access_token response/redirect.")
				r.confirm("OAuth implicit downgrade probe yielded access_token.", r.baselineID, *r.evidenceID)
			}
		}
	}
}

// checkSmuggling runs bounded detection-only CL.TE / TE.CL obfuscation differential checks
// (opt-in Aggressive only). Sends non-destructive requests over raw wire preserving headers.
func (r *runner) checkSmuggling() {
	probes := []struct {
		name string
		raw  string
	}{
		{
			name: "CL.TE obfuscation",
			raw: fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nTransfer-encoding: cow\r\n\r\n1\r\nZ\r\nQ",
				r.req.URL.RequestURI(), r.cfg.Host),
		},
		{
			name: "TE.CL prefix",
			raw: fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
				r.req.URL.RequestURI(), r.cfg.Host),
		},
	}
	for _, p := range probes {
		if r.cfg.BeforeSend != nil && !r.cfg.BeforeSend() {
			return
		}
		f := r.sender.SendWithOptions(r.ctx, []byte(p.raw), r.cfg.Scheme, r.cfg.Host, proxy.SendOptions{
			Protocol:   "raw",
			PreserveCL: true,
			TimeoutMs:  3500,
			Tool:       "scanner",
		})
		var evID int64
		if r.cfg.OnExchange != nil {
			evID = r.cfg.OnExchange(*r.checkLabel, []byte(p.raw), f)
		}
		if f == nil {
			continue
		}
		if strings.Contains(strings.ToLower(f.Error), "timeout") || strings.Contains(strings.ToLower(f.Error), "deadline") || f.Duration >= 3000 && r.baseDur < 500 {
			r.add(scanner.High, "Potential HTTP request smuggling desync behavior ("+p.name+")",
				fmt.Sprintf("Ambiguous %s probe incurred anomalous %dms timeout vs %dms baseline; inspect manually for proxy/backend desynchronization.", p.name, f.Duration, r.baseDur))
			r.confirm(p.name+" probe hung/timed out compared to fast baseline.", r.baselineID, evID)
			return
		}
	}
}
