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
// unique cache-buster parameter so real shared caches are never polluted.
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
	if strings.Contains(bodyLower, canary) && !strings.Contains(r.baseLower, canary) {
		r.add(scanner.Medium, "Unkeyed header reflected with cache-buster",
			"One or more unkeyed forwarding headers ("+canary+") reflected into the response body on a cache-busted request; verify whether a caching layer stores those headers.")
		r.confirm("Unique marker reflected when unkeyed forwarding headers were sent.", r.baselineID, probeID)
		return
	}
	if loc := strings.ToLower(f.Response.Headers.Get("Location")); strings.Contains(loc, canary) {
		r.add(scanner.Medium, "Unkeyed header reflected in Location redirect",
			"Forwarded host/URL header reflected in the Location response header ("+loc+").")
		r.confirm("Redirect Location reflected unkeyed forwarding header.", r.baselineID, probeID)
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
}

// checkSmuggling runs bounded detection-only TE obfuscation / timing differential checks
// (opt-in Aggressive only). Sends non-destructive requests over raw wire preserving headers.
func (r *runner) checkSmuggling() {
	// Differential Transfer-Encoding obfuscation timing/400 test via Raw mode.
	raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nTransfer-encoding: cow\r\n\r\n1\r\nZ\r\nQ",
		r.req.URL.RequestURI(), r.cfg.Host)
	if r.cfg.BeforeSend != nil && !r.cfg.BeforeSend() {
		return
	}
	f := r.sender.SendWithOptions(r.ctx, []byte(raw), r.cfg.Scheme, r.cfg.Host, proxy.SendOptions{
		Protocol:   "raw",
		PreserveCL: true,
		TimeoutMs:  3500,
		Tool:       "scanner",
	})
	var evID int64
	if r.cfg.OnExchange != nil {
		evID = r.cfg.OnExchange(*r.checkLabel, []byte(raw), f)
	}
	if f == nil {
		return
	}
	if strings.Contains(strings.ToLower(f.Error), "timeout") || strings.Contains(strings.ToLower(f.Error), "deadline") || f.Duration >= 3000 && r.baseDur < 500 {
		r.add(scanner.High, "Potential HTTP request smuggling desync behavior (TE obfuscation)",
			fmt.Sprintf("Ambiguous Transfer-Encoding probe incurred anomalous %dms timeout vs %dms baseline; inspect manually for proxy/backend desynchronization.", f.Duration, r.baseDur))
		r.confirm("TE obfuscation probe hung/timed out compared to fast baseline.", r.baselineID, evID)
	}
}
