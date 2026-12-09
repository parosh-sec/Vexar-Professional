package activescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// paramMinerNames is a bounded list of names that commonly gate hidden
// behaviour (debug flags, admin toggles, internal routing). It is deliberately
// short: every name costs one request per endpoint.
var paramMinerNames = []string{
	"admin", "debug", "test", "role", "id", "url",
	"redirect", "next", "file", "cmd", "token", "internal",
}

// checkParamMiner adds each candidate name with a unique random value and
// reports the ones that materially change the response. It is a Plus-mode
// check because it multiplies requests per endpoint.
func (r *runner) checkParamMiner() {
	if r.base == nil || len(paramMinerNames) == 0 {
		return
	}
	baseStatus := r.base.StatusCode
	baseLen := len(r.base.Response.DecodedBody())
	threshold := baseLen / 20
	if threshold < 32 {
		threshold = 32
	}
	// Check baseline stability before relying on body-length variance.
	stable := true
	if stab := r.dispatch(proxy.SerializeRequest(r.req.Clone(context.Background()), r.reqBody), false); stab != nil && stab.Error == "" {
		sDelta := len(stab.Response.DecodedBody()) - baseLen
		if sDelta < 0 {
			sDelta = -sDelta
		}
		if stab.StatusCode != baseStatus || sDelta > threshold {
			stable = false
		}
	}
	ct := strings.ToLower(r.req.Header.Get("Content-Type"))
	found := 0

	for i, name := range paramMinerNames {
		val := fmt.Sprintf("vxpm%d", i)
		var raw []byte
		switch {
		case strings.Contains(ct, "application/json") && len(r.reqBody) > 0:
			var root map[string]any
			if json.Unmarshal(r.reqBody, &root) != nil {
				return
			}
			root[name] = val
			nb, _ := json.Marshal(root)
			raw = proxy.SerializeRequest(r.req.Clone(context.Background()), nb)
		case strings.HasPrefix(ct, "application/x-www-form-urlencoded") && len(r.reqBody) > 0:
			vals, err := url.ParseQuery(string(r.reqBody))
			if err != nil {
				return
			}
			vals.Set(name, val)
			raw = proxy.SerializeRequest(r.req.Clone(context.Background()), []byte(vals.Encode()))
		default:
			c := r.req.Clone(context.Background())
			q := c.URL.Query()
			q.Set(name, val)
			c.URL.RawQuery = q.Encode()
			raw = proxy.SerializeRequest(c, r.reqBody)
		}

		f := r.dispatch(raw, false)
		if f == nil || f.Error != "" {
			continue
		}
		body := f.Response.DecodedBodyString()
		delta := len(body) - baseLen
		if delta < 0 {
			delta = -delta
		}
		statusChanged := f.StatusCode != baseStatus
		lenChanged := stable && delta > threshold
		if !statusChanged && !lenChanged {
			continue
		}
		// Repeat probe to filter transient jitter.
		f2 := r.dispatch(raw, false)
		if f2 == nil || f2.Error != "" {
			continue
		}
		if statusChanged && f2.StatusCode == baseStatus {
			continue
		}
		if !statusChanged {
			d2 := len(f2.Response.DecodedBody()) - baseLen
			if d2 < 0 {
				d2 = -d2
			}
			if d2 <= threshold {
				continue
			}
		}
		r.add(scanner.Low, "Hidden parameter discovered: "+name,
			fmt.Sprintf("Adding an unknown parameter %q changed the response (HTTP %d -> %d, %d -> %d bytes). It may be a debug, admin or feature flag worth manual review.", name, baseStatus, f.StatusCode, baseLen, len(body)))
		found++
		if found >= 3 {
			return
		}
	}
}
