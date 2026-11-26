package activescan

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

var nosqlErrorSignatures = []string{
	"mongoerror",
	"mongoservererror",
	"casterror",
	"bson",
	"cannot read propert",
	"unexpected identifier",
}

func (r *runner) checkNoSQLi(ip insertionPoint) {
	// 1. JSON operator injection when insertion point is inside JSON body
	if ip.where == "json" {
		var obj map[string]any
		if json.Unmarshal(r.reqBody, &obj) == nil {
			if _, exists := obj[ip.label]; exists {
				cloneTrue := make(map[string]any, len(obj))
				cloneFalse := make(map[string]any, len(obj))
				for k, v := range obj {
					cloneTrue[k] = v
					cloneFalse[k] = v
				}
				cloneTrue[ip.label] = map[string]any{"$ne": ""}
				cloneFalse[ip.label] = map[string]any{"$eq": "vexar_impossible_value_991"}
				if bTrue, err := json.Marshal(cloneTrue); err == nil {
					if bFalse, err2 := json.Marshal(cloneFalse); err2 == nil {
						tf := r.dispatch(proxy.SerializeRequest(r.req.Clone(context.Background()), bTrue), false)
						tID := *r.evidenceID
						ff := r.dispatch(proxy.SerializeRequest(r.req.Clone(context.Background()), bFalse), false)
						fID := *r.evidenceID
						if tf != nil && ff != nil {
							tb, fb := tf.Response.DecodedBodyString(), ff.Response.DecodedBodyString()
							if (tf.StatusCode >= 200 && tf.StatusCode < 300 && ff.StatusCode >= 400) ||
								(!similarNormalized(tb, fb) && tf.StatusCode == 200 && !similarNormalized(tb, r.baseBody)) {
								r.add(scanner.High, "Possible NoSQL operator injection in "+ip.label,
									"Replacing JSON parameter '"+ip.label+"' with $ne vs $eq objects produced divergent responses.")
								r.confirm("JSON $ne vs $eq operator objects yielded materially different status/body responses.", r.baselineID, tID, fID)
								return
							}
						}
					}
				}
			}
		}
		return
	}

	// 2. Bracket operator injection on query / form params (?user[$ne]=)
	if ip.where != "query" && ip.where != "body" {
		return
	}
	if ip.buildRaw == nil {
		return
	}
	neRaw := buildBracketOperatorRequest(r.req, r.reqBody, ip.where, ip.label, "$ne", "")
	eqRaw := buildBracketOperatorRequest(r.req, r.reqBody, ip.where, ip.label, "$eq", "vexar_impossible_991")
	if neRaw == nil || eqRaw == nil {
		return
	}
	tf := r.dispatch(neRaw, false)
	tID := *r.evidenceID
	ff := r.dispatch(eqRaw, false)
	fID := *r.evidenceID
	if tf == nil {
		return
	}
	lowerT := strings.ToLower(tf.Response.DecodedBodyString())
	for _, sig := range nosqlErrorSignatures {
		if strings.Contains(lowerT, sig) && !strings.Contains(r.baseLower, sig) {
			r.add(scanner.High, "Possible NoSQL injection error in "+ip.label,
				"Operator parameter "+ip.label+"[$ne] triggered NoSQL error signature ("+sig+").")
			r.confirm("NoSQL engine error appeared with operator syntax and not in baseline.", r.baselineID, tID)
			return
		}
	}
	if ff != nil && tf.StatusCode >= 200 && tf.StatusCode < 300 && ff.StatusCode >= 400 {
		r.add(scanner.High, "Possible NoSQL operator injection in "+ip.label,
			"Query/form parameter "+ip.label+"[$ne] returned 2xx while "+ip.label+"[$eq] failed.")
		r.confirm("Bracket $ne probe succeeded while negative control $eq returned error status.", r.baselineID, tID, fID)
	}
}

func buildBracketOperatorRequest(baseReq *http.Request, baseBody []byte, where, param, op, val string) []byte {
	c := baseReq.Clone(context.Background())
	if where == "query" {
		q := c.URL.Query()
		q.Del(param)
		q.Set(param+"["+op+"]", val)
		c.URL.RawQuery = q.Encode()
		return proxy.SerializeRequest(c, baseBody)
	}
	if where == "body" {
		form, err := url.ParseQuery(string(baseBody))
		if err != nil {
			return nil
		}
		form.Del(param)
		form.Set(param+"["+op+"]", val)
		return proxy.SerializeRequest(c, []byte(form.Encode()))
	}
	return nil
}

func (r *runner) checkXXE() {
	ct := strings.ToLower(r.req.Header.Get("Content-Type"))
	trimmed := strings.TrimSpace(string(r.reqBody))
	if !strings.Contains(ct, "xml") && !strings.HasPrefix(trimmed, "<") {
		return
	}
	// Strip existing xml declaration if present before wrapping DOCTYPE
	bodyNoDecl := trimmed
	if strings.HasPrefix(bodyNoDecl, "<?xml") {
		if idx := strings.Index(bodyNoDecl, "?>"); idx != -1 {
			bodyNoDecl = strings.TrimSpace(bodyNoDecl[idx+2:])
		}
	}
	if bodyNoDecl == "" {
		bodyNoDecl = "<root>&vx;</root>"
	}
	const entityMarker = "vexar_xxe_expanded_991"
	internalXML := "<?xml version=\"1.0\"?>\n<!DOCTYPE vx [<!ENTITY vx \"" + entityMarker + "\">]>\n" +
		strings.Replace(bodyNoDecl, ">", ">&vx;", 1)
	if !strings.Contains(internalXML, "&vx;") {
		internalXML = "<?xml version=\"1.0\"?>\n<!DOCTYPE vx [<!ENTITY vx \"" + entityMarker + "\">]>\n<root>&vx;</root>"
	}
	c := r.req.Clone(context.Background())
	if c.Header.Get("Content-Type") == "" {
		c.Header.Set("Content-Type", "application/xml")
	}
	if f := r.dispatch(proxy.SerializeRequest(c, []byte(internalXML)), false); f != nil {
		body := f.Response.DecodedBodyString()
		if strings.Contains(body, entityMarker) && !strings.Contains(r.baseBody, entityMarker) {
			probeID := *r.evidenceID
			ctrlXML := "<?xml version=\"1.0\"?><root>vexar_control_plain</root>"
			ctrl := r.dispatch(proxy.SerializeRequest(c.Clone(context.Background()), []byte(ctrlXML)), false)
			if ctrl == nil || !strings.Contains(ctrl.Response.DecodedBodyString(), entityMarker) {
				r.add(scanner.High, "XML internal entity expansion enabled (XXE vector)",
					"XML parser expanded an inline DOCTYPE entity declaration into the response.")
				r.confirm("DOCTYPE entity value evaluated into response and did not appear on clean XML control.", r.baselineID, probeID)
			}
		}
	}
	if r.cfg.OASTGenerator != nil {
		domain := r.cfg.OASTGenerator(r.cfg.FlowID, "xxe")
		if domain != "" {
			oastXML := "<?xml version=\"1.0\"?>\n<!DOCTYPE vx [<!ENTITY xxe SYSTEM \"http://" + domain + "/xxe.dtd\">]>\n<root>&xxe;</root>"
			_ = r.dispatch(proxy.SerializeRequest(c.Clone(context.Background()), []byte(oastXML)), false)
		}
	}
}

func (r *runner) checkCacheDeception() {
	if r.req.Method != http.MethodGet || r.base == nil || r.base.StatusCode < 200 || r.base.StatusCode >= 300 {
		return
	}
	if r.req.Header.Get("Cookie") == "" && r.req.Header.Get("Authorization") == "" {
		return
	}
	origPath := r.req.URL.Path
	lowerPath := strings.ToLower(origPath)
	for _, staticExt := range []string{".css", ".js", ".png", ".jpg", ".svg", ".ico"} {
		if strings.HasSuffix(lowerPath, staticExt) {
			return
		}
	}
	for _, suffix := range []string{"/vexar_nonexistent.css", ";v=1.css"} {
		probeReq := r.req.Clone(context.Background())
		probeReq.URL.Path = strings.TrimRight(origPath, "/") + suffix
		f := r.dispatch(proxy.SerializeRequest(probeReq, nil), false)
		if f == nil || f.StatusCode < 200 || f.StatusCode >= 300 {
			continue
		}
		probeID := *r.evidenceID
		cc := strings.ToLower(f.Response.Headers.Get("Cache-Control"))
		xc := strings.ToLower(f.Response.Headers.Get("X-Cache") + " " + f.Response.Headers.Get("CF-Cache-Status"))
		cacheable := strings.Contains(cc, "public") || strings.Contains(cc, "max-age") || strings.Contains(xc, "hit") || strings.Contains(xc, "miss")
		if !cacheable || !similarNormalized(f.Response.DecodedBodyString(), r.baseBody) {
			continue
		}
		// Negative control: unauthenticated request to same path-confused endpoint must differ or be denied.
		unauthReq := probeReq.Clone(context.Background())
		unauthReq.Header.Del("Cookie")
		unauthReq.Header.Del("Authorization")
		ctrl := r.dispatch(proxy.SerializeRequest(unauthReq, nil), false)
		if ctrl != nil && (ctrl.StatusCode >= 400 || !similarNormalized(ctrl.Response.DecodedBodyString(), r.baseBody)) {
			r.add(scanner.Medium, "Possible Web Cache Deception (path confusion)",
				"Static path suffix '"+suffix+"' returned authenticated dynamic content with cacheable response headers ("+cc+").")
			r.confirm("Authenticated path-confused request mirrored dynamic response with cache headers while unauthenticated control differed.", r.baselineID, probeID, *r.evidenceID)
			return
		}
	}
}

func (r *runner) checkWSCSWSH() {
	if !strings.EqualFold(strings.TrimSpace(r.req.Header.Get("Upgrade")), "websocket") &&
		!strings.Contains(strings.ToLower(r.req.URL.Path), "/ws") {
		return
	}
	if r.req.Header.Get("Cookie") == "" {
		return
	}
	c := r.req.Clone(context.Background())
	c.Header.Set("Origin", "https://vexar-untrusted-ws.example")
	f := r.dispatch(proxy.SerializeRequest(c, r.reqBody), false)
	if f == nil {
		return
	}
	if f.StatusCode == http.StatusSwitchingProtocols || f.StatusCode == http.StatusOK {
		probeID := *r.evidenceID
		r.add(scanner.High, "Cross-Site WebSocket Hijacking (CSWSH) origin accepted",
			"WebSocket handshake accepted untrusted Origin header while authenticated via cookies.")
		r.confirm("Server accepted untrusted Origin on cookie-authenticated WebSocket handshake.", r.baselineID, probeID)
	}

	// Active WebSocket handshake header/protocol injection probe.
	wsInjReq := r.req.Clone(context.Background())
	wsInjReq.Header.Set("Sec-WebSocket-Protocol", "vexar-ws'\"<vxws>")
	if wf := r.dispatch(proxy.SerializeRequest(wsInjReq, r.reqBody), false); wf != nil {
		if strings.Contains(wf.Response.Headers.Get("Sec-WebSocket-Protocol"), "vexar-ws'\"<vxws>") ||
			strings.Contains(wf.Response.DecodedBodyString(), "vexar-ws'\"<vxws>") {
			probeID := *r.evidenceID
			ctrlReq := r.req.Clone(context.Background())
			ctrlReq.Header.Set("Sec-WebSocket-Protocol", "vexar-benign")
			cf := r.dispatch(proxy.SerializeRequest(ctrlReq, r.reqBody), false)
			if cf != nil && !strings.Contains(cf.Response.DecodedBodyString(), "vexar-ws'\"<vxws>") {
				r.add(scanner.Medium, "WebSocket handshake Sec-WebSocket-Protocol reflection/injection",
					"Arbitrary metacharacters in Sec-WebSocket-Protocol echoed unescaped in WebSocket handshake response.")
				r.confirm("Sec-WebSocket-Protocol payload reflected cleanly while benign protocol control did not.", r.baselineID, probeID, *r.evidenceID)
			}
		}
	}
}

// checkServerProtoPollution runs a bounded, non-destructive probe comparing
// __proto__/constructor keys against a benign nested object key on JSON APIs.
func (r *runner) checkServerProtoPollution() {
	ct := strings.ToLower(r.req.Header.Get("Content-Type"))
	if !strings.Contains(ct, "json") || len(r.reqBody) == 0 {
		return
	}
	var baseObj map[string]any
	if json.Unmarshal(r.reqBody, &baseObj) != nil || baseObj == nil {
		return
	}
	makePayload := func(key string) []byte {
		clone := make(map[string]any, len(baseObj)+1)
		maps.Copy(clone, baseObj)
		clone[key] = map[string]any{"prototype": map[string]any{"vexarSSPP": "vx991"}}
		b, _ := json.Marshal(clone)
		return proxy.SerializeRequest(r.req.Clone(context.Background()), b)
	}
	pFlow := r.dispatch(makePayload("constructor"), false)
	pID := *r.evidenceID
	if pFlow == nil || pFlow.Error != "" {
		return
	}
	pBody := pFlow.Response.DecodedBodyString()
	ctrlFlow := r.dispatch(makePayload("vxCtrlProbe"), false)
	ctrlID := *r.evidenceID
	if ctrlFlow == nil || ctrlFlow.Error != "" {
		return
	}
	cBody := ctrlFlow.Response.DecodedBodyString()
	// Detection signals: reflected polluted property on response object OR server-specific 500 error triggered by prototype traversal absent from control.
	if (strings.Contains(pBody, `"vexarSSPP"`) && !strings.Contains(cBody, `"vexarSSPP"`) && !strings.Contains(pBody, `"constructor"`)) ||
		(pFlow.StatusCode >= 500 && ctrlFlow.StatusCode < 500) {
		r.add(scanner.Medium, "Possible Server-Side Prototype Pollution",
			"Sending a JSON constructor.prototype payload produced an anomalous response vs an equivalent non-reserved control key; verify object merge safety.")
		r.confirm("constructor.prototype probe diverged materially from non-reserved control key.", r.baselineID, pID, ctrlID)
	}
}
