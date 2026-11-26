package activescan

import (
	"context"
	"net/http"
	"strings"

	kjwt "github.com/vexar/vexar/internal/jwt"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func collectExtendedPoints(baseReq *http.Request, baseBody []byte, limit int) []insertionPoint {
	if limit <= 0 {
		return nil
	}
	var pts []insertionPoint

	// URL path segments (skip empty and obvious static filenames)
	rawPath := baseReq.URL.Path
	segs := strings.Split(strings.Trim(rawPath, "/"), "/")
	if len(segs) > 0 && !(len(segs) == 1 && segs[0] == "") {
		for idx, seg := range segs {
			if seg == "" || idx == 0 && (seg == "api" || seg == "v1" || seg == "v2") {
				continue
			}
			i := idx
			orig := seg
			pts = append(pts, insertionPoint{
				label: "path[" + orig + "]",
				where: "path",
				orig:  orig,
				build: func(value string) []byte {
					dup := append([]string(nil), segs...)
					dup[i] = value
					c := baseReq.Clone(context.Background())
					c.URL.Path = "/" + strings.Join(dup, "/")
					return proxy.SerializeRequest(c, baseBody)
				},
			})
		}
	}

	// Cookie parameters
	for _, ck := range baseReq.Cookies() {
		name, orig := ck.Name, ck.Value
		pts = append(pts, insertionPoint{
			label: name,
			where: "cookie",
			orig:  orig,
			build: func(value string) []byte {
				c := baseReq.Clone(context.Background())
				c.Header.Del("Cookie")
				for _, old := range baseReq.Cookies() {
					v := old.Value
					if old.Name == name {
						v = value
					}
					c.AddCookie(&http.Cookie{Name: old.Name, Value: v})
				}
				return proxy.SerializeRequest(c, baseBody)
			},
		})
	}

	// Inspectable request headers when present
	for _, hdr := range []string{"Referer", "User-Agent", "X-Forwarded-For"} {
		if val := baseReq.Header.Get(hdr); val != "" {
			hName, orig := hdr, val
			pts = append(pts, insertionPoint{
				label: hName,
				where: "header",
				orig:  orig,
				build: func(value string) []byte {
					c := baseReq.Clone(context.Background())
					c.Header.Set(hName, value)
					return proxy.SerializeRequest(c, baseBody)
				},
			})
		}
	}

	if len(pts) > limit {
		pts = pts[:limit]
	}
	return pts
}

func (r *runner) checkCORS() {
	probes := []struct {
		origin string
		title  string
	}{
		{"https://vexar-origin-probe.example", "Arbitrary CORS origin reflection"},
		{"null", "CORS allows untrusted Origin: null"},
		{"https://" + strings.Split(strings.ToLower(r.cfg.Host), ":")[0] + ".vexar-probe.example", "CORS prefix-trust bypass accepted"},
	}
	for _, pr := range probes {
		c := r.req.Clone(context.Background())
		c.Header.Set("Origin", pr.origin)
		f := r.dispatch(proxy.SerializeRequest(c, r.reqBody), false)
		if f == nil {
			continue
		}
		acao := strings.TrimSpace(f.Response.Headers.Get("Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(f.Response.Headers.Get("Access-Control-Allow-Credentials")), "true")
		if acao == pr.origin && acac {
			r.add(scanner.High, "Permissive CORS reflection with credentials ("+pr.origin+")",
				"Untrusted Origin '"+pr.origin+"' was reflected in Access-Control-Allow-Origin alongside Access-Control-Allow-Credentials: true.")
			r.confirm("Target reflected untrusted Origin '"+pr.origin+"' with Allow-Credentials: true.", *r.evidenceID)
			return
		} else if acao == pr.origin {
			r.add(scanner.Medium, pr.title,
				"Target reflected Origin '"+pr.origin+"' in Access-Control-Allow-Origin without credentials.")
			return
		}
	}
}

func corruptJWTSignature(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[2] == "" {
		return tok + ".invalid"
	}
	sig := []byte(parts[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	parts[2] = string(sig)
	return strings.Join(parts, ".")
}

func extractJWTFromRequest(req *http.Request) (tok string, inject func(r *http.Request, newTok string)) {
	auth := req.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
		cand := strings.TrimSpace(auth[len(prefix):])
		if strings.Count(cand, ".") == 2 {
			return cand, func(c *http.Request, newTok string) {
				c.Header.Set("Authorization", "Bearer "+newTok)
			}
		}
	}
	for _, ck := range req.Cookies() {
		if strings.HasPrefix(ck.Value, "eyJ") && strings.Count(ck.Value, ".") == 2 {
			name := ck.Name
			return ck.Value, func(c *http.Request, newTok string) {
				c.Header.Del("Cookie")
				for _, old := range req.Cookies() {
					val := old.Value
					if old.Name == name {
						val = newTok
					}
					c.AddCookie(&http.Cookie{Name: old.Name, Value: val})
				}
			}
		}
	}
	return "", nil
}

func (r *runner) checkJWT() {
	if r.base == nil || r.base.StatusCode < 200 || r.base.StatusCode >= 300 {
		return
	}
	tok, inject := extractJWTFromRequest(r.req)
	if tok == "" || inject == nil {
		return
	}
	variants, err := kjwt.AttackVariants(tok, "")
	if err != nil || len(variants) == 0 {
		return
	}
	// Negative control: send a corrupted signature first to confirm the endpoint actually enforces signatures.
	ctrlReq := r.req.Clone(context.Background())
	inject(ctrlReq, corruptJWTSignature(tok))
	ctrlFlow := r.dispatch(proxy.SerializeRequest(ctrlReq, r.reqBody), false)
	ctrlID := *r.evidenceID
	if ctrlFlow == nil {
		return
	}
	corruptAccepted := ctrlFlow.StatusCode >= 200 && ctrlFlow.StatusCode < 300 && similarNormalized(ctrlFlow.Response.DecodedBodyString(), r.baseBody)
	if corruptAccepted {
		// Check whether an unauthenticated request fails; if not, this endpoint ignores tokens completely.
		noAuthReq := r.req.Clone(context.Background())
		noAuthReq.Header.Del("Authorization")
		noAuthReq.Header.Del("Cookie")
		noAuthFlow := r.dispatch(proxy.SerializeRequest(noAuthReq, r.reqBody), false)
		if noAuthFlow != nil && noAuthFlow.StatusCode >= 400 {
			r.add(scanner.High, "JWT signature verification skipped",
				"Endpoint rejected unauthenticated access but returned 2xx for a JWT with a corrupted signature.")
			r.confirm("Corrupt JWT signature accepted while unauthenticated control failed with "+string(rune('0'+noAuthFlow.StatusCode/100))+"xx.", ctrlID, *r.evidenceID)
		}
		return
	}
	for _, v := range variants {
		if !strings.HasPrefix(v.Name, "alg=none") && v.Name != "Empty HMAC secret" && !strings.HasPrefix(v.Name, "kid ") {
			continue
		}
		c := r.req.Clone(context.Background())
		inject(c, v.Token)
		f := r.dispatch(proxy.SerializeRequest(c, r.reqBody), false)
		if f != nil && f.StatusCode >= 200 && f.StatusCode < 300 {
			r.add(scanner.High, "JWT "+v.Name+" bypass accepted",
				"Server returned "+string(rune('0'+f.StatusCode/100))+"xx for forged token variant ("+v.Name+") while rejecting a corrupted signature.")
			r.confirm("JWT variant ("+v.Name+") returned 2xx while corrupt signature negative control returned "+string(rune('0'+ctrlFlow.StatusCode/100))+"xx.", ctrlID, *r.evidenceID)
			return
		}
	}
}

func (r *runner) checkBlindOAST(ip insertionPoint) {
	if r.cfg.OASTGenerator == nil {
		return
	}
	domain := r.cfg.OASTGenerator(r.cfg.FlowID, "blind-oast-"+ip.label)
	if domain == "" {
		return
	}
	_ = r.send(ip, "http://"+domain+"/oast")
}
