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
	const testOrigin = "https://vexar-origin-probe.example"
	c := r.req.Clone(context.Background())
	c.Header.Set("Origin", testOrigin)
	f := r.dispatch(proxy.SerializeRequest(c, r.reqBody), false)
	if f == nil {
		return
	}
	acao := strings.TrimSpace(f.Response.Headers.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(f.Response.Headers.Get("Access-Control-Allow-Credentials")), "true")
	if acao == testOrigin && acac {
		r.add(scanner.High, "Permissive CORS reflection with credentials",
			"Arbitrary Origin header was reflected in Access-Control-Allow-Origin alongside Access-Control-Allow-Credentials: true.")
		r.confirm("Target reflected untrusted Origin with Allow-Credentials: true.", *r.evidenceID)
	} else if acao == testOrigin {
		r.add(scanner.Medium, "Arbitrary CORS origin reflection",
			"Target reflected arbitrary Origin header in Access-Control-Allow-Origin without credentials.")
	}
}

func (r *runner) checkJWT() {
	auth := r.req.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return
	}
	tok := strings.TrimSpace(auth[len(prefix):])
	variants, err := kjwt.AttackVariants(tok, "")
	if err != nil || len(variants) == 0 {
		return
	}
	for _, v := range variants {
		if !strings.HasPrefix(v.Name, "alg=none") {
			continue
		}
		c := r.req.Clone(context.Background())
		c.Header.Set("Authorization", "Bearer "+v.Token)
		f := r.dispatch(proxy.SerializeRequest(c, r.reqBody), false)
		if f != nil && f.StatusCode >= 200 && f.StatusCode < 300 && r.base != nil && r.base.StatusCode >= 200 && r.base.StatusCode < 300 {
			r.add(scanner.High, "JWT alg=none signature bypass accepted",
				"Server returned "+string(rune('0'+f.StatusCode/100))+"xx when Bearer JWT used unsigned "+v.Alg+".")
			r.confirm("Endpoint returned success status for unsigned JWT variant ("+v.Name+").", *r.evidenceID)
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
