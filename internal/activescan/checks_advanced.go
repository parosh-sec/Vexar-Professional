package activescan

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

var legacyPolicyFilesCheck = Check{
	ID:        "legacy_policy_files",
	Title:     "Flash / Silverlight cross-domain policy",
	VulnClass: "cross-domain-policy",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("legacypolicy|" + HostKey(plan.seed.Host)) {
			return
		}
		probes := []struct {
			path  string
			title string
			match func(string) bool
		}{
			{"/crossdomain.xml", "Flash cross-domain policy", func(b string) bool {
				low := strings.ToLower(b)
				return strings.Contains(low, "<cross-domain-policy") &&
					(strings.Contains(low, `domain="*"`) || strings.Contains(low, `domain='*'`) || strings.Contains(low, `to-ports="*"`))
			}},
			{"/clientaccesspolicy.xml", "Silverlight cross-domain policy", func(b string) bool {
				low := strings.ToLower(b)
				return strings.Contains(low, "<access-policy") &&
					(strings.Contains(low, `uri="*"`) || strings.Contains(low, `uri='*'`) || strings.Contains(low, `http-request-headers="*"`))
			}},
		}
		for _, pr := range probes {
			if ctx.Err() != nil {
				return
			}
			res := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", pr.path, "", ""), pr.path)
			if res != nil && res.Err == "" && res.Flow != nil && res.Flow.StatusCode == 200 && pr.match(bodyOf(res)) {
				r.emitSeedFinding(task, mu, plan, chk, pr.title, scanner.High, "certain",
					"Permissive wildcard "+pr.title+" discovered at "+pr.path+".", res)
			}
		}
	},
}

var graphqlEndpointActiveCheck = Check{
	ID:        "graphql_endpoint_active",
	Title:     "GraphQL endpoint discovered",
	VulnClass: "graphql-discovery",
	Severity:  scanner.Info,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("gqlendp|" + HostKey(plan.seed.Host)) {
			return
		}
		const probe = `{"query":"{__typename}"}`
		for _, p := range []string{"/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql", "/graphql/v1", "/query"} {
			if ctx.Err() != nil {
				return
			}
			req := replaceMethodTargetBody(plan.seed.Raw, "POST", p, "application/json", probe)
			res := r.send(ctx, limiter, plan.seed, req, p)
			if res == nil || res.Err != "" || res.Flow == nil || res.Flow.StatusCode != 200 {
				continue
			}
			b := bodyOf(res)
			if strings.Contains(b, `"__typename"`) || (strings.Contains(b, `"errors"`) && strings.Contains(b, `"message"`)) {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.Info, "certain",
					"Active probe confirmed GraphQL endpoint at "+p+".", res)
				return
			}
		}
	},
}

var hiddenHTTP2Check = Check{
	ID:        "hidden_http2",
	Title:     "Hidden HTTP 2",
	VulnClass: "hidden-http2",
	Severity:  scanner.Info,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("h2|" + HostKey(plan.seed.Host)) {
			return
		}
		if strings.EqualFold(plan.seed.Scheme, "http") {
			req := withHeader(withHeader(withHeader(plan.seed.Raw,
				"Connection", "Upgrade, HTTP2-Settings"),
				"Upgrade", "h2c"),
				"HTTP2-Settings", "AAMAAABkAAQAAP__")
			res := r.send(ctx, limiter, plan.seed, req, "Upgrade: h2c")
			if res != nil && res.Err == "" && res.Flow != nil && res.Flow.StatusCode == 101 &&
				strings.EqualFold(res.Flow.Response.Headers.Get("Upgrade"), "h2c") {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.Info, "certain",
					"Server accepted cleartext HTTP/2 upgrade (h2c 101 Switching Protocols).", res)
			}
			return
		}
		if !strings.EqualFold(plan.seed.Scheme, "https") {
			return
		}
		if plan.base != nil && plan.base.Flow != nil && strings.HasPrefix(strings.ToUpper(plan.base.Flow.Response.Proto), "HTTP/2") {
			return
		}
		addr := smuggleDialAddr(plan.seed)
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		d := &net.Dialer{Timeout: 3 * time.Second}
		conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // probing target ALPN support
			ServerName:         host,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err != nil {
			return
		}
		proto := conn.ConnectionState().NegotiatedProtocol
		_ = conn.Close()
		if proto == "h2" {
			r.emitSeedFinding(task, mu, plan, chk, "", scanner.Info, "certain",
				"Server negotiated HTTP/2 (ALPN h2) on "+addr+" despite HTTP/1.1 baseline exchange.", nil)
		}
	},
}
