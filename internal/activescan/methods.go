package activescan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

func seedPath(seed SeedRequest) string {
	if u, err := url.Parse(seed.URL); err == nil && u.RequestURI() != "" {
		return u.RequestURI()
	}
	return "/"
}

func seedURLPath(seed SeedRequest) string {
	if u, err := url.Parse(seed.URL); err == nil && u.Path != "" {
		return u.Path
	}
	return "/"
}

func replaceMethodTargetBody(raw []byte, method, target, contentType, body string) []byte {
	s := string(raw)
	headEnd := strings.Index(s, "\r\n\r\n")
	sep := "\r\n"
	if headEnd < 0 {
		headEnd = strings.Index(s, "\n\n")
		sep = "\n"
	}
	head := s
	if headEnd >= 0 {
		head = s[:headEnd]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return raw
	}
	parts := strings.SplitN(lines[0], " ", 3)
	proto := "HTTP/1.1"
	if len(parts) == 3 {
		proto = parts[2]
	}
	if target == "" && len(parts) >= 2 {
		target = parts[1]
	}
	if method == "" && len(parts) >= 1 {
		method = parts[0]
	}
	var out []string
	out = append(out, method+" "+target+" "+proto)
	for _, h := range lines[1:] {
		if h == "" {
			continue
		}
		lh := strings.ToLower(h)
		if strings.HasPrefix(lh, "content-length:") {
			continue
		}
		if contentType != "" && strings.HasPrefix(lh, "content-type:") {
			continue
		}
		out = append(out, h)
	}
	if contentType != "" {
		out = append(out, "Content-Type: "+contentType)
	}
	if body != "" {
		out = append(out, "Content-Length: "+strconv.Itoa(len(body)))
	}
	return []byte(strings.Join(out, sep) + sep + sep + body)
}

func withHeader(raw []byte, name, value string) []byte {
	s := string(raw)
	headEnd := strings.Index(s, "\r\n\r\n")
	sep := "\r\n"
	body := ""
	if headEnd >= 0 {
		body = s[headEnd+4:]
		s = s[:headEnd]
	} else if i := strings.Index(s, "\n\n"); i >= 0 {
		body = s[i+2:]
		s = s[:i]
		sep = "\n"
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return raw
	}
	prefix := strings.ToLower(name) + ":"
	var out []string
	out = append(out, lines[0])
	replaced := false
	for _, h := range lines[1:] {
		if h == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(h), prefix) {
			if !replaced {
				out = append(out, name+": "+value)
				replaced = true
			}
			continue
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, name+": "+value)
	}
	return []byte(strings.Join(out, sep) + sep + sep + body)
}

func randomHex4() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var httpPutEnabledCheck = Check{
	ID:        "http_put_enabled",
	Title:     "HTTP PUT method is enabled",
	VulnClass: "http-put-enabled",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		dir := path.Dir(seedURLPath(plan.seed))
		if dir == "." || dir == "" {
			dir = "/"
		}
		if !strings.HasSuffix(dir, "/") {
			dir += "/"
		}
		if !r.markOriginOnce("put|" + HostKey(plan.seed.Host) + "|" + dir) {
			return
		}
		probePath := dir + "vx-put-probe-" + randomHex4() + ".txt"
		const marker = "vexar_put_probe_991827"

		// Check GET on the random path first so a catch-all 200/201 endpoint cannot false-positive.
		pre := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", probePath, "", ""), "GET "+probePath)
		if pre == nil || pre.Err != "" || pre.Flow == nil || pre.Flow.StatusCode == 200 || pre.Flow.StatusCode == 201 {
			return
		}
		putReq := replaceMethodTargetBody(plan.seed.Raw, "PUT", probePath, "text/plain", marker)
		res := r.send(ctx, limiter, plan.seed, putReq, "PUT "+probePath)
		if res == nil || res.Err != "" || res.Flow == nil {
			return
		}
		if res.Flow.StatusCode != 200 && res.Flow.StatusCode != 201 && res.Flow.StatusCode != 204 {
			return
		}
		// Verify if the uploaded file is retrievable, then best-effort DELETE cleanup.
		getRes := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", probePath, "", ""), "GET "+probePath)
		if getRes != nil && getRes.Err == "" && getRes.Flow != nil && getRes.Flow.StatusCode == 200 && strings.Contains(bodyOf(getRes), marker) {
			_ = r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "DELETE", probePath, "", ""), "DELETE "+probePath)
			r.emitSeedFinding(task, mu, plan, chk, "", scanner.High, "certain",
				"HTTP PUT created and persisted "+probePath+" (verified via GET returning "+marker+").", getRes)
			return
		}
		r.emitSeedFinding(task, mu, plan, chk, "", scanner.Medium, "firm",
			"HTTP PUT to "+probePath+" returned HTTP "+strconv.Itoa(res.Flow.StatusCode)+" (pre-flight GET returned "+strconv.Itoa(pre.Flow.StatusCode)+").", res)
	},
}

var httpTraceEnabledCheck = Check{
	ID:        "http_trace_enabled",
	Title:     "HTTP TRACE method is enabled",
	VulnClass: "http-trace-enabled",
	Severity:  scanner.Low,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("trace|" + HostKey(plan.seed.Host)) {
			return
		}
		for _, method := range []string{"TRACE", "TRACK"} {
			tok := "vxtrace_" + randomHex4()
			req := withHeader(replaceMethodTargetBody(plan.seed.Raw, method, seedPath(plan.seed), "", ""), "X-Vexar-Trace", tok)
			res := r.send(ctx, limiter, plan.seed, req, method+" "+seedPath(plan.seed))
			if res == nil || res.Err != "" || res.Flow == nil {
				continue
			}
			if res.Flow.StatusCode == 200 && strings.Contains(bodyOf(res), tok) {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.Low, "certain",
					"HTTP "+method+" echoed request header X-Vexar-Trace: "+tok+" in the HTTP 200 response body.", res)
				return
			}
		}
	},
}

var requestURLOverrideCheck = Check{
	ID:        "request_url_override",
	Title:     "Request URL override",
	VulnClass: "request-url-override",
	Severity:  scanner.Medium,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if plan.base == nil || plan.base.Flow == nil {
			return
		}
		baseStatus := statusOf(plan.base)
		overrideTarget := "/vx-override-nonexistent-" + randomHex4()
		if baseStatus == 403 || baseStatus == 404 {
			overrideTarget = "/"
		}
		ctrl := r.send(ctx, limiter, plan.seed, withHeader(plan.seed.Raw, "X-Vexar-Noop", overrideTarget), "X-Vexar-Noop: "+overrideTarget)
		if ctrl == nil || ctrl.Err != "" || ctrl.Flow == nil {
			return
		}
		for _, hdr := range []string{"X-Original-URL", "X-Rewrite-URL", "X-Override-URL", "X-Forwarded-Prefix"} {
			res := r.send(ctx, limiter, plan.seed, withHeader(plan.seed.Raw, hdr, overrideTarget), hdr+": "+overrideTarget)
			if res == nil || res.Err != "" || res.Flow == nil {
				continue
			}
			st := statusOf(res)
			if (baseStatus == 200 && (st == 404 || st == 403) && statusOf(ctrl) == 200) ||
				((baseStatus == 403 || baseStatus == 404) && st == 200 && statusOf(ctrl) == baseStatus) {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.Medium, "firm",
					"Server/proxy honored "+hdr+": "+overrideTarget+" (status changed "+strconv.Itoa(baseStatus)+" -> "+strconv.Itoa(st)+", control "+strconv.Itoa(statusOf(ctrl))+").", res)
				return
			}
		}
	},
}

var corsActiveCheck = Check{
	ID:        "cors_active",
	Title:     "Cross-origin resource sharing (active)",
	VulnClass: "cors-misconfiguration",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("cors|" + HostKey(plan.seed.Host) + "|" + seedURLPath(plan.seed)) {
			return
		}
		baseACAO := ""
		if plan.base != nil && plan.base.Flow != nil {
			baseACAO = strings.TrimSpace(plan.base.Flow.Response.Headers.Get("Access-Control-Allow-Origin"))
		}
		hostOnly := HostKey(plan.seed.Host)
		probes := []struct {
			origin string
			title  string
			sev    scanner.Severity
		}{
			{"https://vx-attacker.invalid", "Cross-origin resource sharing: arbitrary origin trusted", scanner.High},
			{"null", "Cross-origin resource sharing: null origin trusted", scanner.High},
			{"https://" + hostOnly + ".vx-attacker.invalid", "Cross-origin resource sharing: arbitrary origin trusted", scanner.High},
			{"https://vxattacker" + hostOnly, "Cross-origin resource sharing: arbitrary origin trusted", scanner.High},
			{"https://vxsub." + hostOnly, "Cross-origin resource sharing: all subdomains trusted", scanner.Low},
		}
		if strings.EqualFold(plan.seed.Scheme, "https") {
			probes = append(probes, struct {
				origin string
				title  string
				sev    scanner.Severity
			}{"http://" + hostOnly, "Cross-origin resource sharing: unencrypted origin trusted", scanner.Low})
		}
		for _, p := range probes {
			res := r.send(ctx, limiter, plan.seed, withHeader(plan.seed.Raw, "Origin", p.origin), p.origin)
			if res == nil || res.Err != "" || res.Flow == nil {
				continue
			}
			acao := strings.TrimSpace(res.Flow.Response.Headers.Get("Access-Control-Allow-Origin"))
			acac := strings.EqualFold(strings.TrimSpace(res.Flow.Response.Headers.Get("Access-Control-Allow-Credentials")), "true")
			if acao == "" || acao == "*" || acao == baseACAO {
				continue
			}
			if strings.EqualFold(acao, p.origin) {
				sev := p.sev
				conf := "firm"
				if p.origin == "https://vx-attacker.invalid" || p.origin == "null" {
					if acac {
						sev = scanner.High
						conf = "certain"
					} else {
						sev = scanner.Medium
					}
				}
				credNote := "without Access-Control-Allow-Credentials"
				if acac {
					credNote = "with Access-Control-Allow-Credentials: true"
				}
				r.emitSeedFinding(task, mu, plan, chk, p.title, sev, conf,
					"Origin "+p.origin+" was reflected in Access-Control-Allow-Origin ("+acao+") "+credNote+".", res)
				return
			}
		}
	},
}
