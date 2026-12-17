package activescan

import (
	"context"
	"path"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

func fetchSoft404Body(ctx context.Context, r *Runner, limiter *pool.Limiter, plan seedPlan, ext string) (int, string) {
	p := "/vx-nonexistent-ctrl-" + randomHex4() + ext
	res := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", p, "", ""), p)
	if res == nil || res.Err != "" || res.Flow == nil {
		return 0, ""
	}
	return res.Flow.StatusCode, bodyOf(res)
}

var openAPIActiveCheck = Check{
	ID:        "openapi_active",
	Title:     "OpenAPI definition found (active scan check)",
	VulnClass: "openapi-discovery",
	Severity:  scanner.Info,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("openapi|" + HostKey(plan.seed.Host)) {
			return
		}
		ctrlStatus, ctrlBody := fetchSoft404Body(ctx, r, limiter, plan, ".json")
		paths := []string{"/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/swagger/v1/swagger.json", "/openapi.yaml", "/swagger.yaml", "/swagger-ui.html"}
		for _, p := range paths {
			if ctx.Err() != nil {
				return
			}
			res := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", p, "", ""), p)
			if res == nil || res.Err != "" || res.Flow == nil || res.Flow.StatusCode != 200 {
				continue
			}
			body := bodyOf(res)
			if ctrlStatus == 200 && body == ctrlBody {
				continue
			}
			isSpec := ((strings.Contains(body, `"openapi"`) || strings.Contains(body, `"swagger"`)) && strings.Contains(body, `"paths"`)) ||
				((strings.Contains(body, "openapi:") || strings.Contains(body, "swagger:")) && strings.Contains(body, "paths:"))
			isSwaggerUI := strings.Contains(p, "swagger-ui") && strings.Contains(strings.ToLower(body), "swagger-ui")
			if isSpec || isSwaggerUI {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.Info, "certain",
					"Active OpenAPI/Swagger probe discovered "+p+" (HTTP 200).", res)
				return
			}
		}
	},
}

var backupFileActiveCheck = Check{
	ID:        "backup_file_active",
	Title:     "Backup file (active)",
	VulnClass: "backup-file",
	Severity:  scanner.Medium,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		p := seedURLPath(plan.seed)
		if p == "/" || p == "" || strings.HasSuffix(p, "/") {
			return
		}
		if !r.markOriginOnce("backup|" + HostKey(plan.seed.Host) + "|" + p) {
			return
		}
		ctrlStatus, ctrlBody := fetchSoft404Body(ctx, r, limiter, plan, ".bak")
		dir := path.Dir(p)
		base := path.Base(p)
		candidates := []string{
			p + ".bak",
			p + ".old",
			p + ".orig",
			p + ".save",
			p + "~",
			path.Join(dir, "."+base+".swp"),
		}
		for _, c := range candidates {
			if ctx.Err() != nil {
				return
			}
			res := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", c, "", ""), c)
			if res == nil || res.Err != "" || res.Flow == nil || res.Flow.StatusCode != 200 {
				continue
			}
			body := bodyOf(res)
			if len(strings.TrimSpace(body)) == 0 {
				continue
			}
			if ctrlStatus == 200 && (body == ctrlBody || absDiff(len(body), len(ctrlBody)) <= 24) {
				continue
			}
			ct := strings.ToLower(res.Flow.Response.Headers.Get("Content-Type"))
			if strings.Contains(ct, "text/html") && strings.Contains(strings.ToLower(body), "not found") {
				continue
			}
			r.emitSeedFinding(task, mu, plan, chk, "", scanner.Medium, "firm",
				"Active backup probe returned HTTP 200 for "+c+" ("+strings.TrimSpace(ct)+", distinct from soft-404 control).", res)
			return
		}
	},
}

var sourceDisclosureActiveCheck = Check{
	ID:        "source_disclosure_active",
	Title:     "Source code disclosure (active)",
	VulnClass: "source-disclosure",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if !r.markOriginOnce("srcdisc|" + HostKey(plan.seed.Host)) {
			return
		}
		probes := []struct {
			path  string
			match func(body string) bool
			sev   scanner.Severity
			label string
		}{
			{"/.git/HEAD", func(b string) bool { return strings.HasPrefix(strings.TrimSpace(b), "ref: refs/") }, scanner.High, "Exposed Git HEAD reference"},
			{"/.git/config", func(b string) bool {
				return strings.Contains(b, "[core]") && strings.Contains(b, "repositoryformatversion")
			}, scanner.High, "Exposed Git configuration"},
			{"/.svn/wc.db", func(b string) bool { return strings.HasPrefix(b, "SQLite format 3") }, scanner.High, "Exposed Subversion wc.db database"},
			{"/.hg/requires", func(b string) bool { return strings.Contains(b, "revlogv1") }, scanner.High, "Exposed Mercurial repository metadata"},
			{"/.env", func(b string) bool {
				return !strings.Contains(strings.ToLower(b), "<html") &&
					(strings.Contains(b, "DB_PASSWORD=") || strings.Contains(b, "APP_KEY=") || strings.Contains(b, "AWS_ACCESS_KEY") || strings.Contains(b, "SECRET_KEY="))
			}, scanner.High, "Exposed .env configuration file"},
			{"/WEB-INF/web.xml", func(b string) bool { return strings.Contains(b, "<web-app") }, scanner.Medium, "Exposed Java WEB-INF/web.xml"},
			{"/.DS_Store", func(b string) bool { return len(b) >= 8 && strings.HasPrefix(b, "\x00\x00\x00\x01Bud1") }, scanner.Low, "Exposed macOS .DS_Store metadata"},
		}
		for _, pr := range probes {
			if ctx.Err() != nil {
				return
			}
			res := r.send(ctx, limiter, plan.seed, replaceMethodTargetBody(plan.seed.Raw, "GET", pr.path, "", ""), pr.path)
			if res == nil || res.Err != "" || res.Flow == nil || res.Flow.StatusCode != 200 {
				continue
			}
			if pr.match(bodyOf(res)) {
				r.emitSeedFinding(task, mu, plan, chk, "", pr.sev, "certain",
					pr.label+" discovered at "+pr.path+" (HTTP 200 with verified file signature).", res)
				return
			}
		}
	},
}
