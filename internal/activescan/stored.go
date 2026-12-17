package activescan

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

func seedMethod(raw []byte) string {
	s := string(raw)
	if i := strings.IndexByte(s, ' '); i > 0 {
		return strings.ToUpper(strings.TrimSpace(s[:i]))
	}
	return "GET"
}

func isWriteMethod(m string) bool {
	return m == "POST" || m == "PUT" || m == "PATCH"
}

func collectFollowupTargets(r *Runner, plan seedPlan, cfg Config) []SeedRequest {
	m := seedMethod(plan.seed.Raw)
	if !isWriteMethod(m) && len(cfg.FollowupURLs) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var out []SeedRequest
	addURL := func(rawURL string) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			return
		}
		key := u.String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		target := u.RequestURI()
		if target == "" {
			target = "/"
		}
		raw := replaceMethodTargetBody(plan.seed.Raw, "GET", target, "", "")
		out = append(out, SeedRequest{
			Scheme: u.Scheme,
			Host:   u.Host,
			URL:    key,
			Raw:    raw,
		})
	}
	for _, fu := range cfg.FollowupURLs {
		addURL(fu)
	}
	for _, s := range r.scanSeeds {
		if seedMethod(s.Raw) == "GET" && HostKey(s.Host) == HostKey(plan.seed.Host) {
			addURL(s.URL)
		}
	}
	if isWriteMethod(m) {
		addURL(plan.seed.URL)
	}
	return out
}

func runStoredCorrelation(
	ctx context.Context,
	r *Runner,
	limiter *pool.Limiter,
	task *Task,
	mu *sync.Mutex,
	plan seedPlan,
	chk Check,
	cfg Config,
	payloadFn func(tok string) string,
	verifyFn func(tok string, baseDown, afterDown *ProbeResult) (confidence, detail string, ok bool),
) {
	targets := collectFollowupTargets(r, plan, cfg)
	if len(targets) == 0 {
		return
	}
	var pts []InsertionPoint
	for _, pt := range plan.points {
		if pt.Location == "query" || pt.Location == "form" || pt.Location == "json" || pt.Location == "multipart" {
			pts = append(pts, pt)
		}
	}
	if len(pts) == 0 {
		return
	}

	// Capture clean downstream baselines once per target.
	baselines := make([]*ProbeResult, len(targets))
	for i, t := range targets {
		if ctx.Err() != nil {
			return
		}
		baselines[i] = r.send(ctx, limiter, t, t.Raw, "stored-base")
	}

	for _, pt := range pts {
		if ctx.Err() != nil {
			return
		}
		tok := "vxst_" + randomHex4()
		rawPayload := payloadFn(tok)
		enc := intruder.NewPayloadEncoder(intruder.EncoderAuto, pt.Context, 0)
		val := enc.Encode(rawPayload)
		if pt.RawObject {
			val = rawPayload
		} else {
			val = wireEscapeBraces(pt.Context, val)
		}
		_ = r.send(ctx, limiter, plan.seed, RenderPoint(plan.seed.Raw, pt, val), rawPayload)

		for ti, t := range targets {
			if ctx.Err() != nil {
				return
			}
			after := r.send(ctx, limiter, t, t.Raw, "stored-verify")
			if after == nil || after.Err != "" || after.Flow == nil {
				continue
			}
			if conf, detail, ok := verifyFn(tok, baselines[ti], after); ok {
				r.emitSeedFinding(task, mu, plan, chk, "", chk.Severity, conf,
					detail+" (submitted at "+pt.Location+" '"+pt.Name+"', observed on "+t.URL+").", after)
				return
			}
		}
	}
}

var sqliSecondOrderCheck = Check{
	ID:        "sqli_second_order",
	Title:     "SQL injection (second order)",
	VulnClass: "sql-injection",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return tok + `'"` },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				if !sqlErrRE.MatchString(bodyOf(baseDown)) && sqlErrRE.MatchString(bodyOf(afterDown)) {
					return "firm", "Second-order SQL database error triggered downstream", true
				}
				return "", "", false
			})
	},
}

var xssStoredActiveCheck = Check{
	ID:        "xss_stored_active",
	Title:     "Cross-site scripting (stored)",
	VulnClass: "xss-stored",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return `<vxstored id=` + tok + `>" vxstored="` + tok },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				if !isHTMLResponse(afterDown) {
					return "", "", false
				}
				bb := bodyOf(baseDown)
				ab := bodyOf(afterDown)
				tagNeedle := "<vxstored id=" + tok + ">"
				if !strings.Contains(bb, tagNeedle) && strings.Contains(ab, tagNeedle) {
					return "certain", "Stored unescaped HTML tag " + tagNeedle + " rendered in downstream response", true
				}
				attrNeedle := `" vxstored="` + tok
				if !strings.Contains(bb, attrNeedle) && strings.Contains(ab, attrNeedle) {
					return "firm", "Stored HTML attribute breakout (" + attrNeedle + ") rendered in downstream response", true
				}
				return "", "", false
			})
	},
}

var openRedirectStoredCheck = Check{
	ID:        "open_redirect_stored",
	Title:     "Open redirection (stored)",
	VulnClass: "open-redirect",
	Severity:  scanner.Medium,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return "https://vx-redir.invalid/" + tok },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				loc := afterDown.Flow.Response.Headers.Get("Location")
				if strings.Contains(loc, "vx-redir.invalid/"+tok) {
					return "certain", "Stored Location redirect to external host vx-redir.invalid", true
				}
				if isHTMLResponse(afterDown) && strings.Contains(strings.ToLower(bodyOf(afterDown)), "http-equiv=\"refresh\"") && strings.Contains(bodyOf(afterDown), "vx-redir.invalid/"+tok) {
					return "firm", "Stored meta-refresh redirect to external host vx-redir.invalid", true
				}
				if isHTMLResponse(afterDown) && strings.Contains(bodyOf(afterDown), "location") && strings.Contains(bodyOf(afterDown), "vx-redir.invalid/"+tok) {
					return "firm", "Stored client-side location redirect to external host vx-redir.invalid", true
				}
				return "", "", false
			})
	},
}

var cssInjectionStoredCheck = Check{
	ID:        "css_injection_stored",
	Title:     "CSS injection (stored)",
	VulnClass: "css-injection",
	Severity:  scanner.Medium,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return tok + "{color:red}" },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				needle := tok + "{color:red}"
				b := bodyOf(afterDown)
				if !strings.Contains(bodyOf(baseDown), needle) && strings.Contains(b, needle) {
					ct := strings.ToLower(afterDown.Flow.Response.Headers.Get("Content-Type"))
					if strings.Contains(ct, "css") || strings.Contains(strings.ToLower(b), "<style") || strings.Contains(strings.ToLower(b), "style=") {
						return "firm", "Stored CSS rule " + needle + " rendered inside style/CSS context", true
					}
				}
				return "", "", false
			})
	},
}

var linkManipulationStoredCheck = Check{
	ID:        "link_manipulation_stored",
	Title:     "Link manipulation (stored)",
	VulnClass: "link-manipulation",
	Severity:  scanner.Info,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return "https://vx-link.invalid/" + tok },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				re := regexp.MustCompile(`(?i)<(?:a|area)\b[^>]*\bhref\s*=\s*["']?[^"'>\s]*vx-link\.invalid/` + regexp.QuoteMeta(tok))
				if isHTMLResponse(afterDown) && !re.MatchString(bodyOf(baseDown)) && re.MatchString(bodyOf(afterDown)) {
					return "firm", "Stored external link href pointing to vx-link.invalid/" + tok, true
				}
				return "", "", false
			})
	},
}

var formActionHijackingStoredCheck = Check{
	ID:        "form_action_hijacking_stored",
	Title:     "Form action hijacking (stored)",
	VulnClass: "form-action-hijacking",
	Severity:  scanner.Medium,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return "https://vx-form.invalid/" + tok },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				re := regexp.MustCompile(`(?i)<(?:form|button|input)\b[^>]*\b(?:action|formaction)\s*=\s*["']?[^"'>\s]*vx-form\.invalid/` + regexp.QuoteMeta(tok))
				if isHTMLResponse(afterDown) && !re.MatchString(bodyOf(baseDown)) && re.MatchString(bodyOf(afterDown)) {
					return "firm", "Stored external form action pointing to vx-form.invalid/" + tok, true
				}
				return "", "", false
			})
	},
}

var hppStoredCheck = Check{
	ID:        "hpp_stored",
	Title:     "Client-side HTTP parameter pollution (stored)",
	VulnClass: "http-parameter-pollution",
	Severity:  scanner.Low,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return "a&vxhpp=" + tok },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				re := regexp.MustCompile(`(?i)(?:href|action)\s*=\s*(?:"[^"]*[?&][^"]*vxhpp=` + regexp.QuoteMeta(tok) + `[^"]*"|'[^']*[?&][^']*vxhpp=` + regexp.QuoteMeta(tok) + `[^']*')`)
				if isHTMLResponse(afterDown) && !re.MatchString(bodyOf(baseDown)) && re.MatchString(bodyOf(afterDown)) {
					return "firm", "Stored unencoded HPP parameter vxhpp=" + tok + " in link/form attribute", true
				}
				return "", "", false
			})
	},
}

var inputReturnedStoredCheck = Check{
	ID:        "input_returned_stored",
	Title:     "Input returned in response (stored)",
	VulnClass: "input-returned",
	Severity:  scanner.Info,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if maxLevel < 2 {
			return
		}
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return tok },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				if !strings.Contains(bodyOf(baseDown), tok) && strings.Contains(bodyOf(afterDown), tok) {
					return "certain", "Stored input token " + tok + " returned in downstream response", true
				}
				return "", "", false
			})
	},
}

var inputTransformationStoredCheck = Check{
	ID:        "input_transformation_stored",
	Title:     "Suspicious input transformation (stored)",
	VulnClass: "input-transformation",
	Severity:  scanner.Info,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if maxLevel < 2 {
			return
		}
		runStoredCorrelation(ctx, r, limiter, task, mu, plan, chk, cfg,
			func(tok string) string { return tok + "\uff1c" },
			func(tok string, baseDown, afterDown *ProbeResult) (string, string, bool) {
				needle := tok + "<"
				if !strings.Contains(bodyOf(baseDown), needle) && strings.Contains(bodyOf(afterDown), needle) {
					return "firm", "Stored input underwent Unicode angle-bracket normalization to " + needle, true
				}
				return "", "", false
			})
	},
}
