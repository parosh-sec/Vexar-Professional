package activescan

import (
	"context"
	"strconv"
	"sync"

	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

// brokenAccessControlCheck replays authenticated seeds under configured
// AuthRoles (and optional IDOR numeric/UUID perturbation) using internal/authcompare.
var brokenAccessControlCheck = Check{
	ID:        "broken_access_control",
	Title:     "Broken access control",
	VulnClass: "broken-access-control",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if plan.base == nil || plan.base.Flow == nil || (len(cfg.AuthRoles) == 0 && !cfg.IDORProbe) {
			return
		}
		baseStatus := statusOf(plan.base)
		baseBody := []byte(bodyOf(plan.base))
		if baseStatus < 200 || baseStatus >= 300 {
			return
		}

		for _, role := range cfg.AuthRoles {
			if ctx.Err() != nil {
				return
			}
			mutRaw := authcompare.ApplyRoleHeaders(plan.seed.Raw, role)
			res := r.send(ctx, limiter, plan.seed, mutRaw, "role:"+role.Name)
			if res == nil || res.Err != "" || res.Flow == nil {
				continue
			}
			verdict, reason := authcompare.ClassifyOutcome(baseStatus, baseBody, statusOf(res), []byte(bodyOf(res)))
			if verdict == "SAME_ACCESS" {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.High, "firm",
					"Role '"+role.Name+"' received "+verdict+" access to "+plan.seed.URL+" (HTTP "+strconv.Itoa(statusOf(res))+"): "+reason, res)
				return
			}
		}

		if cfg.IDORProbe {
			for _, idRaw := range authcompare.PerturbNumericIDs(plan.seed.Raw, plan.seed.Scheme, plan.seed.Host) {
				if ctx.Err() != nil {
					return
				}
				res := r.send(ctx, limiter, plan.seed, idRaw, "idor-perturb")
				if res == nil || res.Err != "" || res.Flow == nil {
					continue
				}
				verdict, reason := authcompare.ClassifyOutcome(baseStatus, baseBody, statusOf(res), []byte(bodyOf(res)))
				if verdict == "SAME_ACCESS" && string(idRaw) != string(plan.seed.Raw) && bodyOf(res) != string(baseBody) {
					r.emitSeedFinding(task, mu, plan, chk, "Broken access control (IDOR)", scanner.High, "tentative",
						"Perturbed resource ID returned "+verdict+" HTTP "+strconv.Itoa(statusOf(res))+" response: "+reason, res)
					return
				}
			}
		}
	},
}
