package activescan

import (
	"context"
	"strconv"
	"sync"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

// clientSideDesyncCheck probes for CL.0 / connection-reuse desync where the
// server ignores Content-Length on the first request and parses the leftover
// body bytes as the start of the next pipelined request on the same socket.
var clientSideDesyncCheck = Check{
	ID:        "client_side_desync",
	Title:     "Client-side desync",
	VulnClass: "client-side-desync",
	Severity:  scanner.High,
	WholeSeed: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	RunSeed: func(ctx context.Context, r *Runner, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int, cfg Config) {
		if maxLevel < 2 || !r.markOriginOnce("csd|"+HostKey(plan.seed.Host)+"|"+seedURLPath(plan.seed)) {
			return
		}
		target := seedPath(plan.seed)
		cleanFollow := stripConnectionHeader(replaceMethodTargetBody(plan.seed.Raw, "GET", target, "", ""))
		ctrl := r.smuggleExchange(ctx, plan.seed, [][]byte{cleanFollow, cleanFollow}, limiter)
		if len(ctrl) < 2 || ctrl[0].Status == 0 || ctrl[1].Status == 0 {
			return
		}

		smuggledPath := "/vx-csd-desync-" + randomHex4()
		smuggledPrefix := "GET " + smuggledPath + " HTTP/1.1\r\nX-Ignore: "
		for _, m := range []string{"POST", "GET"} {
			if ctx.Err() != nil {
				return
			}
			cl0Req := stripConnectionHeader(replaceMethodTargetBody(plan.seed.Raw, m, target, "application/x-www-form-urlencoded", smuggledPrefix))
			resps := r.smuggleExchange(ctx, plan.seed, [][]byte{cl0Req, cleanFollow}, limiter)
			if len(resps) < 2 || resps[0].Status == 0 || resps[0].Status >= 400 {
				continue
			}
			// If the follow-up request on the same connection got a different status
			// (e.g. 404/400) or more responses arrived than sent, CL.0 desync occurred.
			if len(resps) > 2 || (resps[1].Status != 0 && resps[1].Status != ctrl[1].Status) {
				r.emitSeedFinding(task, mu, plan, chk, "", scanner.High, "firm",
					"CL.0 client-side desync ("+m+") on "+target+": follow-up pipelined request status shifted "+strconv.Itoa(ctrl[1].Status)+" -> "+strconv.Itoa(resps[1].Status)+" (responses="+strconv.Itoa(len(resps))+").", nil)
				return
			}
		}
	},
}
