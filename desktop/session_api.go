package main

import (
	"context"
	"net/http"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/session"
)

func (a *App) ensureSession() *session.Engine {
	a.mu.Lock()
	if a.sessionEngine == nil {
		a.sessionEngine = session.NewEngine(a.insecureUpstream, a.upstreamProxy)
	}
	eng := a.sessionEngine
	a.mu.Unlock()
	return eng
}

// outboundMiddleware applies Session Macros + Cookie Jar, Match & Replace, and Tamper
// across all outbound tool senders (Repeater, Intruder, Scanner).
func (a *App) outboundMiddleware() *proxy.SenderMiddleware {
	prepareReq := func(ctx context.Context, tool, scheme, host string, raw []byte, skipSession bool) ([]byte, bool, error) {
		cur := raw
		if !skipSession {
			cur = a.ensureSession().PrepareRequestCtx(ctx, tool, scheme, host, cur)
		}
		if a.rules != nil {
			cur = a.rules.Apply(rules.PhaseRequest, host, cur)
		}
		if a.tamperEngine != nil {
			next, drop, err := a.tamperEngine.ToolProcessRequest(tool, cur, scheme, host)
			if err != nil {
				return cur, false, err
			}
			if drop {
				return nil, true, nil
			}
			cur = next
		}
		return cur, false, nil
	}
	onResp := func(ctx context.Context, tool, scheme, host string, reqRaw []byte, f *proxy.Flow, retryFn func([]byte) *proxy.Flow, skipSession bool) *proxy.Flow {
		if f == nil {
			return f
		}
		res := f
		if !skipSession {
			res = a.ensureSession().ProcessResponseCtx(ctx, tool, scheme, host, reqRaw, f, retryFn)
			if res == nil {
				return f
			}
		}
		if a.rules != nil && len(res.Response.Raw) > 0 {
			rewritten := a.rules.Apply(rules.PhaseResponse, host, res.Response.Raw)
			if len(rewritten) > 0 && string(rewritten) != string(res.Response.Raw) {
				res.Response.Raw = rewritten
			}
		}
		if a.tamperEngine != nil && len(res.Response.Raw) > 0 {
			hdr := res.Response.Headers
			if hdr == nil {
				hdr = http.Header{}
			}
			nRaw, nStatus, nHdr, nBody, dropped, err := a.tamperEngine.ToolProcessResponse(tool, res.Response.Raw, res.StatusCode, hdr, res.Response.Body)
			if err == nil && !dropped && len(nRaw) > 0 {
				res.Response.Raw = nRaw
				res.StatusCode = nStatus
				res.Response.Headers = nHdr
				res.Response.Body = nBody
			}
		}
		return res
	}
	return &proxy.SenderMiddleware{
		PrepareRequestCtx: prepareReq,
		PrepareRequest: func(tool, scheme, host string, raw []byte) ([]byte, bool, error) {
			return prepareReq(context.Background(), tool, scheme, host, raw, false)
		},
		OnResponseCtx: onResp,
		OnResponse: func(tool, scheme, host string, reqRaw []byte, f *proxy.Flow, retryFn func([]byte) *proxy.Flow) *proxy.Flow {
			return onResp(context.Background(), tool, scheme, host, reqRaw, f, retryFn, false)
		},
	}
}

// GetSessionRules returns all session handling / macro rules.
func (a *App) GetSessionRules() []session.Rule {
	return a.ensureSession().Rules()
}

// SetSessionRules validates and replaces session handling rules.
func (a *App) SetSessionRules(in []session.Rule) error {
	return a.ensureSession().SetRules(in)
}

// MacroRunResult reports extracted variables and updated request preview.
type MacroRunResult struct {
	Variables  map[string]string `json:"variables"`
	UpdatedRaw string            `json:"updatedRaw"`
}

// RunSessionMacro executes a session macro manually against an optional target request.
func (a *App) RunSessionMacro(m session.Macro, targetRaw string) (MacroRunResult, error) {
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	updated, vars, err := a.ensureSession().RunMacro(ctx, m, []byte(targetRaw))
	if err != nil {
		return MacroRunResult{Variables: vars, UpdatedRaw: string(updated)}, err
	}
	return MacroRunResult{Variables: vars, UpdatedRaw: string(updated)}, nil
}

// GetCookieJarEnabled returns whether Cookie Jar capture/injection is active.
func (a *App) GetCookieJarEnabled() bool {
	return a.ensureSession().Jar().Enabled()
}

// SetCookieJarEnabled toggles Cookie Jar capture/injection.
func (a *App) SetCookieJarEnabled(enabled bool) {
	a.ensureSession().Jar().SetEnabled(enabled)
}

// GetCookieJar returns all active cookies stored in the shared jar.
func (a *App) GetCookieJar() []session.StoredCookie {
	return a.ensureSession().Jar().Cookies()
}

// SetCookieJar replaces stored cookies in the jar.
func (a *App) SetCookieJar(cookies []session.StoredCookie) {
	a.ensureSession().Jar().SetCookies(cookies)
}

// ClearCookieJar removes all cookies from the jar.
func (a *App) ClearCookieJar() {
	a.ensureSession().Jar().Clear()
}
