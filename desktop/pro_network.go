package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) ensurePools() *pool.Manager {
	a.mu.Lock()
	if a.poolMgr == nil {
		a.poolMgr = pool.NewManager()
	}
	m := a.poolMgr
	a.mu.Unlock()
	return m
}

// GetResourcePools returns configured named concurrency/RPS throttling pools.
func (a *App) GetResourcePools() []pool.Spec {
	return a.ensurePools().List()
}

// SetResourcePools replaces configured resource pools.
func (a *App) SetResourcePools(specs []pool.Spec) {
	a.ensurePools().Replace(specs)
}

// ValidateBambda validates a JavaScript History filter and custom column expression.
func (a *App) ValidateBambda(filterExpr, colExpr string) string {
	if _, err := history.CompileBambda(filterExpr, colExpr); err != nil {
		return err.Error()
	}
	return ""
}

// GetBambdaRules returns configured passive Bambda auto-tagging rules.
func (a *App) GetBambdaRules() []history.BambdaRule {
	if a.store == nil {
		return []history.BambdaRule{}
	}
	list := a.store.AutoTagRules()
	if list == nil {
		return []history.BambdaRule{}
	}
	return list
}

// SetBambdaRules validates, compiles, and installs passive Bambda auto-tagging rules.
func (a *App) SetBambdaRules(in []history.BambdaRule) error {
	if a.store == nil {
		return nil
	}
	return a.store.SetAutoTagRules(in)
}

// ExtraListenerView describes an additional active proxy listener.
type ExtraListenerView struct {
	Addr           string `json:"addr"`
	InvisibleProxy bool   `json:"invisibleProxy,omitempty"`
	EnableHTTP2    bool   `json:"enableHttp2,omitempty"`
}

// GetExtraListeners lists active secondary proxy listeners.
func (a *App) GetExtraListeners() []ExtraListenerView {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]ExtraListenerView, 0, len(a.extraListeners))
	for addr := range a.extraListeners {
		out = append(out, ExtraListenerView{Addr: addr, InvisibleProxy: a.invisibleProxy, EnableHTTP2: a.enableHTTP2})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out
}

// StartExtraListener binds a secondary proxy listener sharing the active store, rules, tamper, and interceptor.
func (a *App) StartExtraListener(addr string, invisible, enableHTTP2 bool) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Errorf("listener address required (e.g. 127.0.0.1:8081)")
	}
	a.mu.Lock()
	if a.extraListeners == nil {
		a.extraListeners = make(map[string]*proxy.Proxy)
	}
	if _, exists := a.extraListeners[addr]; exists || addr == a.addr {
		a.mu.Unlock()
		return fmt.Errorf("listener %s already active", addr)
	}
	p, err := proxy.New(proxy.Config{
		Addr:             addr,
		CA:               a.ca,
		InsecureUpstream: a.insecureUpstream,
		UpstreamProxy:    a.upstreamProxy,
		EnableHTTP2:      enableHTTP2,
		InvisibleProxy:   invisible,
		SSLPassThrough:   append([]string(nil), a.sslPassThrough...),
		ClientCerts:      append([]proxy.ClientCertConfig(nil), a.clientCerts...),
	})
	if err != nil {
		a.mu.Unlock()
		return err
	}
	p.OnFlow(func(f *proxy.Flow) {
		if a.sessionEngine != nil && len(f.Response.Headers) > 0 {
			a.sessionEngine.Jar().CaptureFromResponse(f.Scheme, f.Host, f.Response.Headers)
		}
		a.store.Add(f)
	})
	p.OnHold(func(h *proxy.Held) {
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "intercept:hold", toHeldView(h))
		}
	})
	p.WSInterceptor().SetOnHold(func(h *proxy.HeldWSFrame) {
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "ws:hold", toHeldWSView(h))
		}
	})
	p.SetScope(a.recordMatcher())
	p.SetURLScope(a.recordURLMatcher())
	p.SetRewriter(a.rulesRewriter())
	p.SetWSRewriter(a.rulesRewriter())
	if a.tamperEngine != nil {
		p.SetTamperHooks(a.tamperEngine.AsHooks())
	}
	a.interceptRulesMu.RLock()
	rulesSnapshot := append([]proxy.InterceptRule(nil), a.interceptRules...)
	a.interceptRulesMu.RUnlock()
	_ = p.Interceptor().SetRules(rulesSnapshot)
	if a.proxy != nil {
		p.Interceptor().SetEnabled(a.proxy.Interceptor().Enabled())
		p.Interceptor().SetInterceptResponses(a.proxy.Interceptor().ResponsesEnabled())
		p.WSInterceptor().SetEnabled(a.proxy.WSInterceptor().Enabled())
	}
	if a.ws != nil {
		p.OnWSOpen(a.ws.onOpen)
		p.OnWSHandshake(a.ws.onHandshake)
		p.OnWSFrame(a.ws.onFrame)
		p.OnWSClose(a.ws.onClose)
	}
	if err := p.Start(); err != nil {
		a.mu.Unlock()
		return err
	}
	a.extraListeners[p.Addr()] = p
	a.mu.Unlock()
	return nil
}

// StopExtraListener gracefully stops a secondary proxy listener.
func (a *App) StopExtraListener(addr string) error {
	a.mu.Lock()
	p, ok := a.extraListeners[addr]
	if ok {
		delete(a.extraListeners, addr)
	}
	a.mu.Unlock()
	if !ok || p == nil {
		return fmt.Errorf("listener %s not found", addr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return p.Stop(ctx)
}
