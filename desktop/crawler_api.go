package main

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
	"github.com/vexar/vexar/internal/proxy"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

var (
	crawlMu       sync.Mutex
	crawlCancel   context.CancelFunc
	crawlProgress crawler.Progress
)

// StartCrawl begins autonomous target spidering (browser CDP or fast HTTP fallback) within scope.
func (a *App) StartCrawl(cfg crawler.Config) error {
	crawlMu.Lock()
	if crawlCancel != nil {
		crawlCancel()
	}
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	crawlCancel = cancel
	crawlProgress = crawler.Progress{Status: "running", Current: cfg.SeedURL}
	crawlMu.Unlock()

	netCfg := a.GetNetworkSettings()
	sc := a.GetScope()
	cfg.InsecureUpstream = netCfg.InsecureUpstream
	cfg.UpstreamProxy = netCfg.UpstreamProxy
	cfg.CA = a.ca
	cfg.ProxyAddr = netCfg.ListenerAddr
	if sc.Enabled {
		cfg.ScopeInclude = sc.Include
		cfg.ScopeExclude = sc.Exclude
	}

	go func() {
		defer cancel()
		res, err := crawler.Crawl(ctx, cfg, func(f *proxy.Flow) {
			if f != nil {
				a.store.Add(f)
			}
		}, func(p crawler.Progress) {
			crawlMu.Lock()
			crawlProgress = p
			crawlMu.Unlock()
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "crawler:progress", p)
			}
		})
		crawlMu.Lock()
		if err != nil && !errors.Is(err, context.Canceled) {
			crawlProgress.Status = "error"
			crawlProgress.Error = err.Error()
		} else if errors.Is(err, context.Canceled) {
			crawlProgress.Status = "stopped"
		} else {
			crawlProgress.Status = "completed"
			crawlProgress.Visited = res.Visited
			crawlProgress.Found = len(res.URLs)
			crawlProgress.Mode = res.Mode
		}
		final := crawlProgress
		crawlCancel = nil
		crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:progress", final)
		}
	}()
	return nil
}

// StopCrawl aborts an active crawl job.
func (a *App) StopCrawl() {
	crawlMu.Lock()
	if crawlCancel != nil {
		crawlCancel()
		crawlCancel = nil
	}
	crawlMu.Unlock()
}

// GetCrawlProgress returns the latest crawler status snapshot.
func (a *App) GetCrawlProgress() crawler.Progress {
	crawlMu.Lock()
	defer crawlMu.Unlock()
	return crawlProgress
}

// RunContentDiscovery probes paths under BaseURL with soft-404 calibration and adds discovered flows to History.
func (a *App) RunContentDiscovery(cfg discovery.Config) ([]discovery.Hit, error) {
	netCfg := a.GetNetworkSettings()
	cfg.InsecureUpstream = netCfg.InsecureUpstream
	cfg.UpstreamProxy = netCfg.UpstreamProxy
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	hits, err := discovery.Run(ctx, cfg, nil, func(f *proxy.Flow) {
		if f != nil {
			a.store.Add(f)
		}
	})
	if hits == nil {
		hits = []discovery.Hit{}
	}
	return hits, err
}

// GetDiscoveryPresets returns available built-in content discovery wordlists.
func (a *App) GetDiscoveryPresets() map[string][]string {
	return discovery.WordlistPresets
}

// GetBChecks returns configured YAML/JSON active BCheck rules.
func (a *App) GetBChecks() []activescan.BCheck {
	list := activescan.GetBChecks()
	if list == nil {
		return []activescan.BCheck{}
	}
	return list
}

// SetBChecks compiles and installs custom active BCheck rules.
func (a *App) SetBChecks(rules []activescan.BCheck) error {
	return activescan.SetBChecks(rules)
}

// ParseBCheckYAML parses declarative YAML BCheck source into validated BCheck structs.
func (a *App) ParseBCheckYAML(yamlSource string) ([]activescan.BCheck, error) {
	return activescan.ParseBCheckYAML(yamlSource)
}

// Unused import guard when Wails binds cleanly
var _ = http.MethodGet
