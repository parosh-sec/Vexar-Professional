package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/activescan"
	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/discovery"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// StartCrawl begins autonomous target spidering (browser CDP or fast HTTP fallback) within scope.
func (a *App) StartCrawl(cfg crawler.Config) error {
	a.crawlMu.Lock()
	if a.crawlCancel != nil {
		a.crawlCancel()
	}
	baseCtx := a.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(baseCtx)
	a.crawlCancel = cancel
	a.crawlProgress = crawler.Progress{Status: "running", Current: cfg.SeedURL}
	a.crawlMu.Unlock()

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
			a.crawlMu.Lock()
			a.crawlProgress = p
			a.crawlMu.Unlock()
			if a.ctx != nil {
				wruntime.EventsEmit(a.ctx, "crawler:progress", p)
			}
		})
		if a.scanner != nil {
			for _, df := range res.Findings {
				sev := scanner.Medium
				if strings.EqualFold(df.Severity, "high") {
					sev = scanner.High
				}
				host := ""
				if du, perr := url.Parse(df.URL); perr == nil {
					host = du.Host
				}
				a.scanner.Add(scanner.Finding{
					RuleID:           "dom." + df.Kind,
					Severity:         sev,
					Confidence:       "firm",
					ConfidenceReason: df.Source + " -> " + df.Sink + " (" + df.Evidence + ")",
					Kind:             "issue",
					Title:            df.Title,
					Detail:           df.Detail,
					Host:             host,
					URL:              df.URL,
				})
			}
		}
		a.crawlMu.Lock()
		if err != nil && !errors.Is(err, context.Canceled) {
			a.crawlProgress.Status = "error"
			a.crawlProgress.Error = err.Error()
		} else if errors.Is(err, context.Canceled) {
			a.crawlProgress.Status = "stopped"
		} else {
			a.crawlProgress.Status = "completed"
			a.crawlProgress.Visited = res.Visited
			a.crawlProgress.Found = len(res.URLs)
			a.crawlProgress.Mode = res.Mode
		}
		final := a.crawlProgress
		a.crawlCancel = nil
		a.crawlMu.Unlock()
		if a.ctx != nil {
			wruntime.EventsEmit(a.ctx, "crawler:progress", final)
		}
	}()
	return nil
}

// StopCrawl aborts an active crawl job.
func (a *App) StopCrawl() {
	a.crawlMu.Lock()
	if a.crawlCancel != nil {
		a.crawlCancel()
		a.crawlCancel = nil
	}
	a.crawlMu.Unlock()
}

// GetCrawlProgress returns the latest crawler status snapshot.
func (a *App) GetCrawlProgress() crawler.Progress {
	a.crawlMu.Lock()
	defer a.crawlMu.Unlock()
	return a.crawlProgress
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
