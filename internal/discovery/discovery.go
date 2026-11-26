// Package discovery implements soft-404 calibrated Content & Directory
// Discovery starting from any target URL or Site Map node.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// WordlistPresets exposes built-in content discovery lists.
var WordlistPresets = map[string][]string{
	"common": {
		".env", ".git/HEAD", ".well-known/security.txt", ".well-known/openid-configuration",
		"robots.txt", "sitemap.xml", "swagger.json", "openapi.json", "api-docs",
		"graphql", "graphiql", "health", "healthz", "metrics", "status", "version",
		"admin", "login", "dashboard", "api", "api/v1", "api/v2", "config.json",
		"backup.zip", "debug", "phpinfo.php", "server-status",
	},
	"actuator": {
		"actuator", "actuator/health", "actuator/env", "actuator/beans",
		"actuator/mappings", "actuator/metrics", "actuator/heapdump", "v2/api-docs", "v3/api-docs",
	},
}

// Config configures a directory/content discovery run.
type Config struct {
	BaseURL          string   `json:"baseUrl"`
	Preset           string   `json:"preset"`
	CustomPaths      []string `json:"customPaths,omitempty"`
	Concurrency      int      `json:"concurrency"`
	InsecureUpstream bool     `json:"insecureUpstream"`
	UpstreamProxy    string   `json:"upstreamProxy,omitempty"`
	BeforeSend       func() bool `json:"-"`
}

// Hit represents one non-soft-404 discovered path.
type Hit struct {
	Path        string      `json:"path"`
	URL         string      `json:"url"`
	StatusCode  int         `json:"statusCode"`
	Length      int         `json:"length"`
	DurationMs  int64       `json:"durationMs"`
	ContentType string      `json:"contentType"`
	Flow        *proxy.Flow `json:"-"`
}

// Run probes paths under cfg.BaseURL after soft-404 wildcard calibration.
func Run(ctx context.Context, cfg Config, onHit func(Hit), onFlow func(*proxy.Flow)) ([]Hit, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("discovery: valid http(s) baseUrl is required")
	}
	if cfg.Concurrency <= 0 || cfg.Concurrency > 16 {
		cfg.Concurrency = 6
	}
	var candidates []string
	seen := make(map[string]bool)
	addPath := func(p string) {
		p = strings.TrimSpace(strings.TrimPrefix(p, "/"))
		if p != "" && !seen[p] {
			seen[p] = true
			candidates = append(candidates, p)
		}
	}
	if preset, ok := WordlistPresets[strings.ToLower(strings.TrimSpace(cfg.Preset))]; ok {
		for _, p := range preset {
			addPath(p)
		}
	} else {
		for _, p := range WordlistPresets["common"] {
			addPath(p)
		}
	}
	for _, p := range cfg.CustomPaths {
		addPath(p)
	}

	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: cfg.InsecureUpstream,
		UpstreamProxy:    cfg.UpstreamProxy,
		FollowRedirects:  false,
		Timeout:          10 * time.Second,
	})

	basePath := strings.TrimRight(u.Path, "/")
	probePath := func(rel string) *proxy.Flow {
		if cfg.BeforeSend != nil && !cfg.BeforeSend() {
			return nil
		}
		fullPath := basePath + "/" + rel
		raw := fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Discovery/1.0\r\nAccept: */*\r\n\r\n", fullPath, u.Host)
		return sender.Send(ctx, raw, u.Scheme, u.Host)
	}

	// Calibrate soft-404 wildcard response using two unlikely canary paths.
	cal1 := probePath(fmt.Sprintf("_vexar_not_found_%d", time.Now().UnixNano()))
	cal2 := probePath(fmt.Sprintf("_vexar_missing_canary_%d", time.Now().UnixNano()+1))
	softStatus := 404
	softLen := -1
	if cal1 != nil && cal2 != nil && cal1.Error == "" && cal2.Error == "" {
		if cal1.StatusCode == cal2.StatusCode && cal1.StatusCode != 404 {
			softStatus = cal1.StatusCode
			softLen = len(cal1.Response.Body)
		}
	}

	var mu sync.Mutex
	var hits []Hit
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < cfg.Concurrency; i++ {
		wg.Go(func() {
			for rel := range jobs {
				if ctx.Err() != nil {
					return
				}
				f := probePath(rel)
				if f == nil || f.Error != "" {
					continue
				}
				if f.StatusCode == 404 || f.StatusCode == 400 || f.StatusCode == 502 || f.StatusCode == 503 {
					continue
				}
				// Soft-404 filter: match calibrated wildcard status + tight body size similarity
				if softLen >= 0 && f.StatusCode == softStatus {
					diff := len(f.Response.Body) - softLen
					if diff < 0 {
						diff = -diff
					}
					tol := min(max(softLen/12, 4), 32)
					if diff <= tol {
						continue
					}
				}
				if onFlow != nil {
					onFlow(f)
				}
				h := Hit{
					Path:        basePath + "/" + rel,
					URL:         f.URL,
					StatusCode:  f.StatusCode,
					Length:      len(f.Response.Body),
					DurationMs:  f.Duration,
					ContentType: f.Response.Headers.Get("Content-Type"),
					Flow:        f,
				}
				mu.Lock()
				hits = append(hits, h)
				mu.Unlock()
				if onHit != nil {
					onHit(h)
				}
			}
		})
	}

	for _, rel := range candidates {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return hits, ctx.Err()
		case jobs <- rel:
		}
	}
	close(jobs)
	wg.Wait()
	return hits, nil
}
