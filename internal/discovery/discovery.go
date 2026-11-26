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
		".env", ".env.local", ".env.production", ".env.backup", ".git/HEAD", ".git/config",
		".gitignore", ".svn/entries", ".hg/requires", ".DS_Store", ".htaccess", ".htpasswd",
		".well-known/security.txt", ".well-known/openid-configuration", ".well-known/jwks.json",
		".well-known/assetlinks.json", ".well-known/apple-app-site-association", ".well-known/oauth-authorization-server",
		"robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml", "security.txt",
		"swagger.json", "swagger.yaml", "swagger-ui.html", "swagger-ui/", "openapi.json", "openapi.yaml",
		"api-docs", "v2/api-docs", "v3/api-docs", "docs", "redoc",
		"graphql", "graphiql", "playground", "api/graphql",
		"health", "healthz", "readyz", "livez", "metrics", "prometheus", "status", "info", "version", "ping",
		"admin", "admin/login", "administrator", "login", "signin", "signup", "register", "logout",
		"forgot-password", "reset-password", "dashboard", "panel", "console", "portal",
		"api", "api/v1", "api/v2", "api/v1/users", "api/users", "api/health", "api/config", "api/status",
		"config", "config.json", "config.yml", "config.php", "settings.json", "package.json", "composer.json",
		"backup.zip", "backup.tar.gz", "backup.sql", "dump.sql", "db.sql", "db.sqlite",
		"debug", "debug/vars", "debug/pprof/", "trace", "phpinfo.php", "server-status", "server-info",
		"wp-login.php", "wp-admin/", "wp-json/wp/v2/users", "xmlrpc.php", "web.config", "elmah.axd", "trace.axd",
	},
	"actuator": {
		"actuator", "actuator/health", "actuator/info", "actuator/env", "actuator/beans",
		"actuator/mappings", "actuator/metrics", "actuator/heapdump", "actuator/threaddump",
		"actuator/configprops", "actuator/loggers", "actuator/httptrace", "actuator/sessions",
		"actuator/scheduledtasks", "actuator/caches", "actuator/conditions", "actuator/shutdown",
		"actuator/jolokia", "jolokia", "jolokia/list", "manage", "manage/health", "manage/env",
		"v2/api-docs", "v3/api-docs", "swagger-ui/index.html", "h2-console",
	},
	"api": {
		"api", "api/v1", "api/v2", "api/v3", "api/v1/health", "api/v1/status", "api/v1/version",
		"api/v1/users", "api/v1/user", "api/v1/me", "api/v1/profile", "api/v1/admin",
		"api/v1/auth/login", "api/v1/auth/token", "api/v1/tokens", "api/v1/keys",
		"api/v1/config", "api/v1/settings", "api/v1/docs", "api/v1/swagger.json", "api/v1/openapi.json",
		"api/users", "api/me", "api/auth", "api/login", "api/register", "api/token",
		"graphql", "graphql/console", "api/graphql", "rest/v1", "oauth/token", "oauth/authorize",
		".well-known/openid-configuration", ".well-known/jwks.json", "swagger.json", "openapi.json",
	},
	"files": {
		".env", ".env.dev", ".env.staging", ".env.prod", ".env.bak", ".env.old",
		".git/HEAD", ".git/config", ".git/index", ".svn/wc.db", ".bzr/README",
		"backup.zip", "backup.tar.gz", "site.tar.gz", "www.zip", "backup.sql", "database.sql", "dump.sql",
		"config.json", "config.yaml", "config.yml", "config.xml", "application.yml", "application.properties",
		"appsettings.json", "web.config", "docker-compose.yml", "Dockerfile", ".dockerenv",
		"package.json", "package-lock.json", "yarn.lock", "composer.json", "Gemfile", "requirements.txt",
		"id_rsa", ".ssh/id_rsa", ".aws/credentials", "terraform.tfstate", ".npmrc", ".pypirc",
	},
}

// Config configures a directory/content discovery run.
type Config struct {
	BaseURL          string      `json:"baseUrl"`
	Preset           string      `json:"preset"`
	CustomPaths      []string    `json:"customPaths,omitempty"`
	Extensions       []string    `json:"extensions,omitempty"`
	Concurrency      int         `json:"concurrency"`
	InsecureUpstream bool        `json:"insecureUpstream"`
	UpstreamProxy    string      `json:"upstreamProxy,omitempty"`
	BeforeSend       func() bool `json:"-"`
}

// Hit represents one non-soft-404 discovered path.
type Hit struct {
	FlowID      int64       `json:"flowId,omitempty"`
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
	if len(cfg.Extensions) > 0 {
		baseCandidates := append([]string(nil), candidates...)
		for _, rawExt := range cfg.Extensions {
			ext := strings.TrimSpace(rawExt)
			if ext == "" {
				continue
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			for _, c := range baseCandidates {
				if !strings.HasSuffix(c, "/") && !strings.Contains(c, ".") {
					addPath(c + ext)
				}
			}
		}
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

	// Calibrate soft-404 / wildcard catch-all / blanket redirect or WAF behavior.
	c1 := fmt.Sprintf("_vexar_not_found_%d", time.Now().UnixNano())
	c2 := fmt.Sprintf("_vexar_missing_canary_%d/probe", time.Now().UnixNano()+1)
	cal1 := probePath(c1)
	cal2 := probePath(c2)
	softStatus := 404
	softLen := -1
	softDelta := 0
	softTol := 0
	softRedirectPath := ""
	var softTokens map[string]struct{}
	if cal1 != nil && cal2 != nil && cal1.Error == "" && cal2.Error == "" && cal1.StatusCode == cal2.StatusCode && cal1.StatusCode != 404 {
		softStatus = cal1.StatusCode
		l1, l2 := len(cal1.Response.Body), len(cal2.Response.Body)
		softLen = (l1 + l2) / 2
		softDelta = l1 - l2
		if softDelta < 0 {
			softDelta = -softDelta
		}
		if softDelta == 0 {
			softTol = min(max(softLen/12, 4), 16)
		} else {
			softTol = softDelta + 16
		}
		softTokens = bodyTokenSet(cal1.Response.Body, c1)
		if softStatus >= 300 && softStatus < 400 {
			loc1 := normalizeLocation(cal1.Response.Headers.Get("Location"))
			loc2 := normalizeLocation(cal2.Response.Headers.Get("Location"))
			if loc1 != "" && loc1 == loc2 {
				softRedirectPath = loc1
			}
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
				// Soft-404 / wildcard filter: status + redirect target / normalized length / token overlap
				if softLen >= 0 && f.StatusCode == softStatus {
					if softRedirectPath != "" && normalizeLocation(f.Response.Headers.Get("Location")) == softRedirectPath {
						continue
					}
					diff := len(f.Response.Body) - softLen
					if diff < 0 {
						diff = -diff
					}
					sim := tokenJaccard(softTokens, bodyTokenSet(f.Response.Body, rel))
					if sim >= 0.80 || (diff <= softTol && (softDelta == 0 || sim >= 0.65)) {
						continue
					}
				}
				if onFlow != nil {
					onFlow(f)
				}
				h := Hit{
					FlowID:      f.ID,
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

func normalizeLocation(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err == nil && u.Path != "" {
		return strings.ToLower(strings.TrimRight(u.Path, "/"))
	}
	if p, _, ok := strings.Cut(raw, "?"); ok {
		return strings.ToLower(strings.TrimRight(p, "/"))
	}
	return strings.ToLower(strings.TrimRight(raw, "/"))
}

func bodyTokenSet(body []byte, probedPath string) map[string]struct{} {
	s := string(body)
	if len(s) > 16384 {
		s = s[:16384]
	}
	if probedPath != "" {
		s = strings.ReplaceAll(s, probedPath, "")
	}
	fields := strings.Fields(strings.ToLower(s))
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]struct{}, min(len(fields), 256))
	for _, f := range fields {
		if len(out) >= 256 {
			break
		}
		out[f] = struct{}{}
	}
	return out
}

func tokenJaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union <= 0 {
		return 0
	}
	return float64(inter) / float64(union)
}
