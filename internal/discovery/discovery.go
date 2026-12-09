// Package discovery implements soft-404 calibrated Content & Directory
// Discovery starting from any target URL or Site Map node.
package discovery

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// WordlistPresets exposes built-in content discovery lists.
var WordlistPresets = map[string][]string{
	"common": {
		".env", ".env.local", ".env.production", ".env.backup", ".env.dev", ".env.staging",
		".git/HEAD", ".git/config", ".git/index", ".gitignore", ".svn/entries", ".hg/requires",
		".DS_Store", ".htaccess", ".htpasswd", ".well-known/security.txt",
		".well-known/openid-configuration", ".well-known/jwks.json",
		".well-known/assetlinks.json", ".well-known/apple-app-site-association", ".well-known/oauth-authorization-server",
		"robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml", "security.txt", "humans.txt",
		"swagger.json", "swagger.yaml", "swagger-ui.html", "swagger-ui/", "openapi.json", "openapi.yaml",
		"api-docs", "v1/api-docs", "v2/api-docs", "v3/api-docs", "docs", "redoc", "rapidoc",
		"graphql", "graphiql", "playground", "api/graphql", "gql",
		"health", "healthz", "readyz", "livez", "metrics", "prometheus", "status", "info", "version", "ping", "build-info",
		"admin", "admin/login", "administrator", "admin-console", "login", "signin", "signup", "register", "logout",
		"forgot-password", "reset-password", "dashboard", "panel", "console", "portal", "internal", "intranet",
		"api", "api/v1", "api/v2", "api/v3", "api/v1/users", "api/users", "api/me", "api/health", "api/config", "api/status", "api/debug",
		"config", "config.json", "config.yml", "config.yaml", "config.php", "settings.json", "package.json", "composer.json",
		"backup.zip", "backup.tar.gz", "backup.sql", "dump.sql", "db.sql", "db.sqlite", "database.yml",
		"debug", "debug/vars", "debug/pprof/", "trace", "phpinfo.php", "server-status", "server-info",
		"wp-login.php", "wp-admin/", "wp-json/wp/v2/users", "xmlrpc.php", "web.config", "elmah.axd", "trace.axd",
		"uploads", "upload", "files", "download", "exports", "reports", "logs", "log", "error.log", "access.log",
		"oauth/token", "oauth/authorize", "auth/login", "auth/callback", "sso/login", "saml/metadata",
	},
	"actuator": {
		"actuator", "actuator/health", "actuator/info", "actuator/env", "actuator/beans",
		"actuator/mappings", "actuator/metrics", "actuator/heapdump", "actuator/threaddump",
		"actuator/configprops", "actuator/loggers", "actuator/httptrace", "actuator/sessions",
		"actuator/scheduledtasks", "actuator/caches", "actuator/conditions", "actuator/shutdown",
		"actuator/jolokia", "jolokia", "jolokia/list", "manage", "manage/health", "manage/env",
		"manage/metrics", "manage/mappings", "v2/api-docs", "v3/api-docs", "swagger-ui/index.html", "h2-console",
	},
	"api": {
		"api", "api/v1", "api/v2", "api/v3", "api/v4",
		"api/v1/health", "api/v1/status", "api/v1/version", "api/v1/info",
		"api/v1/users", "api/v1/user", "api/v1/me", "api/v1/profile", "api/v1/account", "api/v1/accounts",
		"api/v1/admin", "api/v1/admin/users", "api/v1/settings", "api/v1/config", "api/v1/audit",
		"api/v1/auth/login", "api/v1/auth/register", "api/v1/auth/token", "api/v1/auth/refresh", "api/v1/tokens", "api/v1/keys",
		"api/v1/docs", "api/v1/swagger.json", "api/v1/openapi.json", "api/v2/swagger.json", "api/v2/openapi.json",
		"api/v1/search", "api/v1/export", "api/v1/import", "api/v1/upload", "api/v1/webhooks", "api/v1/notifications",
		"api/users", "api/me", "api/auth", "api/login", "api/register", "api/token", "api/keys", "api/secrets",
		"api/internal", "api/private", "api/debug", "api/metrics", "api/logs",
		"graphql", "graphql/console", "api/graphql", "v1/graphql", "rest/v1",
		"oauth/token", "oauth/authorize", "oauth2/token", "oauth2/authorize", "connect/token", "connect/authorize",
		".well-known/openid-configuration", ".well-known/jwks.json", "swagger.json", "openapi.json", "openapi.yaml",
	},
	"files": {
		".env", ".env.dev", ".env.development", ".env.local", ".env.staging", ".env.prod", ".env.production", ".env.bak", ".env.old", ".env.example",
		".git/HEAD", ".git/config", ".git/index", ".git/logs/HEAD", ".svn/wc.db", ".svn/entries", ".hg/hgrc", ".bzr/README",
		"backup.zip", "backup.tar.gz", "backup.tgz", "site.tar.gz", "www.zip", "src.zip", "archive.zip",
		"backup.sql", "database.sql", "dump.sql", "db.sql", "db.sqlite", "db.sqlite3", "data.sqlite",
		"config.json", "config.yaml", "config.yml", "config.xml", "config.php", "config.php.bak", "wp-config.php.bak",
		"application.yml", "application.yaml", "application.properties", "application-prod.yml", "appsettings.json", "appsettings.Development.json",
		"web.config", "web.config.bak", "docker-compose.yml", "Dockerfile", ".dockerenv",
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.json", "composer.lock", "Gemfile", "requirements.txt", "go.mod",
		"id_rsa", "id_ed25519", ".ssh/id_rsa", ".ssh/authorized_keys", ".aws/credentials", ".aws/config",
		"terraform.tfstate", "terraform.tfstate.backup", "terraform.tfvars", ".npmrc", ".pypirc", ".netrc", ".bash_history",
		"kubeconfig", ".kube/config", "credentials.json", "service-account.json", "secrets.yml", "secrets.json",
	},
	"admin_panels": {
		"admin", "admin/", "admin/login", "admin/index", "admin/dashboard", "administrator", "administrator/",
		"adm", "admincp", "admin-console", "admin-panel", "panel", "cpanel", "manage", "management",
		"dashboard", "console", "portal", "staff", "moderator", "backoffice", "ops", "support",
		"phpmyadmin", "pma", "adminer.php", "adminer", "grafana", "kibana", "jenkins", "jenkins/login",
		"argocd", "portainer", "pgadmin", "traefik", "traefik/dashboard/", "consul", "vault", "nomad",
		"keycloak", "auth/admin/", "sonarqube", "gitlab", "gitea", "nexus", "artifactory", "harbor",
		"prometheus", "alertmanager", "jaeger", "zipkin", "flower", "celery", "sidekiq", "resque",
		"horizon", "telescope", "nova", "pulse", "debugbar", "profiler", "_profiler", "rails/info",
	},
	"cloud_devops": {
		".github/workflows", ".gitlab-ci.yml", ".circleci/config.yml", ".travis.yml", "Jenkinsfile", "azure-pipelines.yml",
		"Dockerfile", "docker-compose.yml", "docker-compose.prod.yml", "Makefile", "helm", "charts",
		"serverless.yml", "vercel.json", "netlify.toml", "fly.toml", "render.yaml", "Procfile",
		"health", "healthz", "ready", "readyz", "live", "livez", "metrics", "prometheus", "stats", "info",
		"v1/agent/self", "v1/catalog/services", "v1/sys/health", "latest/meta-data/", "metadata/instance",
		"s3", "bucket", "buckets", "storage", "blob", "minio", "minio/login",
	},
	"seclists_raft_dirs_top": {
		"admin", "api", "app", "apps", "archive", "assets", "auth", "backup", "backups", "bin", "blog",
		"build", "cache", "callback", "cdn", "cgi-bin", "client", "cms", "common", "components", "config",
		"configs", "console", "content", "core", "css", "dashboard", "data", "db", "debug", "demo", "dev",
		"dist", "doc", "docs", "download", "downloads", "email", "en", "error", "errors", "events", "export",
		"exports", "feed", "file", "files", "fonts", "forum", "graphql", "health", "help", "home", "html",
		"images", "img", "import", "include", "includes", "index", "info", "install", "internal", "intranet",
		"js", "json", "key", "keys", "lang", "lib", "libs", "live", "log", "login", "logs", "logout",
		"mail", "manage", "media", "members", "metrics", "mobile", "modules", "monitor", "new", "news",
		"node_modules", "oauth", "old", "ops", "order", "orders", "panel", "payments", "portal", "preview",
		"private", "prod", "profile", "public", "register", "report", "reports", "reset", "rest", "robots.txt",
		"root", "rpc", "rss", "schema", "scripts", "search", "secret", "secrets", "secure", "security",
		"server", "service", "services", "session", "sessions", "settings", "setup", "share", "shop", "signin",
		"signup", "site", "sitemap.xml", "src", "sso", "staging", "static", "stats", "status", "storage",
		"store", "support", "swagger", "system", "temp", "template", "templates", "test", "tests", "themes",
		"tmp", "token", "tokens", "tools", "trace", "upload", "uploads", "user", "users", "util", "utils",
		"v1", "v2", "v3", "vendor", "version", "view", "views", "web", "webhook", "webhooks", "well-known",
		"wiki", "wp-admin", "wp-content", "wp-includes", "xml", "xmlrpc.php",
	},
}

// Config configures a directory/content discovery run.
type Config struct {
	BaseURL          string                     `json:"baseUrl"`
	Preset           string                     `json:"preset"`
	WordlistPath     string                     `json:"wordlistPath,omitempty"`
	CustomPaths      []string                   `json:"customPaths,omitempty"`
	Extensions       []string                   `json:"extensions,omitempty"`
	HideStatuses     []int                      `json:"hideStatuses,omitempty"`
	FollowRedirects  bool                       `json:"followRedirects,omitempty"`
	Concurrency      int                        `json:"concurrency"`
	RateLimitMs      int                        `json:"rateLimitMs,omitempty"`
	AutoThrottle     bool                       `json:"autoThrottle,omitempty"`
	MaxRequests      int                        `json:"maxRequests,omitempty"`
	InsecureUpstream bool                       `json:"insecureUpstream"`
	UpstreamProxy    string                     `json:"upstreamProxy,omitempty"`
	BeforeSend       func() bool                `json:"-"`
	WaitIfPaused     func(context.Context) bool `json:"-"`
	OnProgress       func(done, total, rl int)  `json:"-"`
	OnProbe          func(ProbeEvent)           `json:"-"`
}

// ProbeEvent reports each individual Content Discovery HTTP probe (calibration, hit, 404/filtered, or error).
type ProbeEvent struct {
	Kind        string
	Path        string
	URL         string
	StatusCode  int
	Length      int
	DurationMs  int64
	ContentType string
	Error       string
	Flow        *proxy.Flow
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

func loadWordlistPaths(path string, maxLines int) []string {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.Open(strings.TrimSpace(path))
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var out []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
		if len(out) >= maxLines {
			break
		}
	}
	_ = sc.Err()
	return out
}

func parseRetryAfter(val string) time.Duration {
	if secs, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && secs > 0 {
		if secs > 15 {
			secs = 15
		}
		return time.Duration(secs) * time.Second
	}
	return 0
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
	if cfg.RateLimitMs < 0 {
		cfg.RateLimitMs = 0
	}
	if cfg.RateLimitMs > 10000 {
		cfg.RateLimitMs = 10000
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
	presetKey := strings.ToLower(strings.TrimSpace(cfg.Preset))
	if presetKey != "custom" && presetKey != "file" {
		if preset, ok := WordlistPresets[presetKey]; ok {
			for _, p := range preset {
				addPath(p)
			}
		} else if len(cfg.CustomPaths) == 0 && strings.TrimSpace(cfg.WordlistPath) == "" {
			for _, p := range WordlistPresets["common"] {
				addPath(p)
			}
		}
	}
	for _, p := range loadWordlistPaths(cfg.WordlistPath, 50000) {
		addPath(p)
	}
	for _, p := range cfg.CustomPaths {
		addPath(p)
	}
	if cfg.MaxRequests > 0 && len(candidates) > cfg.MaxRequests {
		candidates = candidates[:cfg.MaxRequests]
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
				if cfg.MaxRequests > 0 && len(candidates) >= cfg.MaxRequests {
					break
				}
				if !strings.HasSuffix(c, "/") && !strings.Contains(c, ".") {
					addPath(c + ext)
				}
			}
		}
	}

	hideStatusMap := map[int]bool{404: true, 400: true, 502: true, 503: true, 429: true}
	for _, code := range cfg.HideStatuses {
		if code > 0 {
			hideStatusMap[code] = true
		}
	}

	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: cfg.InsecureUpstream,
		UpstreamProxy:    cfg.UpstreamProxy,
		FollowRedirects:  false,
		Timeout:          10 * time.Second,
	})

	var rateMu sync.Mutex
	var nextSend time.Time
	var backoffUntil time.Time
	var rateLimitedTotal atomic.Int64
	var consecutive429 atomic.Int64
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() {
		stopOnce.Do(func() { close(stopCh) })
	}
	effectiveDelay := time.Duration(cfg.RateLimitMs) * time.Millisecond
	waitTurn := func() bool {
		for {
			if ctx.Err() != nil {
				return false
			}
			select {
			case <-stopCh:
				return false
			default:
			}
			if cfg.WaitIfPaused != nil && !cfg.WaitIfPaused(ctx) {
				return false
			}
			rateMu.Lock()
			now := time.Now()
			ready := nextSend
			if backoffUntil.After(ready) {
				ready = backoffUntil
			}
			if !now.Before(ready) {
				if effectiveDelay > 0 {
					nextSend = now.Add(effectiveDelay)
				}
				rateMu.Unlock()
				return true
			}
			wait := ready.Sub(now)
			rateMu.Unlock()
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return false
			case <-stopCh:
				t.Stop()
				return false
			case <-t.C:
			}
		}
	}

	// Resolve initial same-site canonical redirect (e.g. apex.com -> www.apex.com) when enabled
	// so directory probing doesn't hit 307/301 loops against the wrong host.
	emitProbe := func(kind, rel string, f *proxy.Flow) {
		if cfg.OnProbe == nil {
			return
		}
		evPath := rel
		if !strings.HasPrefix(evPath, "/") {
			evPath = strings.TrimRight(u.Path, "/") + "/" + rel
		}
		ev := ProbeEvent{Kind: kind, Path: evPath, Flow: f}
		if f != nil {
			ev.URL = f.URL
			ev.StatusCode = f.StatusCode
			ev.Length = len(f.Response.Body)
			ev.DurationMs = f.Duration
			ev.ContentType = f.Response.Headers.Get("Content-Type")
			ev.Error = f.Error
		}
		cfg.OnProbe(ev)
	}

	if cfg.FollowRedirects {
		curURL := u.String()
		for hop := 0; hop < 3; hop++ {
			curParsed, perr := url.Parse(curURL)
			if perr != nil || curParsed.Host == "" {
				break
			}
			uri := curParsed.RequestURI()
			if uri == "" {
				uri = "/"
			}
			raw := fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n", uri, curParsed.Host)
			f := sender.Send(ctx, raw, curParsed.Scheme, curParsed.Host)
			if f == nil || f.Error != "" {
				break
			}
			if f.StatusCode >= 300 && f.StatusCode < 400 {
				loc := strings.TrimSpace(f.Response.Headers.Get("Location"))
				if loc == "" {
					break
				}
				ref, rerr := url.Parse(loc)
				if rerr != nil {
					break
				}
				nextU := curParsed.ResolveReference(ref)
				if (nextU.Scheme == "http" || nextU.Scheme == "https") && strings.TrimPrefix(strings.ToLower(nextU.Hostname()), "www.") == strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") {
					emitProbe("redirect", curParsed.RequestURI(), f)
					u = nextU
					curURL = nextU.String()
					continue
				}
			}
			break
		}
	}

	basePath := strings.TrimRight(u.Path, "/")
	probePath := func(rel string) *proxy.Flow {
		if !waitTurn() {
			return nil
		}
		if cfg.BeforeSend != nil && !cfg.BeforeSend() {
			return nil
		}
		fullPath := basePath + "/" + rel
		raw := fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n", fullPath, u.Host)
		f := sender.Send(ctx, raw, u.Scheme, u.Host)
		if cfg.FollowRedirects && f != nil && f.Error == "" && f.StatusCode >= 300 && f.StatusCode < 400 {
			if loc := strings.TrimSpace(f.Response.Headers.Get("Location")); loc != "" {
				if ref, rerr := url.Parse(loc); rerr == nil {
					nextU := u.ResolveReference(ref)
					if (nextU.Scheme == "http" || nextU.Scheme == "https") && strings.EqualFold(nextU.Hostname(), u.Hostname()) {
						raw2 := fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n", nextU.RequestURI(), nextU.Host)
						if f2 := sender.Send(ctx, raw2, nextU.Scheme, nextU.Host); f2 != nil {
							f = f2
						}
					}
				}
			}
		}
		if f != nil && f.Error == "" && (f.StatusCode == 429 || (f.StatusCode == 503 && f.Response.Headers.Get("Retry-After") != "")) {
			rateLimitedTotal.Add(1)
			c429 := consecutive429.Add(1)
			if cfg.AutoThrottle || cfg.RateLimitMs > 0 {
				delay := parseRetryAfter(f.Response.Headers.Get("Retry-After"))
				if delay <= 0 {
					delay = time.Duration(min(int(c429)*2, 10)) * time.Second
				}
				rateMu.Lock()
				until := time.Now().Add(delay)
				if until.After(backoffUntil) {
					backoffUntil = until
				}
				if effectiveDelay < 250*time.Millisecond {
					effectiveDelay = 250 * time.Millisecond
				} else if effectiveDelay < 2*time.Second {
					effectiveDelay = effectiveDelay * 2
				}
				rateMu.Unlock()
			}
		} else if f != nil && f.Error == "" {
			consecutive429.Store(0)
		}
		return f
	}

	// Calibrate soft-404 / wildcard catch-all / blanket redirect or WAF behavior.
	c1 := fmt.Sprintf("_vexar_not_found_%d", time.Now().UnixNano())
	c2 := fmt.Sprintf("_vexar_missing_canary_%d/probe", time.Now().UnixNano()+1)
	cal1 := probePath(c1)
	cal2 := probePath(c2)
	if cal1 != nil {
		emitProbe("calibration", c1, cal1)
	}
	if cal2 != nil {
		emitProbe("calibration", c2, cal2)
	}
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
	var doneCount atomic.Int64
	totalCount := len(candidates)
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < cfg.Concurrency; i++ {
		wg.Go(func() {
			for rel := range jobs {
				if ctx.Err() != nil {
					return
				}
				if cfg.AutoThrottle && consecutive429.Load() >= 8 {
					triggerStop()
					return
				}
				f := probePath(rel)
				if cfg.AutoThrottle && consecutive429.Load() >= 8 {
					triggerStop()
				}
				done := int(doneCount.Add(1))
				if cfg.OnProgress != nil {
					cfg.OnProgress(done, totalCount, int(rateLimitedTotal.Load()))
				}
				if f == nil || f.Error != "" {
					emitProbe("error", rel, f)
					continue
				}
				if hideStatusMap[f.StatusCode] {
					kind := "filtered"
					if f.StatusCode == 429 {
						kind = "rate-limited"
					} else if f.StatusCode == 404 {
						kind = "404"
					}
					emitProbe(kind, rel, f)
					continue
				}
				// Soft-404 / wildcard filter: status + redirect target / normalized length / token overlap
				if softLen >= 0 && f.StatusCode == softStatus {
					if softRedirectPath != "" && normalizeLocation(f.Response.Headers.Get("Location")) == softRedirectPath {
						emitProbe("soft-404", rel, f)
						continue
					}
					diff := len(f.Response.Body) - softLen
					if diff < 0 {
						diff = -diff
					}
					sim := tokenJaccard(softTokens, bodyTokenSet(f.Response.Body, rel))
					if sim >= 0.80 || (diff <= softTol && (softDelta == 0 || sim >= 0.65)) {
						emitProbe("soft-404", rel, f)
						continue
					}
				}
				if onFlow != nil {
					onFlow(f)
				}
				emitProbe("hit", rel, f)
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
		case <-stopCh:
			close(jobs)
			wg.Wait()
			return hits, nil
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
