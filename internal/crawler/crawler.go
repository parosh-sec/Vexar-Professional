// Package crawler implements an autonomous target spider that discovers URLs,
// HTML forms, script endpoints, and dynamically rendered links within Scope,
// feeding discovered exchanges into VEXAR's history and site map.
package crawler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/launcher"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scope"
	"golang.org/x/net/html"
	"golang.org/x/net/websocket"
)

// Config configures a crawl job.
type Config struct {
	SeedURL          string `json:"seedUrl"`
	MaxDepth         int    `json:"maxDepth"`
	MaxPages         int    `json:"maxPages"`
	Concurrency      int    `json:"concurrency"`
	UseBrowser       bool   `json:"useBrowser"`
	InsecureUpstream bool   `json:"insecureUpstream"`
	UpstreamProxy    string `json:"upstreamProxy,omitempty"`
	ProxyAddr        string `json:"proxyAddr,omitempty"` // needed for headless Chromium mode
	CA               *cert.Authority `json:"-"`
	ScopeInclude     []scope.Rule `json:"-"`
	ScopeExclude     []scope.Rule `json:"-"`
	AllowedHost      string       `json:"-"` // fallback same-host bound if no scope rules
}

// Progress reports live crawler state.
type Progress struct {
	Visited int    `json:"visited"`
	Queued  int    `json:"queued"`
	Found   int    `json:"found"`
	Current string `json:"current"`
	Status  string `json:"status"` // "running", "completed", "stopped", "error"
	Mode    string `json:"mode"`   // "browser-cdp" or "http-spider"
	Error   string `json:"error,omitempty"`
}

// Result summarizes a completed crawl.
type Result struct {
	Visited int      `json:"visited"`
	URLs    []string `json:"urls"`
	Mode    string   `json:"mode"`
}

var jsEndpointRe = regexp.MustCompile(`(?:["'\x60])((?:https?://|/)[^"'\x60\s<>]{2,140})(?:["'\x60])`)

// Crawl walks target endpoints starting from cfg.SeedURL up to MaxDepth and MaxPages.
func Crawl(ctx context.Context, cfg Config, onFlow func(*proxy.Flow), onProgress func(Progress)) (Result, error) {
	seed, err := url.Parse(strings.TrimSpace(cfg.SeedURL))
	if err != nil || seed.Host == "" || (seed.Scheme != "http" && seed.Scheme != "https") {
		return Result{}, errors.New("crawler: valid http(s) seed URL is required")
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 2
	}
	if cfg.MaxPages <= 0 || cfg.MaxPages > 1000 {
		cfg.MaxPages = 100
	}
	if cfg.Concurrency <= 0 || cfg.Concurrency > 10 {
		cfg.Concurrency = 4
	}
	if cfg.AllowedHost == "" {
		cfg.AllowedHost = strings.ToLower(seed.Hostname())
	}

	urlMatcher := func(rawURL string) bool {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			return false
		}
		if len(cfg.ScopeInclude) > 0 || len(cfg.ScopeExclude) > 0 {
			m := scope.URLMatcher(cfg.ScopeInclude, cfg.ScopeExclude)
			return m(u.Scheme, u.Host, u.RequestURI())
		}
		return strings.EqualFold(u.Hostname(), cfg.AllowedHost)
	}

	mode := "http-spider"
	var cdpSession *cdpBrowser
	if cfg.UseBrowser && cfg.ProxyAddr != "" {
		if b, bErr := startHeadlessCDP(cfg.CA, cfg.ProxyAddr); bErr == nil {
			cdpSession = b
			mode = "browser-cdp"
			defer cdpSession.close()
		}
	}

	sender := proxy.NewSender(proxy.SenderConfig{
		InsecureUpstream: cfg.InsecureUpstream,
		UpstreamProxy:    cfg.UpstreamProxy,
		FollowRedirects:  false,
		Timeout:          12 * time.Second,
	})

	type item struct {
		url   string
		depth int
	}

	var mu sync.Mutex
	seen := map[string]bool{seed.String(): true}
	queue := []item{{url: seed.String(), depth: 0}}
	discovered := []string{seed.String()}
	visited := 0

	emit := func(cur, status string) {
		if onProgress == nil {
			return
		}
		mu.Lock()
		p := Progress{
			Visited: visited,
			Queued:  len(queue),
			Found:   len(discovered),
			Current: cur,
			Status:  status,
			Mode:    mode,
		}
		mu.Unlock()
		onProgress(p)
	}

	emit(seed.String(), "running")

	for len(queue) > 0 && visited < cfg.MaxPages {
		if ctx.Err() != nil {
			emit("", "stopped")
			return Result{Visited: visited, URLs: discovered, Mode: mode}, ctx.Err()
		}

		// Pull next batch up to Concurrency when HTTP spidering (sequential when single CDP tab).
		batchSize := cfg.Concurrency
		if cdpSession != nil {
			batchSize = 1
		}
		mu.Lock()
		if batchSize > len(queue) {
			batchSize = len(queue)
		}
		if visited+batchSize > cfg.MaxPages {
			batchSize = cfg.MaxPages - visited
		}
		batch := make([]item, batchSize)
		copy(batch, queue[:batchSize])
		queue = queue[batchSize:]
		mu.Unlock()

		var wg sync.WaitGroup
		for _, it := range batch {
			wg.Add(1)
			go func(target item) {
				defer wg.Done()
				var links []string
				if cdpSession != nil {
					links = cdpSession.visit(ctx, target.url)
				} else {
					links = visitViaSender(ctx, sender, target.url, onFlow)
				}

				mu.Lock()
				visited++
				if target.depth < cfg.MaxDepth {
					baseU, _ := url.Parse(target.url)
					for _, rawLink := range links {
						resolved := resolveCandidateURL(baseU, rawLink)
						if resolved == "" || seen[resolved] || !urlMatcher(resolved) {
							continue
						}
						seen[resolved] = true
						discovered = append(discovered, resolved)
						queue = append(queue, item{url: resolved, depth: target.depth + 1})
					}
				}
				mu.Unlock()
				emit(target.url, "running")
			}(it)
		}
		wg.Wait()
	}

	emit("", "completed")
	return Result{Visited: visited, URLs: discovered, Mode: mode}, nil
}

func visitViaSender(ctx context.Context, sender *proxy.Sender, targetURL string, onFlow func(*proxy.Flow)) []string {
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" {
		return nil
	}
	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}
	raw := []byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: VEXAR-Crawler/1.0\r\nAccept: text/html,application/xhtml+xml,application/json,*/*\r\n\r\n", uri, u.Host))
	f := sender.Send(ctx, raw, u.Scheme, u.Host)
	if onFlow != nil && f != nil {
		onFlow(f)
	}
	if f == nil || f.Error != "" {
		return nil
	}
	body := f.Response.DecodedBodyString()
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	var links []string
	if strings.Contains(ct, "html") || strings.Contains(strings.ToLower(body), "<html") || strings.Contains(strings.ToLower(body), "<a ") {
		links = append(links, extractHTMLLinks(body)...)
	}
	links = append(links, extractJSLinks(body)...)
	if loc := f.Response.Headers.Get("Location"); loc != "" {
		links = append(links, loc)
	}
	return links
}

func extractHTMLLinks(body string) []string {
	var out []string
	tok := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := tok.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.StartTagToken || tt == html.SelfClosingTagToken {
			t := tok.Token()
			for _, a := range t.Attr {
				switch strings.ToLower(a.Key) {
				case "href", "src", "action", "data-url", "formaction":
					if v := strings.TrimSpace(a.Val); v != "" {
						out = append(out, v)
					}
				}
			}
		}
	}
	return out
}

func extractJSLinks(body string) []string {
	var out []string
	for _, m := range jsEndpointRe.FindAllStringSubmatch(body, 200) {
		if len(m) >= 2 {
			out = append(out, m[1])
		}
	}
	return out
}

func resolveCandidateURL(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "javascript:") || strings.HasPrefix(strings.ToLower(raw), "mailto:") || strings.HasPrefix(strings.ToLower(raw), "data:") {
		return ""
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	resolved.Fragment = ""
	return resolved.String()
}

type cdpBrowser struct {
	cmd        *exec.Cmd
	profileDir string
	wsURL      string
	seq        int64
}

func startHeadlessCDP(ca *cert.Authority, proxyAddr string) (*cdpBrowser, error) {
	b, err := launcher.Find()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	profileDir, err := os.MkdirTemp("", "vexar-crawl-*")
	if err != nil {
		return nil, err
	}
	args := []string{
		"--headless=new",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"--user-data-dir=" + profileDir,
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--proxy-server=http://" + proxyAddr,
		"--proxy-bypass-list=<-loopback>",
	}
	if ca != nil {
		if keys, err := launcher.TrustedKeys(ca); err == nil && keys != "" {
			args = append(args, "--ignore-certificate-errors-spki-list="+keys)
		}
	}
	args = append(args, "about:blank")
	cmd := exec.Command(b.Path, args...)
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(profileDir)
		return nil, err
	}

	var wsURL string
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", port))
		if err == nil {
			var pages []struct {
				Type                 string `json:"type"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&pages)
			_ = resp.Body.Close()
			for _, p := range pages {
				if p.Type == "page" && p.WebSocketDebuggerURL != "" {
					wsURL = p.WebSocketDebuggerURL
					break
				}
			}
			if wsURL != "" {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if wsURL == "" {
		_ = cmd.Process.Kill()
		_ = os.RemoveAll(profileDir)
		return nil, errors.New("crawler: CDP debugger port did not become ready")
	}
	return &cdpBrowser{cmd: cmd, profileDir: profileDir, wsURL: wsURL}, nil
}

func (c *cdpBrowser) close() {
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
	}
	if c.profileDir != "" {
		_ = os.RemoveAll(c.profileDir)
	}
}

func (c *cdpBrowser) visit(ctx context.Context, targetURL string) []string {
	ws, err := websocket.Dial(c.wsURL, "", "http://127.0.0.1")
	if err != nil {
		return nil
	}
	defer ws.Close()
	_ = ws.SetDeadline(time.Now().Add(10 * time.Second))

	sendCmd := func(method string, params map[string]any) {
		c.seq++
		payload, _ := json.Marshal(map[string]any{"id": c.seq, "method": method, "params": params})
		_, _ = ws.Write(payload)
	}
	sendCmd("Page.enable", nil)
	sendCmd("Runtime.enable", nil)
	sendCmd("Page.navigate", map[string]any{"url": targetURL})

	// Allow network/DOM hydration settle window within context.
	wait := time.NewTimer(900 * time.Millisecond)
	select {
	case <-ctx.Done():
		wait.Stop()
		return nil
	case <-wait.C:
	}

	c.seq++
	evalID := c.seq
	expr := `JSON.stringify([...document.querySelectorAll('a[href],form[action],script[src],iframe[src]')].map(e=>e.href||e.action||e.src).filter(Boolean))`
	msg, _ := json.Marshal(map[string]any{"id": evalID, "method": "Runtime.evaluate", "params": map[string]any{"expression": expr, "returnByValue": true}})
	_, _ = ws.Write(msg)

	buf := make([]byte, 128<<10)
	for {
		n, err := ws.Read(buf)
		if err != nil {
			if err != io.EOF {
				break
			}
			break
		}
		var reply struct {
			ID     int64 `json:"id"`
			Result struct {
				Result struct {
					Value string `json:"value"`
				} `json:"result"`
			} `json:"result"`
		}
		if json.Unmarshal(buf[:n], &reply) == nil && reply.ID == evalID && reply.Result.Result.Value != "" {
			var links []string
			_ = json.Unmarshal([]byte(reply.Result.Result.Value), &links)
			return links
		}
	}
	return nil
}
