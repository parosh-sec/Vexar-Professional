package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/launcher"
	"github.com/vexar/vexar/internal/proxy"
)

func TestPersistentCDPRuntimeDOMTaintAndSPADiscovery(t *testing.T) {
	if _, err := launcher.Find(); err != nil {
		t.Skipf("no Chromium browser binary available: %v", err)
	}

	spa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/spa-config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"2.2"}`))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><html><body>
<div id="out"></div>
<button data-route="/spa-dashboard" onclick="history.pushState({}, '', '/spa-dashboard')">Go</button>
<script>
  const sp = new URLSearchParams(location.search);
  const v = sp.get("vxdom");
  if (v) {
    document.getElementById("out").innerHTML = "<span>" + v + "</span>";
  }
  if (location.search.indexOf("vexar_pp_canary") !== -1) {
    Object.prototype.vexar_pp_canary = "1";
  }
  window.addEventListener("message", function(ev) {
    document.getElementById("out").textContent = ev.data;
  });
  fetch("/api/spa-config").catch(()=>{});
</script>
</body></html>`))
		}
	}))
	defer spa.Close()

	ca, err := cert.NewAuthority(t.TempDir())
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	p, err := proxy.New(proxy.Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := p.Start(); err != nil {
		t.Fatalf("p.Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = p.Stop(stopCtx)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	res, err := Crawl(ctx, Config{
		SeedURL:          spa.URL + "/",
		MaxDepth:         1,
		MaxPages:         4,
		UseBrowser:       true,
		ProxyAddr:        p.Addr(),
		CA:               ca,
		InsecureUpstream: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Mode != "browser-cdp" {
		t.Fatalf("expected browser-cdp mode, got %q (urls=%v)", res.Mode, res.URLs)
	}

	var sawSPARoute, sawDOMXSS, sawPostMsg, sawProto bool
	for _, u := range res.URLs {
		if strings.Contains(u, "/api/spa-config") || strings.Contains(u, "/spa-dashboard") {
			sawSPARoute = true
		}
	}
	for _, df := range res.Findings {
		switch df.Kind {
		case "dom_xss":
			sawDOMXSS = true
		case "postmessage":
			sawPostMsg = true
		case "prototype_pollution":
			sawProto = true
		}
	}
	if !sawSPARoute || !sawDOMXSS || !sawPostMsg || !sawProto {
		t.Fatalf("missing CDP findings/routes: spa=%v xss=%v postMsg=%v proto=%v urls=%v findings=%+v",
			sawSPARoute, sawDOMXSS, sawPostMsg, sawProto, res.URLs, res.Findings)
	}
	// Verify DOM crawl respects out-of-scope boundary.
	for _, u := range res.URLs {
		if strings.Contains(u, "evil.invalid") {
			t.Fatalf("crawler followed out-of-scope URL: %s", u)
		}
	}
}

func TestCrawlAbortedPreservesCDPFindings(t *testing.T) {
	if _, err := launcher.Find(); err != nil {
		t.Skipf("no Chromium browser binary available: %v", err)
	}

	spa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><body>
<div id="out"></div>
<a href="/page2">Next</a>
<script>
  const sp = new URLSearchParams(location.search);
  const v = sp.get("vxdom");
  if (v) document.getElementById("out").innerHTML = "<span>" + v + "</span>";
</script>
</body></html>`))
	}))
	defer spa.Close()

	ca, err := cert.NewAuthority(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(proxy.Config{Addr: "127.0.0.1:0", CA: ca, InsecureUpstream: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop(t.Context())

	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()

	res, err := Crawl(ctx, Config{
		SeedURL:          spa.URL + "/",
		MaxDepth:         1,
		MaxPages:         5,
		UseBrowser:       true,
		ProxyAddr:        p.Addr(),
		CA:               ca,
		InsecureUpstream: true,
		OnVisit: func(ev VisitEvent) {
			cancel() // abort right after first page
		},
	}, nil, nil)
	if err == nil {
		t.Fatal("expected context cancellation error on aborted crawl")
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected DOM taint findings captured before abort to be returned, got 0")
	}
}
