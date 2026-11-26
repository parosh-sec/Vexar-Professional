package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
)

// builtinHost is the hostname the proxy answers itself: browsing to
// http://vexar/ through the proxy shows a status page and offers the root CA
// for download. Such requests are neither forwarded nor recorded.
const builtinHost = "vexar"

// serveBuiltinIfTargeted answers requests addressed to the proxy itself and
// reports whether it did. That covers absolute-form requests for http://vexar/
// (a browser routed through the proxy) and origin-form requests, which only
// arrive when something talks to the listener directly rather than through it.
func (p *Proxy) serveBuiltinIfTargeted(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Host == "" {
		// Origin-form is never a proxy request. Answer only when the Host header
		// names this machine; anything else (e.g. a DNS-rebound page) must not be
		// relayed onward.
		if !p.isOwnHost(r.Host) {
			http.Error(w, "VEXAR is an HTTP proxy: configure your browser to use it instead of requesting it directly.", http.StatusBadRequest)
			return true
		}
		p.serveBuiltin(w, r, false)
		return true
	}
	if isBuiltinAuthority(r.URL.Host) {
		p.serveBuiltin(w, r, true)
		return true
	}
	return false
}

// isBuiltinAuthority reports whether a request targets the proxy's own name.
func isBuiltinAuthority(authority string) bool {
	return strings.EqualFold(hostOnly(authority), builtinHost)
}

// serveBuiltinTunnel answers a request that came through a CONNECT tunnel to
// the proxy's own name. Over TLS (https://vexar/) the browser only gets an
// answer if it trusts VEXAR's certificate, which is how the extension and the
// status page tell whether HTTPS interception will work.
func (p *Proxy) serveBuiltinTunnel(conn net.Conn, req *http.Request) error {
	rec := &bufferedResponse{header: http.Header{}, code: http.StatusOK}
	p.serveBuiltin(rec, req, true)
	resp := &http.Response{
		StatusCode: rec.code, ProtoMajor: 1, ProtoMinor: 1,
		Header: rec.header, Body: io.NopCloser(&rec.body),
		ContentLength: int64(rec.body.Len()), Request: req,
	}
	return resp.Write(conn)
}

// bufferedResponse collects a handler's response so it can be written onto a
// raw tunnel connection.
type bufferedResponse struct {
	header http.Header
	code   int
	wrote  bool
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(code int) {
	if !b.wrote {
		b.code, b.wrote = code, true
	}
}

func (b *bufferedResponse) Write(data []byte) (int, error) {
	b.wrote = true
	return b.body.Write(data)
}

func (p *Proxy) isOwnHost(hostport string) bool {
	h := strings.ToLower(hostOnly(hostport))
	switch h {
	case builtinHost, "localhost", "127.0.0.1", "::1":
		return true
	}
	listen := hostOnly(p.Addr())
	return listen != "" && listen != "0.0.0.0" && listen != "::" && h == strings.ToLower(listen)
}

// serveBuiltin renders the proxy's own pages. proxied is true when the request
// came through the proxy (the browser is routed via VEXAR).
func (p *Proxy) serveBuiltin(w http.ResponseWriter, r *http.Request, proxied bool) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/status":
		// VEXAR's own page checks https://vexar/status to see whether this
		// browser trusts the certificate.
		if origin := r.Header.Get("Origin"); origin == "http://"+builtinHost || origin == "https://"+builtinHost {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vexar":   true,
			"proxied": proxied,
			"listen":  p.Addr(),
		})
	case "/cert", "/vexar-ca.crt":
		activeCA := p.getCA()
		if activeCA == nil {
			http.Error(w, "no certificate authority configured", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="vexar-ca.crt"`)
		_, _ = w.Write(activeCA.RootCertPEM())
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, builtinPage(proxied, p.Addr()))
	default:
		http.NotFound(w, r)
	}
}

func builtinPage(proxied bool, addr string) string {
	status := `<p class="ok">&#10003; This browser is routed through VEXAR.</p>`
	if !proxied {
		status = `<p class="warn">VEXAR is running, but this page was opened directly. Point your browser's HTTP and HTTPS proxy at <code>` +
			html.EscapeString(addr) + `</code>, or switch it on with the VEXAR browser extension.</p>`
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>VEXAR</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{margin:0;background:#0f1117;color:#e1e4ea;font:15px/1.55 -apple-system,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:660px;margin:48px auto;padding:0 20px}
h1{display:flex;align-items:center;gap:10px;color:#6c8aff;letter-spacing:.5px;font-size:24px;margin:0 0 4px}
.sub{color:#7a8194;margin:0 0 24px}
.ok{color:#22c55e}.warn{color:#eab308}
code{background:#1e2130;padding:1px 6px;border-radius:4px}
a.btn{display:inline-block;background:#6c8aff;color:#fff;font-weight:600;text-decoration:none;padding:9px 16px;border-radius:6px;margin:8px 0 20px}
h2{font-size:15px;margin:22px 0 6px}
ul{padding-left:20px;margin:0}li{margin:4px 0}
.dim{color:#7a8194;font-size:13px;margin-top:28px}
.dim-inline{color:#7a8194}
</style></head><body><main>
<h1><svg viewBox="0 0 24 24" width="28" height="28" aria-hidden="true"><path d="M12 2.2l8 3.2v6.1c0 4.9-3.3 8.9-8 10.3-4.7-1.4-8-5.4-8-10.3V5.4l8-3.2z" fill="none" stroke="#6c8aff" stroke-width="1.6" stroke-linejoin="round"/><path d="M7.7 8.2l4.3 8 4.3-8" fill="none" stroke="#8b5cf6" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>VEXAR</h1>
<p class="sub">intercepting proxy</p>
` + status + `
<p id="https-check" class="dim-inline">Checking whether this browser trusts VEXAR&rsquo;s certificate&hellip;</p>
<h2>Intercept HTTPS: trust the VEXAR root certificate</h2>
<a class="btn" href="/cert">Download CA certificate</a>
<ul>
<li><b>macOS</b> &mdash; easiest: in the VEXAR app, click <i>Trust certificate</i> (or <i>CA / Settings &rarr; Install on this Mac</i>) and approve with Touch ID or your password. Double-clicking <code>vexar-ca.crt</code> only adds it to the keychain: you then still have to open &ldquo;VEXAR Root CA&rdquo; in Keychain Access and set <i>Trust &rarr; When using this certificate</i> to <i>Always Trust</i>.</li>
<li><b>Linux (Debian / Kali)</b> &mdash; easiest: click <i>Install on this system</i> in <i>CA / Settings</i>. Manually: copy <code>vexar-ca.crt</code> to <code>/usr/local/share/ca-certificates/</code> and run <code>sudo update-ca-certificates</code>, then import it into your browser's certificate store (Firefox uses its own).</li>
<li><b>Windows</b> &mdash; open <code>vexar-ca.crt</code> &rarr; <i>Install Certificate</i> &rarr; <i>Current User</i> &rarr; place it in <i>Trusted Root Certification Authorities</i>.</li>
<li><b>Firefox</b> &mdash; <i>Settings &rarr; Privacy &amp; Security &rarr; Certificates &rarr; View Certificates &rarr; Authorities &rarr; Import</i>, and tick &ldquo;Trust this CA to identify websites&rdquo;.</li>
<li><b>Chrome / Edge on Linux</b> &mdash; <i>Settings &rarr; Privacy and security &rarr; Security &rarr; Manage certificates &rarr; Authorities &rarr; Import</i>.</li>
</ul>
<p class="dim">Remove the certificate from your trust store when you are done testing. Use VEXAR only against systems you are authorised to test.</p>
</main>
<script>
(function () {
  var el = document.getElementById("https-check");
  var ctrl = new AbortController();
  setTimeout(function () { ctrl.abort(); }, 4000);
  // https://vexar/ is answered by VEXAR itself, so the request succeeds only if
  // this browser trusts VEXAR's certificate.
  fetch("https://vexar/status", { cache: "no-store", signal: ctrl.signal })
    .then(function (r) { if (!r.ok) throw new Error(r.status); })
    .then(function () {
      el.className = "ok";
      el.textContent = "\u2713 HTTPS works: this browser trusts VEXAR\u2019s certificate.";
    })
    .catch(function () {
      el.className = "warn";
      el.textContent = "\u2717 This browser doesn\u2019t trust VEXAR\u2019s certificate yet, so HTTPS sites show warnings. Follow the steps below.";
    });
})();
</script>
</body></html>`
}
