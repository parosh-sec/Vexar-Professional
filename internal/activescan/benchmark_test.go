package activescan

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type benchCase struct {
	name      string
	checkID   string
	path      string
	raw       string
	attacker  string
	wantTitle string
	wantTP    bool
}

func benchmarkCorpusServer() *httptest.Server {
	mux := http.NewServeMux()

	// 1. SQLi (error-based vs safe)
	mux.HandleFunc("/vuln/sqli", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") || strings.Contains(q, `"`) {
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
			return
		}
		fmt.Fprint(w, "<html>items: 3</html>")
	})
	mux.HandleFunc("/safe/sqli", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>items: 3</html>")
	})

	// 2. Reflected XSS (unescaped vs HTML-escaped)
	mux.HandleFunc("/vuln/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><p>%s</p></html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/safe/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><p>%s</p></html>", html.EscapeString(r.URL.Query().Get("q")))
	})

	// 3. Path traversal
	mux.HandleFunc("/vuln/traversal", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("file")
		if strings.Contains(p, "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:/usr/sbin:/usr/sbin/nologin\n")
			return
		}
		fmt.Fprint(w, "welcome")
	})
	mux.HandleFunc("/safe/traversal", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "welcome")
	})

	// 4. SSTI ({{expr}} eval vs literal echo)
	mux.HandleFunc("/vuln/ssti", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("name")
		v = strings.ReplaceAll(v, "{{7*7}}", "49")
		if strings.Contains(v, "{{") && strings.Contains(v, "*") && strings.Contains(v, "}}") {
			v = evalSimpleMulExpr(v)
		}
		fmt.Fprintf(w, "hello %s", v)
	})
	mux.HandleFunc("/safe/ssti", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s", html.EscapeString(r.URL.Query().Get("name")))
	})

	// 5. Command injection
	mux.HandleFunc("/vuln/cmd", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("host")
		if strings.Contains(v, "id") || strings.Contains(v, "expr") || strings.Contains(v, "echo") {
			fmt.Fprint(w, "uid=0(root) gid=0(root) groups=0(root)\n")
			return
		}
		fmt.Fprint(w, "PING ok")
	})
	mux.HandleFunc("/safe/cmd", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "PING ok")
	})

	// 6. CRLF header injection
	mux.HandleFunc("/vuln/crlf", func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery
		if decoded, err := url.QueryUnescape(raw); err == nil && (strings.Contains(decoded, "\r\n") || strings.Contains(decoded, "\n")) {
			// Simulate vulnerable proxy/app reflecting header split on raw connection via Set-Cookie header hint.
			for _, part := range strings.Split(decoded, "\n") {
				part = strings.TrimSpace(strings.TrimPrefix(part, "next="))
				if strings.HasPrefix(strings.ToLower(part), "x-vx-") || strings.HasPrefix(strings.ToLower(part), "set-cookie:") {
					if k, val, ok := strings.Cut(part, ":"); ok {
						w.Header().Add(strings.TrimSpace(k), strings.TrimSpace(val))
					}
				}
			}
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/safe/crlf", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})

	// 7. Open Redirect
	mux.HandleFunc("/vuln/redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next != "" {
			w.Header().Set("Location", next)
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	})
	mux.HandleFunc("/safe/redirect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/dashboard")
		w.WriteHeader(http.StatusFound)
	})

	// 8. Host Header Injection
	mux.HandleFunc("/vuln/host", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a href="https://%s/reset?t=1">reset</a>`, r.Host)
	})
	mux.HandleFunc("/safe/host", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="https://app.example.com/reset?t=1">reset</a>`)
	})

	// 9. XXE
	mux.HandleFunc("/vuln/xxe", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "<!ENTITY") && strings.Contains(string(b), "file:///etc/passwd") {
			fmt.Fprint(w, "<result>root:x:0:0:root:/root:/bin/bash</result>")
			return
		}
		fmt.Fprint(w, "<result>ok</result>")
	})
	mux.HandleFunc("/safe/xxe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<result>ok</result>")
	})

	// 10. SSRF (internal metadata leak)
	mux.HandleFunc("/vuln/ssrf", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if strings.Contains(target, "169.254.169.254") {
			fmt.Fprint(w, "ami-id\ninstance-id\nlocal-hostname\npublic-ipv4\n")
			return
		}
		fmt.Fprint(w, "fetched")
	})
	mux.HandleFunc("/safe/ssrf", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "fetched")
	})

	return httptest.NewServer(mux)
}

func evalSimpleMulExpr(s string) string {
	start := strings.Index(s, "{{")
	end := strings.Index(s, "}}")
	if start < 0 || end <= start+2 {
		return s
	}
	inner := strings.TrimSpace(s[start+2 : end])
	var a, b int
	if _, err := fmt.Sscanf(inner, "%d*%d", &a, &b); err == nil {
		return s[:start] + fmt.Sprintf("%d", a*b) + s[end+2:]
	}
	return s
}

func TestActiveScanTPFPBenchmark(t *testing.T) {
	srv := benchmarkCorpusServer()
	defer srv.Close()

	cases := []benchCase{
		{name: "sqli_tp", checkID: "sqli", path: "/vuln/sqli?q=hello", wantTitle: "sql", wantTP: true},
		{name: "sqli_fp", checkID: "sqli", path: "/safe/sqli?q=hello", wantTitle: "sql", wantTP: false},
		{name: "xss_tp", checkID: "xss_reflected", path: "/vuln/xss?q=hello", wantTitle: "cross-site", wantTP: true},
		{name: "xss_fp", checkID: "xss_reflected", path: "/safe/xss?q=hello", wantTitle: "cross-site", wantTP: false},
		{name: "traversal_tp", checkID: "path_traversal", path: "/vuln/traversal?file=index.html", wantTitle: "traversal", wantTP: true},
		{name: "traversal_fp", checkID: "path_traversal", path: "/safe/traversal?file=index.html", wantTitle: "traversal", wantTP: false},
		{name: "ssti_tp", checkID: "ssti", path: "/vuln/ssti?name=alice", wantTitle: "template", wantTP: true},
		{name: "ssti_fp", checkID: "ssti", path: "/safe/ssti?name=alice", wantTitle: "template", wantTP: false},
		{name: "cmd_tp", checkID: "cmd_injection", path: "/vuln/cmd?host=127.0.0.1", wantTitle: "command", wantTP: true},
		{name: "cmd_fp", checkID: "cmd_injection", path: "/safe/cmd?host=127.0.0.1", wantTitle: "command", wantTP: false},
		{name: "crlf_tp", checkID: "crlf_injection", path: "/vuln/crlf?next=home", wantTitle: "header injection", wantTP: true},
		{name: "crlf_fp", checkID: "crlf_injection", path: "/safe/crlf?next=home", wantTitle: "header injection", wantTP: false},
		{name: "redir_tp", checkID: "open_redirect", path: "/vuln/redirect?next=/home", attacker: "evil.example.test", wantTitle: "redirect", wantTP: true},
		{name: "redir_fp", checkID: "open_redirect", path: "/safe/redirect?next=/home", attacker: "evil.example.test", wantTitle: "redirect", wantTP: false},
		{name: "host_tp", checkID: "host_header_injection", path: "/vuln/host", attacker: "evil.example.test", wantTitle: "host header", wantTP: true},
		{name: "host_fp", checkID: "host_header_injection", path: "/safe/host", attacker: "evil.example.test", wantTitle: "host header", wantTP: false},
		{name: "xxe_tp", checkID: "xxe", path: "/vuln/xxe", raw: "POST /vuln/xxe HTTP/1.1\r\nHost: %s\r\nContent-Type: application/xml\r\nContent-Length: 14\r\n\r\n<r><a>hi</a></r>", wantTitle: "xml external entity", wantTP: true},
		{name: "xxe_fp", checkID: "xxe", path: "/safe/xxe", raw: "POST /safe/xxe HTTP/1.1\r\nHost: %s\r\nContent-Type: application/xml\r\nContent-Length: 14\r\n\r\n<r><a>hi</a></r>", wantTitle: "xml external entity", wantTP: false},
		{name: "ssrf_tp", checkID: "ssrf", path: "/vuln/ssrf?url=https://example.com/", attacker: "evil.example.test", wantTitle: "request forgery", wantTP: true},
		{name: "ssrf_fp", checkID: "ssrf", path: "/safe/ssrf?url=https://example.com/", attacker: "evil.example.test", wantTitle: "request forgery", wantTP: false},
	}

	var tp, fn, fp, tn int
	startAll := time.Now()
	host := strings.TrimPrefix(srv.URL, "http://")
	for _, tc := range cases {
		t0 := time.Now()
		seed := seedFor(t, srv, tc.path)
		if tc.raw != "" {
			seed.Raw = []byte(fmt.Sprintf(tc.raw, host))
		}
		findings := runScanCfg(t, seed, Config{
			Preset:       "balanced",
			Checks:       []string{tc.checkID},
			AttackerHost: tc.attacker,
		}, nil)
		hit := false
		for _, f := range findings {
			if strings.Contains(strings.ToLower(f.Title), tc.wantTitle) {
				hit = true
				break
			}
		}
		dur := time.Since(t0).Round(time.Millisecond)
		switch {
		case tc.wantTP && hit:
			tp++
			t.Logf("[PASS TP] %-14s hit=%v (%v)", tc.name, hit, dur)
		case tc.wantTP && !hit:
			fn++
			t.Errorf("[MISS FN] %-14s check=%s expected finding containing %q, got %+v", tc.name, tc.checkID, tc.wantTitle, findings)
		case !tc.wantTP && hit:
			fp++
			t.Errorf("[FAIL FP] %-14s check=%s unexpected finding on safe control: %+v", tc.name, tc.checkID, findings)
		default:
			tn++
			t.Logf("[PASS TN] %-14s hit=%v (%v)", tc.name, hit, dur)
		}
	}
	t.Logf("Benchmark summary: TP=%d FN=%d FP=%d TN=%d total=%v", tp, fn, fp, tn, time.Since(startAll).Round(time.Millisecond))
}
