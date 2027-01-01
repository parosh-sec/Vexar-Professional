package activescan

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// vulnerableServer simulates a string-concatenated SQL query:
//
//	' AND '1'='1  -> rows       ' AND '1'='2 -> no rows
//	any other '   -> MySQL syntax error page
//
// /safe always returns the same page (false-positive guard).
func vulnerableServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(q, `' AND '1'='2`):
			fmt.Fprint(w, "<html>results: 0 items</html>")
		case strings.Contains(q, `' AND '1'='1`):
			fmt.Fprint(w, "<html>results for you: 3 items found</html>")
		case strings.Contains(q, "'"):
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
		default:
			fmt.Fprint(w, "<html>results for you: 3 items found</html>")
		}
	})
	// /boolonly never errors on quotes; only the boolean pair diverges.
	mux.HandleFunc("/boolonly", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(q, `' AND '1'='2`) {
			fmt.Fprint(w, "<html>results: 0 items</html>")
		} else {
			fmt.Fprint(w, "<html>results for you: 3 items found</html>")
		}
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>results: 3 items found</html>")
	})
	return httptest.NewServer(mux)
}

func seedFor(t *testing.T, srv *httptest.Server, path string) SeedRequest {
	t.Helper()
	host := strings.TrimPrefix(srv.URL, "http://")
	raw := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
}

func runScan(t *testing.T, seed SeedRequest, preset string) []scanner.Finding {
	t.Helper()
	var findings []scanner.Finding
	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 4, RequestsPerSec: 0}),
		OnFinding: func(f scanner.Finding) {
			findings = append(findings, f)
		},
	}
	task := &Task{}
	cfg := Config{Preset: preset, Concurrency: 4}
	r.Run(context.Background(), task, cfg, []SeedRequest{seed})
	if task.Status != "done" {
		t.Fatalf("scan status = %q (err %q)", task.Status, task.Error)
	}
	return findings
}

func TestDiscoverPointsQueryAndPath(t *testing.T) {
	raw := []byte("GET /item/42/detail?q=hello&page=2 HTTP/1.1\r\nHost: example.com\r\n\r\n")
	pts := DiscoverPoints(raw)
	var names []string
	for _, p := range pts {
		names = append(names, p.Location+":"+p.Name+"="+p.BaseValue)
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"query:q=hello", "query:page=2", "path:path[0]=item", "path:path[1]=42"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing point %q in %q", want, joined)
		}
	}
	// Render replaces exactly the span.
	for _, p := range pts {
		if p.Name == "q" {
			out := string(RenderPoint(raw, p, "PAYLOAD"))
			if !strings.Contains(out, "q=PAYLOAD&page=2") {
				t.Errorf("render wrong: %q", out)
			}
		}
	}
}

func TestDiscoverPointsFormAndJSON(t *testing.T) {
	form := []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\nuser=bob&pass=x1")
	pts := DiscoverPoints(form)
	found := map[string]bool{}
	for _, p := range pts {
		found[p.Location+":"+p.Name] = true
	}
	if !found["form:user"] || !found["form:pass"] {
		t.Errorf("form points missing: %+v", pts)
	}

	js := []byte("POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{\"user\":\"bob\",\"id\":42}")
	pts = DiscoverPoints(js)
	found = map[string]bool{}
	for _, p := range pts {
		found[p.Location+":"+p.Name] = true
		if p.Name == "id" && p.BaseValue != "42" {
			t.Errorf("json numeric base = %q", p.BaseValue)
		}
	}
	if !found["json:user"] || !found["json:id"] {
		t.Errorf("json points missing: %+v", pts)
	}
}

func TestSQLiDetectedAndSafeEndpointClean(t *testing.T) {
	srv := vulnerableServer()
	defer srv.Close()

	findings := runScan(t, seedFor(t, srv, "/search?q=hello"), "balanced")
	if len(findings) == 0 {
		t.Fatal("expected SQLi finding on vulnerable endpoint")
	}
	f := findings[0]
	if f.Title != "SQL injection" || f.Severity != scanner.High || f.Kind != "active" {
		t.Errorf("unexpected finding: %+v", f)
	}
	if f.Confidence != "firm" && f.Confidence != "certain" {
		t.Errorf("expected firm/certain confidence, got %q (%s)", f.Confidence, f.Detail)
	}

	// Boolean-only endpoint: finding must come from the differential pair,
	// proving append-probes survive wire encoding (spaces/quotes).
	boolFindings := runScan(t, seedFor(t, srv, "/boolonly?q=hello"), "balanced")
	boolFound := false
	for _, bf := range boolFindings {
		if strings.Contains(bf.Detail, "Boolean differential") {
			boolFound = true
		}
	}
	if !boolFound {
		t.Errorf("expected boolean-differential SQLi finding on /boolonly, got %+v", boolFindings)
	}

	clean := runScan(t, seedFor(t, srv, "/safe?q=hello"), "balanced")
	if len(clean) != 0 {
		t.Errorf("expected no findings on safe endpoint, got %+v", clean)
	}
}

func TestSQLiTimeAnalysis(t *testing.T) {
	mkFlow := func(body string) *proxy.Flow {
		return &proxy.Flow{StatusCode: 200, Response: proxy.Message{Body: []byte(body)}}
	}
	base := &ProbeResult{Payload: "hello", Flow: mkFlow("results: 3 items"), Duration: 10 * time.Millisecond}
	sleep := &ProbeResult{Payload: `' AND SLEEP(5)-- -`, Flow: mkFlow("results: 3 items"), Duration: 5200 * time.Millisecond}
	// Aligned with sqliCheck.Groups: time group is index 5.
	groups := [][]*ProbeResult{nil, nil, nil, nil, nil, {sleep}}
	a := analyzeSQLi(base, sqliCheck.Groups, Config{}, groups, InsertionPoint{Location: "query", Name: "q"})
	if a == nil || !a.Found {
		t.Fatalf("expected time-based finding, got %+v", a)
	}
	// Baseline already slow -> no finding.
	slowBase := &ProbeResult{Payload: "hello", Flow: mkFlow("results"), Duration: 5 * time.Second}
	if a := analyzeSQLi(slowBase, sqliCheck.Groups, Config{}, groups, InsertionPoint{Location: "query", Name: "q"}); a != nil && a.Found {
		t.Errorf("slow baseline must not produce a time finding")
	}
}

func TestRunnerCancelledContextStops(t *testing.T) {
	srv := vulnerableServer()
	defer srv.Close()
	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled before launch
	task := &Task{}
	r.Run(ctx, task, Config{Preset: "balanced", Concurrency: 2}, []SeedRequest{seedFor(t, srv, "/search?q=hello")})
	if task.Status != "stopped" {
		t.Errorf("cancelled run status = %q, want stopped", task.Status)
	}
}

func TestRunnerRespectsRequestsPerSecond(t *testing.T) {
	srv := vulnerableServer()
	defer srv.Close()
	var findings []scanner.Finding
	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 8, RequestsPerSec: 50}), // 20ms gaps
		OnFinding: func(f scanner.Finding) {
			findings = append(findings, f)
		},
	}
	start := time.Now()
	task := &Task{}
	r.Run(context.Background(), task, Config{Preset: "lightweight", Concurrency: 8}, []SeedRequest{seedFor(t, srv, "/safe?q=hello")})
	elapsed := time.Since(start)
	// Lightweight on /safe sends baseline + 9 probes = 10 paced sends at
	// 50 rps -> at least ~9 gaps * 20ms = 180ms of pacing.
	if elapsed < 150*time.Millisecond {
		t.Errorf("pacing not enforced: %d probes finished in %v", task.Done, elapsed)
	}
	if len(findings) != 0 {
		t.Errorf("safe endpoint must stay clean, got %+v", findings)
	}
}

// TestSQLiTimeBasedEndToEnd uses a fixture that really sleeps when it sees
// the SLEEP(5) probe. Takes ~5s by design.
func TestSQLiTimeBasedEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("slow time-based fixture")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, `' AND SLEEP(5)-- -`) {
			time.Sleep(5 * time.Second)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>results: 3 items found</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings := runScan(t, seedFor(t, srv, "/slow?q=hello"), "deep")
	found := false
	for _, f := range findings {
		if strings.Contains(f.Detail, "Time-based SQLi") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a time-based SQLi finding at Deep preset, got %+v", findings)
	}
	// Balanced preset must NOT send time probes.
	quick := runScan(t, seedFor(t, srv, "/slow?q=hello"), "balanced")
	for _, f := range quick {
		if strings.Contains(f.Detail, "Time-based") {
			t.Errorf("time finding leaked into Balanced preset: %+v", f)
		}
	}
}

func TestSQLVariantsBoundedAndSpelled(t *testing.T) {
	vars := sqlVariants()
	if len(vars) < 40 || len(vars) > 60 {
		t.Fatalf("expected ~48 bounded variants, got %d", len(vars))
	}
	has := func(substrs ...string) bool {
		for _, v := range vars {
			ok := true
			for _, s := range substrs {
				if !strings.Contains(v, s) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	}
	if !has("''", "1=1") {
		t.Error("missing doubled-apostrophe variant")
	}
	if !has("'''") {
		t.Error("missing tripled-apostrophe variant")
	}
	// Spelling in file: trailing space before terminator is normalized by
	// the generator; check the /**/ whitespace variant instead.
	if !has("/**/") {
		t.Error("missing /**/ whitespace variant")
	}
	if !has("or") {
		t.Error("missing lowercasekeyword variant")
	}
	if !has("#") && !has("-- -") {
		t.Error("missing comment terminator variants")
	}
	seen := map[string]bool{}
	for _, v := range vars {
		if seen[v] {
			t.Errorf("duplicate variant %q", v)
		}
		seen[v] = true
	}
}

func TestXSSVariantsBounded(t *testing.T) {
	vars := xssVariants()
	if len(vars) < 15 || len(vars) > 30 {
		t.Fatalf("expected ~22 XSS variants, got %d", len(vars))
	}
	joined := strings.Join(vars, "\n")
	for _, want := range []string{"<SVG ONLOAD=", "<svg/onload=", `"><svg`, xssCanaryToken} {
		if !strings.Contains(joined, want) {
			t.Errorf("XSS variants missing %q", want)
		}
	}
}

// xssServer: /reflect reflects verbatim into HTML, /encoded HTML-escapes,
// /json reflects verbatim into a JSON string, /static never reflects.
func xssServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<html>results for %s</html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/encoded", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		esc := strings.ReplaceAll(r.URL.Query().Get("q"), "<", "&lt;")
		esc = strings.ReplaceAll(esc, ">", "&gt;")
		fmt.Fprintf(w, "<html>results for %s</html>", esc)
	})
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"q":%q}`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/static", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>results: 3 items</html>")
	})
	return httptest.NewServer(mux)
}

func runScanCfg(t *testing.T, seed SeedRequest, cfg Config, onCanary func(token, sourceURL, param string)) []scanner.Finding {
	t.Helper()
	var (
		mu       sync.Mutex
		findings []scanner.Finding
	)
	var wrappedOnCanary func(tok, src, param string)
	if onCanary != nil {
		wrappedOnCanary = func(tok, src, param string) {
			mu.Lock()
			onCanary(tok, src, param)
			mu.Unlock()
		}
	}
	r := &Runner{
		Sender:       proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter:      pool.NewLimiter(pool.Spec{Concurrency: 4}),
		OnCanary:     wrappedOnCanary,
		OASTDomain:   cfg.OASTDomain,
		AttackerHost: cfg.AttackerHost,
		OnFinding: func(f scanner.Finding) {
			mu.Lock()
			findings = append(findings, f)
			mu.Unlock()
		},
	}
	task := &Task{}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = 4
	}
	r.Run(context.Background(), task, cfg, []SeedRequest{seed})
	if task.Status != "done" {
		t.Fatalf("scan status = %q", task.Status)
	}
	return findings
}

func findingsByTitle(fs []scanner.Finding, title string) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range fs {
		if f.Title == title {
			out = append(out, f)
		}
	}
	return out
}

func TestXSSReflectedDetectedEncodedClean(t *testing.T) {
	srv := xssServer()
	defer srv.Close()

	var canaries []string
	fs := runScanCfg(t, seedFor(t, srv, "/reflect?q=hello"), Config{Preset: "balanced", Checks: []string{"xss_reflected"}}, func(tok, src, param string) {
		canaries = append(canaries, tok+":"+param)
	})
	xs := findingsByTitle(fs, "Cross-site scripting (reflected)")
	if len(xs) == 0 {
		t.Fatalf("expected reflected XSS finding, got %+v", fs)
	}
	if xs[0].Confidence != "firm" {
		t.Errorf("HTML reflection confidence = %q, want firm (%s)", xs[0].Confidence, xs[0].Detail)
	}
	if len(canaries) == 0 || !strings.Contains(strings.Join(canaries, ","), xssCanaryToken+":q") {
		t.Errorf("stored canary not registered, got %v", canaries)
	}

	enc := runScanCfg(t, seedFor(t, srv, "/encoded?q=hello"), Config{Preset: "balanced", Checks: []string{"xss_reflected"}}, nil)
	if got := findingsByTitle(enc, "Cross-site scripting (reflected)"); len(got) != 0 {
		t.Errorf("encoded reflection must not be flagged, got %+v", got)
	}

	js := runScanCfg(t, seedFor(t, srv, "/json?q=hello"), Config{Preset: "balanced", Checks: []string{"xss_reflected"}}, nil)
	jxs := findingsByTitle(js, "Cross-site scripting (reflected)")
	if len(jxs) == 0 || jxs[0].Confidence != "tentative" {
		t.Errorf("JSON reflection should be tentative only, got %+v", jxs)
	}

	st := runScanCfg(t, seedFor(t, srv, "/static?q=hello"), Config{Preset: "balanced", Checks: []string{"xss_reflected"}}, nil)
	if got := findingsByTitle(st, "Cross-site scripting (reflected)"); len(got) != 0 {
		t.Errorf("static endpoint must stay clean, got %+v", got)
	}
}

func TestSQLiVariantFixture(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/sqlivar", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		// Only the variant spelling (doubled quote + /**/ whitespace)
		// reaches the error path; canonical probes see a normal page.
		if strings.Contains(q, "''") && strings.Contains(q, "/**/") {
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
			return
		}
		fmt.Fprint(w, "<html>results: 3 items found</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fs := runScanCfg(t, seedFor(t, srv, "/sqlivar?q=hello"), Config{Preset: "balanced", Checks: []string{"sqli"}}, nil)
	if got := findingsByTitle(fs, "SQL injection"); len(got) == 0 {
		t.Fatalf("expected SQLi finding via variant payloads, got %+v", fs)
	}
}

// traversalServer simulates a base-dir file handler: names are resolved
// against a virtual public/ directory; escaping it serves marker content.
func traversalServer() *httptest.Server {
	serve := func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "text/plain")
		if strings.Contains(name, "php://filter") {
			fmt.Fprint(w, "PD9waHAgZWNobyAxOw==")
			return
		}
		norm := strings.ReplaceAll(name, "\\", "/")
		depth := 0
		for _, seg := range strings.Split(norm, "/") {
			switch seg {
			case "..":
				depth--
			case "", ".":
			default:
				depth++
			}
		}
		escaped := depth < 0 || strings.HasPrefix(norm, "/") || strings.Contains(norm, ":/")
		if !escaped {
			fmt.Fprint(w, "public file contents")
			return
		}
		switch {
		case strings.Contains(norm, "etc/passwd"), strings.Contains(norm, "etc/shadow"):
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
		case strings.Contains(norm, "win.ini"):
			fmt.Fprint(w, "[extensions]\n; for 16-bit app support\n")
		default:
			fmt.Fprint(w, "file contents here")
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/file", serve)
	mux.HandleFunc("/safefile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "public file contents")
	})
	mux.HandleFunc("/echofile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "not found: %s", r.URL.Query().Get("name"))
	})
	return httptest.NewServer(mux)
}

func TestTraversalVariantsBounded(t *testing.T) {
	vars := traversalVariants()
	if len(vars) < 55 || len(vars) > 85 {
		t.Fatalf("expected ~67 bounded variants, got %d", len(vars))
	}
	joined := strings.Join(vars, "\n")
	for _, want := range []string{
		strings.Repeat("....//", 8) + "etc/passwd",
		strings.Repeat("%2e%2e%2f", 4) + "windows/win.ini",
		strings.Repeat("../", 3) + "etc/shadow",
		strings.Repeat("%252e%252e%252f", 4) + "etc/passwd",
		"php://filter/convert.base64-encode/resource=index.php",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("traversal variants missing %q", want)
		}
	}
	seen := map[string]bool{}
	for _, v := range vars {
		if seen[v] {
			t.Errorf("duplicate traversal variant %q", v)
		}
		seen[v] = true
	}
}

func TestTraversalDetectedAndGuards(t *testing.T) {
	srv := traversalServer()
	defer srv.Close()
	cfg := Config{Preset: "balanced", Checks: []string{"path_traversal"}}

	fs := runScanCfg(t, seedFor(t, srv, "/file?name=report.txt"), cfg, nil)
	hits := findingsByTitle(fs, "File path traversal")
	if len(hits) == 0 {
		t.Fatalf("expected traversal finding on vulnerable handler, got %+v", fs)
	}
	if hits[0].Confidence != "firm" && hits[0].Confidence != "certain" {
		t.Errorf("confidence = %q (%s)", hits[0].Confidence, hits[0].Detail)
	}

	for _, path := range []string{"/safefile?name=report.txt", "/echofile?name=report.txt"} {
		clean := runScanCfg(t, seedFor(t, srv, path), cfg, nil)
		if got := findingsByTitle(clean, "File path traversal"); len(got) != 0 {
			t.Errorf("%s must stay clean (echo/static guard), got %+v", path, got)
		}
	}

	// Baseline already exposing the marker must not count as evidence.
	mk := func(body string) *ProbeResult {
		return &ProbeResult{Flow: &proxy.Flow{StatusCode: 200, Response: proxy.Message{Body: []byte(body)}}}
	}
	base := mk("root:x:0:0:root:/root:/bin/bash")
	probe := mk("root:x:0:0:root:/root:/bin/bash")
	groups := [][]*ProbeResult{{probe}}
	if a := analyzeTraversal(base, traversalCheck.Groups, Config{}, groups, InsertionPoint{Location: "query", Name: "name"}); a != nil && a.Found {
		t.Errorf("baseline-exposed marker must not be reported")
	}
}

// sstiServer simulates a template engine that evaluates arithmetic in
// {{ }} / ${ } / #{ } / <%= %> expressions. /sstistatic's page legitimately
// contains a product-shaped number (baseline-collision guard).
func sstiServer() *httptest.Server {
	numRE := regexp.MustCompile(`(\d+)\s*\*\s*(\d+)`)
	mux := http.NewServeMux()
	mux.HandleFunc("/ssti", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		m := numRE.FindStringSubmatch(q)
		hasDelim := strings.Contains(q, "{{") || strings.Contains(q, "${") || strings.Contains(q, "#{") || strings.Contains(q, "<%=")
		if m == nil || !hasDelim {
			fmt.Fprint(w, "<html>hello page</html>")
			return
		}
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		fmt.Fprintf(w, "<html>result: %d</html>", a*b)
	})
	mux.HandleFunc("/sstiecho", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>you said %s</html>", r.URL.Query().Get("q"))
	})
	// /sstifmt evaluates like /ssti but renders the product comma-grouped.
	mux.HandleFunc("/sstifmt", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		m := numRE.FindStringSubmatch(q)
		if m == nil {
			fmt.Fprint(w, "<html>hello page</html>")
			return
		}
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		fmt.Fprintf(w, "<html>result: %s</html>", commaGroup(strconv.Itoa(a*b)))
	})
	mux.HandleFunc("/sstistatic", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>order total 982007569 items shipped</html>")
	})
	return httptest.NewServer(mux)
}

func TestSSTIProbesFamilies(t *testing.T) {
	joined := strings.Join(sstiProbes(false), "\n")
	for _, want := range []string{"{{31337*31337}}", "${31337*31337}", "#{31337*31337}", "<%=31337*31337%>"} {
		if !strings.Contains(joined, want) {
			t.Errorf("SSTI probes missing %q in %q", want, joined)
		}
	}
	spaced := strings.Join(sstiProbes(true), "\n")
	if !strings.Contains(spaced, "{{31337 * 31337}}") {
		t.Errorf("spaced variant missing in %q", spaced)
	}
}

func TestSSTIDetectedAndGuards(t *testing.T) {
	srv := sstiServer()
	defer srv.Close()
	cfg := Config{Preset: "balanced", Checks: []string{"ssti"}}

	fs := runScanCfg(t, seedFor(t, srv, "/ssti?q=hello"), cfg, nil)
	hits := findingsByTitle(fs, "Server-side template injection")
	if len(hits) == 0 {
		t.Fatalf("expected SSTI finding, got %+v", fs)
	}
	if hits[0].Confidence != "firm" {
		t.Errorf("two evaluated pairs should be firm, got %q (%s)", hits[0].Confidence, hits[0].Detail)
	}

	// Comma-formatted evaluation must also be recognised.
	fmtFs := runScanCfg(t, seedFor(t, srv, "/sstifmt?q=hello"), cfg, nil)
	if got := findingsByTitle(fmtFs, "Server-side template injection"); len(got) == 0 {
		t.Errorf("comma-formatted SSTI evaluation missed: %+v", fmtFs)
	}

	for _, path := range []string{"/sstiecho?q=hello", "/sstistatic?q=hello"} {
		clean := runScanCfg(t, seedFor(t, srv, path), cfg, nil)
		if got := findingsByTitle(clean, "Server-side template injection"); len(got) != 0 {
			t.Errorf("%s must stay clean (echo/baseline-product guard), got %+v", path, got)
		}
	}
}

func TestSSTIFamilyAttribution(t *testing.T) {
	numRE := regexp.MustCompile(`(\d+)\s*\*\s*(\d+)`)
	mux := http.NewServeMux()
	// Only {{ }} evaluates (Jinja2-like); other families echo verbatim.
	mux.HandleFunc("/jinjaonly", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		m := numRE.FindStringSubmatch(q)
		if m == nil || !strings.Contains(q, "{{") {
			fmt.Fprintf(w, "<html>echo %s</html>", q)
			return
		}
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		fmt.Fprintf(w, "<html>result: %d</html>", a*b)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fs := runScanCfg(t, seedFor(t, srv, "/jinjaonly?q=hello"), Config{Preset: "balanced", Checks: []string{"ssti"}}, nil)
	hits := findingsByTitle(fs, "Server-side template injection")
	if len(hits) == 0 {
		t.Fatalf("expected SSTI finding on Jinja-only simulator, got %+v", fs)
	}
	if !strings.Contains(hits[0].Detail, "double-curly") {
		t.Errorf("finding should attribute the double-curly family, detail: %s", hits[0].Detail)
	}
	if hits[0].Confidence != "firm" {
		t.Errorf("two evaluated pairs should be firm, got %q", hits[0].Confidence)
	}
}

func TestProductForms(t *testing.T) {
	forms := productForms("982007569")
	for _, want := range []string{"982007569", "982007569.0", "982,007,569"} {
		found := false
		for _, f := range forms {
			if f == want {
				found = true
			}
		}
		if !found {
			t.Errorf("productForms missing %q in %v", want, forms)
		}
	}
	if !productPresent("total: 982,007,569 items", "982007569") {
		t.Error("comma-grouped product not detected")
	}
	if productPresent("total: 12345 items", "982007569") {
		t.Error("unrelated number must not match")
	}
}

func TestRunnerDeduplicatesSeeds(t *testing.T) {
	srv := vulnerableServer()
	defer srv.Close()
	seed := seedFor(t, srv, "/search?q=hello")
	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 4}),
	}
	single := &Task{}
	r.Run(context.Background(), single, Config{Preset: "lightweight", Concurrency: 4}, []SeedRequest{seed})
	dup := &Task{}
	r.Run(context.Background(), dup, Config{Preset: "lightweight", Concurrency: 4}, []SeedRequest{seed, seed, seed})
	if dup.Total != single.Total || dup.Done != single.Done {
		t.Errorf("duplicate seeds not deduped: single total=%d done=%d, dup total=%d done=%d", single.Total, single.Done, dup.Total, dup.Done)
	}
}

// TestSSTIRealJinja2 runs against a real Jinja2 server when
// VEXAR_TEST_JINJA_URL is set (e.g. http://127.0.0.1:8791). Skipped otherwise
// so CI without Python/Jinja2 stays green. The server is the classic
// vulnerable pattern: jinja2.Template(user_input).render().
func TestSSTIRealJinja2(t *testing.T) {
	base := os.Getenv("VEXAR_TEST_JINJA_URL")
	if base == "" {
		t.Skip("set VEXAR_TEST_JINJA_URL to run against real Jinja2")
	}
	host := strings.TrimPrefix(base, "http://")
	seed := SeedRequest{
		Scheme: "http", Host: host, URL: base + "/ssti?q=hello",
		Raw: []byte("GET /ssti?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"),
	}
	fs := runScanCfg(t, seed, Config{Preset: "balanced", Checks: []string{"ssti"}}, nil)
	hits := findingsByTitle(fs, "Server-side template injection")
	if len(hits) == 0 {
		t.Fatalf("expected SSTI finding against real Jinja2, got %+v", fs)
	}
	if hits[0].Confidence != "firm" {
		t.Errorf("real Jinja2 double-pair should be firm, got %q (%s)", hits[0].Confidence, hits[0].Detail)
	}
	if !strings.Contains(hits[0].Detail, "double-curly") {
		t.Errorf("real Jinja2 finding should attribute double-curly: %s", hits[0].Detail)
	}
}

// cmdServer simulates a shell-backed parameter on /cmd (separators and
// substitution forms execute id/whoami/cat), a static /cmdsafe, a verbatim
// echo /cmdecho, and a /cmdtime that really sleeps on "sleep 5".
func cmdServer() *httptest.Server {
	runTail := func(tail string) string {
		tail = strings.TrimSpace(tail)
		switch {
		case strings.HasPrefix(tail, "id"):
			return "\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
		case strings.HasPrefix(tail, "whoami"):
			return "\nwww-data\n"
		case strings.Contains(tail, "/etc/passwd"):
			return "\nroot:x:0:0:root:/root:/bin/bash\n"
		case strings.Contains(tail, "win.ini"):
			return "\n[extensions]\n; for 16-bit app support\n"
		}
		return ""
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/cmd", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		out := ""
		switch {
		case strings.Contains(q, "$(id)"), strings.Contains(q, "`id`"):
			out = runTail("id")
		case strings.Contains(q, "$(whoami)"):
			out = runTail("whoami")
		case strings.Contains(q, "$(cat /etc/passwd)"), strings.Contains(q, "${IFS}"):
			out = runTail("cat /etc/passwd")
		default:
			for _, sep := range []string{";", "|", "&"} {
				if i := strings.Index(q, sep); i >= 0 {
					out = runTail(q[i+1:])
					break
				}
			}
		}
		fmt.Fprintf(w, "<html>results for hello%s</html>", out)
	})
	mux.HandleFunc("/cmdtime", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "sleep 5") {
			time.Sleep(5 * time.Second)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>results for hello</html>")
	})
	mux.HandleFunc("/cmdsafe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>results for hello</html>")
	})
	mux.HandleFunc("/cmdecho", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html>you said %s</html>", r.URL.Query().Get("q"))
	})
	return httptest.NewServer(mux)
}

func TestCmdInjectionDetectedAndGuards(t *testing.T) {
	srv := cmdServer()
	defer srv.Close()
	cfg := Config{Preset: "balanced", Checks: []string{"cmd_injection"}}

	fs := runScanCfg(t, seedFor(t, srv, "/cmd?q=hello"), cfg, nil)
	hits := findingsByTitle(fs, "OS command injection")
	if len(hits) == 0 {
		t.Fatalf("expected command injection finding, got %+v", fs)
	}
	if hits[0].Confidence != "certain" {
		t.Errorf("uid= output marker should be certain, got %q (%s)", hits[0].Confidence, hits[0].Detail)
	}

	for _, path := range []string{"/cmdsafe?q=hello", "/cmdecho?q=hello"} {
		clean := runScanCfg(t, seedFor(t, srv, path), cfg, nil)
		if got := findingsByTitle(clean, "OS command injection"); len(got) != 0 {
			t.Errorf("%s must stay clean, got %+v", path, got)
		}
	}

	// Windows output marker + baseline guard (synthetic analyzer check).
	mk := func(body string) *ProbeResult {
		return &ProbeResult{Payload: ";id", Flow: &proxy.Flow{StatusCode: 200, Response: proxy.Message{Body: []byte(body)}}}
	}
	win := &ProbeResult{Payload: "|type C:\\Windows\\win.ini", Flow: &proxy.Flow{StatusCode: 200, Response: proxy.Message{Body: []byte("Directory of C:\\Windows\r\n[extensions]")}}}
	base := mk("<html>results</html>")
	groups := [][]*ProbeResult{nil, {win}}
	if a := analyzeCmdInjection(base, cmdInjectionCheck.Groups, Config{}, groups, InsertionPoint{Location: "query", Name: "q"}); a == nil || !a.Found {
		t.Errorf("windows dir marker should be found, got %+v", a)
	}
	taintedBase := mk("uid=33(www-data)")
	idProbe := mk("<html>uid=33(www-data)</html>")
	if a := analyzeCmdInjection(taintedBase, cmdInjectionCheck.Groups, Config{}, [][]*ProbeResult{{idProbe}}, InsertionPoint{Location: "query", Name: "q"}); a != nil && a.Found {
		t.Errorf("baseline-exposed marker must not be reported")
	}
}

func TestCmdInjectionTimeBasedEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("slow time-based fixture")
	}
	srv := cmdServer()
	defer srv.Close()

	deep := runScanCfg(t, seedFor(t, srv, "/cmdtime?q=hello"), Config{Preset: "deep", Checks: []string{"cmd_injection"}}, nil)
	found := false
	for _, f := range findingsByTitle(deep, "OS command injection") {
		if strings.Contains(f.Detail, "Time-based command injection") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected time-based finding at Deep, got %+v", deep)
	}

	bal := runScanCfg(t, seedFor(t, srv, "/cmdtime?q=hello"), Config{Preset: "balanced", Checks: []string{"cmd_injection"}}, nil)
	for _, f := range findingsByTitle(bal, "OS command injection") {
		if strings.Contains(f.Detail, "Time-based") {
			t.Errorf("time finding leaked into Balanced: %+v", f)
		}
	}
}

// ssrfServer simulates a URL fetcher: cloud metadata IP returns metadata
// markers, loopback forms return an internal-service banner, unknown URLs
// are echoed back (echo guard), and /fetchdiff only changes status/length.
func ssrfServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("url")
		low := strings.ToLower(v)
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(low, "169.254.169.254"):
			fmt.Fprint(w, "ami-id: ami-0123456789abcdef0\ninstance-id: i-0123456789abcdef0\n")
		case strings.Contains(low, "metadata.google.internal"):
			fmt.Fprint(w, "computeMetadata: v1\n")
		case strings.Contains(low, "127.0.0.1"), strings.Contains(low, "localhost"),
			strings.Contains(low, "2130706433"), strings.Contains(low, "0x7f000001"),
			strings.Contains(low, "0177.0.0.1"), strings.Contains(low, "127.1"),
			strings.Contains(low, "[::1]"), strings.Contains(low, "0.0.0.0"):
			fmt.Fprint(w, "<html>cluster_name: prod-es version 7</html>")
		default:
			fmt.Fprintf(w, "<html>fetched %s</html>", v)
		}
	})
	mux.HandleFunc("/fetchdiff", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("url")
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(v, "127.0.0.1") {
			fmt.Fprint(w, "<html>"+strings.Repeat("internal service response body ", 20)+"</html>")
			return
		}
		w.WriteHeader(404)
		fmt.Fprint(w, "not found")
	})
	mux.HandleFunc("/fetchsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>ok page</html>")
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		loc := "/home"
		if strings.Contains(next, "attacker.invalid") {
			loc = next
			if strings.HasPrefix(next, "//") {
				loc = "https:" + next
			}
		}
		w.Header().Set("Location", loc)
		w.WriteHeader(302)
	})
	mux.HandleFunc("/redirsafe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/home")
		w.WriteHeader(302)
	})
	return httptest.NewServer(mux)
}

func TestSSRFDetectedAndGuards(t *testing.T) {
	srv := ssrfServer()
	defer srv.Close()
	cfg := Config{Preset: "balanced", Checks: []string{"ssrf"}}

	fs := runScanCfg(t, seedFor(t, srv, "/fetch?url=http://example.com/"), cfg, nil)
	hits := findingsByTitle(fs, "Server-side request forgery")
	if len(hits) == 0 {
		t.Fatalf("expected SSRF finding, got %+v", fs)
	}
	if hits[0].Confidence != "certain" {
		t.Errorf("metadata marker should be certain, got %q (%s)", hits[0].Confidence, hits[0].Detail)
	}

	diff := runScanCfg(t, seedFor(t, srv, "/fetchdiff?url=http://example.com/"), cfg, nil)
	dhits := findingsByTitle(diff, "Server-side request forgery")
	if len(dhits) == 0 || dhits[0].Confidence != "tentative" {
		t.Errorf("differential-only SSRF should be tentative, got %+v", dhits)
	}

	clean := runScanCfg(t, seedFor(t, srv, "/fetchsafe?url=http://example.com/"), cfg, nil)
	if got := findingsByTitle(clean, "Server-side request forgery"); len(got) != 0 {
		t.Errorf("safe fetch endpoint must stay clean, got %+v", got)
	}
}

func TestOpenRedirectDetectedAndGuards(t *testing.T) {
	srv := ssrfServer()
	defer srv.Close()

	cfg := Config{Preset: "balanced", Checks: []string{"open_redirect"}, AttackerHost: "attacker.invalid"}
	fs := runScanCfg(t, seedFor(t, srv, "/redir?next=/home"), cfg, nil)
	hits := findingsByTitle(fs, "Open redirection")
	if len(hits) == 0 {
		t.Fatalf("expected open redirect finding, got %+v", fs)
	}
	if hits[0].Confidence != "certain" {
		t.Errorf("Location-to-attacker should be certain, got %q", hits[0].Confidence)
	}

	// Without a resolved attacker host the probes are skipped entirely.
	noHost := runScanCfg(t, seedFor(t, srv, "/redir?next=/home"), Config{Preset: "balanced", Checks: []string{"open_redirect"}}, nil)
	if got := findingsByTitle(noHost, "Open redirection"); len(got) != 0 {
		t.Errorf("unresolved attacker host must not send probes, got %+v", got)
	}

	safe := runScanCfg(t, seedFor(t, srv, "/redirsafe?next=/home"), cfg, nil)
	if got := findingsByTitle(safe, "Open redirection"); len(got) != 0 {
		t.Errorf("safe redirect endpoint must stay clean, got %+v", got)
	}

	// Suffix-attack guard: attacker.invalid.evil.com is NOT our host.
	hdr := http.Header{}
	hdr.Set("Location", "https://attacker.invalid.evil.com/x")
	evil := &ProbeResult{Payload: "https://attacker.invalid", Flow: &proxy.Flow{Response: proxy.Message{Headers: hdr}}}
	base := &ProbeResult{Flow: &proxy.Flow{Response: proxy.Message{Headers: http.Header{}}}}
	if a := analyzeOpenRedirect(base, openRedirectCheck.Groups, Config{}, [][]*ProbeResult{{evil}}, InsertionPoint{Location: "query", Name: "next"}); a != nil && a.Found {
		t.Errorf("suffix-lookalike host must not be flagged: %+v", a)
	}
}

func TestBlindSSRFProbeCaptured(t *testing.T) {
	srv := ssrfServer()
	defer srv.Close()
	seed := seedFor(t, srv, "/fetchsafe?url=http://example.com/")

	var blind []string
	var findings []scanner.Finding
	r := &Runner{
		Sender:       proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter:      pool.NewLimiter(pool.Spec{Concurrency: 4}),
		OASTDomain:   "blind.test",
		AttackerHost: "blind.test",
		OnBlindProbe: func(resolved string, pt InsertionPoint) {
			blind = append(blind, resolved)
		},
		OnFinding: func(f scanner.Finding) { findings = append(findings, f) },
	}
	task := &Task{}
	r.Run(context.Background(), task, Config{Preset: "deep", Checks: []string{"ssrf"}, Concurrency: 4}, []SeedRequest{seed})
	if len(blind) == 0 {
		t.Fatal("expected blind SSRF probes to be sent with resolved OAST domain")
	}
	for _, b := range blind {
		if strings.Contains(b, "{{") {
			t.Errorf("unresolved token sent in blind probe: %q", b)
		}
	}
	if len(findingsByTitle(findings, "Server-side request forgery")) != 0 {
		t.Errorf("safe endpoint must produce no synchronous SSRF finding, got %+v", findings)
	}
}

func xmlSeed(t *testing.T, srv *httptest.Server, path, body string) SeedRequest {
	t.Helper()
	host := strings.TrimPrefix(srv.URL, "http://")
	raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, host, len(body), body)
	return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
}

func TestXXEDetectedAndBlindCapture(t *testing.T) {
	mux := http.NewServeMux()
	handle := func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		body := string(buf[:n])
		w.Header().Set("Content-Type", "text/xml")
		switch {
		case strings.Contains(body, `SYSTEM "file:///etc/passwd"`):
			fmt.Fprint(w, "<foo>root:x:0:0:root:/root:/bin/bash</foo>")
		case strings.Contains(body, `SYSTEM "file:///c:/windows/win.ini"`):
			fmt.Fprint(w, "<foo>[extensions]</foo>")
		case strings.Contains(body, "php://filter"):
			fmt.Fprint(w, "<foo>PD9waHAgZWNobyAxOw==</foo>")
		default:
			fmt.Fprint(w, "<user><name>bob</name></user>")
		}
	}
	mux.HandleFunc("/xxe", handle)
	mux.HandleFunc("/xxesafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<user><name>bob</name></user>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	seed := xmlSeed(t, srv, "/xxe", `<user><name>bob</name></user>`)
	// Discovery exposes a whole-body point for XXE.
	hasBody := false
	for _, p := range DiscoverPoints(seed.Raw) {
		if p.Location == "body" {
			hasBody = true
		}
	}
	if !hasBody {
		t.Fatalf("XML body point missing from %v", DiscoverPoints(seed.Raw))
	}

	fs := runScanCfg(t, seed, Config{Preset: "balanced", Checks: []string{"xxe"}}, nil)
	hits := findingsByTitle(fs, "XML external entity injection")
	if len(hits) == 0 || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain XXE finding, got %+v", fs)
	}
	clean := runScanCfg(t, xmlSeed(t, srv, "/xxesafe", `<user><name>bob</name></user>`), Config{Preset: "balanced", Checks: []string{"xxe"}}, nil)
	if got := findingsByTitle(clean, "XML external entity injection"); len(got) != 0 {
		t.Errorf("safe XML endpoint must stay clean, got %+v", got)
	}

	// Blind XXE probes resolve the OAST domain and are captured, not sent raw.
	var blind []string
	r := &Runner{
		Sender:       proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter:      pool.NewLimiter(pool.Spec{Concurrency: 4}),
		OASTDomain:   "blind.test",
		OnBlindProbe: func(resolved string, pt InsertionPoint) { blind = append(blind, resolved) },
	}
	task := &Task{}
	r.Run(context.Background(), task, Config{Preset: "deep", Checks: []string{"xxe"}, Concurrency: 4}, []SeedRequest{xmlSeed(t, srv, "/xxesafe", `<user><name>bob</name></user>`)})
	if len(blind) == 0 || !strings.Contains(blind[0], "blind.test") || strings.Contains(blind[0], "{{") {
		t.Errorf("blind XXE probes not captured resolved: %v", blind)
	}
}

func TestLDAPXPathNoSQLDetected(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ldap", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(q, "*)(") {
			w.WriteHeader(500)
			fmt.Fprint(w, "javax.naming.directory.InvalidSearchFilterException: bad search filter")
			return
		}
		if strings.Contains(q, "*") {
			fmt.Fprint(w, "<html>"+strings.Repeat("<entry>user</entry>", 30)+"</html>")
			return
		}
		fmt.Fprint(w, "<html>no results</html>")
	})
	mux.HandleFunc("/ldapwild", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(q, "*") && !strings.Contains(q, "*(") {
			fmt.Fprint(w, "<html>"+strings.Repeat("<entry>user</entry>", 30)+"</html>")
			return
		}
		fmt.Fprint(w, "<html>no results</html>")
	})
	mux.HandleFunc("/ldapsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>no results</html>")
	})
	mux.HandleFunc("/ldapecho", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>you said %s</html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/xpath", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(q, "or '1'='2"):
			fmt.Fprint(w, "<html>results: 0 items</html>")
		case strings.Contains(q, "or '1'='1"):
			fmt.Fprint(w, "<html>results: 3 items found</html>")
		case strings.Contains(q, "']"):
			w.WriteHeader(500)
			fmt.Fprint(w, "javax.xml.xpath.XPathExpressionException: [1]")
		default:
			fmt.Fprint(w, "<html>results: 3 items found</html>")
		}
	})
	mux.HandleFunc("/xpathsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>results: 3 items found</html>")
	})
	nosqlLogin := func(w http.ResponseWriter, r *http.Request) {
		var creds map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&creds)
		w.Header().Set("Content-Type", "text/html")
		raw := creds["pass"]
		var obj map[string]any
		if len(raw) > 0 && raw[0] == '{' && json.Unmarshal(raw, &obj) == nil {
			for k := range obj {
				if strings.HasPrefix(k, "$") {
					fmt.Fprint(w, "<html>dashboard welcome back logout</html>")
					return
				}
			}
		}
		fmt.Fprint(w, "<html>login failed</html>")
	}
	mux.HandleFunc("/nosql", nosqlLogin)
	mux.HandleFunc("/nosqlsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>login failed</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// LDAP error-based -> firm.
	fs := runScanCfg(t, seedFor(t, srv, "/ldap?q=hello"), Config{Preset: "balanced", Checks: []string{"ldap_injection"}}, nil)
	if hits := findingsByTitle(fs, "LDAP injection"); len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Errorf("expected firm LDAP finding, got %+v", fs)
	}
	// LDAP wildcard-only simulator -> tentative.
	fs = runScanCfg(t, seedFor(t, srv, "/ldapwild?q=hello"), Config{Preset: "balanced", Checks: []string{"ldap_injection"}}, nil)
	if hits := findingsByTitle(fs, "LDAP injection"); len(hits) == 0 || hits[0].Confidence != "tentative" {
		t.Errorf("expected tentative LDAP wildcard finding, got %+v", fs)
	}
	for _, p := range []string{"/ldapsafe?q=hello", "/ldapecho?q=hello"} {
		clean := runScanCfg(t, seedFor(t, srv, p), Config{Preset: "balanced", Checks: []string{"ldap_injection"}}, nil)
		if got := findingsByTitle(clean, "LDAP injection"); len(got) != 0 {
			t.Errorf("%s must stay clean, got %+v", p, got)
		}
	}

	// XPath error/boolean -> firm; safe -> clean.
	fs = runScanCfg(t, seedFor(t, srv, "/xpath?q=hello"), Config{Preset: "balanced", Checks: []string{"xpath_injection"}}, nil)
	if hits := findingsByTitle(fs, "XPath injection"); len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Errorf("expected firm XPath finding, got %+v", fs)
	}
	clean := runScanCfg(t, seedFor(t, srv, "/xpathsafe?q=hello"), Config{Preset: "balanced", Checks: []string{"xpath_injection"}}, nil)
	if got := findingsByTitle(clean, "XPath injection"); len(got) != 0 {
		t.Errorf("safe XPath endpoint must stay clean, got %+v", got)
	}

	// NoSQL JSON-object bypass -> firm; safe login -> clean.
	nosqlSeed := func(path string) SeedRequest {
		host := strings.TrimPrefix(srv.URL, "http://")
		body := `{"user":"bob","pass":"wrong"}`
		raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, host, len(body), body)
		return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
	}
	fs = runScanCfg(t, nosqlSeed("/nosql"), Config{Preset: "balanced", Checks: []string{"nosql_injection"}}, nil)
	if hits := findingsByTitle(fs, "NoSQL injection"); len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Errorf("expected firm NoSQL bypass finding, got %+v", fs)
	}
	clean = runScanCfg(t, nosqlSeed("/nosqlsafe"), Config{Preset: "balanced", Checks: []string{"nosql_injection"}}, nil)
	if got := findingsByTitle(clean, "NoSQL injection"); len(got) != 0 {
		t.Errorf("safe login endpoint must stay clean, got %+v", got)
	}
}

// jwtServer verifies HS256 with a fixed secret. /jwtapi additionally
// accepts alg=none (vulnerable); /jwtweak rejects none but uses the weak
// secret "secret"; /jwtsafe uses a strong secret and rejects none.
func jwtServer() *httptest.Server {
	verify := func(secret string, acceptNone bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			auth := r.Header.Get("Authorization")
			token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			parts := strings.Split(token, ".")
			accept := false
			if len(parts) == 3 {
				hdrB64, payloadB64, sig := parts[0], parts[1], parts[2]
				alg := jwtAlg(hdrB64)
				switch {
				case strings.EqualFold(alg, "none") || strings.EqualFold(alg, "null"):
					accept = acceptNone
				case sig != "" && signHS256(hdrB64, payloadB64, secret) == sig:
					accept = true
				}
			}
			if !accept {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"invalid signature"}`)
				return
			}
			fmt.Fprint(w, `{"user":"bob","ok":true}`)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwtapi", verify("secret", true))
	mux.HandleFunc("/jwtweak", verify("secret", false))
	mux.HandleFunc("/jwtsafe", verify("xK9-very-long-random-secret-value-42-not-guessable", false))
	// Public endpoint: ignores Authorization entirely (control-gate case).
	mux.HandleFunc("/jwtpublic", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"user":"bob","ok":true}`)
	})
	return httptest.NewServer(mux)
}

func jwtSeed(t *testing.T, srv *httptest.Server, path string) SeedRequest {
	t.Helper()
	host := strings.TrimPrefix(srv.URL, "http://")
	hdr := b64urlEncode([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := b64urlEncode([]byte(`{"sub":"bob"}`))
	token := hdr + "." + pay + "." + signHS256(hdr, pay, "secret")
	raw := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer " + token + "\r\nConnection: close\r\n\r\n"
	seed := SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
	// Discovery must expose the Authorization header point.
	found := false
	for _, p := range DiscoverPoints(seed.Raw) {
		if p.Location == "header" && p.Name == "Authorization" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Authorization header point not discovered: %+v", DiscoverPoints(seed.Raw))
	}
	return seed
}

func TestJWTDetectedAndGuards(t *testing.T) {
	srv := jwtServer()
	defer srv.Close()

	// alg=none accepted -> certain, none-algorithm detail.
	fs := runScanCfg(t, jwtSeed(t, srv, "/jwtapi"), Config{Preset: "balanced", Checks: []string{"jwt"}}, nil)
	hits := findingsByTitle(fs, "JWT signature weaknesses")
	if len(hits) == 0 || !strings.Contains(hits[0].Detail, "none-algorithm") {
		t.Fatalf("expected alg=none finding, got %+v", fs)
	}
	if hits[0].Confidence != "certain" {
		t.Errorf("none-alg acceptance should be certain, got %q", hits[0].Confidence)
	}

	// none rejected, weak secret accepted -> weak-secret finding.
	fs = runScanCfg(t, jwtSeed(t, srv, "/jwtweak"), Config{Preset: "balanced", Checks: []string{"jwt"}}, nil)
	hits = findingsByTitle(fs, "JWT signature weaknesses")
	if len(hits) == 0 || !strings.Contains(hits[0].Detail, "weak HMAC secret") {
		t.Fatalf("expected weak-secret finding, got %+v", fs)
	}

	// Strong secret + none rejected -> clean.
	fs = runScanCfg(t, jwtSeed(t, srv, "/jwtsafe"), Config{Preset: "balanced", Checks: []string{"jwt"}}, nil)
	if got := findingsByTitle(fs, "JWT signature weaknesses"); len(got) != 0 {
		t.Errorf("strong-secret endpoint must stay clean, got %+v", got)
	}

	// Public endpoint ignoring Authorization: garbage control token is
	// also "accepted", so every JWT verdict must be suppressed.
	fs = runScanCfg(t, jwtSeed(t, srv, "/jwtpublic"), Config{Preset: "balanced", Checks: []string{"jwt"}}, nil)
	if got := findingsByTitle(fs, "JWT signature weaknesses"); len(got) != 0 {
		t.Errorf("auth-ignoring endpoint must not produce JWT findings (control gate), got %+v", got)
	}
}

func TestGraphQLCacheDeserUpload(t *testing.T) {
	mux := http.NewServeMux()
	// GraphQL: introspection + suggestion oracle.
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if q == "" && r.Body != nil {
			var doc struct {
				Query string `json:"query"`
			}
			_ = json.NewDecoder(r.Body).Decode(&doc)
			q = doc.Query
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "__schemaa"), strings.Contains(q, "userz"):
			fmt.Fprint(w, `{"errors":[{"message":"Cannot query field, Did you mean '__schema'?"}]}`)
		case strings.Contains(q, "__schema"), strings.Contains(q, "__type("):
			fmt.Fprint(w, `{"data":{"__schema":{"types":[{"name":"Query"}]}}}`)
		default:
			fmt.Fprint(w, `{"data":{"hello":"world"}}`)
		}
	})
	mux.HandleFunc("/graphqlsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"errors":[{"message":"bad request"}]}`)
	})
	// Cache deception: /dashboard* serves the private page for any suffix.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/private" || strings.Contains(r.URL.Path, "dashboard") && !strings.Contains(r.URL.Path, "private") {
			fmt.Fprint(w, "<html>private dashboard secret</html>")
			return
		}
		w.WriteHeader(404)
		fmt.Fprint(w, "not found page")
	})
	// Deserialization: Java serialized marker -> InvalidClassException.
	mux.HandleFunc("/deser", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.URL.Query().Get("data"), "rO0AB") {
			w.WriteHeader(500)
			fmt.Fprint(w, "java.io.InvalidClassException: com.example.Evil; Something went wrong")
			return
		}
		fmt.Fprint(w, "<html>ok</html>")
	})
	mux.HandleFunc("/desersafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>ok</html>")
	})
	// Upload: vulnerable handler stores the filename verbatim (minus %00 tail).
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		_, hdr, err := r.FormFile("file")
		stored := "file.bin"
		if err == nil && hdr != nil {
			stored = strings.Split(hdr.Filename, "%00")[0]
		}
		fmt.Fprintf(w, `{"stored":"/uploads/%s"}`, stored)
	})
	mux.HandleFunc("/uploadsafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"stored":"/uploads/file.bin"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	postSeed := func(path, ct, body string) SeedRequest {
		raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, host, ct, len(body), body)
		return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
	}

	// GraphQL introspection -> certain Low finding.
	fs := runScanCfg(t, postSeed("/graphql", "application/json", `{"query":"{hello}"}`), Config{Preset: "balanced", Checks: []string{"graphql"}}, nil)
	hits := findingsByTitle(fs, "GraphQL introspection enabled")
	if len(hits) == 0 || hits[0].Confidence != "certain" || hits[0].Severity != scanner.Low {
		t.Fatalf("expected certain Low GraphQL introspection finding, got %+v", fs)
	}
	clean := runScanCfg(t, postSeed("/graphqlsafe", "application/json", `{"query":"{hello}"}`), Config{Preset: "balanced", Checks: []string{"graphql"}}, nil)
	if got := findingsByTitle(clean, "GraphQL introspection enabled"); len(got) != 0 {
		t.Errorf("safe GraphQL endpoint must stay clean, got %+v", got)
	}

	// Cache deception: suffixed path still serves the private page.
	fs = runScanCfg(t, seedFor(t, srv, "/dashboard"), Config{Preset: "balanced", Checks: []string{"web_cache_deception"}}, nil)
	if hits := findingsByTitle(fs, "Web cache deception"); len(hits) == 0 {
		t.Errorf("expected cache deception finding, got %+v", fs)
	}
	clean = runScanCfg(t, seedFor(t, srv, "/private"), Config{Preset: "balanced", Checks: []string{"web_cache_deception"}}, nil)
	if got := findingsByTitle(clean, "Web cache deception"); len(got) != 0 {
		t.Errorf("exact-path-only endpoint must stay clean, got %+v", got)
	}

	// Deserialization error signature -> firm.
	fs = runScanCfg(t, seedFor(t, srv, "/deser?data=hello"), Config{Preset: "balanced", Checks: []string{"deserialization"}}, nil)
	if hits := findingsByTitle(fs, "Insecure deserialization"); len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Errorf("expected firm deserialization finding, got %+v", fs)
	}
	clean = runScanCfg(t, seedFor(t, srv, "/desersafe?data=hello"), Config{Preset: "balanced", Checks: []string{"deserialization"}}, nil)
	if got := findingsByTitle(clean, "Insecure deserialization"); len(got) != 0 {
		t.Errorf("safe deser endpoint must stay clean, got %+v", got)
	}

	// File upload: multipart filename point + dangerous extension stored.
	const boundary = "----testboundary"
	upBody := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--" + boundary + "--\r\n"
	upSeed := postSeed("/upload", "multipart/form-data; boundary="+boundary, upBody)
	hasFilePoint := false
	for _, p := range DiscoverPoints(upSeed.Raw) {
		if p.Location == "multipart" && strings.HasSuffix(p.Name, ":filename") {
			hasFilePoint = true
		}
	}
	if !hasFilePoint {
		t.Fatalf("multipart filename point not discovered: %+v", DiscoverPoints(upSeed.Raw))
	}
	fs = runScanCfg(t, upSeed, Config{Preset: "balanced", Checks: []string{"file_upload"}}, nil)
	uhits := findingsByTitle(fs, "File upload bypass (potential)")
	if len(uhits) == 0 {
		t.Fatalf("expected upload bypass finding, got %+v", fs)
	}
	if uhits[0].Confidence != "tentative" {
		t.Errorf("upload finding must stay tentative (execution unconfirmed), got %q", uhits[0].Confidence)
	}
	clean = runScanCfg(t, postSeed("/uploadsafe", "multipart/form-data; boundary="+boundary, upBody), Config{Preset: "balanced", Checks: []string{"file_upload"}}, nil)
	if got := findingsByTitle(clean, "File upload bypass (potential)"); len(got) != 0 {
		t.Errorf("sanitizing upload handler must stay clean, got %+v", got)
	}
}

func TestDOMXSSBrowserChecks(t *testing.T) {
	hitCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		// Suppress Content-Type sniffing: the DOM gate must fall back to
		// body inspection for HTML pages served without a CT header.
		w.Header()["Content-Type"] = nil
		fmt.Fprint(w, "<html>page</html>")
	}))
	defer srv.Close()
	seed := seedFor(t, srv, "/page?q=hello")

	runWith := func(verifier func(ctx context.Context, u string) (*crawler.VerifyResult, error)) []scanner.Finding {
		var findings []scanner.Finding
		r := &Runner{
			Sender:          proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
			Limiter:         pool.NewLimiter(pool.Spec{Concurrency: 2}),
			BrowserVerifier: verifier,
			OnFinding:       func(f scanner.Finding) { findings = append(findings, f) },
		}
		task := &Task{}
		r.Run(context.Background(), task, Config{Preset: "balanced", Checks: []string{"xss_dom"}, Concurrency: 2}, []SeedRequest{seed})
		if task.Status != "done" {
			t.Fatalf("status %q", task.Status)
		}
		return findings
	}

	// Dialog on alert-bearing URLs only -> certain DOM finding.
	var seenURLs []string
	fs := runWith(func(ctx context.Context, u string) (*crawler.VerifyResult, error) {
		seenURLs = append(seenURLs, u)
		if strings.Contains(u, "alert") {
			return &crawler.VerifyResult{Dialogs: []crawler.VerifyDialog{{Type: "alert", Message: "1"}}}, nil
		}
		return &crawler.VerifyResult{}, nil
	})
	hits := findingsByTitle(fs, "Cross-site scripting (DOM-based)")
	if len(hits) == 0 || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain DOM finding from dialog, got %+v", fs)
	}
	sawQuery := false
	for _, u := range seenURLs {
		if strings.Contains(u, "q=") && strings.Contains(u, "alert") {
			sawQuery = true
		}
	}
	if !sawQuery {
		t.Errorf("expected mutated query URL variant, urls=%v", seenURLs)
	}

	// Fragment-only trigger: dialog only when payload is in the fragment.
	var fragURLs []string
	fs = runWith(func(ctx context.Context, u string) (*crawler.VerifyResult, error) {
		fragURLs = append(fragURLs, u)
		if strings.Contains(u, "#") && strings.Contains(u, "alert") {
			return &crawler.VerifyResult{Dialogs: []crawler.VerifyDialog{{Type: "alert", Message: "1"}}}, nil
		}
		return &crawler.VerifyResult{}, nil
	})
	if hits := findingsByTitle(fs, "Cross-site scripting (DOM-based)"); len(hits) == 0 {
		t.Errorf("expected fragment-triggered DOM finding, got %+v (urls=%v)", fs, fragURLs)
	}
	sawFragment := false
	for _, u := range fragURLs {
		if strings.Contains(u, "#") && strings.Contains(u, "alert") {
			sawFragment = true
		}
	}
	if !sawFragment {
		t.Errorf("fragment variant never tried: %v", fragURLs)
	}

	// DOM taint finding (no dialog) also confirms.
	fs = runWith(func(ctx context.Context, u string) (*crawler.VerifyResult, error) {
		if strings.Contains(u, "<svg") {
			return &crawler.VerifyResult{DOMFindings: []crawler.DOMFinding{{Kind: "dom_xss", Title: "DOM XSS", Source: "location.hash", Sink: "innerHTML"}}}, nil
		}
		return &crawler.VerifyResult{}, nil
	})
	if hits := findingsByTitle(fs, "Cross-site scripting (DOM-based)"); len(hits) == 0 || !strings.Contains(hits[0].Detail, "DOM XSS finding") {
		t.Errorf("expected DOM-taint finding, got %+v", fs)
	}

	// Dirty control: clean URL already dialogs -> everything suppressed.
	fs = runWith(func(ctx context.Context, u string) (*crawler.VerifyResult, error) {
		return &crawler.VerifyResult{Dialogs: []crawler.VerifyDialog{{Type: "alert", Message: "banner"}}}, nil
	})
	if got := findingsByTitle(fs, "Cross-site scripting (DOM-based)"); len(got) != 0 {
		t.Errorf("dirty control must suppress findings, got %+v", got)
	}

	// No verifier: check skipped entirely, zero HTTP hits from it.
	before := hitCount
	fs = runWith(nil)
	if got := findingsByTitle(fs, "Cross-site scripting (DOM-based)"); len(got) != 0 {
		t.Errorf("nil verifier must skip DOM check, got %+v", got)
	}
	if hitCount != before {
		t.Errorf("nil verifier still sent traffic: hits %d -> %d", before, hitCount)
	}
}

// --- Request smuggling fixtures (raw TCP hop simulators) -------------------

type rawHead struct {
	method, path string
	headers      map[string]string
}

func readRawHead(br *bufio.Reader) (rawHead, error) {
	var h rawHead
	h.headers = map[string]string{}
	first := true
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return h, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return h, nil
		}
		if first {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				h.method, h.path = parts[0], parts[1]
			}
			first = false
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			h.headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
}

func readRawBody(br *bufio.Reader, h rawHead) (decoded, raw []byte) {
	if strings.Contains(strings.ToLower(h.headers["transfer-encoding"]), "chunked") {
		// Read the chunked stream capturing raw bytes.
		var rawBuf bytes.Buffer
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				break
			}
			rawBuf.WriteString(line)
			sizeStr := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
			size, err := strconv.ParseInt(sizeStr, 16, 64)
			if err != nil {
				break
			}
			if size == 0 {
				// trailers until blank line
				for {
					tl, err := br.ReadString('\n')
					rawBuf.WriteString(tl)
					if err != nil || strings.TrimSpace(tl) == "" {
						break
					}
				}
				break
			}
			chunk := make([]byte, size+2)
			if _, err := io.ReadFull(br, chunk); err != nil {
				break
			}
			rawBuf.Write(chunk)
			decoded = append(decoded, chunk[:size]...)
		}
		return decoded, rawBuf.Bytes()
	}
	n, _ := strconv.Atoi(h.headers["content-length"])
	buf := make([]byte, n)
	_, _ = io.ReadFull(br, buf)
	return buf, buf
}

func writeRawResp(w io.Writer, status int, body string) {
	fmt.Fprintf(w, "HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
}

// smuggleFixtureServer modes: "reject" (400 on CL+TE), "clte" (front reads
// CL, back re-parses chunked), "tecl" (front reads TE, back reads CL).
func smuggleFixtureServer(t *testing.T, mode string) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(conn)
				for {
					h, err := readRawHead(br)
					if err != nil {
						return
					}
					closeAfter := strings.EqualFold(h.headers["connection"], "close")
					_, tePresent := h.headers["transfer-encoding"]
					_, clPresent := h.headers["content-length"]
					if mode == "reject" && tePresent && clPresent {
						writeRawResp(conn, 400, "ambiguous request")
						return
					}
					decoded, rawBytes := readRawBody(br, h)
					_ = decoded
					cl, _ := strconv.Atoi(h.headers["content-length"])
					switch mode {
					case "clte":
						// Front-end read CL bytes (rawBytes == CL body here
						// because TE was ignored for framing by the front):
						// re-parse the same bytes as chunked at the back end.
						writeRawResp(conn, 200, "front-ok")
						rest := rawBytes
						if strings.HasPrefix(string(rest), "0\r\n\r\n") {
							rest = rest[5:]
						}
						if line, _, ok := strings.Cut(string(rest), "\r\n"); ok {
							parts := strings.Fields(line)
							if len(parts) >= 2 {
								writeRawResp(conn, 404, "not found: "+parts[1])
							}
						}
						_ = cl
						if closeAfter {
							return
						}
						continue
					case "tecl":
						writeRawResp(conn, 200, "front-ok")
						rest := rawBytes
						if cl >= 0 && cl < len(rest) {
							rest = rest[cl:]
						}
						if line, _, ok := strings.Cut(string(rest), "\r\n"); ok {
							parts := strings.Fields(line)
							if len(parts) >= 2 && parts[0] == "GET" {
								writeRawResp(conn, 404, "not found: "+parts[1])
							} else {
								writeRawResp(conn, 400, "bad request")
							}
						}
						if closeAfter {
							return
						}
						continue
					default:
						writeRawResp(conn, 200, "ok "+h.path)
						if closeAfter {
							return
						}
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func smuggleSeed(addr string) SeedRequest {
	body := "name=value"
	// Connection: close in the seed must not break pipelined exchanges
	// (the runner strips it; regression coverage for the audit fix).
	raw := fmt.Sprintf("POST /submit?x=1 HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", addr, len(body), body)
	return SeedRequest{Scheme: "http", Host: addr, URL: "http://" + addr + "/submit?x=1", Raw: []byte(raw)}
}

func runSmuggleScan(t *testing.T, mode string) []scanner.Finding {
	t.Helper()
	addr, closeFn := smuggleFixtureServer(t, mode)
	defer closeFn()
	var findings []scanner.Finding
	runner := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2}),
		OnFinding: func(f scanner.Finding) {
			findings = append(findings, f)
		},
	}
	task := &Task{}
	runner.Run(context.Background(), task, Config{Preset: "balanced", Checks: []string{"request_smuggling"}, Concurrency: 2}, []SeedRequest{smuggleSeed(addr)})
	if task.Status != "done" {
		t.Fatalf("mode %s: status %q", mode, task.Status)
	}
	return findings
}

func TestRequestSmugglingDetectedAndGuards(t *testing.T) {
	// CL.TE hop and TE.CL hop both desync -> findings.
	for _, mode := range []string{"clte", "tecl"} {
		fs := runSmuggleScan(t, mode)
		hits := findingsByTitle(fs, "HTTP request smuggling")
		if len(hits) == 0 {
			t.Errorf("mode %s: expected smuggling finding, got %+v", mode, fs)
		}
	}
	// Rejecting server -> no finding.
	fs := runSmuggleScan(t, "reject")
	if got := findingsByTitle(fs, "HTTP request smuggling"); len(got) != 0 {
		t.Errorf("rejecting server must stay clean, got %+v", got)
	}

	// Decision unit: poisoned follow-up -> certain.
	control := []respSummary{{Status: 200, Body: "ok /submit"}, {Status: 200, Body: "ok /followup-x"}}
	poisoned := []respSummary{{Status: 200, Body: "front-ok"}, {Status: 400, Body: "bad request"}}
	conf, _, found := evaluateSmuggle(control, poisoned, "te.cl", "smuggled-x")
	if !found || conf != "certain" {
		t.Errorf("poisoned followup should be certain, got %q found=%v", conf, found)
	}
	// Rejected first response -> no finding.
	rejected := []respSummary{{Status: 400, Body: "ambiguous request"}}
	if _, _, found := evaluateSmuggle(control, rejected, "cl.te", "smuggled-x"); found {
		t.Errorf("rejected ambiguous request must not be flagged")
	}
}

// cacheTestServer models three cache postures sharing one origin app that
// builds absolute URLs from X-Forwarded-Host/X-Host when present.
func cacheTestServer() *httptest.Server {
	gen := func(r *http.Request) string {
		host := r.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = r.Header.Get("X-Host")
		}
		if host == "" {
			host = r.Host
		}
		return `<html><a href="http://` + host + `/page">home</a></html>`
	}
	vulnCache := map[string]string{}
	keyedCache := map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		// Vulnerable key: full URL but NOT the unkeyed headers.
		key := r.URL.String()
		if body, ok := vulnCache[key]; ok {
			fmt.Fprint(w, body)
			return
		}
		body := gen(r)
		vulnCache[key] = body
		fmt.Fprint(w, body)
	})
	mux.HandleFunc("/keyed/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		key := r.URL.String() + "|" + r.Header.Get("X-Forwarded-Host") + "|" + r.Header.Get("X-Host")
		if body, ok := keyedCache[key]; ok {
			fmt.Fprint(w, body)
			return
		}
		body := gen(r)
		keyedCache[key] = body
		fmt.Fprint(w, body)
	})
	mux.HandleFunc("/nostore/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, gen(r))
	})
	return httptest.NewServer(mux)
}

func TestCachePoisoningDetectedAndGuards(t *testing.T) {
	srv := cacheTestServer()
	defer srv.Close()
	cfg := Config{Preset: "balanced", Checks: []string{"web_cache_poisoning"}}

	fs := runScanCfg(t, seedFor(t, srv, "/vuln/page"), cfg, nil)
	hits := findingsByTitle(fs, "Web cache poisoning")
	if len(hits) == 0 || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain cache poisoning finding, got %+v", fs)
	}
	if !strings.Contains(hits[0].Detail, "X-Forwarded-Host") {
		t.Errorf("detail should name the unkeyed header: %s", hits[0].Detail)
	}

	fs = runScanCfg(t, seedFor(t, srv, "/keyed/page"), cfg, nil)
	hits = findingsByTitle(fs, "Web cache poisoning")
	if len(hits) == 0 || hits[0].Confidence != "tentative" {
		t.Errorf("keyed cache should be tentative at most, got %+v", fs)
	}

	fs = runScanCfg(t, seedFor(t, srv, "/nostore/page"), cfg, nil)
	if got := findingsByTitle(fs, "Web cache poisoning"); len(got) != 0 {
		t.Errorf("no-store endpoint must stay clean, got %+v", got)
	}

	// Header injection helper sanity.
	out := injectHeader([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "X-Forwarded-Host", "cp123.attacker.invalid")
	if !strings.Contains(string(out), "X-Forwarded-Host: cp123.attacker.invalid\r\n\r\n") {
		t.Errorf("injectHeader wrong: %q", out)
	}
	// Existing same-name header is replaced, not duplicated.
	out2 := injectHeader([]byte("GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-Host: original.example\r\n\r\n"), "X-Forwarded-Host", "cp999.attacker.invalid")
	if strings.Count(string(out2), "X-Forwarded-Host") != 1 || strings.Contains(string(out2), "original.example") {
		t.Errorf("injectHeader must replace existing header: %q", out2)
	}
}

func signRS256(t *testing.T, hdrB64, payloadB64 string, priv *rsa.PrivateKey) string {
	t.Helper()
	sum := sha256.Sum256([]byte(hdrB64 + "." + payloadB64))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return b64urlEncode(sig)
}

func TestJWTConfusionDetectedAndGuards(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	verify := func(vuln bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			parts := strings.Split(token, ".")
			accept := false
			if len(parts) == 3 {
				hdrB64, payloadB64, sig := parts[0], parts[1], parts[2]
				switch jwtAlg(hdrB64) {
				case "RS256":
					sum := sha256.Sum256([]byte(hdrB64 + "." + payloadB64))
					sigBytes, derr := base64.RawURLEncoding.DecodeString(sig)
					if derr == nil && rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, sum[:], sigBytes) == nil {
						accept = true
					}
				case "HS256":
					if vuln {
						for _, cand := range confusionSignatures(hdrB64, payloadB64, []string{pubPEM}) {
							if cand == sig {
								accept = true
							}
						}
					}
				}
			}
			if !accept {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"invalid signature"}`)
				return
			}
			fmt.Fprint(w, `{"user":"bob","ok":true}`)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwtconfusion", verify(true))
	mux.HandleFunc("/jwtconfusionsafe", verify(false))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	seedForAlg := func(path string) SeedRequest {
		host := strings.TrimPrefix(srv.URL, "http://")
		hdr := b64urlEncode([]byte(`{"alg":"RS256","typ":"JWT"}`))
		pay := b64urlEncode([]byte(`{"sub":"bob"}`))
		token := hdr + "." + pay + "." + signRS256(t, hdr, pay, priv)
		raw := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer " + token + "\r\nConnection: close\r\n\r\n"
		return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
	}
	cfg := Config{Preset: "balanced", Checks: []string{"jwt"}, JWTPublicKeyPEM: pubPEM}

	fs := runScanCfg(t, seedForAlg("/jwtconfusion"), cfg, nil)
	hits := findingsByTitle(fs, "JWT signature weaknesses")
	if len(hits) == 0 || !strings.Contains(hits[0].Detail, "confusion") || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain confusion finding, got %+v", fs)
	}

	fs = runScanCfg(t, seedForAlg("/jwtconfusionsafe"), cfg, nil)
	if got := findingsByTitle(fs, "JWT signature weaknesses"); len(got) != 0 {
		t.Errorf("safe RS256 verifier must stay clean, got %+v", got)
	}

	// Without any configured public key, confusion probes are not sent.
	noKey := runScanCfg(t, seedForAlg("/jwtconfusion"), Config{Preset: "balanced", Checks: []string{"jwt"}}, nil)
	if got := findingsByTitle(noKey, "JWT signature weaknesses"); len(got) != 0 {
		t.Errorf("no-key run must not report confusion, got %+v", got)
	}
}

func TestParseJWKSRoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey
	jwks, _ := json.Marshal(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}, {
			"kty": "oct", "k": "AAAA",
		}},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(jwks)
	}))
	defer srv.Close()

	keys, err := fetchJWKSKeys(context.Background(), srv.URL+"/.well-known/jwks.json")
	if err != nil {
		t.Fatalf("fetchJWKSKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 RSA key, got %d", len(keys))
	}
	block, _ := pem.Decode([]byte(keys[0]))
	if block == nil {
		t.Fatal("returned key is not PEM")
	}
	parsedAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse returned PEM: %v", err)
	}
	parsed, ok := parsedAny.(*rsa.PublicKey)
	if !ok || parsed.N.Cmp(pub.N) != 0 || parsed.E != pub.E {
		t.Errorf("round-trip key mismatch: %+v", parsed)
	}
}

// runRealSSTIEngine drives the ssti check against an external vulnerable
// server (env-gated). wantFamily is the delimiter family expected in detail.
func runRealSSTIEngine(t *testing.T, envVar, wantFamily string) {
	t.Helper()
	base := os.Getenv(envVar)
	if base == "" {
		t.Skipf("set %s to run against a real SSTI engine", envVar)
	}
	host := strings.TrimPrefix(base, "http://")
	seed := SeedRequest{
		Scheme: "http", Host: host, URL: base + "/ssti?q=hello",
		Raw: []byte("GET /ssti?q=hello HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"),
	}
	fs := runScanCfg(t, seed, Config{Preset: "balanced", Checks: []string{"ssti"}}, nil)
	hits := findingsByTitle(fs, "Server-side template injection")
	if len(hits) == 0 {
		t.Fatalf("expected SSTI finding against real engine (%s), got %+v", envVar, fs)
	}
	if hits[0].Confidence != "firm" {
		t.Errorf("two evaluated pairs should be firm, got %q (%s)", hits[0].Confidence, hits[0].Detail)
	}
	if !strings.Contains(hits[0].Detail, wantFamily) {
		t.Errorf("expected %q family attribution, detail: %s", wantFamily, hits[0].Detail)
	}
}

func TestSSTIRealFreemarker(t *testing.T) {
	runRealSSTIEngine(t, "VEXAR_TEST_FREEMARKER_URL", "dollar-brace")
}

func TestSSTIRealERB(t *testing.T) {
	runRealSSTIEngine(t, "VEXAR_TEST_ERB_URL", "erb")
}

func TestHostKeyAndFingerprint(t *testing.T) {
	for in, want := range map[string]string{
		"https://API.Example.com:8443/x": "api.example.com",
		"Example.COM:443":                "example.com",
		"127.0.0.1:8080":                 "127.0.0.1",
		"[::1]:8080":                     "[::1]",
	} {
		if got := HostKey(in); got != want {
			t.Errorf("HostKey(%q) = %q, want %q", in, got, want)
		}
	}
	pts := []InsertionPoint{{Location: "query", Name: "q"}, {Location: "query", Name: "page"}}
	a := ScanFingerprint("get", "Example.com:443", "/s?q=hello&page=1", pts)
	b := ScanFingerprint("GET", "example.com", "/s?page=99&q=other", pts)
	if a != b {
		t.Errorf("same shape must fingerprint equal: %q vs %q", a, b)
	}
	c := ScanFingerprint("GET", "example.com", "/s?q=hello", pts[:1])
	if a == c {
		t.Error("different param shapes must differ")
	}
}

func TestDiscoverPointsWithForced(t *testing.T) {
	raw := []byte("GET /s?q=hello&page=world HTTP/1.1\r\nHost: example.com\r\n\r\n")
	pts := DiscoverPointsWithForced(raw, []string{"page=world", "missing-sub", "q=hello"})
	if len(pts) != 2 {
		t.Fatalf("expected 2 forced points, got %+v", pts)
	}
	if pts[0].Name != "page" || pts[0].BaseValue != "world" || pts[0].Location != "forced" {
		t.Errorf("forced point 0 wrong: %+v", pts[0])
	}
	if string(raw[pts[0].Start:pts[0].End]) != "world" {
		t.Errorf("span should cover the value only: %q", string(raw[pts[0].Start:pts[0].End]))
	}
	// Empty forced list falls back to auto-discovery.
	if got := DiscoverPointsWithForced(raw, nil); len(got) == 0 {
		t.Error("empty forced list must fall back to auto-discovery")
	}
	if err := ValidateForcedPoints(raw, []string{"page=world"}); err != nil {
		t.Errorf("present substring rejected: %v", err)
	}
	if err := ValidateForcedPoints(raw, []string{"nope=1"}); err == nil {
		t.Error("absent substring must fail validation")
	}
}

func TestForcedPointsScopeScan(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html")
		vuln := func(v string) bool { return strings.Contains(v, "'") }
		switch {
		case vuln(q.Get("page")):
			w.WriteHeader(500)
			fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
		default:
			fmt.Fprint(w, "<html>results: 3 items found</html>")
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	seed := seedFor(t, srv, "/search?q=hello&page=hello")
	// Forced to page only: SQLi found via page, detail names 'page'.
	fs := runScanCfg(t, seed, Config{Preset: "balanced", Checks: []string{"sqli"}, ForcedPoints: []string{"page=hello"}}, nil)
	hits := findingsByTitle(fs, "SQL injection")
	if len(hits) == 0 {
		t.Fatalf("expected SQLi via forced page point, got %+v", fs)
	}
	for _, h := range hits {
		if !strings.Contains(h.Detail, "'page'") {
			t.Errorf("finding should attribute forced page point: %s", h.Detail)
		}
		if strings.Contains(h.Detail, "'q'") {
			t.Errorf("auto-discovered q point must not be scanned when forced points set: %s", h.Detail)
		}
	}
}

func TestConfigStoreRoundTrip(t *testing.T) {
	store := &ConfigStore{Path: filepath.Join(t.TempDir(), "sub", "scan-configs.json")}
	if got, err := store.List(); err != nil || len(got) != 0 {
		t.Fatalf("empty store list: %v err=%v", got, err)
	}
	if _, err := store.Save("  ", Config{}); err == nil {
		t.Fatal("empty name must be rejected")
	}
	saved, err := store.Save("nightly", Config{Preset: "deep", Checks: []string{"sqli"}, Concurrency: 3, ForcedPoints: []string{"q=hello"}})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if saved.Name != "nightly" || saved.SavedAt.IsZero() {
		t.Errorf("saved wrong: %+v", saved)
	}
	// Upsert by name (case-insensitive).
	if _, err := store.Save("Nightly", Config{Preset: "fast"}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	list, err := store.List()
	if err != nil || len(list) != 1 || list[0].Config.Preset != "fast" {
		t.Fatalf("upsert failed: %+v err=%v", list, err)
	}
	// Reload via a fresh store instance (persistence).
	again := &ConfigStore{Path: store.Path}
	if got, err := again.List(); err != nil || len(got) != 1 {
		t.Fatalf("reload failed: %+v %v", got, err)
	}
	if err := again.Delete("missing"); err == nil {
		t.Error("delete missing must error")
	}
	if err := again.Delete("nightly"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got, _ := again.List(); len(got) != 0 {
		t.Errorf("expected empty after delete, got %+v", got)
	}
}

// headerFixtureServer is a raw TCP HTTP server modeling apps that copy
// request input into response headers / absolute URLs unsanitized.
func headerFixtureServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(conn)
				for {
					h, err := readRawHead(br)
					if err != nil {
						return
					}
					_, _ = readRawBody(br, h)
					// rawHead is unexported-field struct in this package.
					path := h.path
					rawHdrs := h.headers
					closeAfter := strings.EqualFold(rawHdrs["connection"], "close")
					write := func(status int, extra string, body string) {
						fmt.Fprintf(conn, "HTTP/1.1 %d X\r\nContent-Type: text/html\r\nContent-Length: %d\r\n%s\r\n%s", status, len(body), extra, body)
					}
					switch {
					case strings.HasPrefix(path, "/crlfsafe"):
						write(200, "", "<html>ok</html>")
					case strings.HasPrefix(path, "/hostsafe"):
						write(200, "", "<html><a href=\"http://example.com/page\">home</a></html>")
					case strings.HasPrefix(path, "/crlf"):
						// Query-decoded view: %0d%0a probes arrive decoded.
						q := ""
						if u, uerr := url.Parse(path); uerr == nil {
							q = u.Query().Get("q")
						}
						extra := ""
						if _, ok := rawHdrs["vx-test"]; ok || strings.Contains(q, "Vx-Test:") {
							extra += "Vx-Test: vx7341\r\n"
						}
						if strings.Contains(q, "Set-Cookie:") {
							if _, ok := rawHdrs["set-cookie"]; ok {
								extra += "Set-Cookie: vx7341=1\r\n"
							}
						}
						// Raw header-injection probe lands as a real header.
						if v, ok := rawHdrs["vx-test"]; ok && v == "vx7341" {
							extra += "Vx-Test: vx7341\r\n"
						}
						write(200, extra, "<html>ok</html>")
					case strings.HasPrefix(path, "/hostpage"):
						host := rawHdrs["host"]
						write(200, "", "<html><a href=\"http://"+host+"/page\">home</a></html>")
					default:
						write(404, "", "not found")
					}
					if closeAfter {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestHeaderInjectionDetectedAndGuards(t *testing.T) {
	addr, closeFn := headerFixtureServer(t)
	defer closeFn()

	mkSeed := func(path string, extraHeaders string) SeedRequest {
		raw := "GET " + path + " HTTP/1.1\r\nHost: " + addr + "\r\n" + extraHeaders + "\r\n"
		return SeedRequest{Scheme: "http", Host: addr, URL: "http://" + addr + path, Raw: []byte(raw)}
	}

	crlfCfg := Config{Preset: "balanced", Checks: []string{"crlf_injection"}}
	fs := runScanCfg(t, mkSeed("/crlf?q=hello", "X-Test: hello\r\n"), crlfCfg, nil)
	hits := findingsByTitle(fs, "HTTP response header injection")
	if len(hits) == 0 || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain CRLF finding, got %+v", fs)
	}
	clean := runScanCfg(t, mkSeed("/crlfsafe?q=hello", "X-Test: hello\r\n"), crlfCfg, nil)
	if got := findingsByTitle(clean, "HTTP response header injection"); len(got) != 0 {
		t.Errorf("safe CRLF endpoint must stay clean, got %+v", got)
	}

	hostCfg := Config{Preset: "balanced", Checks: []string{"host_header_injection"}}
	fs = runScanCfg(t, mkSeed("/hostpage", ""), hostCfg, nil)
	hits = findingsByTitle(fs, "Host header injection")
	if len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Fatalf("expected firm host-header finding, got %+v", fs)
	}
	clean = runScanCfg(t, mkSeed("/hostsafe", ""), hostCfg, nil)
	if got := findingsByTitle(clean, "Host header injection"); len(got) != 0 {
		t.Errorf("safe host endpoint must stay clean, got %+v", got)
	}

	// Discovery exposes Host and custom header points.
	pts := DiscoverPoints(mkSeed("/hostpage", "X-Test: hello\r\n").Raw)
	found := map[string]bool{}
	for _, p := range pts {
		if p.Location == "header" {
			found[strings.ToLower(p.Name)] = true
		}
	}
	if !found["host"] || !found["x-test"] {
		t.Errorf("header points missing host/x-test: %+v", pts)
	}
}

func TestSSIAndViewState(t *testing.T) {
	issuedVS := base64.StdEncoding.EncodeToString([]byte("VIEWSTATEISSUEDVALUE-0123456789abcdef"))
	mux := http.NewServeMux()
	mux.HandleFunc("/ssi", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch {
		case strings.Contains(q, "#include") && strings.Contains(q, "/etc/passwd"):
			fmt.Fprint(w, "<html>root:x:0:0:root:/root:/bin/bash</html>")
		case strings.Contains(q, "#exec"):
			fmt.Fprint(w, "<html>uid=33(www-data) gid=33(www-data)</html>")
		case strings.Contains(q, "#printenv"):
			fmt.Fprint(w, "<html>DOCUMENT_ROOT=/var/www\nSERVER_SOFTWARE=Apache/2.4</html>")
		default:
			fmt.Fprintf(w, "<html>page %s</html>", q)
		}
	})
	mux.HandleFunc("/ssisafe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>page %s</html>", r.URL.Query().Get("q"))
	})
	vsHandler := func(enforce bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			w.Header().Set("Content-Type", "text/html")
			if enforce && r.Form.Get("__VIEWSTATE") != issuedVS {
				w.WriteHeader(500)
				fmt.Fprint(w, "<html>Validation of viewstate MAC failed.</html>")
				return
			}
			fmt.Fprint(w, "<html>posted ok</html>")
		}
	}
	mux.HandleFunc("/vs", vsHandler(false))
	mux.HandleFunc("/vssafe", vsHandler(true))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// SSI.
	fs := runScanCfg(t, seedFor(t, srv, "/ssi?q=hello"), Config{Preset: "balanced", Checks: []string{"ssi_injection"}}, nil)
	if hits := findingsByTitle(fs, "SSI injection"); len(hits) == 0 || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain SSI finding, got %+v", fs)
	}
	clean := runScanCfg(t, seedFor(t, srv, "/ssisafe?q=hello"), Config{Preset: "balanced", Checks: []string{"ssi_injection"}}, nil)
	if got := findingsByTitle(clean, "SSI injection"); len(got) != 0 {
		t.Errorf("safe SSI endpoint must stay clean, got %+v", got)
	}

	// ViewState tamper unit: flips last byte, preserves length/encoding.
	tampered := tamperViewState(issuedVS, Config{})
	if len(tampered) != 1 {
		t.Fatalf("tamperViewState = %v", tampered)
	}
	origRaw, _ := base64.StdEncoding.DecodeString(issuedVS)
	tampRaw, err := base64.StdEncoding.DecodeString(tampered[0])
	if err != nil || len(tampRaw) != len(origRaw) || tampRaw[len(tampRaw)-1] == origRaw[len(origRaw)-1] {
		t.Errorf("tamper wrong: %v err=%v", tampered, err)
	}
	if got := tamperViewState("not base64!!", Config{}); got != nil {
		t.Errorf("non-base64 must yield nil, got %v", got)
	}

	vsSeed := func(path string) SeedRequest {
		host := strings.TrimPrefix(srv.URL, "http://")
		body := "__VIEWSTATE=" + issuedVS
		raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, host, len(body), body)
		return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
	}
	cfg := Config{Preset: "balanced", Checks: []string{"aspnet_viewstate"}}
	fs = runScanCfg(t, vsSeed("/vs"), cfg, nil)
	if hits := findingsByTitle(fs, "ASP.NET ViewState without MAC enabled"); len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Fatalf("expected firm ViewState finding, got %+v", fs)
	}
	clean = runScanCfg(t, vsSeed("/vssafe"), cfg, nil)
	if got := findingsByTitle(clean, "ASP.NET ViewState without MAC enabled"); len(got) != 0 {
		t.Errorf("MAC-enforcing endpoint must stay clean, got %+v", got)
	}
}

func TestJWTJkuX5uPayloadsAndKind(t *testing.T) {
	hdr := b64urlEncode([]byte(`{"alg":"HS256","typ":"JWT","kid":"k1"}`))
	pay := b64urlEncode([]byte(`{"sub":"bob"}`))
	base := "Bearer " + hdr + "." + pay + ".sig"
	payloads := jwtJkuX5uPayloads(base, Config{OASTDomain: "cb.test"})
	if len(payloads) != 2 {
		t.Fatalf("expected 2 jku/x5u payloads, got %v", payloads)
	}
	if got := jwtJkuX5uPayloads(base, Config{}); got != nil {
		t.Errorf("no OAST domain configured must yield no payloads, got %v", got)
	}
	if kind := BlindJWTHeaderKind(payloads[0]); kind != "jku" {
		t.Errorf("payloads[0] kind = %q, want jku", kind)
	}
	if kind := BlindJWTHeaderKind(payloads[1]); kind != "x5u" {
		t.Errorf("payloads[1] kind = %q, want x5u", kind)
	}
	// kid preserved, payload unchanged, placeholder intact for runner resolution.
	h0, p0, _, _ := jwtParts(strings.TrimPrefix(payloads[0], "Bearer "))
	if p0 != pay {
		t.Errorf("payload segment changed: %q", p0)
	}
	rawHdr, _ := b64urlDecode(h0)
	if !strings.Contains(string(rawHdr), `"kid":"k1"`) || !strings.Contains(string(rawHdr), "cb.test") {
		t.Errorf("header wrong: %s", rawHdr)
	}
	if kind := BlindJWTHeaderKind(base); kind != "" {
		t.Errorf("plain token kind = %q, want empty", kind)
	}
}

func TestJWTJkuFetchEndToEnd(t *testing.T) {
	var cbHits int64
	cbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&cbHits, 1)
		fmt.Fprint(w, `{}`)
	}))
	defer cbSrv.Close()
	cbAddr := strings.TrimPrefix(cbSrv.URL, "http://")

	mkHandler := func(fetch bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			parts := strings.Split(token, ".")
			if len(parts) == 3 && fetch {
				if raw, err := b64urlDecode(parts[0]); err == nil {
					var hdr map[string]any
					if json.Unmarshal(raw, &hdr) == nil {
						for _, k := range []string{"jku", "x5u"} {
							if u, ok := hdr[k].(string); ok && u != "" {
								if resp, err := http.Get(u); err == nil { //nolint:gosec // fixture deliberately fetches attacker URL
									resp.Body.Close()
								}
							}
						}
					}
				}
			}
			// Verify HS256 with strong secret only.
			if len(parts) == 3 && signHS256(parts[0], parts[1], "xK9-very-long-random-secret-value-42-not-guessable") == parts[2] {
				fmt.Fprint(w, `{"user":"bob","ok":true}`)
				return
			}
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"invalid signature"}`)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwtfetch", mkHandler(true))
	mux.HandleFunc("/jwtignore", mkHandler(false))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	run := func(path string) (blind []string, findings []scanner.Finding) {
		seed := jwtSeed(t, srv, path)
		r := &Runner{
			Sender:     proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
			Limiter:    pool.NewLimiter(pool.Spec{Concurrency: 2}),
			OASTDomain: cbAddr,
			OnBlindProbe: func(resolved string, pt InsertionPoint) {
				blind = append(blind, resolved)
			},
			OnFinding: func(f scanner.Finding) { findings = append(findings, f) },
		}
		task := &Task{}
		r.Run(context.Background(), task, Config{Preset: "deep", Checks: []string{"jwt"}, Concurrency: 2, OASTDomain: cbAddr}, []SeedRequest{seed})
		if task.Status != "done" {
			t.Fatalf("status %q", task.Status)
		}
		return blind, findings
	}

	// Fetching server: blind probes sent, callback received, classified jku.
	blind, findings := run("/jwtfetch")
	if len(blind) == 0 {
		t.Fatal("no blind probes captured")
	}
	if kind := BlindJWTHeaderKind(blind[0]); kind != "jku" {
		t.Errorf("first blind payload kind = %q, want jku (payload %q)", kind, blind[0])
	}
	if got := atomic.LoadInt64(&cbHits); got == 0 {
		t.Error("fetching server never called back the jku URL")
	}
	if hits := findingsByTitle(findings, "JWT signature weaknesses"); len(hits) != 0 {
		t.Errorf("jku detection is callback-based; sync findings unexpected: %+v", hits)
	}

	// Ignoring server: probes sent, never fetched, no callback.
	before := atomic.LoadInt64(&cbHits)
	blind, _ = run("/jwtignore")
	if len(blind) == 0 {
		t.Fatal("blind probes should still be sent to ignoring server")
	}
	if got := atomic.LoadInt64(&cbHits); got != before {
		t.Errorf("ignoring server fetched callbacks: %d -> %d", before, got)
	}
}

func TestPrototypePollutionAndCSS(t *testing.T) {
	// Prototype pollution simulator: deep-merge of JSON bodies and bracket
	// query params into a shared "prototype" store rendered by /pp.
	var procMu sync.Mutex
	proc := map[string]string{}
	mergeInto := func(obj map[string]any, safe bool) {
		var mergeObj func(m map[string]any)
		mergeObj = func(m map[string]any) {
			for k, v := range m {
				if safe && (k == "__proto__" || k == "constructor") {
					continue
				}
				if k == "__proto__" {
					if inner, ok := v.(map[string]any); ok {
						for kk, vv := range inner {
							proc[kk] = fmt.Sprint(vv)
						}
					}
					continue
				}
				if k == "constructor" {
					if cobj, ok := v.(map[string]any); ok {
						if proto, ok := cobj["prototype"].(map[string]any); ok {
							for kk, vv := range proto {
								proc[kk] = fmt.Sprint(vv)
							}
						}
					}
					continue
				}
				if inner, ok := v.(map[string]any); ok {
					mergeObj(inner)
				}
			}
		}
		mergeObj(obj)
	}
	ppHandler := func(safe bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Body != nil {
				var obj map[string]any
				if json.NewDecoder(r.Body).Decode(&obj) == nil && obj != nil {
					procMu.Lock()
					mergeInto(obj, safe)
					procMu.Unlock()
				}
			}
			if !safe {
				for key, vals := range r.URL.Query() {
					procMu.Lock()
					if strings.HasPrefix(key, "__proto__[") {
						inner := strings.TrimSuffix(strings.TrimPrefix(key, "__proto__[ "), "]")
						inner = strings.TrimSpace(inner)
						proc[inner] = vals[0]
					}
					procMu.Unlock()
				}
			}
			procMu.Lock()
			snapshot, _ := json.Marshal(proc)
			procMu.Unlock()
			fmt.Fprintf(w, "<html>prefs: %s page</html>", snapshot)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/pp", ppHandler(false))
	mux.HandleFunc("/ppsafe", ppHandler(true))
	mux.HandleFunc("/css", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><style>.x{color:%s}</style>page</html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/csssafe", func(w http.ResponseWriter, r *http.Request) {
		// Proper CSS-context sanitisation: strip CSS metacharacters, not
		// just HTML ones (escaping only <> still allows expression()).
		sanitized := strings.Map(func(c rune) rune {
			switch c {
			case '<', '>', '(', ')', ';', '{', '}':
				return -1
			}
			return c
		}, r.URL.Query().Get("q"))
		fmt.Fprintf(w, "<html><style>.x{color:%s}</style>page</html>", sanitized)
	})
	mux.HandleFunc("/csshtml", func(w http.ResponseWriter, r *http.Request) {
		q := strings.ReplaceAll(r.URL.Query().Get("q"), "</style>", "")
		fmt.Fprintf(w, "<html><div>%s</div></html>", q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	ppSeed := func(path string) SeedRequest {
		body := `{"theme":"dark"}`
		raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, host, len(body), body)
		return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + path, Raw: []byte(raw)}
	}
	fs := runScanCfg(t, ppSeed("/pp"), Config{Preset: "balanced", Checks: []string{"prototype_pollution"}}, nil)
	hits := findingsByTitle(fs, "Client-side prototype pollution")
	if len(hits) == 0 || hits[0].Confidence != "certain" {
		t.Fatalf("expected certain prototype pollution finding, got %+v", fs)
	}
	clean := runScanCfg(t, ppSeed("/ppsafe"), Config{Preset: "balanced", Checks: []string{"prototype_pollution"}}, nil)
	if got := findingsByTitle(clean, "Client-side prototype pollution"); len(got) != 0 {
		t.Errorf("safe merge endpoint must stay clean, got %+v", got)
	}

	cssCfg := Config{Preset: "balanced", Checks: []string{"css_injection"}}
	fs = runScanCfg(t, seedFor(t, srv, "/css?q=hello"), cssCfg, nil)
	if hits := findingsByTitle(fs, "CSS injection (reflected)"); len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Fatalf("expected firm CSS injectionfinding, got %+v", fs)
	}
	clean = runScanCfg(t, seedFor(t, srv, "/csssafe?q=hello"), cssCfg, nil)
	if got := findingsByTitle(clean, "CSS injection (reflected)"); len(got) != 0 {
		t.Errorf("escaped reflection must stay clean, got %+v", got)
	}
	fs = runScanCfg(t, seedFor(t, srv, "/csshtml?q=hello"), cssCfg, nil)
	if hits := findingsByTitle(fs, "CSS injection (reflected)"); len(hits) == 0 || hits[0].Confidence != "tentative" {
		t.Errorf("no-style-context reflection should be tentative only, got %+v", fs)
	}
}

func rscFixtureServer() *httptest.Server {
	arithRE := regexp.MustCompile(`(\d+)\*(\d+)`)
	handler := func(mode string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			fields := map[string]string{}
			if mr, err := r.MultipartReader(); err == nil {
				for {
					part, err := mr.NextPart()
					if err != nil {
						break
					}
					b, _ := io.ReadAll(io.LimitReader(part, 1<<20))
					fields[part.FormName()] = string(b)
				}
			}
			f0 := fields["0"]
			switch mode {
			case "patched":
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":"invalid flight payload"}`)
			case "vuln", "mitigated":
				if mode == "mitigated" {
					w.Header().Set("Server", "vercel")
				}
				if f0 == `["$1:aa:aa"]` {
					w.WriteHeader(500)
					fmt.Fprint(w, `E{"digest":"abc123"}`)
					return
				}
				if strings.Contains(f0, "execSync") {
					if m := arithRE.FindStringSubmatch(f0); m != nil {
						a, _ := strconv.Atoi(m[1])
						b, _ := strconv.Atoi(m[2])
						w.Header().Set("X-Action-Redirect", fmt.Sprintf("/login?a=%d;307;", a*b))
						w.WriteHeader(307)
						return
					}
				}
				fmt.Fprint(w, "ok")
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln", handler("vuln"))
	mux.HandleFunc("/patched", handler("patched"))
	mux.HandleFunc("/mitigated", handler("mitigated"))
	return httptest.NewServer(mux)
}

func TestReact2ShellBuildAndDetect(t *testing.T) {
	// Request builder sanity: CL matches body, Next-Action present.
	seed := SeedRequest{Scheme: "http", Host: "svc.example", Raw: []byte("POST /page?x=1 HTTP/1.1\r\nHost: svc.example\r\nContent-Length: 4\r\n\r\nbody")}
	body := flightExecBody("echo $((41*271))")
	req := string(buildRSCRequest(seed, body))
	if !strings.Contains(req, "POST /page ") || !strings.Contains(req, "Next-Action: x") {
		t.Errorf("built request wrong:\n%s", req[:min(len(req), 400)])
	}
	if !strings.Contains(req, fmt.Sprintf("Content-Length: %d", len(body))) {
		t.Error("Content-Length does not match flight body")
	}
	if got := buildFlightSafeBody(); !strings.Contains(got, `["$1:aa:aa"]`) {
		t.Errorf("safe body wrong: %q", got)
	}

	srv := rscFixtureServer()
	defer srv.Close()

	// Lightweight: safe tier only -> firm side-channel finding.
	fs := runScanCfg(t, seedFor(t, srv, "/vuln"), Config{Preset: "lightweight", Checks: []string{"react2shell"}}, nil)
	hits := findingsByTitle(fs, "React Server Components RCE (React2Shell)")
	if len(hits) == 0 || hits[0].Confidence != "firm" {
		t.Fatalf("expected firm side-channel finding at lightweight, got %+v", fs)
	}

	// Balanced: execution tier -> certain finding (side-channel firm may
	// also be present; the certain execution finding is what matters).
	fs = runScanCfg(t, seedFor(t, srv, "/vuln"), Config{Preset: "balanced", Checks: []string{"react2shell"}}, nil)
	certain := false
	for _, h := range findingsByTitle(fs, "React Server Components RCE (React2Shell)") {
		if h.Confidence == "certain" {
			certain = true
		}
	}
	if !certain {
		t.Fatalf("expected certain execution finding at balanced, got %+v", fs)
	}

	// Patched: nothing at any tier.
	fs = runScanCfg(t, seedFor(t, srv, "/patched"), Config{Preset: "balanced", Checks: []string{"react2shell"}}, nil)
	if got := findingsByTitle(fs, "React Server Components RCE (React2Shell)"); len(got) != 0 {
		t.Errorf("patched server must stay clean, got %+v", got)
	}

	// Mitigated banner (Server: vercel): side-channel tier suppressed at
	// lightweight; execution tier still proves code execution at balanced.
	fs = runScanCfg(t, seedFor(t, srv, "/mitigated"), Config{Preset: "lightweight", Checks: []string{"react2shell"}}, nil)
	if got := findingsByTitle(fs, "React Server Components RCE (React2Shell)"); len(got) != 0 {
		t.Errorf("mitigated side-channel must be suppressed, got %+v", got)
	}
}

func TestJWTAnalyzerAuthorizationGuard(t *testing.T) {
	mk := func(body string) *ProbeResult {
		return &ProbeResult{Flow: &proxy.Flow{StatusCode: 200, Response: proxy.Message{Body: []byte(body)}}}
	}
	base := mk(`{"user":"bob"}`)
	hdr := b64urlEncode([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := b64urlEncode([]byte(`{"sub":"bob"}`))
	weakTok := "Bearer " + hdr + "." + pay + "." + signHS256(hdr, pay, "secret")
	probe := mk(`{"user":"bob"}`)
	probe.Payload = weakTok
	groups := make([][]*ProbeResult, len(jwtCheck.Groups))
	weakIdx := 3 // control, none, stripped, weak, confusion, jku
	groups[weakIdx] = []*ProbeResult{probe}

	if a := analyzeJWT(base, jwtCheck.Groups, Config{}, groups, InsertionPoint{Location: "header", Name: "X-Api-Key"}); a != nil {
		t.Errorf("non-Authorization header must not produce JWT verdicts, got %+v", a)
	}
	a := analyzeJWT(base, jwtCheck.Groups, Config{}, groups, InsertionPoint{Location: "header", Name: "Authorization"})
	if a == nil || !a.Found || a.Confidence != "certain" {
		t.Fatalf("Authorization weak-secret acceptance should be certain, got %+v", a)
	}
}

func TestPresetsGateLevels(t *testing.T) {
	lite := PresetByID("lightweight")
	if lite.MaxLevel != 1 {
		t.Errorf("lightweight level = %d", lite.MaxLevel)
	}
	deep := PresetByID("deep")
	if deep.MaxLevel != 3 {
		t.Errorf("deep level = %d", deep.MaxLevel)
	}
	if PresetByID("nope").ID != "balanced" {
		t.Errorf("unknown preset should fall back to balanced")
	}
}

func TestWAFCircuitBreaker429(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, "slow down rate limit")
	}))
	defer srv.Close()

	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 1}),
	}
	task := &Task{}
	cfg := Config{Preset: "deep", Concurrency: 1}
	r.Run(context.Background(), task, cfg, []SeedRequest{seedFor(t, srv, "/a?x=1&y=2&z=3")})
	if task.Status != "failed" {
		t.Fatalf("expected failed status after 429 burst, got %q (err=%q)", task.Status, task.Error)
	}
	if !strings.Contains(task.Error, "429") {
		t.Errorf("expected 429 circuit breaker message, got %q", task.Error)
	}
	if got := hits.Load(); got > 8 {
		t.Errorf("circuit breaker should stop quickly on 429s, sent %d requests", got)
	}
}

func TestWAFCircuitBreaker403IdenticalSize(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, strings.Repeat("cloudflare-block-page-", 20))
	}))
	defer srv.Close()

	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 1}),
	}
	task := &Task{}
	cfg := Config{Preset: "deep", Concurrency: 1}
	r.Run(context.Background(), task, cfg, []SeedRequest{seedFor(t, srv, "/a?x=1&y=2&z=3")})
	if task.Status != "failed" {
		t.Fatalf("expected failed status after identical 403 block wall, got %q (err=%q)", task.Status, task.Error)
	}
	if !strings.Contains(task.Error, "403") {
		t.Errorf("expected 403 circuit breaker message, got %q", task.Error)
	}
	if got := hits.Load(); got > 15 {
		t.Errorf("circuit breaker should abort quickly after 10 identical 403s, sent %d", got)
	}
}

func TestWAFCircuitBreakerDiverse403DoNotTrip(t *testing.T) {
	var seq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(seq.Add(1))
		// Baseline is 200; some probes return distinct-sized 403 validation errors.
		if n == 1 {
			fmt.Fprint(w, "ok")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, strings.Repeat("v", (n*40)%400+25))
	}))
	defer srv.Close()

	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 1}),
	}
	task := &Task{}
	cfg := Config{Preset: "lightweight", Checks: []string{"sqli"}, Concurrency: 1}
	r.Run(context.Background(), task, cfg, []SeedRequest{seedFor(t, srv, "/a?x=1")})
	if task.Status != "done" {
		t.Fatalf("diverse 403 sizes should not trip WAF breaker, got %q (%q)", task.Status, task.Error)
	}
}

func TestRunnerPauseResumeAndStopWhilePaused(t *testing.T) {
	var hits atomic.Int32
	pausedHit := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 2 {
			select {
			case pausedHit <- struct{}{}:
			default:
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 1}),
	}
	task := &Task{}
	cfg := Config{Preset: "balanced", Checks: []string{"sqli"}, Concurrency: 1}
	done := make(chan struct{})
	go func() {
		r.Run(context.Background(), task, cfg, []SeedRequest{seedFor(t, srv, "/a?x=1&y=2")})
		close(done)
	}()

	<-pausedHit
	r.SetPaused(true)
	time.Sleep(120 * time.Millisecond)
	before := hits.Load()
	time.Sleep(150 * time.Millisecond)
	after := hits.Load()
	if after > before+1 {
		t.Fatalf("probes continued firing while paused: before=%d after=%d", before, after)
	}

	r.SetPaused(false)
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("scan did not finish after resume")
	}
	if task.Status != "done" {
		t.Fatalf("expected done after resume, got %q", task.Status)
	}

	// Verify cancelling context while paused terminates cleanly with "stopped".
	ctx, cancel := context.WithCancel(context.Background())
	r2 := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 1}),
	}
	r2.SetPaused(true)
	t2 := &Task{}
	done2 := make(chan struct{})
	go func() {
		r2.Run(ctx, t2, cfg, []SeedRequest{seedFor(t, srv, "/a?x=1")})
		close(done2)
	}()
	time.Sleep(80 * time.Millisecond)
	cancel()
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("paused scan hung on cancel")
	}
	if t2.Status != "stopped" {
		t.Fatalf("expected stopped on cancel while paused, got %q", t2.Status)
	}
}
