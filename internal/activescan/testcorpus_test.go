package activescan

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLabeledVulnerabilityAndBenignCorpus(t *testing.T) {
	var cacheMu sync.Mutex
	poisonCache := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vuln/sqli":
			if strings.Contains(r.URL.Query().Get("id"), "'") {
				w.WriteHeader(500)
				_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual"))
				return
			}
			_, _ = w.Write([]byte("User profile ok"))
		case "/vuln/xss":
			w.Header().Set("Content-Type", "text/html")
			q := r.URL.Query().Get("q")
			_, _ = w.Write([]byte("<script>var q = '" + q + "';</script>"))
		case "/vuln/ssti":
			if r.URL.Query().Get("tpl") == "${991*991}" {
				_, _ = w.Write([]byte("Result: 982081"))
				return
			}
			_, _ = w.Write([]byte("Result: ok"))
		case "/vuln/cmdi":
			v := r.URL.Query().Get("host")
			if strings.Contains(v, "$((991*991))") {
				_, _ = w.Write([]byte("Output: 982081"))
				return
			}
			_, _ = w.Write([]byte("Output: ping ok"))
		case "/vuln/ssrf":
			if strings.Contains(r.URL.Query().Get("url"), "169.254.169.254") {
				_, _ = w.Write([]byte("ami-id: ami-0c55b159cbfafe1f0"))
				return
			}
			_, _ = w.Write([]byte("fetch ok"))
		case "/vuln/cache":
			cb := r.URL.Query().Get("vexar_cb")
			xfh := r.Header.Get("X-Forwarded-Host")
			cacheMu.Lock()
			defer cacheMu.Unlock()
			if xfh != "" && cb != "" {
				poisonCache[cb] = "cached-host=" + xfh
			}
			if val, ok := poisonCache[cb]; ok {
				_, _ = w.Write([]byte("hello " + val))
				return
			}
			_, _ = w.Write([]byte("hello clean"))
		case "/vuln/sspp":
			w.Header().Set("Content-Type", "application/json")
			rawReq, _ := io.ReadAll(r.Body)
			if strings.Contains(string(rawReq), `"constructor"`) {
				_, _ = w.Write([]byte(`{"ok":true,"vexarSSPP":"vx991"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/benign/static":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body><p>Hello world documentation page</p></body></html>"))
		case "/benign/noisy":
			// Deliberately nondeterministic clean endpoint (random timestamp + rotating snippet)
			_, _ = w.Write(fmt.Appendf(nil, "news ticker item #%d updated at %d", time.Now().UnixNano()%1000, time.Now().UnixNano()))
		case "/benign/escaped":
			w.Header().Set("Content-Type", "text/html")
			q := strings.NewReplacer("<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&#39;").Replace(r.URL.Query().Get("q"))
			_, _ = w.Write([]byte("<p>Search: " + q + "</p>"))
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	runCase := func(raw string, agg bool) int {
		findings, err := Run(t.Context(), Config{
			Scheme: "http", Host: host, Raw: []byte(raw), Aggressive: agg, TimeDelay: 200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		highOrMed := 0
		for _, f := range findings {
			if f.Kind != "observation" && (f.Severity == "high" || f.Severity == "medium" || f.Severity == "critical") {
				highOrMed++
			}
		}
		return highOrMed
	}

	// True positive verification across 7 distinct vulnerability classes
	for _, tc := range []struct {
		name string
		raw  string
		agg  bool
	}{
		{"sqli", "GET /vuln/sqli?id=1 HTTP/1.1\r\nHost: " + host + "\r\n\r\n", false},
		{"xss", "GET /vuln/xss?q=hi HTTP/1.1\r\nHost: " + host + "\r\n\r\n", false},
		{"ssti", "GET /vuln/ssti?tpl=1 HTTP/1.1\r\nHost: " + host + "\r\n\r\n", false},
		{"cmdi", "GET /vuln/cmdi?host=1 HTTP/1.1\r\nHost: " + host + "\r\n\r\n", true},
		{"ssrf", "GET /vuln/ssrf?url=https://a.test HTTP/1.1\r\nHost: " + host + "\r\n\r\n", true},
		{"cache", "GET /vuln/cache HTTP/1.1\r\nHost: " + host + "\r\n\r\n", false},
		{"sspp", "POST /vuln/sspp HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"id\":1}", false},
	} {
		if hits := runCase(tc.raw, tc.agg); hits == 0 {
			t.Errorf("TP corpus %q produced 0 medium/high findings", tc.name)
		}
	}

	// Benign / noisy corpus must maintain <5% FP rate (0 false medium/high positives across 3 endpoints)
	fpCount := 0
	fpCount += runCase("GET /benign/static?x=1 HTTP/1.1\r\nHost: "+host+"\r\n\r\n", true)
	fpCount += runCase("GET /benign/noisy?x=1 HTTP/1.1\r\nHost: "+host+"\r\n\r\n", true)
	fpCount += runCase("GET /benign/escaped?q=hello HTTP/1.1\r\nHost: "+host+"\r\n\r\n", true)
	if fpCount > 0 {
		t.Fatalf("expected 0 medium/high false positives on benign/noisy corpus, got %d", fpCount)
	}
}
