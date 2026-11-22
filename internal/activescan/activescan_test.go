package activescan

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

// vulnerableEcho reflects the "q" parameter verbatim and, for the "id"
// parameter, emits a fake MySQL error when the value contains a single quote —
// mimicking a reflected-XSS sink and an error-based SQLi sink for testing.
func vulnerableEcho() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax near ''")
			return
		}
		fmt.Fprintf(w, "<html>results for %s</html>", r.URL.Query().Get("q"))
	}))
}

func TestScanReportsEverySentExchange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	var seen []string
	_, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host,
		Raw: []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n"),
		OnExchange: func(check string, raw []byte, flow *proxy.Flow) int64 {
			if flow == nil || !strings.HasPrefix(string(raw), "GET ") {
				t.Fatalf("missing raw request for %q", check)
			}
			seen = append(seen, check)
			return int64(len(seen))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) < 2 || seen[0] != "Baseline request" {
		t.Fatalf("incomplete scan traffic: %v", seen)
	}
}

func TestActiveScanFindsReflectionAndSQL(t *testing.T) {
	srv := vulnerableEcho()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	raw := []byte("GET /?q=hello&id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	var trafficID int64
	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw, InsecureUpstream: true,
		OnExchange: func(_ string, _ []byte, _ *proxy.Flow) int64 { trafficID++; return trafficID },
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	var reflected, sqli bool
	for _, f := range findings {
		if f.ScanTrafficID == 0 {
			t.Errorf("finding lacks related probe: %+v", f)
		}
		if strings.Contains(f.Title, "Reflected input in q") {
			reflected = true
		}
		if strings.Contains(f.Title, "Possible SQL injection in id") {
			sqli = true
		}
	}
	if !reflected {
		t.Errorf("expected reflected-input finding; got %+v", findings)
	}
	if !sqli {
		t.Errorf("expected SQL-injection indicator; got %+v", findings)
	}
}

func TestSQLErrorRequiresQuoteSpecificReproduction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") != "1" {
			fmt.Fprint(w, "You have an error in your SQL syntax")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host,
		Raw: []byte("GET /?id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Title, "SQL injection") {
			t.Fatalf("generic error page reported as SQLi: %+v", finding)
		}
	}
}

func TestTraversalRequiresProbeSpecificReproduction(t *testing.T) {
	for _, tc := range []struct {
		name       string
		vulnerable bool
	}{{"generic error", false}, {"specific traversal", true}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				value := r.URL.Query().Get("file")
				if (tc.vulnerable && strings.Contains(value, "../")) || (!tc.vulnerable && value != "readme") {
					fmt.Fprint(w, "root:x:0:0")
				} else {
					fmt.Fprint(w, "readme")
				}
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			var evidence int64
			findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: []byte("GET /?file=readme HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n"), OnExchange: func(string, []byte, *proxy.Flow) int64 { evidence++; return evidence }})
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			for _, finding := range findings {
				if strings.Contains(finding.Title, "path traversal") {
					seen = true
					if finding.Confidence != "firm" || len(finding.EvidenceIDs) < 4 {
						t.Fatalf("unconfirmed finding: %+v", finding)
					}
				}
			}
			if seen != tc.vulnerable {
				t.Fatalf("traversal reported=%t, want=%t: %+v", seen, tc.vulnerable, findings)
			}
		})
	}
}

func TestJSONReflectionIsNotReportedAsXSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"echo":%q}`, r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host,
		Raw: []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Title, "reflected XSS") {
			t.Fatalf("JSON echo reported as XSS: %+v", finding)
		}
	}
}

func TestActiveScanCleanTargetNoFindings(t *testing.T) {
	// A server that HTML-escapes input and never errors should yield nothing.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>static page, no reflection</html>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	raw := []byte("GET /?q=hello&id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings on a clean target, got %+v", findings)
	}
}

func TestActiveScanNoParams(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	raw := []byte("GET / HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("no query params: expected no findings, got %+v", findings)
	}
}

func TestBeforeSendCountsAndLimitsRequests(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello&id=1 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")

	var asked int64
	if _, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw,
		BeforeSend: func() bool { asked++; return true },
	}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if asked == 0 || asked != hits.Load() {
		t.Fatalf("BeforeSend called %d times for %d requests", asked, hits.Load())
	}

	hits.Store(0)
	allowed := int64(3)
	_, _ = Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw,
		BeforeSend: func() bool { allowed--; return allowed >= 0 },
	})
	if hits.Load() != 3 {
		t.Fatalf("a budget of 3 let %d requests through", hits.Load())
	}
	if _, err := Run(context.Background(), Config{
		Scheme: "http", Host: u.Host, Raw: raw, BeforeSend: func() bool { return false },
	}); err == nil {
		t.Fatal("a scan with no budget should fail before sending anything")
	}
}

func TestActiveScanReadsCompressedResponses(t *testing.T) {
	// Real sites compress; findings must not depend on that.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		// A page long enough that gzip really compresses it (a tiny one is
		// stored verbatim, which would hide the bug this test guards against).
		fmt.Fprintf(zw, "<html>%s<p>results for %s</p></html>", strings.Repeat("<li>catalogue entry</li>", 200), r.URL.Query().Get("q"))
		zw.Close()
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	raw := []byte("GET /?q=hello HTTP/1.1\r\nHost: " + u.Host + "\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n\r\n")
	findings, err := Run(context.Background(), Config{Scheme: "http", Host: u.Host, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if strings.Contains(f.Title, "Reflected input in q") {
			return
		}
	}
	t.Fatalf("reflection behind gzip not found: %+v", findings)
}
