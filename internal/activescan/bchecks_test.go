package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestBCheckAttributesPositiveHitScanTrafficID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/HEAD":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	var seq atomic.Int64
	var gitHeadID int64
	var negControlID int64

	res, err := Run(context.Background(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"reflection"},
		BChecks: []BCheck{{
			ID:          "git-head",
			Name:        "Exposed Git HEAD",
			Enabled:     true,
			Severity:    scanner.High,
			PathSuffix:  ".git/HEAD",
			MatchStatus: 200,
			MatchRegex:  `ref:\s*refs/heads/`,
		}},
		OnExchange: func(label string, reqRaw []byte, f *proxy.Flow) int64 {
			id := seq.Add(1)
			if f != nil && strings.Contains(string(reqRaw), ".git/HEAD") {
				gitHeadID = id
			} else if f != nil && strings.Contains(string(reqRaw), "vexar-neg-404-control") {
				negControlID = id
			}
			return id
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var fnd *scanner.Finding
	for i := range res {
		if res[i].Title == "BCheck: Exposed Git HEAD" {
			fnd = &res[i]
			break
		}
	}
	if fnd == nil {
		t.Fatalf("expected BCheck finding in %+v", res)
	}
	if gitHeadID == 0 || negControlID == 0 {
		t.Fatalf("expected recorded gitHeadID (%d) and negControlID (%d)", gitHeadID, negControlID)
	}
	if fnd.ScanTrafficID != gitHeadID {
		t.Fatalf("expected ScanTrafficID=%d (positive hit), got %d (negControl=%d)", gitHeadID, fnd.ScanTrafficID, negControlID)
	}
}
