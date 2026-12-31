package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
)

func TestPerProbeOASTCorrelation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var issued []string
	type blindRec struct {
		domain string
		check  string
		param  string
		flowID int64
		txID   int64
	}
	var details []blindRec

	runner := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true}),
		Limiter: pool.NewLimiter(pool.Spec{ID: "t", Concurrency: 2}),
		GenerateOAST: func(flowID int64, contextTag string) string {
			mu.Lock()
			defer mu.Unlock()
			d := fmt.Sprintf("p%d.oast.test", len(issued)+1)
			issued = append(issued, d)
			return d
		},
		OnBlindProbeDetail: func(resolved, oastDomain string, seed SeedRequest, pt InsertionPoint, chk Check, txID int64) {
			mu.Lock()
			defer mu.Unlock()
			details = append(details, blindRec{
				domain: oastDomain,
				check:  chk.ID,
				param:  pt.Name,
				flowID: seed.FlowID,
				txID:   txID,
			})
		},
	}

	raw := fmt.Sprintf("GET /fetch?url=a&next=b HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host)
	seed := SeedRequest{
		FlowID: 42,
		Scheme: u.Scheme,
		Host:   u.Host,
		URL:    srv.URL + "/fetch?url=a&next=b",
		Raw:    []byte(raw),
	}
	task := &Task{ID: "oast-corr", Target: u.Host, Preset: "balanced", Status: StatusQueued}
	runner.Run(context.Background(), task, Config{
		Preset: "balanced",
		Checks: []string{"ssrf"},
	}, []SeedRequest{seed})

	mu.Lock()
	defer mu.Unlock()
	if len(details) < 4 {
		t.Fatalf("expected >= 4 blind SSRF probes at balanced (2 params x 2 schemes), got %d: %+v", len(details), details)
	}
	seenDomains := map[string]bool{}
	seenParams := map[string]bool{}
	for _, d := range details {
		if d.domain == "" || d.check != "ssrf" || d.flowID != 42 || d.txID <= 0 {
			t.Fatalf("incomplete blind probe attribution: %+v", d)
		}
		if seenDomains[d.domain] {
			t.Fatalf("duplicate OAST domain %q reused across probes", d.domain)
		}
		seenDomains[d.domain] = true
		seenParams[d.param] = true
	}
	if !seenParams["url"] || !seenParams["next"] {
		t.Fatalf("expected both url and next params attributed, got %+v", seenParams)
	}
}
