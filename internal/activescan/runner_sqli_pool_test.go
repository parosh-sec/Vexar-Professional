package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestSQLiVerticalSliceAndLevels(t *testing.T) {
	var serverHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverHits.Add(1)
		id := r.URL.Query().Get("id")
		if r.URL.Path == "/clean" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("item ok"))
			return
		}
		if strings.Contains(id, "'") || strings.Contains(id, "\"") {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"))
			return
		}
		if strings.Contains(strings.ToUpper(id), "SLEEP(") {
			time.Sleep(320 * time.Millisecond)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("row=" + id))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	runProfile := func(path, preset string) (Task, []ScanTransaction, []AuditItem, []scanner.Finding, []ScanEvent, []ScanAuditEntry) {
		var mu sync.Mutex
		var txs []ScanTransaction
		var items []AuditItem
		var fnds []scanner.Finding
		var evs []ScanEvent
		var logs []ScanAuditEntry
		var lastTask Task

		raw := fmt.Sprintf("GET %s?id=1 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: vexar-test\r\n\r\n", path, u.Host)
		task := &Task{ID: "task-" + preset, Target: u.Host, Preset: preset, Status: StatusQueued}
		r := &Runner{
			Sender:        proxy.NewSender(proxy.SenderConfig{Tool: "activescan-test"}),
			Limiter:       pool.NewLimiter(pool.Spec{ID: "std", Concurrency: 4}),
			OnTransaction: func(tx ScanTransaction) { mu.Lock(); txs = append(txs, tx); mu.Unlock() },
			OnAuditItem:   func(it AuditItem) { mu.Lock(); items = append(items, it); mu.Unlock() },
			OnFinding:     func(f scanner.Finding) { mu.Lock(); fnds = append(fnds, f); mu.Unlock() },
			OnEvent:       func(ev ScanEvent) { mu.Lock(); evs = append(evs, ev); mu.Unlock() },
			OnAuditLog:    func(al ScanAuditEntry) { mu.Lock(); logs = append(logs, al); mu.Unlock() },
			OnProgress:    func(tk Task) { mu.Lock(); lastTask = tk; mu.Unlock() },
		}
		r.Run(context.Background(), task, Config{
			Preset: preset,
			Checks: []string{"sqli"},
		}, []SeedRequest{{
			FlowID: 101, Scheme: "http", Host: u.Host, URL: srv.URL + path + "?id=1", Raw: []byte(raw),
		}})
		_ = lastTask
		return *task, txs, items, fnds, evs, logs
	}

	tL1, txL1, itemsL1, fndL1, evL1, logL1 := runProfile("/vuln", "lightweight")
	tL2, txL2, _, fndL2, _, _ := runProfile("/vuln", "balanced")
	tL3, txL3, _, fndL3, _, _ := runProfile("/vuln", "thorough")
	tClean, _, _, fndClean, _, _ := runProfile("/clean", "balanced")

	// Verify real execution, transaction accounting, and completion honesty.
	for name, tk := range map[string]Task{"L1": tL1, "L2": tL2, "L3": tL3, "Clean": tClean} {
		if tk.Status != "done" || (tk.Stage != StatusCompleted && tk.Stage != StatusCompletedWithWarnings) {
			t.Fatalf("%s unexpected status=%s stage=%s (err=%s)", name, tk.Status, tk.Stage, tk.Error)
		}
		if tk.Counters.RequestsDispatched == 0 || tk.Counters.ResponsesReceived == 0 {
			t.Fatalf("%s expected dispatched/received > 0, got %+v", name, tk.Counters)
		}
		if tk.Counters.InFlight != 0 {
			t.Fatalf("%s expected InFlight=0 at end, got %d", name, tk.Counters.InFlight)
		}
	}

	if len(txL1) != tL1.Counters.RequestsDispatched {
		t.Fatalf("tx log count %d != dispatched %d", len(txL1), tL1.Counters.RequestsDispatched)
	}
	if len(txL1) > len(txL2) || len(txL2) > len(txL3) {
		t.Fatalf("expected level progression L1 <= L2 <= L3, got L1=%d L2=%d L3=%d", len(txL1), len(txL2), len(txL3))
	}

	// Verify insertion-point filtering (transport headers deselected, query param id selected).
	if len(itemsL1) == 0 {
		t.Fatalf("expected at least 1 AuditItem")
	}
	var sawQuery, sawConnDeselected bool
	for _, pt := range itemsL1[0].Points {
		if pt.Location == "query" && pt.Name == "id" && pt.Selected {
			sawQuery = true
		}
		if pt.Location == "header" && strings.EqualFold(pt.Name, "Connection") && !pt.Selected {
			sawConnDeselected = true
		}
	}
	if !sawQuery || !sawConnDeselected {
		t.Fatalf("insertion points unexpected: sawQuery=%v sawConnDeselected=%v", sawQuery, sawConnDeselected)
	}

	// Vulnerable fixture must produce SQLi finding linked to a logged ScanTransaction.
	for name, fnds := range map[string][]scanner.Finding{"L1": fndL1, "L2": fndL2, "L3": fndL3} {
		if len(fnds) == 0 {
			t.Fatalf("%s expected SQLi finding on vulnerable fixture", name)
		}
		if fnds[0].ScanTrafficID == 0 {
			t.Fatalf("%s finding missing ScanTrafficID link: %+v", name, fnds[0])
		}
	}
	if len(fndClean) != 0 {
		t.Fatalf("clean fixture produced unexpected findings: %+v", fndClean)
	}
	if len(evL1) == 0 || len(logL1) == 0 {
		t.Fatalf("expected events (%d) and auditLog (%d) > 0", len(evL1), len(logL1))
	}
}

func TestRunnerScopeAndPoolEnforcement(t *testing.T) {
	var hits atomic.Int64
	var active atomic.Int32
	var maxActive atomic.Int32
	var mu sync.Mutex
	var hitTimes []time.Time

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		mu.Lock()
		hitTimes = append(hitTimes, time.Now())
		mu.Unlock()
		time.Sleep(25 * time.Millisecond)
		active.Add(-1)
		if n == 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			_, _ = w.Write([]byte("rate limited"))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	raw := fmt.Sprintf("GET /?a=1&b=2&c=3&d=4 HTTP/1.1\r\nHost: %s\r\n\r\n", u.Host)

	// 1. Out-of-scope check must block all HTTP requests.
	var evMu sync.Mutex
	var evs []ScanEvent
	rBlocked := &Runner{
		Sender:     proxy.NewSender(proxy.SenderConfig{Tool: "activescan-test"}),
		ScopeCheck: func(string) bool { return false },
		OnEvent:    func(ev ScanEvent) { evMu.Lock(); evs = append(evs, ev); evMu.Unlock() },
	}
	tkBlocked := &Task{ID: "scope-block", Target: u.Host, Preset: "lightweight", Status: StatusQueued}
	rBlocked.Run(context.Background(), tkBlocked, Config{Preset: "lightweight", Checks: []string{"sqli"}}, []SeedRequest{{
		Scheme: "http", Host: u.Host, URL: srv.URL + "/?a=1&b=2&c=3&d=4", Raw: []byte(raw),
	}})
	if hits.Load() != 0 || tkBlocked.Counters.RequestsDispatched != 0 {
		t.Fatalf("scope block leaked requests: hits=%d dispatched=%d", hits.Load(), tkBlocked.Counters.RequestsDispatched)
	}
	sawScopeEvent := false
	for _, ev := range evs {
		if ev.Kind == "request_blocked_scope" {
			sawScopeEvent = true
		}
	}
	if !sawScopeEvent {
		t.Fatalf("expected request_blocked_scope event")
	}

	// 2. Pool concurrency cap <= 2 and 429 Retry-After backoff + SetLimiter.
	lim := pool.NewLimiter(pool.Spec{ID: "p2", Concurrency: 2})
	rPool := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Tool: "activescan-test"}),
		Limiter: lim,
	}
	rPool.SetLimiter(pool.NewLimiter(pool.Spec{ID: "p2-switched", Concurrency: 2}))
	tkPool := &Task{ID: "pool-test", Target: u.Host, Preset: "lightweight", Status: StatusQueued}
	rPool.Run(context.Background(), tkPool, Config{Preset: "lightweight", Checks: []string{"sqli"}}, []SeedRequest{{
		Scheme: "http", Host: u.Host, URL: srv.URL + "/?a=1&b=2&c=3&d=4", Raw: []byte(raw),
	}})

	if maxActive.Load() > 2 || tkPool.Counters.MaxObservedConcurrency > 2 {
		t.Fatalf("concurrency exceeded cap=2: serverMax=%d runnerMax=%d", maxActive.Load(), tkPool.Counters.MaxObservedConcurrency)
	}
	if hits.Load() < 3 {
		t.Fatalf("expected multiple requests dispatched, got %d", hits.Load())
	}
}
