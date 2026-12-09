package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/race"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/storage"
)

func TestRepeaterTabsSerialiseRawAsText(t *testing.T) {
	const raw = "GET /api/products?id=3 HTTP/1.1\r\nHost: shop.example\r\n\r\n"
	a := &App{store: history.New(0), rep: repeater.New(true)}
	a.store.Add(&proxy.Flow{ID: 7, Scheme: "http", Host: "shop.example", Request: proxy.Message{Raw: []byte(raw)}})

	fromFlow, err := a.RepeaterFromFlow(7)
	if err != nil {
		t.Fatalf("RepeaterFromFlow: %v", err)
	}
	for name, tab := range map[string]*RepeaterTabView{
		"from flow": fromFlow,
		"new tab":   a.RepeaterNewTab("http", "shop.example", raw),
	} {
		b, err := json.Marshal(tab)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		var got struct {
			Raw string `json:"raw"`
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		if got.Raw != raw {
			t.Errorf("%s: raw = %q, want the request text %q", name, got.Raw, raw)
		}
	}
}

func TestRepeaterSendHistoryViews(t *testing.T) {
	a := &App{rep: repeater.New(false)}
	a.rep.Restore([]*repeater.Tab{{ID: 9, Name: "Tab 9", History: []*proxy.Flow{
		{ID: 1, Method: "GET", Path: "/first", StatusCode: 200, Duration: 12, Response: proxy.Message{Body: []byte("one")}},
		{ID: 2, Method: "POST", Path: "/second", StatusCode: 404, Duration: 45, Response: proxy.Message{Body: []byte("two")}},
	}}})
	summaries := a.GetRepeaterSendSummaries(9)
	if len(summaries) != 2 || summaries[1].StatusCode != 404 || summaries[1].DurationMs != 45 {
		t.Fatalf("summaries = %+v", summaries)
	}
	f, err := a.GetRepeaterSend(9, 0)
	if err != nil || f.Path != "/first" {
		t.Fatalf("send = %+v, %v", f, err)
	}
	if _, err := a.GetRepeaterSend(9, 2); err == nil {
		t.Fatal("out-of-range send should fail")
	}
}

func TestFilterIntruderRunFullTextAndStatusExpr(t *testing.T) {
	a := testApp()
	if a.intruderRuns == nil {
		a.intruderRuns = make(map[int64]*intruderRunState)
	}
	runID := int64(9991)
	a.intruderRuns[runID] = &intruderRunState{
		id:     runID,
		status: "completed",
		results: []intruder.Result{
			{Index: 0, Payloads: []string{"guest"}, StatusCode: 200, Matched: false},
			{Index: 1, Payloads: []string{"admin"}, StatusCode: 302, Matched: true, ExtractedValues: []string{"tok_abc123"}},
			{Index: 2, Payloads: []string{"test"}, StatusCode: 404, Matched: false},
		},
		flows: map[int]*FlowView{
			0: {RequestRaw: "GET /login?u=guest HTTP/1.1\r\n", ResponseRaw: "HTTP/1.1 200 OK\r\n\r\nwelcome guest"},
			1: {RequestRaw: "GET /login?u=admin HTTP/1.1\r\nX-Debug: 1", ResponseRaw: "HTTP/1.1 302 Found\r\nLocation: /panel\r\n\r\ntoken=tok_abc123"},
			2: {RequestRaw: "GET /login?u=test HTTP/1.1\r\n", ResponseRaw: "HTTP/1.1 404 Not Found\r\n\r\nmissing"},
		},
	}

	got, err := a.FilterIntruderRun(runID, IntruderSearchFilter{Query: "/panel", Scope: "response"})
	if err != nil || len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected index [1] matching response body/header, got %v err=%v", got, err)
	}
	got, err = a.FilterIntruderRun(runID, IntruderSearchFilter{Query: "X-Debug:\\s*1", Scope: "request", Regex: true})
	if err != nil || len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected index [1] matching regex request search, got %v err=%v", got, err)
	}
	got, err = a.FilterIntruderRun(runID, IntruderSearchFilter{StatusExpr: "2xx,3xx,!404"})
	if err != nil || len(got) != 2 || got[0] != 0 || got[1] != 1 {
		t.Fatalf("expected [0,1] matching 2xx,3xx,!404, got %v err=%v", got, err)
	}
	got, err = a.FilterIntruderRun(runID, IntruderSearchFilter{MatchOnly: true, HasExtract: true, Query: "tok_abc", Scope: "extracted"})
	if err != nil || len(got) != 1 || got[0] != 1 {
		t.Fatalf("expected [1] matching grep+extract filters, got %v err=%v", got, err)
	}
	if _, err := a.FilterIntruderRun(runID, IntruderSearchFilter{Query: "[unclosed", Regex: true}); err == nil {
		t.Fatal("expected invalid regex to return error")
	}
}

func TestRepeaterSendGroupModeSinglePacketAbort(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(10 * time.Second):
		case <-r.Context().Done():
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	a := testApp()
	a.rep = repeater.New(true)
	a.raceEngine = race.NewEngine(true)

	raw := "GET /slow HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n"
	t1 := a.RepeaterNewTab("https", u.Host, raw)
	t2 := a.RepeaterNewTab("https", u.Host, raw)

	errCh := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := a.RepeaterSendGroupMode([]int64{t1.ID, t2.ID}, "single_packet")
		errCh <- err
	}()

	time.Sleep(100 * time.Millisecond)
	a.RepeaterAbort(t1.ID)

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected error when single_packet race group aborted")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("abort took too long: %v", time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RepeaterSendGroupMode single_packet hung after RepeaterAbort")
	}
}

func TestFilterIntruderRunAndFlowPastInMemCapSQLite(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "ws.sqlite"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer db.Close()

	a := testApp()
	a.setWorkspaceDB(db)
	runID := int64(4242)
	cfg := IntruderConfig{
		Scheme:   "https",
		Host:     "target.example",
		Marker:   "§",
		Template: "GET /item?p=§seed§ HTTP/1.1\r\nHost: target.example\r\n\r\n",
	}
	a.intruderRuns = map[int64]*intruderRunState{
		runID: {
			id:     runID,
			status: "completed",
			config: cfg,
			total:  3,
			results: []intruder.Result{
				{Index: 0, Payloads: []string{"alpha"}, StatusCode: 404, Length: 120},
			},
			flows: map[int]*FlowView{},
		},
	}

	if err := db.AppendIntruderResults([]storage.IntruderResultRow{
		{RunID: runID, Idx: 0, Payloads: []string{"alpha"}, StatusCode: 404, Length: 120},
		{RunID: runID, Idx: 1, Payloads: []string{"beta"}, StatusCode: 200, Length: 420, Matched: true},
		{RunID: runID, Idx: 10050, Payloads: []string{"sqlite-secret"}, StatusCode: 200, Length: 999, Extracted: "k=v"},
	}); err != nil {
		t.Fatalf("AppendIntruderResults: %v", err)
	}

	got, err := a.FilterIntruderRun(runID, IntruderSearchFilter{StatusExpr: "200", Query: "p=sqlite-secret", Scope: "request"})
	if err != nil || len(got) != 1 || got[0] != 10050 {
		t.Fatalf("expected SQLite-backed row 10050 via rendered request query, got %v err=%v", got, err)
	}

	gotAll200, err := a.FilterIntruderRun(runID, IntruderSearchFilter{StatusExpr: "2xx"})
	if err != nil || len(gotAll200) != 2 || gotAll200[0] != 1 || gotAll200[1] != 10050 {
		t.Fatalf("expected [1 10050], got %v err=%v", gotAll200, err)
	}

	fv, err := a.GetIntruderRunFlow(runID, 10050)
	if err != nil {
		t.Fatalf("GetIntruderRunFlow(10050): %v", err)
	}
	if fv.StatusCode != 200 || !strings.Contains(fv.RequestRaw, "p=sqlite-secret") {
		t.Fatalf("unexpected GetIntruderRunFlow result: %+v", fv)
	}
}
