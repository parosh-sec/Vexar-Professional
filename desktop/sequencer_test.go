package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/sequencer"
)

func TestDesktopSequencerImportHistoryAndLive(t *testing.T) {
	var seqCounter atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seqCounter.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "tok_" + string(rune('a'+(n%26))) + "_123456"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := &App{
		store: history.New(100),
	}

	// 1. Import samples
	st, err := a.SequencerImportSamples("alpha111\nbeta2222\nalpha111\n", false)
	if err != nil {
		t.Fatalf("SequencerImportSamples: %v", err)
	}
	if st.Report.SampleCount != 3 || st.Report.DuplicateCount != 1 || st.Report.Confidence != "Insufficient" {
		t.Fatalf("unexpected import report: %+v", st.Report)
	}

	// 2. Export JSON & CSV
	js, err := a.SequencerExport("json")
	if err != nil || !strings.Contains(js, "alpha111") {
		t.Fatalf("SequencerExport json failed: %v", err)
	}
	csvOut, err := a.SequencerExport("csv")
	if err != nil || !strings.Contains(csvOut, "sample_count,3") {
		t.Fatalf("SequencerExport csv failed: %v", err)
	}

	// 3. Extract from History
	hf := &proxy.Flow{
		Method:   "GET",
		Host:     "app.example.com",
		Path:     "/",
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\nSet-Cookie: sid=hist_tok_1; Path=/\r\n\r\n")},
	}
	a.store.Add(hf)
	st, err = a.SequencerExtractFromHistory([]int64{hf.ID}, sequencer.ExtractConfig{Mode: "cookie", Param: "sid"}, false)
	if err != nil || len(st.Samples) != 1 || st.Samples[0] != "hist_tok_1" {
		t.Fatalf("SequencerExtractFromHistory failed: st=%+v err=%v", st, err)
	}

	// 4. Live collection against local httptest server
	host := strings.TrimPrefix(srv.URL, "http://")
	rawReq := "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	if err := a.SequencerStartLive(rawReq, "http", sequencer.ExtractConfig{Mode: "cookie", Param: "session"}, 12, 3); err != nil {
		t.Fatalf("SequencerStartLive: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cur := a.SequencerStatus()
		if !cur.Running && cur.Collected == 12 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("live sequencer did not finish with 12 samples: %+v", a.SequencerStatus())
}
