package main

import (
	"encoding/json"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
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
