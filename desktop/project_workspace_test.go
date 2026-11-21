package main

import (
	"path/filepath"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
)

func TestProjectRestoresRepeaterAndFindingTriage(t *testing.T) {
	newApp := func() *App {
		return &App{
			store: history.New(0), rep: repeater.New(false),
			rules: rules.NewSet(), scanner: scanner.New(),
		}
	}
	a := newApp()
	tab := a.rep.NewTab("Login check", "https", "example.com", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	a.rep.Sync([]*repeater.Tab{{
		ID: tab.ID, Name: "Login check", Scheme: "https", Host: "example.com",
		Raw:   []byte("POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"),
		Group: "Authentication",
	}})
	a.scanner.Add(scanner.Finding{Severity: scanner.Medium, Title: "Review login", Host: "example.com", URL: "https://example.com/login"})
	finding := a.scanner.Findings()[0]
	a.scanner.SetStatus(finding.ID, scanner.StatusConfirmed)
	a.store.Add(&proxy.Flow{ID: 4, Scheme: "https", Method: "GET", Host: "example.com", Path: "/"})

	path := filepath.Join(t.TempDir(), "session.json")
	if err := a.saveProjectTo(path); err != nil {
		t.Fatal(err)
	}
	b := newApp()
	if err := b.loadProjectFrom(path); err != nil {
		t.Fatal(err)
	}
	gotTabs := b.GetRepeaterWorkspace()
	if len(gotTabs) != 1 || gotTabs[0].Group != "Authentication" || gotTabs[0].Name != "Login check" || gotTabs[0].Raw != "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n" {
		t.Fatalf("repeater workspace not restored: %+v", gotTabs)
	}
	gotFindings := b.scanner.Findings()
	if len(gotFindings) != 1 || gotFindings[0].ID != finding.ID || gotFindings[0].Status != scanner.StatusConfirmed {
		t.Fatalf("finding triage not restored: %+v", gotFindings)
	}
	if b.store.Len() != 1 {
		t.Fatalf("history length = %d", b.store.Len())
	}
}

func TestIntruderInspectionViewCapsMessages(t *testing.T) {
	large := make([]byte, maxIntruderInspectionBytes+100)
	for i := range large {
		large[i] = 'x'
	}
	view := intruderInspectionView(&proxy.Flow{
		Request:  proxy.Message{Raw: large},
		Response: proxy.Message{Raw: large},
	})
	if view == nil || len(view.RequestRaw) > maxIntruderInspectionBytes+60 ||
		len(view.ResponseRaw) > maxIntruderInspectionBytes+60 {
		t.Fatalf("inspection messages were not capped: %+v", view)
	}
}
