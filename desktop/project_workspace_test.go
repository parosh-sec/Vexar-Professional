package main

import (
	"path/filepath"
	"testing"

	"github.com/vexar/vexar/internal/history"
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/repeater"
	"github.com/vexar/vexar/internal/rules"
	"github.com/vexar/vexar/internal/scanner"
	"github.com/vexar/vexar/internal/storage"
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

func TestSQLiteWorkspaceSaveLoadAndLegacyMigration(t *testing.T) {
	tmp := t.TempDir()
	dbA, err := storage.Open(filepath.Join(tmp, "live.vexar.db"))
	if err != nil {
		t.Fatal(err)
	}
	a := &App{
		store: history.New(100), rep: repeater.New(false),
		rules: rules.NewSet(), scanner: scanner.New(),
	}
	a.setWorkspaceDB(dbA)
	defer a.closeWorkspaceDB()

	f1 := &proxy.Flow{
		ID: 1, Scheme: "https", Method: "GET", Host: "app.test", Path: "/api/secret", URL: "https://app.test/api/secret",
		Request:  proxy.Message{Raw: []byte("GET /api/secret HTTP/1.1\r\nHost: app.test\r\n\r\n")},
		Response: proxy.Message{Raw: []byte("HTTP/1.1 200 OK\r\n\r\n{\"token\":\"xyz_unique_body\"}"), Body: []byte(`{"token":"xyz_unique_body"}`)},
	}
	a.store.Add(f1)
	if page := a.store.ListPage(history.Filter{Text: "xyz_unique_body", SearchBodies: true}, 0, 50); page.Total != 1 {
		t.Fatalf("expected FTS-accelerated body search match, got %+v", page)
	}

	legacyPath := filepath.Join(tmp, "old.vexar.gz")
	if err := a.saveProjectTo(legacyPath); err != nil {
		t.Fatal(err)
	}

	b := &App{
		store: history.New(100), rep: repeater.New(false),
		rules: rules.NewSet(), scanner: scanner.New(),
	}
	defer b.closeWorkspaceDB()
	migratedDB, err := b.MigrateLegacyProjectToSQLite(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if migratedDB == "" || b.store.Len() != 1 {
		t.Fatalf("migrated store len = %d (%q), want 1", b.store.Len(), migratedDB)
	}
	snapPath := filepath.Join(tmp, "exported.vexar.db")
	if err := b.saveProjectTo(snapPath); err != nil {
		t.Fatal(err)
	}
	c := &App{
		store: history.New(100), rep: repeater.New(false),
		rules: rules.NewSet(), scanner: scanner.New(),
	}
	defer c.closeWorkspaceDB()
	if err := c.loadProjectFrom(snapPath); err != nil {
		t.Fatal(err)
	}
	if c.store.Len() != 1 {
		t.Fatalf("exported sqlite snapshot store len = %d, want 1", c.store.Len())
	}

	rows := make([]storage.IntruderResultRow, 0, 5)
	for i := range 5 {
		rows = append(rows, storage.IntruderResultRow{RunID: 99, Idx: i, Payloads: []string{"p"}, StatusCode: 200, Length: 10})
	}
	if err := dbA.AppendIntruderResults(rows); err != nil {
		t.Fatal(err)
	}
	a.intruderRunID = 99
	a.intruderTotal = 5
	a.intruderResults = []intruder.Result{{Index: 0}}
	page := a.GetIntruderResultsPage(2, 2)
	if page.Total != 5 || len(page.Results) != 2 || page.Results[0].Index != 2 {
		t.Fatalf("unexpected paginated SQLite intruder page: %+v", page)
	}
}
