package organizer

import "testing"

func TestStoreCRUDAndRestore(t *testing.T) {
	s := New()
	a := s.Add(Item{FlowID: 10, Method: "POST", URL: "https://example.com/api", Title: "Check IDOR", Priority: "high"})
	b := s.Add(Item{FlowID: 11, Method: "GET", URL: "https://example.com/admin", Title: "Admin panel"})
	if list := s.List(); len(list) != 2 || list[0].ID != b.ID {
		t.Fatalf("unexpected list order: %+v", list)
	}
	a.Status = "done"
	a.Notes = "Confirmed restricted"
	if upd, ok := s.Update(a); !ok || upd.Status != "done" || upd.Notes != "Confirmed restricted" {
		t.Fatalf("update failed: %+v, %v", upd, ok)
	}
	snap := s.Snapshot()
	s2 := New()
	s2.Restore(snap)
	if len(s2.List()) != 2 {
		t.Fatalf("expected 2 restored items")
	}
	if !s2.Delete(b.ID) || len(s2.List()) != 1 {
		t.Fatalf("delete failed")
	}
}
