package history

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func mkFlow(id int64, method, host, path string, status int) *proxy.Flow {
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	return &proxy.Flow{
		ID: id, Method: method, Host: host, Path: path, StatusCode: status,
		Scheme:   "https",
		Response: proxy.Message{Headers: h, Body: []byte("body")},
	}
}

func TestListSitePagePreservesEndpointExchanges(t *testing.T) {
	s := New(0)
	s.Add(mkFlow(1, "GET", "site.test", "/api?a=1", 200))
	s.Add(mkFlow(2, "POST", "site.test", "/api", 201))
	s.Add(mkFlow(3, "GET", "site.test", "/api/child", 200))
	s.Add(mkFlow(4, "GET", "other.test", "/api", 200))
	exact := s.ListSitePage("https", "site.test", "/api", false, 0, 100)
	if exact.Total != 2 || exact.Entries[0].ID != 2 || exact.Entries[1].ID != 1 {
		t.Fatalf("exact exchanges: %+v", exact)
	}
	directory := s.ListSitePage("https", "site.test", "/api", true, 0, 2)
	if directory.Total != 3 || len(directory.Entries) != 2 || directory.Entries[0].ID != 3 {
		t.Fatalf("directory page: %+v", directory)
	}
	root := s.ListSitePage("https", "site.test", "/", true, 1, 2)
	if root.Total != 3 || len(root.Entries) != 2 {
		t.Fatalf("root page: %+v", root)
	}
}

func TestAddAndGet(t *testing.T) {
	s := New(0)
	s.Add(mkFlow(1, "GET", "a.com", "/", 200))
	if s.Len() != 1 {
		t.Fatalf("len = %d", s.Len())
	}
	f, ok := s.Get(1)
	if !ok || f.Host != "a.com" {
		t.Fatalf("get = %+v ok=%v", f, ok)
	}
}

func TestEviction(t *testing.T) {
	s := New(2)
	s.Add(mkFlow(1, "GET", "a", "/", 200))
	s.Add(mkFlow(2, "GET", "b", "/", 200))
	s.Add(mkFlow(3, "GET", "c", "/", 200))
	if s.Len() != 2 {
		t.Fatalf("len = %d, want 2", s.Len())
	}
	if _, ok := s.Get(1); ok {
		t.Fatal("oldest flow should have been evicted")
	}
}

func TestListNewestFirstAndFilter(t *testing.T) {
	s := New(0)
	s.Add(mkFlow(1, "GET", "api.example.com", "/users", 200))
	s.Add(mkFlow(2, "POST", "api.example.com", "/login", 401))
	s.Add(mkFlow(3, "GET", "cdn.other.com", "/img.png", 200))

	all := s.List(Filter{})
	if len(all) != 3 || all[0].ID != 3 {
		t.Fatalf("expected newest-first, got %+v", all)
	}

	byMethod := s.List(Filter{Methods: []string{"POST"}})
	if len(byMethod) != 1 || byMethod[0].ID != 2 {
		t.Fatalf("method filter = %+v", byMethod)
	}

	byText := s.List(Filter{Text: "login"})
	if len(byText) != 1 || byText[0].ID != 2 {
		t.Fatalf("text filter = %+v", byText)
	}

	byScope := s.List(Filter{Scope: func(h string) bool { return h == "api.example.com" }})
	if len(byScope) != 2 {
		t.Fatalf("scope filter = %d", len(byScope))
	}

	hide := s.List(Filter{HideStatus: map[int]bool{401: true}})
	if len(hide) != 2 {
		t.Fatalf("hide-status filter = %d", len(hide))
	}
}

func TestListPageFiltersBeforePaging(t *testing.T) {
	s := New(0)
	for i := int64(1); i <= 5; i++ {
		f := mkFlow(i, "GET", "api.example.com", "/", 200)
		f.Duration = i * 10
		f.Response.Body = bytes.Repeat([]byte("x"), int(i))
		s.Add(f)
	}
	page := s.ListPage(Filter{MinLength: 2, MaxLength: 4, MaxLengthSet: true, MinDuration: 20, MIME: "text/html"}, 1, 1)
	if page.Total != 3 || len(page.Entries) != 1 || page.Entries[0].ID != 3 {
		t.Fatalf("page = %+v, want ID 3 of 3 matches", page)
	}
	if got := s.ListPage(Filter{MinStatus: 400}, 0, 200); got.Total != 0 || len(got.Entries) != 0 {
		t.Fatalf("unexpected status matches: %+v", got)
	}
	if got := s.ListPage(Filter{MaxLength: 0, MaxLengthSet: true}, 0, 200); got.Total != 0 {
		t.Fatalf("zero-byte filter leaked nonempty bodies: %+v", got)
	}
	if got := s.EntriesByID([]int64{4, 99, 2}); len(got) != 2 || got[0].ID != 4 || got[1].ID != 2 {
		t.Fatalf("selected entries = %+v", got)
	}
}

func TestListPageOutOfOrderImport(t *testing.T) {
	s := New(0)
	for _, id := range []int64{8, 2, 5} {
		s.Add(mkFlow(id, "GET", "example.com", "/", 200))
	}
	page := s.ListPage(Filter{}, 1, 1)
	if page.Total != 3 || len(page.Entries) != 1 || page.Entries[0].ID != 5 {
		t.Fatalf("out-of-order page = %+v", page)
	}
}

func BenchmarkListPageLargeHistory(b *testing.B) {
	for _, count := range []int{10_000, 100_000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			s := New(count)
			for i := 1; i <= count; i++ {
				s.Add(mkFlow(int64(i), "GET", "example.com", "/api", 200))
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				page := s.ListPage(Filter{}, 0, 200)
				if page.Total != count || len(page.Entries) != 200 {
					b.Fatal("wrong page")
				}
			}
		})
	}
}

func TestSubscribeNotifies(t *testing.T) {
	s := New(0)
	got := make(chan int64, 1)
	s.Subscribe(func(id int64) { got <- id })
	s.Add(mkFlow(42, "GET", "x", "/", 200))
	if id := <-got; id != 42 {
		t.Fatalf("notified id = %d", id)
	}
}

func TestBodySearch(t *testing.T) {
	s := New(0)
	f := mkFlow(1, "POST", "api.example.com", "/login", 200)
	f.Request.Body = []byte("username=admin&password=secret")
	f.Response.Body = []byte("welcome back")
	s.Add(f)
	s.Add(mkFlow(2, "GET", "api.example.com", "/health", 200))

	// Default (no body search): "secret" is not in method/host/path.
	if got := s.List(Filter{Text: "secret"}); len(got) != 0 {
		t.Fatalf("expected no path match, got %d", len(got))
	}
	// With body search enabled, the request body matches.
	if got := s.List(Filter{Text: "secret", SearchBodies: true}); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("body search (request) = %+v", got)
	}
	// Response body also matches.
	if got := s.List(Filter{Text: "welcome", SearchBodies: true}); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("body search (response) = %+v", got)
	}
}

func TestBodySearchLooksInsideCompressedResponses(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte(strings.Repeat("<li>item</li>", 100) + "api_key=hidden-in-gzip"))
	zw.Close()
	s := New(0)
	f := mkFlow(1, "GET", "app.example.com", "/", 200)
	f.Response.Headers.Set("Content-Encoding", "gzip")
	f.Response.Body = buf.Bytes()
	s.Add(f)
	if got := s.List(Filter{Text: "hidden-in-gzip", SearchBodies: true}); len(got) != 1 {
		t.Fatalf("search should match text inside a gzip response, got %d", len(got))
	}
}

func TestAnnotateSetsAndClears(t *testing.T) {
	s := New(10)
	f := &proxy.Flow{ID: 42, Method: "GET", Host: "x", Path: "/"}
	s.Add(f)
	if !s.Annotate(42, "look here", "red") {
		t.Fatal("Annotate returned false for a known flow")
	}
	got, _ := s.Get(42)
	if got.Comment != "look here" || got.Highlight != "red" {
		t.Fatalf("annotation lost: %+v", got)
	}
	if !s.Annotate(42, "", "") {
		t.Fatal("Annotate clear returned false")
	}
	got, _ = s.Get(42)
	if got.Comment != "" || got.Highlight != "" {
		t.Fatalf("annotation not cleared: %+v", got)
	}
	if s.Annotate(999, "x", "") {
		t.Fatal("Annotate accepted an unknown ID")
	}
}

func TestConcurrentHotGetAndDemoteHasNoRace(t *testing.T) {
	s := New(500)
	s.Configure(500, 100, "")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := int64(1); i <= 250; i++ {
			f := mkFlow(i, "POST", "example.com", "/submit", 200)
			f.Request.Raw = []byte(strings.Repeat("A", 1024))
			f.Response.Raw = []byte(strings.Repeat("B", 1024))
			s.Add(f)
		}
	}()
	for range 100 {
		for _, fl := range s.Snapshot() {
			_ = len(fl.Request.Raw) + len(fl.Response.Raw)
		}
	}
	<-done
}

func TestConfigureDisableSpoolPreservesPayloads(t *testing.T) {
	dir := t.TempDir()
	s := New(500)
	defer s.Close()
	s.Configure(500, 100, dir)
	for i := int64(1); i <= 160; i++ {
		f := mkFlow(i, "POST", "example.com", "/spool", 200)
		f.Request.Raw = []byte("POST /spool HTTP/1.1\r\n\r\n" + strings.Repeat("Z", 1024))
		f.Response.Raw = []byte("HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("Y", 1024))
		s.Add(f)
	}
	if st := s.Stats(); st.Spooled == 0 {
		t.Fatalf("expected spooled entries, got %+v", st)
	}
	// Disable disk spool cleanly; spooled payloads must be preserved in compressed RAM.
	s.Configure(500, 100, "")
	if st := s.Stats(); st.Spooled != 0 || st.Compressed == 0 {
		t.Fatalf("expected rehydrated compressed entries after disabling spool, got %+v", st)
	}
	got, ok := s.Get(1)
	if !ok || !strings.Contains(string(got.Response.Raw), "YYYY") {
		t.Fatalf("lost flow 1 payload after disabling spool: ok=%v len=%d", ok, len(got.Response.Raw))
	}
}

func TestStoreListPageSorting(t *testing.T) {
	s := New(0)
	f1 := mkFlow(1, "POST", "z.example.com", "/b", 500)
	f1.Response.Body = []byte("a")
	f2 := mkFlow(2, "GET", "a.example.com", "/a", 200)
	f2.Response.Body = []byte("long_body")
	f3 := mkFlow(3, "DELETE", "m.example.com", "/c", 302)
	f3.Response.Body = []byte("mid")
	s.Add(f1)
	s.Add(f2)
	s.Add(f3)

	byStatus := s.ListPage(Filter{SortBy: "status", SortDir: "asc"}, 0, 10)
	if byStatus.Total != 3 || byStatus.Entries[0].StatusCode != 200 || byStatus.Entries[2].StatusCode != 500 {
		t.Fatalf("sort status asc mismatch: %+v", byStatus.Entries)
	}
	byHost := s.ListPage(Filter{SortBy: "host", SortDir: "asc"}, 0, 10)
	if byHost.Entries[0].Host != "a.example.com" || byHost.Entries[2].Host != "z.example.com" {
		t.Fatalf("sort host asc mismatch: %+v", byHost.Entries)
	}
	byLen := s.ListPage(Filter{SortBy: "length", SortDir: "desc"}, 0, 10)
	if byLen.Entries[0].ID != 2 || byLen.Entries[2].ID != 1 {
		t.Fatalf("sort length desc mismatch: %+v", byLen.Entries)
	}
	byHostFilter := s.ListPage(Filter{Host: "m.example"}, 0, 10)
	if byHostFilter.Total != 1 || byHostFilter.Entries[0].ID != 3 {
		t.Fatalf("host filter mismatch: %+v", byHostFilter)
	}
	byPathFilter := s.ListPage(Filter{Path: "/b"}, 0, 10)
	if byPathFilter.Total != 1 || byPathFilter.Entries[0].ID != 1 {
		t.Fatalf("path filter mismatch: %+v", byPathFilter)
	}
}

func TestStoreListPage10kContractAndSmallFlowScaling(t *testing.T) {
	s := New(20000)
	const total = 10500
	start := time.Now()
	for i := int64(1); i <= total; i++ {
		f := mkFlow(i, "GET", "scale.test", "/ping", 200)
		f.Request.Raw = []byte("GET /ping HTTP/1.1\r\nHost: scale.test\r\n\r\n")
		f.Response.Body = []byte("ok")
		s.Add(f)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("small-flow demote loop too slow (O(N^2) regression): 10500 inserts took %v", elapsed)
	}

	p0 := s.ListPage(Filter{}, 0, 10000)
	p1 := s.ListPage(Filter{}, 10000, 10000)
	if p0.Total != total || len(p0.Entries) != 10000 || len(p1.Entries) != 500 {
		t.Fatalf("10k pagination mismatch: total=%d p0=%d p1=%d", p0.Total, len(p0.Entries), len(p1.Entries))
	}
	seen := make(map[int64]bool, total)
	for _, e := range append(p0.Entries, p1.Entries...) {
		seen[e.ID] = true
	}
	if len(seen) != total {
		t.Fatalf("expected all %d unique flow IDs visited across 10k pages, got %d", total, len(seen))
	}
}

func TestStoreAddAssignsUniquePositiveIDsWhenZero(t *testing.T) {
	s := New(50)
	var ids []int64
	for i := 0; i < 5; i++ {
		f := mkFlow(0, "GET", "crawl.test", fmt.Sprintf("/p%d", i), 200)
		s.Add(f)
		if f.ID <= 0 {
			t.Fatalf("flow %d got non-positive ID %d", i, f.ID)
		}
		ids = append(ids, f.ID)
	}
	if len(s.Snapshot()) != 5 {
		t.Fatalf("expected 5 distinct stored flows when input IDs were 0, got %d", len(s.Snapshot()))
	}
	seen := make(map[int64]bool)
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate flow ID %d generated", id)
		}
		seen[id] = true
	}
}

type testBatchBackend struct {
	flows   map[int64]*proxy.Flow
	ftsIDs  []int64
	storeMu *Store
	batches int
}

func (b *testBatchBackend) EnqueueFlow(*proxy.Flow)                {}
func (b *testBatchBackend) UpdateAnnotation(int64, string, string) {}
func (b *testBatchBackend) TruncatedFTSFlowIDs() ([]int64, error)  { return nil, nil }
func (b *testBatchBackend) ClearFlows() error                      { return nil }
func (b *testBatchBackend) PruneOldest(int) error                  { return nil }
func (b *testBatchBackend) Flush() error                           { return nil }
func (b *testBatchBackend) Close() error                           { return nil }
func (b *testBatchBackend) GetFlow(id int64) (*proxy.Flow, bool)   { f, ok := b.flows[id]; return f, ok }
func (b *testBatchBackend) SearchFlowIDsFTS(string, int) ([]int64, error) {
	if b.ftsIDs == nil {
		return []int64{}, nil
	}
	return b.ftsIDs, nil
}
func (b *testBatchBackend) GetFlows(ids []int64) map[int64]*proxy.Flow {
	b.batches++
	// Acquiring write lock inside backend hydration proves ListPage released Store.mu.RLock.
	b.storeMu.mu.Lock()
	defer b.storeMu.mu.Unlock()
	out := make(map[int64]*proxy.Flow, len(ids))
	for _, id := range ids {
		if f, ok := b.flows[id]; ok {
			out[id] = cloneFlow(f)
		}
	}
	return out
}

func TestListPageBackedHydrationOutsideLockAndFTSMethodHostPathFallback(t *testing.T) {
	s := New(50)
	f1 := &proxy.Flow{
		ID: 1, Method: "POST", Scheme: "https", Host: "api.example.com", Path: "/login",
		URL: "https://api.example.com/login", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("POST /login HTTP/1.1\r\nHost: api.example.com\r\n\r\n")},
		Response: proxy.Message{Body: []byte(`{"token":"needle-alpha"}`)},
	}
	f2 := &proxy.Flow{
		ID: 2, Method: "GET", Scheme: "https", Host: "cdn.example.com", Path: "/static",
		URL: "https://cdn.example.com/static", StatusCode: 200,
		Response: proxy.Message{Body: []byte("asset")},
	}
	be := &testBatchBackend{
		flows:   map[int64]*proxy.Flow{1: f1, 2: f2},
		storeMu: s,
	}
	s.AttachBackend(be)
	s.AddBacked(&proxy.Flow{ID: 1, Method: "POST", Scheme: "https", Host: "api.example.com", Path: "/login", StatusCode: 200})
	s.AddBacked(&proxy.Flow{ID: 2, Method: "GET", Scheme: "https", Host: "cdn.example.com", Path: "/static", StatusCode: 200})

	// 1. Even if legacy FTS returns empty slice for cross-column "POST api.example.com", ListPage still returns flow #1.
	pageMeta := s.ListPage(Filter{Text: "POST api.example.com", SearchBodies: true}, 0, 50)
	if pageMeta.Total != 1 || len(pageMeta.Entries) != 1 || pageMeta.Entries[0].ID != 1 {
		t.Fatalf("expected Method+Host metadata fallback to keep flow 1, got %+v", pageMeta)
	}

	// 2. Body query on backedOnly flows hydrates in one batch outside Store.mu.RLock.
	be.batches = 0
	qFilter, err := Filter{Query: `resp.body:needle-alpha`}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	pageBody := s.ListPage(qFilter, 0, 50)
	if pageBody.Total != 1 || pageBody.Entries[0].ID != 1 || be.batches != 1 {
		t.Fatalf("expected 1 match via 1 lock-free batch hydration, got total=%d batches=%d", pageBody.Total, be.batches)
	}
}

func TestAddReassignsUnsafeFlowIDs(t *testing.T) {
	s := New(10)
	f := &proxy.Flow{ID: 1 << 60, Scheme: "https", Host: "app.target.com", Path: "/"}
	s.Add(f)
	if f.ID <= 0 || f.ID > proxy.MaxSafeFlowID {
		t.Fatalf("unsafe ID was kept: %d", f.ID)
	}
	if _, ok := s.Get(f.ID); !ok {
		t.Fatal("reassigned flow is not retrievable by its new ID")
	}
	if _, ok := s.Get(1 << 60); ok {
		t.Fatal("flow is still retrievable by the unsafe ID")
	}
}
