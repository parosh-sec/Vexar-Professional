package authcompare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestJSONStructuralClassificationBeatsByteLength(t *testing.T) {
	// Equal byte length JSON responses with completely different schemas must be DIFF.
	base := []byte(`{"id":1,"email":"a@b.c"}`)
	sameStruct := []byte(`{"id":9,"email":"x@y.z"}`)
	diffStruct := []byte(`{"error":"forbidden!!!"}`)
	if len(base) != len(diffStruct) {
		t.Fatalf("test setup expects equal lengths (%d vs %d)", len(base), len(diffStruct))
	}

	vSame, _ := ClassifyOutcome(200, base, 200, sameStruct)
	if vSame != "SAME_ACCESS" {
		t.Fatalf("expected SAME_ACCESS for identical schema, got %s", vSame)
	}
	vDiff, _ := ClassifyOutcome(200, base, 200, diffStruct)
	if vDiff != "DIFF" {
		t.Fatalf("expected DIFF for differing equal-length JSON schemas, got %s", vDiff)
	}
}

func TestCustomHeadersAndUnauthenticatedStripping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") == "" && r.Header.Get("Cookie") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"missing credentials"}`))
			return
		}
		if r.Header.Get("X-API-Key") == "user-b-key" && r.Header.Get("X-Tenant-ID") == "tenant-b" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"account":"tenant-a-secret","balance":900}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	baseline := &proxy.Flow{
		ID:         10,
		Scheme:     "http",
		Method:     "GET",
		Host:       host,
		Path:       "/v1/account",
		URL:        srv.URL + "/v1/account",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /v1/account HTTP/1.1\r\nHost: " + host + "\r\nX-API-Key: admin-key\r\nX-Tenant-ID: tenant-a\r\nCookie: sid=admin\r\n\r\n"),
		},
		Response: proxy.Message{
			Body: []byte(`{"account":"tenant-a-secret","balance":900}`),
		},
	}

	rows, err := Run(context.Background(), Options{
		LookupFlow: func(id int64) (*proxy.Flow, bool) {
			if id == 10 {
				return baseline, true
			}
			return nil, false
		},
	}, []RoleSpec{
		{Name: "Anon", Unauthenticated: true},
		{Name: "TenantB", Headers: map[string]string{"X-API-Key": "user-b-key", "X-Tenant-ID": "tenant-b"}},
	}, []int64{10})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(rows) != 1 || len(rows[0].Outcomes) != 2 {
		t.Fatalf("unexpected rows: %+v", rows)
	}
	if rows[0].Outcomes[0].Verdict != "DENIED" {
		t.Fatalf("expected Anon DENIED (X-API-Key & Cookie stripped), got %+v", rows[0].Outcomes[0])
	}
	if rows[0].Outcomes[1].Verdict != "SAME_ACCESS" {
		t.Fatalf("expected TenantB SAME_ACCESS (BOLA detected), got %+v", rows[0].Outcomes[1])
	}
}
