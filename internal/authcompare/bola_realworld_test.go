package authcompare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestClassifyOutcomeRealWorldSemantics(t *testing.T) {
	// 1. Soft-200 GraphQL error must be DENIED, never SAME_ACCESS.
	v, reason := ClassifyCrossRoleOutcome(
		200, []byte(`{"data":{"adminUsers":[{"id":1,"email":"a@corp.test"}]}}`),
		200, []byte(`{"errors":[{"message":"Forbidden"}]}`),
	)
	if v != "DENIED" {
		t.Fatalf("expected GraphQL soft-200 error to be DENIED, got %s (%s)", v, reason)
	}

	// 2. Soft-200 REST error JSON must be DENIED.
	v, reason = ClassifyCrossRoleOutcome(
		200, []byte(`{"success":true,"email":"a@corp.test"}`),
		200, []byte(`{"success":false,"error":"Unauthorized"}`),
	)
	if v != "DENIED" {
		t.Fatalf("expected soft-200 success=false to be DENIED, got %s (%s)", v, reason)
	}

	// 3. Same JSON schema returning caller's OWN record must NOT scream SAME_ACCESS.
	v, reason = ClassifyCrossRoleOutcome(
		200, []byte(`{"id":101,"email":"alice@corp.test","role":"user"}`),
		200, []byte(`{"id":202,"email":"bob@corp.test","role":"user"}`),
	)
	if v != "DIFF" {
		t.Fatalf("expected self-profile with differing owner IDs/email to be DIFF, got %s (%s)", v, reason)
	}

	// 4. Same JSON schema leaking Alice's actual ID/email IS SAME_ACCESS.
	v, reason = ClassifyCrossRoleOutcome(
		200, []byte(`{"id":101,"email":"alice@corp.test","role":"user"}`),
		200, []byte(`{"id":101,"email":"alice@corp.test","role":"user"}`),
	)
	if v != "SAME_ACCESS" || !strings.Contains(reason, "alice") && !strings.Contains(reason, "email") && !strings.Contains(reason, "id") {
		t.Fatalf("expected leaked Alice record to be SAME_ACCESS with owner fields, got %s (%s)", v, reason)
	}
}

func TestWatcherGraphQLOpsAndPathIDNormalization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ok":true}}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	var mu sync.Mutex
	var seenRows []Row
	ch := make(chan struct{}, 10)
	w := NewWatcher(WatchOptions{
		Sender: proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true}),
		OnResult: func(row Row) {
			mu.Lock()
			seenRows = append(seenRows, row)
			mu.Unlock()
			ch <- struct{}{}
		},
	})
	w.Configure(WatchConfig{
		Enabled: true,
		Roles:   []RoleSpec{{Name: "UserB", Authorization: "Bearer b"}},
	})

	// Two DISTINCT GraphQL operations on POST /graphql must BOTH be tested.
	gql1 := &proxy.Flow{
		ID: 1, Scheme: u.Scheme, Host: u.Host, Method: "POST", Path: "/graphql", URL: srv.URL + "/graphql", StatusCode: 200,
		Request:  proxy.Message{Body: []byte(`{"operationName":"GetMyProfile","query":"query GetMyProfile { me { id } }"}`), Raw: []byte("POST /graphql HTTP/1.1\r\nHost: " + u.Host + "\r\nContent-Type: application/json\r\n\r\n{\"operationName\":\"GetMyProfile\",\"query\":\"query GetMyProfile { me { id } }\"}")},
		Response: proxy.Message{Body: []byte(`{"data":{"ok":true}}`)},
	}
	gql2 := &proxy.Flow{
		ID: 2, Scheme: u.Scheme, Host: u.Host, Method: "POST", Path: "/graphql", URL: srv.URL + "/graphql", StatusCode: 200,
		Request:  proxy.Message{Body: []byte(`{"operationName":"AdminListUsers","query":"query AdminListUsers { users { email } }"}`), Raw: []byte("POST /graphql HTTP/1.1\r\nHost: " + u.Host + "\r\nContent-Type: application/json\r\n\r\n{\"operationName\":\"AdminListUsers\",\"query\":\"query AdminListUsers { users { email } }\"}")},
		Response: proxy.Message{Body: []byte(`{"data":{"ok":true}}`)},
	}
	// Two numeric profile paths must DEDUPLICATE into one signature.
	p1 := &proxy.Flow{
		ID: 3, Scheme: u.Scheme, Host: u.Host, Method: "GET", Path: "/api/users/101", URL: srv.URL + "/api/users/101", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /api/users/101 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")},
		Response: proxy.Message{Body: []byte(`{"data":{"ok":true}}`)},
	}
	p2 := &proxy.Flow{
		ID: 4, Scheme: u.Scheme, Host: u.Host, Method: "GET", Path: "/api/users/102", URL: srv.URL + "/api/users/102", StatusCode: 200,
		Request:  proxy.Message{Raw: []byte("GET /api/users/102 HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n")},
		Response: proxy.Message{Body: []byte(`{"data":{"ok":true}}`)},
	}

	if !w.Observe(context.Background(), gql1) {
		t.Fatal("expected gql1 scheduled")
	}
	if !w.Observe(context.Background(), gql2) {
		t.Fatal("expected gql2 scheduled (must not collide with gql1)")
	}
	if !w.Observe(context.Background(), p1) {
		t.Fatal("expected p1 scheduled")
	}
	if w.Observe(context.Background(), p2) {
		t.Fatal("expected p2 deduplicated with p1 via {id} normalization")
	}

	for i := 0; i < 3; i++ {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for AuthWatch result #%d", i+1)
		}
	}
}

func TestHarvestAndSwapCrossAccountUUID(t *testing.T) {
	aliceUUID := "550e8400-e29b-41d4-a716-446655440000"
	bobUUID := "11111111-2222-3333-4444-555555555555"
	ids := HarvestIDs([]byte(`{"order":{"id":"` + aliceUUID + `","total":42}}`))
	if len(ids) != 1 || ids[0] != aliceUUID {
		t.Fatalf("expected harvested UUID %s, got %+v", aliceUUID, ids)
	}
	raw := []byte("GET /api/orders/" + bobUUID + " HTTP/1.1\r\nHost: target.test\r\n\r\n")
	swapped := SwapIDsInRequest(raw, "https", "target.test", ids)
	if len(swapped) != 1 || !strings.Contains(string(swapped[0]), "/api/orders/"+aliceUUID) {
		t.Fatalf("expected swapped UUID request, got %q", swapped)
	}
}
