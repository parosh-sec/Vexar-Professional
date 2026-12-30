package authcompare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestExtractRoleFromFlow(t *testing.T) {
	f := &proxy.Flow{
		Request: proxy.Message{
			Headers: http.Header{
				"Cookie":        {"sid=user-b-session"},
				"Authorization": {"Bearer token-b"},
				"X-CSRF-Token":  {"csrf-123"},
				"X-Custom-Info": {"ignored"},
				"User-Agent":    {"Mozilla/5.0"},
			},
		},
	}
	role := ExtractRoleFromFlow(f, "User B")
	if role.Name != "User B" {
		t.Fatalf("expected name User B, got %q", role.Name)
	}
	if role.Cookie != "sid=user-b-session" {
		t.Fatalf("unexpected cookie: %q", role.Cookie)
	}
	if role.Authorization != "Bearer token-b" {
		t.Fatalf("unexpected authorization: %q", role.Authorization)
	}
	if role.Headers["X-Csrf-Token"] != "csrf-123" && role.Headers["X-CSRF-Token"] != "csrf-123" {
		t.Fatalf("expected X-CSRF-Token in headers, got %+v", role.Headers)
	}
	if _, ok := role.Headers["X-Custom-Info"]; ok {
		t.Fatalf("did not expect non-auth header X-Custom-Info: %+v", role.Headers)
	}
}

func TestWatcherLiveReplayAndDedup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin/users":
			// Vulnerable BOLA endpoint: forgets to check role for User B, rejects unauth.
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"missing token"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"users":[{"id":1,"email":"admin@example.test"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []Row
	done := make(chan struct{}, 4)

	w := NewWatcher(WatchOptions{
		Sender: proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true}),
		OnResult: func(row Row) {
			mu.Lock()
			got = append(got, row)
			mu.Unlock()
			done <- struct{}{}
		},
	})
	w.Configure(WatchConfig{
		Enabled:    true,
		SkipStatic: true,
		Roles: []RoleSpec{
			{Name: "User B", Authorization: "Bearer user-b"},
			{Name: "Unauth", Unauthenticated: true},
		},
	})

	flow1 := &proxy.Flow{
		ID:         1,
		Scheme:     u.Scheme,
		Host:       u.Host,
		Method:     "GET",
		Path:       "/api/admin/users?page=1",
		URL:        srv.URL + "/api/admin/users?page=1",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /api/admin/users?page=1 HTTP/1.1\r\nHost: " + u.Host + "\r\nAuthorization: Bearer admin\r\n\r\n"),
		},
		Response: proxy.Message{
			Body: []byte(`{"users":[{"id":1,"email":"admin@example.test"}]}`),
		},
	}
	flow1Dup := *flow1
	flow1Dup.ID = 2
	flow1Dup.Path = "/api/admin/users?page=2" // same endpoint signature

	staticFlow := *flow1
	staticFlow.ID = 3
	staticFlow.Path = "/assets/app.js"

	if !w.Observe(context.Background(), flow1) {
		t.Fatal("expected first flow to be scheduled")
	}
	if w.Observe(context.Background(), &flow1Dup) {
		t.Fatal("expected duplicate endpoint signature to be skipped")
	}
	if w.Observe(context.Background(), &staticFlow) {
		t.Fatal("expected static asset to be skipped")
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for AuthWatch result")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || len(got[0].Outcomes) != 2 {
		t.Fatalf("unexpected AuthWatch results: %+v", got)
	}
	if got[0].Outcomes[0].Verdict != "SAME_ACCESS" {
		t.Fatalf("expected User B SAME_ACCESS, got %+v", got[0].Outcomes[0])
	}
	if got[0].Outcomes[1].Verdict != "DENIED" {
		t.Fatalf("expected Unauth DENIED, got %+v", got[0].Outcomes[1])
	}
	st := w.Status()
	if st.TotalRows != 1 || st.SameAccess != 1 || st.DeniedCount != 1 {
		t.Fatalf("unexpected status summary: %+v", st)
	}
}
