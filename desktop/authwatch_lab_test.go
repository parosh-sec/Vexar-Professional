package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

func TestAuthWatchMultiUserLab(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		cookie := r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/api/admin/audit":
			if auth == "" && cookie == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthenticated"}`))
				return
			}
			// Intentional BOLA bug: accepts User B's token too.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"events":[{"id":1,"actor":"admin","action":"rotate_key"}]}`))
		case "/api/admin/settings":
			if auth != "Bearer admin-token" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"mfaRequired":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	app, err := NewApp()
	if err != nil {
		t.Fatal(err)
	}
	app.AddTarget(u.Host)

	// Capture User B flow and extract its credentials into a saved role.
	userBFlow := &proxy.Flow{
		Scheme:     u.Scheme,
		Host:       u.Host,
		Method:     "GET",
		Path:       "/api/me",
		URL:        srv.URL + "/api/me",
		StatusCode: 200,
		Request: proxy.Message{
			Headers: http.Header{
				"Authorization": {"Bearer user-b-token"},
				"Cookie":        {"sid=user-b-cookie"},
			},
			Raw: []byte("GET /api/me HTTP/1.1\r\nHost: " + u.Host + "\r\nAuthorization: Bearer user-b-token\r\nCookie: sid=user-b-cookie\r\n\r\n"),
		},
	}
	app.store.Add(userBFlow)

	extracted, err := app.ExtractAuthRoleFromFlow(userBFlow.ID, "User B")
	if err != nil {
		t.Fatalf("ExtractAuthRoleFromFlow: %v", err)
	}
	if extracted.Authorization != "Bearer user-b-token" || extracted.Cookie != "sid=user-b-cookie" {
		t.Fatalf("unexpected extracted role: %+v", extracted)
	}
	if saved := app.ListAuthRoles(); len(saved) != 1 || saved[0].Name != "User B" {
		t.Fatalf("expected persisted User B role, got %+v", saved)
	}

	// Enable Live AuthZ Watch with User B + Unauthenticated.
	st, err := app.ConfigureAuthWatch(AuthWatchConfig{
		Enabled:     true,
		InScopeOnly: true,
		SkipStatic:  true,
		Roles: []AuthRoleSpec{
			{Name: extracted.Name, Cookie: extracted.Cookie, Authorization: extracted.Authorization},
			{Name: "Unauthenticated", Unauthenticated: true},
		},
	})
	if err != nil || !st.Enabled {
		t.Fatalf("ConfigureAuthWatch failed: st=%+v err=%v", st, err)
	}

	// Simulate Admin browsing two endpoints and one static JS file.
	app.onCapturedFlow(&proxy.Flow{
		Scheme:     u.Scheme,
		Host:       u.Host,
		Method:     "GET",
		Path:       "/api/admin/audit",
		URL:        srv.URL + "/api/admin/audit",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /api/admin/audit HTTP/1.1\r\nHost: " + u.Host + "\r\nAuthorization: Bearer admin-token\r\n\r\n"),
		},
		Response: proxy.Message{
			Body: []byte(`{"events":[{"id":1,"actor":"admin","action":"rotate_key"}]}`),
		},
	})
	app.onCapturedFlow(&proxy.Flow{
		Scheme:     u.Scheme,
		Host:       u.Host,
		Method:     "GET",
		Path:       "/api/admin/settings",
		URL:        srv.URL + "/api/admin/settings",
		StatusCode: 200,
		Request: proxy.Message{
			Raw: []byte("GET /api/admin/settings HTTP/1.1\r\nHost: " + u.Host + "\r\nAuthorization: Bearer admin-token\r\n\r\n"),
		},
		Response: proxy.Message{
			Body: []byte(`{"mfaRequired":true}`),
		},
	})
	app.onCapturedFlow(&proxy.Flow{
		Scheme:     u.Scheme,
		Host:       u.Host,
		Method:     "GET",
		Path:       "/static/app.js",
		URL:        srv.URL + "/static/app.js",
		StatusCode: 200,
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(app.ListAuthWatchResults()) >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	rows := app.ListAuthWatchResults()
	if len(rows) != 2 {
		t.Fatalf("expected 2 live AuthWatch rows (static skipped), got %d: %+v", len(rows), rows)
	}

	var auditRow *AuthCompareRow
	for i := range rows {
		if rows[i].URL == srv.URL+"/api/admin/audit" {
			auditRow = &rows[i]
		}
	}
	if auditRow == nil {
		t.Fatalf("missing /api/admin/audit row in %+v", rows)
	}
	if auditRow.Outcomes[0].Verdict != "SAME_ACCESS" || auditRow.Outcomes[1].Verdict != "DENIED" {
		t.Fatalf("unexpected verdicts on /api/admin/audit: %+v", auditRow.Outcomes)
	}

	findings := app.GetFindings()
	foundBOLA := false
	for _, f := range findings {
		if f.RuleID == "authcompare.bola" && f.URL == srv.URL+"/api/admin/audit" {
			foundBOLA = true
			break
		}
	}
	if !foundBOLA {
		t.Fatalf("expected authcompare.bola finding for /api/admin/audit, got %+v", findings)
	}
}
