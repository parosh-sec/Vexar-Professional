package repeater

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestRepeaterFollowRedirectHopAndConfig(t *testing.T) {
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("cross-origin secret header leaked: cookie=%q auth=%q", r.Header.Get("Cookie"), r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hop-done:"+r.Method)
	}))
	defer srvB.Close()

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", srvB.URL+"/next")
		w.WriteHeader(http.StatusFound)
	}))
	defer srvA.Close()

	rep := New(true)
	hostA := strings.TrimPrefix(srvA.URL, "http://")
	hostB := strings.TrimPrefix(srvB.URL, "http://")
	raw := []byte("POST /login HTTP/1.1\r\nHost: " + hostA + "\r\nCookie: sid=xyz\r\nAuthorization: Bearer abc\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody")
	tab := rep.NewTab("test", "http", hostA, raw)
	rep.UpdateMetaConfig(tab.ID, "test", "Default", "notes", "http1", proxy.RedirectPolicyNever, 5, false)

	f1, ok := rep.Send(t.Context(), tab.ID)
	if !ok || f1.StatusCode != 302 {
		t.Fatalf("expected manual 302 response first, ok=%v flow=%+v", ok, f1)
	}

	nextTab, f2, err := rep.FollowRedirectHop(t.Context(), tab.ID, proxy.SendOptions{})
	if err != nil {
		t.Fatalf("FollowRedirectHop error: %v", err)
	}
	if nextTab.Host != hostB || f2.StatusCode != 200 || string(f2.Response.Body) != "hop-done:GET" {
		t.Fatalf("unexpected follow hop result: host=%s status=%d body=%q", nextTab.Host, f2.StatusCode, f2.Response.Body)
	}
	if strings.Contains(string(nextTab.Raw), "Cookie:") || strings.Contains(string(nextTab.Raw), "Authorization:") {
		t.Fatalf("expected updated tab raw to strip cross-origin credentials: %q", string(nextTab.Raw))
	}
	if len(nextTab.History) != 2 || nextTab.History[1] != f2 {
		t.Fatalf("expected returned tab history to include followed flow (%d items), got %+v", len(nextTab.History), nextTab.History)
	}
}
