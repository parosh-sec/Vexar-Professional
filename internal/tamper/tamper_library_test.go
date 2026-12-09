package tamper

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTamperLibraryAndVexarHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("helper-token"))
	}))
	defer srv.Close()

	e := NewEngine()
	e.SetAllowLocalHTTP(true)
	e.SetEnabled(true)
	err := e.SetLibrary([]ScriptItem{
		{
			ID:      "1",
			Name:    "Inject Helper Token",
			Enabled: true,
			Tools:   []string{"proxy"},
			Code: `function onRequest(req) {
				var r = vexar.http("GET", "` + srv.URL + `", {}, "");
				req.setHeader("X-Helper-Token", r.body);
			}`,
		},
		{
			ID:      "2",
			Name:    "Secondary Stamp",
			Enabled: true,
			Tools:   []string{"proxy"},
			Code:    `function onRequest(req) { req.setHeader("X-Stamped", "yes"); }`,
		},
	})
	if err != nil {
		t.Fatalf("SetLibrary: %v", err)
	}
	raw := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	out, drop, err := e.ProcessRequest(raw, "https", "example.com")
	if err != nil || drop {
		t.Fatalf("ProcessRequest: err=%v drop=%v", err, drop)
	}
	if !strings.Contains(string(out), "X-Helper-Token: helper-token") || !strings.Contains(string(out), "X-Stamped: yes") {
		t.Fatalf("expected both tamper headers in output:\n%s", out)
	}
}
