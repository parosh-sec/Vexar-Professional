package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestPhaseCReflectedHTMLAndTransform(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/link":
			fmt.Fprintf(w, `<html><body><a href="%s">go</a></body></html>`, q)
		case "/form":
			fmt.Fprintf(w, `<html><body><form action="%s" method="post"></form></body></html>`, q)
		case "/hpp":
			fmt.Fprintf(w, `<html><body><a href="/next?item=%s">next</a></body></html>`, q)
		case "/xform":
			out := strings.ReplaceAll(q, "\uff1c", "<")
			out = strings.ReplaceAll(out, "\uff1e", ">")
			fmt.Fprintf(w, `<html><body>%s</body></html>`, out)
		case "/formaction":
			fmt.Fprintf(w, `<html><body><button formaction="%s">submit</button></body></html>`, q)
		case "/safe":
			fmt.Fprint(w, `<html><body><a href="/home">home</a></body></html>`)
		}
	}))
	defer srv.Close()

	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/link?q=1"), "balanced", "link_manipulation_reflected"), "link_manipulation_reflected")
	assertNoCheck(t, runCheckOnly(t, seedFor(t, srv, "/safe?q=1"), "balanced", "link_manipulation_reflected"), "link_manipulation_reflected")

	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/form?q=1"), "balanced", "form_action_hijacking_reflected"), "form_action_hijacking_reflected")
	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/formaction?q=1"), "balanced", "form_action_hijacking_reflected"), "form_action_hijacking_reflected")
	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/hpp?q=1"), "balanced", "hpp_reflected"), "hpp_reflected")
	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/xform?q=1"), "balanced", "input_transformation_reflected"), "input_transformation_reflected")
	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/xform?q=1"), "balanced", "input_returned_reflected"), "input_returned_reflected")
}

func TestPhaseCStoredAndSecondOrder(t *testing.T) {
	var mu sync.Mutex
	stored := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = r.ParseForm()
			mu.Lock()
			stored[r.URL.Path] = r.FormValue("val")
			mu.Unlock()
			fmt.Fprint(w, "saved")
			return
		}
		mu.Lock()
		v := stored[r.URL.Path]
		mu.Unlock()
		switch r.URL.Path {
		case "/s-sqli":
			if strings.Contains(v, "'") {
				w.WriteHeader(500)
				fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
				return
			}
			fmt.Fprint(w, "ok")
		case "/s-xss":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body>%s</body></html>`, v)
		case "/s-redir":
			if strings.HasPrefix(v, "https://vx-redir.invalid/") {
				http.Redirect(w, r, v, http.StatusFound)
				return
			}
			fmt.Fprint(w, "ok")
		case "/s-css":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><style>%s</style></html>`, v)
		case "/s-link":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body><a href="%s">link</a></body></html>`, v)
		case "/s-form":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body><form action="%s"></form></body></html>`, v)
		case "/s-hpp":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body><a href="/go?x=%s">go</a></body></html>`, v)
		case "/s-xform":
			w.Header().Set("Content-Type", "text/html")
			out := strings.ReplaceAll(v, "\uff1c", "<")
			fmt.Fprintf(w, `<html><body>%s</body></html>`, out)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	postSeed := func(p string) SeedRequest {
		body := "val=alice"
		raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", p, host, len(body), body)
		return SeedRequest{Scheme: "http", Host: host, URL: srv.URL + p, Raw: []byte(raw)}
	}

	checks := []struct {
		path    string
		checkID string
	}{
		{"/s-sqli", "sqli_second_order"},
		{"/s-xss", "xss_stored_active"},
		{"/s-redir", "open_redirect_stored"},
		{"/s-css", "css_injection_stored"},
		{"/s-link", "link_manipulation_stored"},
		{"/s-form", "form_action_hijacking_stored"},
		{"/s-hpp", "hpp_stored"},
		{"/s-xform", "input_returned_stored"},
		{"/s-xform", "input_transformation_stored"},
	}

	for _, tc := range checks {
		var findings []scanner.Finding
		r := &Runner{
			Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
			Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2}),
			OnFinding: func(f scanner.Finding) {
				findings = append(findings, f)
			},
		}
		r.Run(context.Background(), &Task{}, Config{
			Preset: "balanced",
			Checks: []string{tc.checkID},
		}, []SeedRequest{postSeed(tc.path)})
		assertHasCheck(t, findings, tc.checkID)
	}
}
