package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func runCheckOnly(t *testing.T, seed SeedRequest, preset, checkID string) []scanner.Finding {
	t.Helper()
	var findings []scanner.Finding
	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 10 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2, RequestsPerSec: 0}),
		OnFinding: func(f scanner.Finding) {
			findings = append(findings, f)
		},
	}
	task := &Task{}
	cfg := Config{Preset: preset, Concurrency: 2, Checks: []string{checkID}}
	r.Run(context.Background(), task, cfg, []SeedRequest{seed})
	if task.Status != "done" {
		t.Fatalf("scan status = %q (err %q)", task.Status, task.Error)
	}
	return findings
}

func assertHasCheck(t *testing.T, findings []scanner.Finding, wantRule string) {
	t.Helper()
	for _, f := range findings {
		if strings.Contains(f.RuleID, wantRule) {
			return
		}
	}
	t.Fatalf("expected finding matching %q, got %+v", wantRule, findings)
}

func assertNoCheck(t *testing.T, findings []scanner.Finding, unwantedRule string) {
	t.Helper()
	for _, f := range findings {
		if strings.Contains(f.RuleID, unwantedRule) {
			t.Fatalf("unexpected finding %q: %+v", unwantedRule, f)
		}
	}
}

func TestPhaseACodeInjectionChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/php":
			if strings.Contains(q, "'vxci_'.'991827'") {
				fmt.Fprint(w, "out: vxci_991827")
				return
			}
		case "/php-unquoted":
			if strings.Contains(q, "991*991") {
				fmt.Fprint(w, "res=982081")
				return
			}
		case "/ssjs":
			if strings.Contains(q, "'vxci_'+'991827'") {
				fmt.Fprint(w, "out: vxci_991827")
				return
			}
		case "/python":
			if strings.Contains(q, "'vxci_'+'991827'") {
				fmt.Fprint(w, "out: vxci_991827")
				return
			}
		case "/ruby":
			if strings.Contains(q, "'vxci_'+'991827'") {
				fmt.Fprint(w, "out: vxci_991827")
				return
			}
		case "/perl":
			if strings.Contains(q, "'vxci_'.'991827'") {
				fmt.Fprint(w, "out: vxci_991827")
				return
			}
		case "/echo":
			// Naive reflection echoes the raw payload verbatim (must NOT trigger eval).
			fmt.Fprintf(w, "echo: %s", q)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	cases := []struct {
		path    string
		checkID string
	}{
		{"/php?q=1", "php_injection"},
		{"/php-unquoted?q=1", "php_injection"},
		{"/ssjs?q=1", "ssjs_injection"},
		{"/python?q=1", "python_injection"},
		{"/ruby?q=1", "ruby_injection"},
		{"/perl?q=1", "perl_injection"},
	}
	for _, tc := range cases {
		findings := runCheckOnly(t, seedFor(t, srv, tc.path), "balanced", tc.checkID)
		assertHasCheck(t, findings, tc.checkID)

		// False-positive guard: raw echo must not trigger any of these checks.
		safe := runCheckOnly(t, seedFor(t, srv, "/echo?q=1"), "balanced", tc.checkID)
		assertNoCheck(t, safe, tc.checkID)
	}
}

func TestPhaseACodeInjectionTiming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "sleep(3)") {
			time.Sleep(3050 * time.Millisecond)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	findings := runCheckOnly(t, seedFor(t, srv, "/blind?q=1"), "deep", "code_injection_generic")
	assertHasCheck(t, findings, "code_injection_generic")
}

func TestPhaseAELAndCSTI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch r.URL.Path {
		case "/el":
			w.Header().Set("Content-Type", "text/html")
			if strings.Contains(q, "${991*991}") || strings.Contains(q, "#{991*991}") {
				fmt.Fprint(w, "res=982081")
				return
			}
			fmt.Fprint(w, "res=0")
		case "/ognl":
			w.Header().Set("Content-Type", "text/html")
			if strings.Contains(q, "%{991*991}") {
				fmt.Fprint(w, "res=982081")
				return
			}
			fmt.Fprint(w, "res=0")
		case "/csti":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html ng-app="app"><body><div>%s</div></body></html>`, q)
		case "/ssti-not-csti":
			w.Header().Set("Content-Type", "text/html")
			if strings.Contains(q, "{{991*991}}") {
				fmt.Fprint(w, `<html ng-app="app"><body><div>982081</div></body></html>`)
				return
			}
			fmt.Fprintf(w, `<html ng-app="app"><body><div>%s</div></body></html>`, q)
		case "/plain-html":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body><div>%s</div></body></html>`, q)
		}
	}))
	defer srv.Close()

	elFindings := runCheckOnly(t, seedFor(t, srv, "/el?q=1"), "balanced", "el_injection")
	assertHasCheck(t, elFindings, "el_injection")

	ognlFindings := runCheckOnly(t, seedFor(t, srv, "/ognl?q=1"), "balanced", "el_injection")
	assertHasCheck(t, ognlFindings, "el_injection")

	cstiFindings := runCheckOnly(t, seedFor(t, srv, "/csti?q=1"), "balanced", "csti")
	assertHasCheck(t, cstiFindings, "csti")

	// Server-evaluated 982081 without raw {{991*991}} is SSTI, not CSTI (when only {{991*991}} evaluated).
	plainFindings := runCheckOnly(t, seedFor(t, srv, "/plain-html?q=1"), "balanced", "csti")
	assertNoCheck(t, plainFindings, "csti")
}

func TestPhaseAXMLChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xmlparam":
			q := r.URL.Query().Get("name")
			w.Header().Set("Content-Type", "application/xml")
			if strings.Contains(q, "<vxtag/>") {
				fmt.Fprintf(w, "<user><name>%s</name></user>", q)
				return
			}
			fmt.Fprint(w, "<user><name>ok</name></user>")
		case "/xmlentity":
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			body := string(buf[:n])
			w.Header().Set("Content-Type", "application/xml")
			if strings.Contains(body, "&vx1;_&vx1;") || strings.Contains(body, "&vx2;") {
				fmt.Fprint(w, "<out>vexar_vexar_vexar_vexar</out>")
				return
			}
			fmt.Fprint(w, "<out>ok</out>")
		case "/xmlentity-strict":
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			body := string(buf[:n])
			w.Header().Set("Content-Type", "application/xml")
			// Strict parser requires original <user><name>...</name></user> root!
			if strings.Contains(body, "<user><name>") && strings.Contains(body, "&vx1;_&vx1;") {
				fmt.Fprint(w, "<out>vexar_vexar_vexar_vexar</out>")
				return
			}
			w.WriteHeader(400)
			fmt.Fprint(w, "<err>unexpected root</err>")
		case "/xmlsafe":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, "<out>safe</out>")
		}
	}))
	defer srv.Close()

	xmlInj := runCheckOnly(t, seedFor(t, srv, "/xmlparam?name=alice"), "balanced", "xml_injection")
	assertHasCheck(t, xmlInj, "xml_injection")

	xmlInjSafe := runCheckOnly(t, seedFor(t, srv, "/xmlsafe?name=alice"), "balanced", "xml_injection")
	assertNoCheck(t, xmlInjSafe, "xml_injection")

	host := strings.TrimPrefix(srv.URL, "http://")
	xmlBody := "<user><name>alice</name></user>"
	rawXML := fmt.Sprintf("POST /xmlentity HTTP/1.1\r\nHost: %s\r\nContent-Type: application/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", host, len(xmlBody), xmlBody)
	xmlSeed := SeedRequest{Scheme: "http", Host: host, URL: srv.URL + "/xmlentity", Raw: []byte(rawXML)}
	xmlEnt := runCheckOnly(t, xmlSeed, "balanced", "xml_entity_expansion")
	assertHasCheck(t, xmlEnt, "xml_entity_expansion")

	rawStrict := fmt.Sprintf("POST /xmlentity-strict HTTP/1.1\r\nHost: %s\r\nContent-Type: application/xml\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", host, len(xmlBody), xmlBody)
	strictSeed := SeedRequest{Scheme: "http", Host: host, URL: srv.URL + "/xmlentity-strict", Raw: []byte(rawStrict)}
	strictEnt := runCheckOnly(t, strictSeed, "balanced", "xml_entity_expansion")
	assertHasCheck(t, strictEnt, "xml_entity_expansion")
}

func TestPhaseASMTPHeaderInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := r.URL.Query().Get("email")
		if strings.Contains(email, "X-Vexar-SMTP: vxsmtp_991827") {
			fmt.Fprint(w, "mail queued with header X-Vexar-SMTP: vxsmtp_991827")
			return
		}
		fmt.Fprint(w, "sent")
	}))
	defer srv.Close()

	findings := runCheckOnly(t, seedFor(t, srv, "/contact?email=a@b.com"), "balanced", "smtp_header_injection")
	assertHasCheck(t, findings, "smtp_header_injection")

	// Non-mail parameter must be skipped by PointFilter.
	nonMail := runCheckOnly(t, seedFor(t, srv, "/contact?page=1"), "balanced", "smtp_header_injection")
	assertNoCheck(t, nonMail, "smtp_header_injection")
}
