package activescan

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestBypass403CheckReportsHeaderBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Original-URL") != "" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<h1>admin area</h1>"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<h1>Forbidden</h1>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET /admin HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"bypass_403"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected a 403-bypass finding")
	}
	f := findings[0]
	if !strings.Contains(f.Title, "X-Original-URL") {
		t.Errorf("title = %q", f.Title)
	}
	if f.Kind != "issue" || f.Confidence != "firm" {
		t.Errorf("expected a confirmed issue, got kind=%s confidence=%s", f.Kind, f.Confidence)
	}
}

func TestBypass403IgnoresSameBody200(t *testing.T) {
	// A 200 that returns the same error body is not a bypass.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<h1>Forbidden</h1>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET /admin HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"bypass_403"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}

func TestMassAssignmentCheckConfirmsEchoedField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(buf), `"isAdmin":true`) {
			_, _ = w.Write([]byte(`{"id":1,"isAdmin":true,"role":"user"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":1,"isAdmin":false,"role":"user"}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	body := `{"name":"test"}`
	raw := "POST /api/profile HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host, Raw: []byte(raw),
		EnabledChecks: []string{"mass_assign"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected a mass-assignment finding")
	}
	if !strings.Contains(findings[0].Title, "isAdmin") {
		t.Errorf("title = %q", findings[0].Title)
	}
	if findings[0].Confidence != "firm" {
		t.Errorf("echoed field should be confirmed, got %s", findings[0].Confidence)
	}
}

func TestMassAssignmentIgnoresRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unexpected field"}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	body := `{"name":"test"}`
	raw := "POST /api/profile HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host, Raw: []byte(raw),
		EnabledChecks: []string{"mass_assign"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("rejection should not be reported: %+v", findings)
	}
}

func TestBypass403PathNormalization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/./") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<h1>admin area</h1>"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<h1>Forbidden</h1>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET /admin HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"bypass_403"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 || !strings.Contains(findings[0].Title, "/./") {
		t.Fatalf("expected a dot-segment bypass finding, got %+v", findings)
	}
}

func TestLDAPXPathErrorCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "uid") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("javax.naming.NamingException: invalid DN"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET /search?q=test HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"ldap_xpath"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 || !strings.Contains(findings[0].Title, "LDAP") {
		t.Fatalf("expected an LDAP error finding, got %+v", findings)
	}
	if findings[0].Confidence != "firm" {
		t.Errorf("error-based finding should be confirmed, got %s", findings[0].Confidence)
	}
}

func TestTakeoverFingerprintCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html><body>There isn't a GitHub Pages site here.</body></html>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"takeover"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 || !strings.Contains(findings[0].Title, "GitHub Pages") {
		t.Fatalf("expected a GitHub Pages takeover fingerprint, got %+v", findings)
	}
}

func TestClientSideCheckCSPAndDOMSink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><script>document.getElementById("x").innerHTML = location.hash;</script></html>`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET /page HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"client_side"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var weakCSP, domSink bool
	for _, f := range findings {
		if strings.Contains(f.Title, "Weak Content-Security-Policy") {
			weakCSP = true
		}
		if strings.Contains(f.Title, "DOM XSS") {
			domSink = true
		}
	}
	if !weakCSP || !domSink {
		t.Fatalf("expected CSP weakness and DOM sink findings, got %+v", findings)
	}
}

func TestClientSideCheckMissingCSP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><script>console.log(1)</script></html>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host,
		Raw:           []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"client_side"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "Missing Content-Security-Policy") {
		t.Fatalf("expected a missing-CSP finding, got %+v", findings)
	}
}

func TestUploadCheckReportsStoredSVGXSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := r.Header.Get("Content-Type")
		if !strings.HasPrefix(ct, "multipart/form-data") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("form page"))
			return
		}
		mr, err := r.MultipartReader()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			data := new(bytes.Buffer)
			_, _ = data.ReadFrom(p)
			if strings.Contains(data.String(), "vexarUploadProbe91") {
				w.Header().Set("Content-Type", "image/svg+xml")
				_, _ = w.Write(data.Bytes())
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upload ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	boundary := "----vexarUploadTest"
	body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pic.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--" + boundary + "--\r\n"
	raw := "POST /upload HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: multipart/form-data; boundary=" + boundary + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body

	findings, err := Run(context.Background(), Config{
		Scheme: "http", Host: host, Raw: []byte(raw),
		EnabledChecks: []string{"upload"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 || !strings.Contains(findings[0].Title, "Stored XSS") {
		t.Fatalf("expected a stored-XSS upload finding, got %+v", findings)
	}
}
