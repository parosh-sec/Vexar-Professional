package proxy

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestRedirectPolicyModesLoopAndCredentialStripping(t *testing.T) {
	var seenCookieB string
	var seenAuthB string
	var seenBodyB string
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookieB = r.Header.Get("Cookie")
		seenAuthB = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		seenBodyB = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "reached-b:"+r.Method)
	}))
	defer srvB.Close()

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/302-to-b":
			w.Header().Set("Location", srvB.URL+"/landing")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "orig-302-body")
		case "/307-post":
			w.Header().Set("Location", "/after-307")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/after-307":
			b, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, r.Method+":"+string(b))
		case "/loop-a":
			w.Header().Set("Location", "/loop-b")
			w.WriteHeader(http.StatusFound)
		case "/loop-b":
			w.Header().Set("Location", "/loop-a")
			w.WriteHeader(http.StatusFound)
		case "/hop1":
			w.Header().Set("Location", "/hop2")
			w.WriteHeader(http.StatusFound)
		case "/hop2":
			w.Header().Set("Location", "/hop3")
			w.WriteHeader(http.StatusFound)
		case "/hop3":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "hop3-ok")
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srvA.Close()

	s := NewSender(SenderConfig{InsecureUpstream: true})
	hostA := strings.TrimPrefix(srvA.URL, "http://")

	// 1. Cross-origin Always strips Cookie & Authorization and drops POST body on 302.
	rawPostToB := []byte("POST /302-to-b HTTP/1.1\r\nHost: " + hostA + "\r\nCookie: sid=secret\r\nAuthorization: Bearer topsecret\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nping")
	fAlways := s.SendWithOptions(t.Context(), rawPostToB, "http", hostA, SendOptions{
		RedirectPolicy: RedirectPolicyAlways,
	})
	if fAlways.StatusCode != 200 || string(fAlways.Response.Body) != "reached-b:GET" {
		t.Fatalf("expected GET landing at B, got status=%d body=%q err=%s", fAlways.StatusCode, fAlways.Response.Body, fAlways.Error)
	}
	if seenCookieB != "" || seenAuthB != "" || seenBodyB != "" {
		t.Fatalf("expected cross-origin credentials and 302 POST body stripped, got cookie=%q auth=%q body=%q", seenCookieB, seenAuthB, seenBodyB)
	}
	if len(fAlways.RedirectChain) != 2 || fAlways.RedirectChain[0].StatusCode != 302 || fAlways.RedirectChain[0].RespRaw == "" {
		t.Fatalf("expected 2-hop redirect chain preserving original 302, got %+v", fAlways.RedirectChain)
	}

	// 2. same-site blocks redirect to different site/host (127.0.0.1 -> localhost / evil.org)
	// while allowing subdomains of the same registrable site.
	if !IsSameSite("api.example.com", "auth.example.com") {
		t.Fatalf("expected api.example.com and auth.example.com to be same-site")
	}
	if IsSameSite("app.example.com", "attacker.org") {
		t.Fatalf("expected app.example.com and attacker.org not to be same-site")
	}
	srvCrossHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", strings.Replace(srvB.URL, "127.0.0.1", "localhost", 1)+"/landing")
		w.WriteHeader(http.StatusFound)
	}))
	defer srvCrossHost.Close()
	crossHost := strings.TrimPrefix(srvCrossHost.URL, "http://")
	fSameSite := s.SendWithOptions(t.Context(), []byte("GET / HTTP/1.1\r\nHost: "+crossHost+"\r\n\r\n"), "http", crossHost, SendOptions{
		RedirectPolicy: RedirectPolicySameSite,
	})
	if fSameSite.StatusCode != 302 || len(fSameSite.RedirectChain) != 1 || !strings.Contains(fSameSite.RedirectChain[0].BlockedReason, "same-site") {
		t.Fatalf("expected same-site block keeping 302, got status=%d chain=%+v", fSameSite.StatusCode, fSameSite.RedirectChain)
	}

	// 3. in-scope respects ScopeCheck predicate.
	fOutScope := s.SendWithOptions(t.Context(), rawPostToB, "http", hostA, SendOptions{
		RedirectPolicy: RedirectPolicyInScope,
		ScopeCheck: func(scheme, host, path string) bool {
			return host == hostA
		},
	})
	if fOutScope.StatusCode != 302 || len(fOutScope.RedirectChain) != 1 || !strings.Contains(fOutScope.RedirectChain[0].BlockedReason, "in-scope") {
		t.Fatalf("expected in-scope block to srvB, got status=%d chain=%+v", fOutScope.StatusCode, fOutScope.RedirectChain)
	}

	// 4. 307 preserves POST method and exact body same-origin.
	raw307 := []byte("POST /307-post HTTP/1.1\r\nHost: " + hostA + "\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":\"b\"}")
	f307 := s.SendWithOptions(t.Context(), raw307, "http", hostA, SendOptions{
		RedirectPolicy: RedirectPolicySameSite,
	})
	if f307.StatusCode != 200 || string(f307.Response.Body) != `POST:{"a":"b"}` {
		t.Fatalf("expected 307 to replay POST+body, got %d %q (%s)", f307.StatusCode, f307.Response.Body, f307.Error)
	}

	// 5. Loop detection stops A -> B -> A.
	rawLoop := []byte("GET /loop-a HTTP/1.1\r\nHost: " + hostA + "\r\n\r\n")
	fLoop := s.SendWithOptions(t.Context(), rawLoop, "http", hostA, SendOptions{
		RedirectPolicy: RedirectPolicyAlways,
	})
	if !strings.Contains(fLoop.Error, "loop") {
		t.Fatalf("expected redirect loop error, got err=%q chain=%+v", fLoop.Error, fLoop.RedirectChain)
	}

	// 6. Configurable MaxRedirects limit enforced cleanly.
	rawMax := []byte("GET /hop1 HTTP/1.1\r\nHost: " + hostA + "\r\n\r\n")
	fMax := s.SendWithOptions(t.Context(), rawMax, "http", hostA, SendOptions{
		RedirectPolicy: RedirectPolicyAlways,
		MaxRedirects:   1,
	})
	if !strings.Contains(fMax.Error, "max redirects") {
		t.Fatalf("expected max redirects error with limit=1, got status=%d err=%q", fMax.StatusCode, fMax.Error)
	}
}

func TestProtocolNegotiationHTTP1AndHTTP2AndRawCL(t *testing.T) {
	// HTTPS server supporting both HTTP/2 and HTTP/1.1.
	srvDual := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "proto="+r.Proto)
	}))
	srvDual.EnableHTTP2 = true
	srvDual.StartTLS()
	defer srvDual.Close()
	hostDual := strings.TrimPrefix(srvDual.URL, "https://")

	// HTTPS server supporting HTTP/1.1 ONLY.
	srvH1Only := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "h1-only")
	}))
	srvH1Only.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	srvH1Only.StartTLS()
	defer srvH1Only.Close()
	hostH1 := strings.TrimPrefix(srvH1Only.URL, "https://")

	s := NewSender(SenderConfig{InsecureUpstream: true})

	rawDual := []byte("GET / HTTP/1.1\r\nHost: " + hostDual + "\r\n\r\n")
	fAuto := s.SendWithOptions(t.Context(), rawDual, "https", hostDual, SendOptions{Protocol: "auto"})
	if fAuto.Error != "" || fAuto.Proto != "HTTP/2.0" {
		t.Fatalf("auto on dual TLS server expected HTTP/2.0, got proto=%q err=%s", fAuto.Proto, fAuto.Error)
	}

	fH1 := s.SendWithOptions(t.Context(), rawDual, "https", hostDual, SendOptions{Protocol: "http1"})
	if fH1.Error != "" || fH1.Proto != "HTTP/1.1" {
		t.Fatalf("http1 on dual TLS server expected HTTP/1.1, got proto=%q err=%s", fH1.Proto, fH1.Error)
	}

	rawH2Line := []byte("GET / HTTP/2\r\nHost: " + hostDual + "\r\n\r\n")
	fH2Req := s.SendWithOptions(t.Context(), rawH2Line, "https", hostDual, SendOptions{Protocol: "http2"})
	if fH2Req.Error != "" || fH2Req.Proto != "HTTP/2.0" {
		t.Fatalf("HTTP/2 request-line expected HTTP/2.0, got proto=%q err=%s", fH2Req.Proto, fH2Req.Error)
	}

	rawH1 := []byte("GET / HTTP/1.1\r\nHost: " + hostH1 + "\r\n\r\n")
	fH2Fail := s.SendWithOptions(t.Context(), rawH1, "https", hostH1, SendOptions{Protocol: "http2"})
	if fH2Fail.Error == "" {
		t.Fatalf("expected explicit HTTP/2 failure against HTTP/1.1-only TLS server, got status=%d proto=%s", fH2Fail.StatusCode, fH2Fail.Proto)
	}

	// Cleartext HTTP/2 (h2c) server when user picks explicit HTTP/2 over http://.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h2s := &http2.Server{}
	h2cSrv := &http.Server{
		Handler: h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "h2c:"+r.Proto)
		}), h2s),
	}
	go func() { _ = h2cSrv.Serve(ln) }()
	defer h2cSrv.Close()

	h2cHost := ln.Addr().String()
	rawH2C := []byte("GET / HTTP/1.1\r\nHost: " + h2cHost + "\r\n\r\n")
	fH2C := s.SendWithOptions(t.Context(), rawH2C, "http", h2cHost, SendOptions{Protocol: "http2"})
	if fH2C.Error != "" || fH2C.Proto != "HTTP/2.0" || string(fH2C.Response.Body) != "h2c:HTTP/2.0" {
		t.Fatalf("expected h2c HTTP/2.0 success, got proto=%q body=%q err=%s", fH2C.Proto, fH2C.Response.Body, fH2C.Error)
	}

	// Smuggling header preservation in syncRawContentLength.
	dupCL := []byte("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nContent-Length: 99\r\n\r\nabc")
	if got := syncRawContentLength(dupCL); string(got) != string(dupCL) {
		t.Fatalf("duplicate CL altered: %q", got)
	}
	teCL := []byte("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	if got := syncRawContentLength(teCL); string(got) != string(teCL) {
		t.Fatalf("TE+CL altered: %q", got)
	}
	getEmpty := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if got := syncRawContentLength(getEmpty); string(got) != string(getEmpty) {
		t.Fatalf("empty GET altered: %q", got)
	}

	// SSRF redirect guard must block unported [::1] and localtest.me even under RedirectPolicyAlways.
	if ok, _ := RedirectAllowed(RedirectPolicyAlways, "https", "app.example.com", "http", "[::1]", "/", nil); ok {
		t.Fatal("expected [::1] redirect target to be blocked under RedirectPolicyAlways")
	}
	if ok, _ := RedirectAllowed(RedirectPolicyAlways, "https", "app.example.com", "http", "sub.localtest.me:8080", "/", nil); ok {
		t.Fatal("expected localtest.me redirect target to be blocked under RedirectPolicyAlways")
	}
}

func TestAutoCLSyncsAndHostHeaderDoesNotHijackDialTarget(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "host="+r.Host+"|proto="+r.Proto+"|body="+string(body))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	targetAddr := strings.TrimPrefix(srv.URL, "https://")
	s := NewSender(SenderConfig{InsecureUpstream: true})

	// Stale Content-Length: 4 paired with a 15-byte body + forged Host header must
	// auto-sync CL and still dial targetAddr instead of forged.invalid across protocols.
	for _, proto := range []string{"auto", "http1", "http2"} {
		raw := []byte("POST /submit HTTP/1.1\r\nHost: forged.invalid\r\nContent-Length: 4\r\n\r\nupdated_payload")
		f := s.SendWithOptions(t.Context(), raw, "https", targetAddr, SendOptions{Protocol: proto})
		if f.Error != "" || f.StatusCode != 200 {
			t.Fatalf("proto=%s send failed: status=%d err=%s", proto, f.StatusCode, f.Error)
		}
		got := string(f.Response.Body)
		if !strings.Contains(got, "host=forged.invalid|") || !strings.Contains(got, "|body=updated_payload") {
			t.Fatalf("proto=%s mismatch: got %q (reqRaw=%q)", proto, got, string(f.Request.Raw))
		}
		if f.URL != "https://"+targetAddr+"/submit" {
			t.Fatalf("proto=%s URL=%q want https://%s/submit", proto, f.URL, targetAddr)
		}
	}
}
