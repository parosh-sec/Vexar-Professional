package activescan

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/authcompare"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

func TestPhaseBMethodsOverrideAndCORS(t *testing.T) {
	var putMu sync.Mutex
	putStore := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/uploads/"):
			b, _ := io.ReadAll(r.Body)
			putMu.Lock()
			putStore[r.URL.Path] = string(b)
			putMu.Unlock()
			w.WriteHeader(201)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/uploads/vx-put-probe-"):
			putMu.Lock()
			v, ok := putStore[r.URL.Path]
			putMu.Unlock()
			if ok {
				fmt.Fprint(w, v)
				return
			}
			w.WriteHeader(404)
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/uploads/"):
			putMu.Lock()
			delete(putStore, r.URL.Path)
			putMu.Unlock()
			w.WriteHeader(204)
		case r.Method == "TRACE":
			w.Header().Set("Content-Type", "message/http")
			fmt.Fprintf(w, "TRACE %s HTTP/1.1\r\nX-Vexar-Trace: %s\r\n", r.URL.Path, r.Header.Get("X-Vexar-Trace"))
		case r.URL.Path == "/override":
			if orig := r.Header.Get("X-Original-URL"); orig != "" {
				w.WriteHeader(404)
				fmt.Fprint(w, "not found")
				return
			}
			fmt.Fprint(w, "ok")
		case r.URL.Path == "/cors":
			if orig := r.Header.Get("Origin"); orig != "" {
				w.Header().Set("Access-Control-Allow-Origin", orig)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			fmt.Fprint(w, "ok")
		case r.URL.Path == "/cors-prefix":
			h, _, _ := strings.Cut(r.Host, ":")
			if orig := r.Header.Get("Origin"); strings.HasPrefix(orig, "https://"+h) {
				w.Header().Set("Access-Control-Allow-Origin", orig)
			}
			fmt.Fprint(w, "ok")
		case r.URL.Path == "/safe":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			fmt.Fprint(w, "ok")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	putFindings := runCheckOnly(t, seedFor(t, srv, "/uploads/index.html"), "balanced", "http_put_enabled")
	assertHasCheck(t, putFindings, "http_put_enabled")

	traceFindings := runCheckOnly(t, seedFor(t, srv, "/safe"), "balanced", "http_trace_enabled")
	assertHasCheck(t, traceFindings, "http_trace_enabled")

	ovrFindings := runCheckOnly(t, seedFor(t, srv, "/override"), "balanced", "request_url_override")
	assertHasCheck(t, ovrFindings, "request_url_override")
	ovrSafe := runCheckOnly(t, seedFor(t, srv, "/safe"), "balanced", "request_url_override")
	assertNoCheck(t, ovrSafe, "request_url_override")

	corsFindings := runCheckOnly(t, seedFor(t, srv, "/cors"), "balanced", "cors_active")
	assertHasCheck(t, corsFindings, "cors_active")
	corsPrefix := runCheckOnly(t, seedFor(t, srv, "/cors-prefix"), "balanced", "cors_active")
	assertHasCheck(t, corsPrefix, "cors_active")
	corsSafe := runCheckOnly(t, seedFor(t, srv, "/safe"), "balanced", "cors_active")
	assertNoCheck(t, corsSafe, "cors_active")
}

func TestPhaseBDiscoveryOpenAPIBackupSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"openapi":"3.0.0","paths":{"/users":{}}}`)
		case "/app/config.php.bak":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "<?php $db_pass = 'secret'; ?>")
		case "/.git/HEAD":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ref: refs/heads/main\n")
		case "/app/config.php":
			fmt.Fprint(w, "ok")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	apiF := runCheckOnly(t, seedFor(t, srv, "/app/config.php"), "balanced", "openapi_active")
	assertHasCheck(t, apiF, "openapi_active")

	bakF := runCheckOnly(t, seedFor(t, srv, "/app/config.php"), "balanced", "backup_file_active")
	assertHasCheck(t, bakF, "backup_file_active")

	srcF := runCheckOnly(t, seedFor(t, srv, "/app/config.php"), "balanced", "source_disclosure_active")
	assertHasCheck(t, srcF, "source_disclosure_active")

	// Soft-404 catch-all server must not false-positive.
	soft404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>Page not found</body></html>")
	}))
	defer soft404.Close()
	assertNoCheck(t, runCheckOnly(t, seedFor(t, soft404, "/app/config.php"), "balanced", "openapi_active"), "openapi_active")
	assertNoCheck(t, runCheckOnly(t, seedFor(t, soft404, "/app/config.php"), "balanced", "backup_file_active"), "backup_file_active")
	assertNoCheck(t, runCheckOnly(t, seedFor(t, soft404, "/app/config.php"), "balanced", "source_disclosure_active"), "source_disclosure_active")
}

func TestPhaseBOOBResourceAndFilePath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		if strings.Contains(f, "/etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	fpF := runCheckOnly(t, seedFor(t, srv, "/view?file=readme.txt"), "balanced", "file_path_manipulation")
	assertHasCheck(t, fpF, "file_path_manipulation")

	var blindProbes []string
	r := &Runner{
		Sender:     proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter:    pool.NewLimiter(pool.Spec{Concurrency: 2}),
		OASTDomain: "oast.example.invalid",
		OnBlindProbe: func(resolved string, pt InsertionPoint) {
			blindProbes = append(blindProbes, pt.Name+":"+resolved)
		},
	}
	task := &Task{}
	r.Run(context.Background(), task, Config{Preset: "balanced", Checks: []string{"oob_resource_load"}}, []SeedRequest{
		seedFor(t, srv, "/profile?avatar=a.png&page=1"),
	})
	if len(blindProbes) == 0 {
		t.Fatal("expected OOB resource load blind probe on avatar param")
	}
	for _, bp := range blindProbes {
		if strings.HasPrefix(bp, "page:") {
			t.Fatalf("unexpected OOB resource probe on non-URL param: %s", bp)
		}
	}
}

func TestPhaseBClientSideDesync(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					// Simulate CL.0 desync: ignore Content-Length on POST, leave body bytes in buffer!
					if req.Method == "POST" {
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
						continue
					}
					if strings.HasPrefix(req.URL.Path, "/vx-csd-desync-") {
						_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\n404")
					} else {
						_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					}
				}
			}(conn)
		}
	}()

	host := ln.Addr().String()
	raw := "GET /home HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	seed := SeedRequest{Scheme: "http", Host: host, URL: "http://" + host + "/home", Raw: []byte(raw)}
	findings := runCheckOnly(t, seed, "balanced", "client_side_desync")
	assertHasCheck(t, findings, "client_side_desync")
}

func TestPhaseBGraphQLDepthAndBrokenAccessControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/graphql":
			b, _ := io.ReadAll(r.Body)
			gqlIn := string(b) + " " + r.URL.Query().Get("query")
			if strings.Contains(gqlIn, "__schemaa") {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"errors":[{"message":"Cannot query field \"__schemaa\". Did you mean \"__schema\"?"}]}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":{"ok":true}}`)
		case "/api/orders/100":
			// Vulnerable: ignores Authorization role differences AND exposes /101!
			if strings.Contains(r.URL.Path, "100") {
				fmt.Fprint(w, `{"id":100,"owner":"alice","secret":"alpha"}`)
				return
			}
			fmt.Fprint(w, `{"id":101,"owner":"bob","secret":"beta"}`)
		case "/api/orders/101":
			fmt.Fprint(w, `{"id":101,"owner":"bob","secret":"beta"}`)
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	gqlBody := `{"query":"{ok}"}`
	gqlRaw := fmt.Sprintf("POST /graphql HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", host, len(gqlBody), gqlBody)
	gqlSeed := SeedRequest{Scheme: "http", Host: host, URL: srv.URL + "/graphql", Raw: []byte(gqlRaw)}

	ctF := runCheckOnly(t, gqlSeed, "balanced", "graphql_content_type")
	assertHasCheck(t, ctF, "graphql_content_type")

	sugF := runCheckOnly(t, seedFor(t, srv, "/graphql?query=1"), "balanced", "graphql_suggestions")
	assertHasCheck(t, sugF, "graphql_suggestions")

	var bacFindings []scanner.Finding
	r := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2}),
		OnFinding: func(f scanner.Finding) {
			bacFindings = append(bacFindings, f)
		},
	}
	task := &Task{}
	bacRaw := "GET /api/orders/100 HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer admin\r\nConnection: close\r\n\r\n"
	r.Run(context.Background(), task, Config{
		Preset:    "balanced",
		Checks:    []string{"broken_access_control"},
		AuthRoles: []authcompare.RoleSpec{{Name: "lowpriv", Unauthenticated: true}},
		IDORProbe: true,
	}, []SeedRequest{{Scheme: "http", Host: host, URL: srv.URL + "/api/orders/100", Raw: []byte(bacRaw)}})
	// Standalone IDORProbe without AuthRoles must also work.
	var idorOnly []scanner.Finding
	r2 := &Runner{
		Sender:  proxy.NewSender(proxy.SenderConfig{Timeout: 5 * time.Second}),
		Limiter: pool.NewLimiter(pool.Spec{Concurrency: 2}),
		OnFinding: func(f scanner.Finding) {
			idorOnly = append(idorOnly, f)
		},
	}
	r2.Run(context.Background(), &Task{}, Config{
		Preset:    "balanced",
		Checks:    []string{"broken_access_control"},
		IDORProbe: true,
	}, []SeedRequest{{Scheme: "http", Host: host, URL: srv.URL + "/api/orders/100", Raw: []byte(bacRaw)}})
	assertHasCheck(t, idorOnly, "broken_access_control")
}
