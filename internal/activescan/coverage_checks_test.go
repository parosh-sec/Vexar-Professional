package activescan

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCoverageNoSQLiXXECacheDeceptionWSAndContextXSS(t *testing.T) {
	var canaryMu sync.Mutex
	var recordedCanaries []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/login":
			bodyBytes, _ := io.ReadAll(r.Body)
			var payload map[string]any
			if json.Unmarshal(bodyBytes, &payload) == nil {
				if m, ok := payload["password"].(map[string]any); ok {
					if _, hasNe := m["$ne"]; hasNe {
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"authenticated":true,"role":"admin"}`))
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"bad credentials"}`))
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"prompt"}`))

		case r.URL.Path == "/xml":
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "<!ENTITY vx \"vexar_xxe_expanded_991\">") && strings.Contains(string(b), "&vx;") {
				_, _ = w.Write([]byte("<resp>vexar_xxe_expanded_991</resp>"))
				return
			}
			_, _ = w.Write([]byte("<resp>ok</resp>"))

		case strings.HasPrefix(r.URL.Path, "/account/profile"):
			if r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("login required"))
				return
			}
			if strings.HasSuffix(r.URL.Path, ".css") {
				w.Header().Set("Cache-Control", "public, max-age=3600")
			}
			_, _ = w.Write([]byte(`{"email":"victim@example.com","tier":"enterprise"}`))

		case r.URL.Path == "/ws-chat":
			if strings.Contains(r.Header.Get("Origin"), "untrusted") {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)

		case r.URL.Path == "/search":
			w.Header().Set("Content-Type", "text/html")
			q := r.URL.Query().Get("q")
			_, _ = w.Write([]byte("<html><script>var q='" + q + "';</script></html>"))
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	// 1. JSON NoSQLi
	loginBody := `{"user":"bob","password":"pw"}`
	fNoSQL, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("POST /login HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n" + loginBody),
		EnabledChecks: []string{"nosqli"},
	})
	if err != nil {
		t.Fatalf("NoSQLi run: %v", err)
	}
	if len(fNoSQL) == 0 || !strings.Contains(fNoSQL[0].Title, "NoSQL") {
		t.Fatalf("expected NoSQLi finding, got %+v", fNoSQL)
	}

	// 2. XXE internal + OAST callback
	oastHit := false
	fXXE, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("POST /xml HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/xml\r\nContent-Length: 15\r\n\r\n<root>hi</root>"),
		EnabledChecks: []string{"xxe"},
		OASTGenerator: func(flowID int64, ruleID string) string {
			if ruleID == "xxe" {
				oastHit = true
			}
			return host
		},
	})
	if err != nil {
		t.Fatalf("XXE run: %v", err)
	}
	if len(fXXE) == 0 || !oastHit || !strings.Contains(fXXE[0].Title, "XML") {
		t.Fatalf("expected XXE finding and OAST call (oastHit=%v), got %+v", oastHit, fXXE)
	}

	// 3. Web Cache Deception
	fDecep, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("GET /account/profile HTTP/1.1\r\nHost: " + host + "\r\nCookie: sid=user1\r\n\r\n"),
		EnabledChecks: []string{"cache_deception"},
	})
	if err != nil {
		t.Fatalf("Cache deception run: %v", err)
	}
	if len(fDecep) == 0 || !strings.Contains(fDecep[0].Title, "Web Cache Deception") {
		t.Fatalf("expected Web Cache Deception finding, got %+v", fDecep)
	}

	// 4. WebSocket CSWSH
	fWS, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("GET /ws-chat HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: sid=abc\r\n\r\n"),
		EnabledChecks: []string{"ws_cswsh"},
	})
	if err != nil {
		t.Fatalf("WS CSWSH run: %v", err)
	}
	if len(fWS) == 0 || !strings.Contains(fWS[0].Title, "CSWSH") {
		t.Fatalf("expected WS CSWSH finding, got %+v", fWS)
	}

	// 5. Context-aware script XSS & CanaryTracker
	fXSS, err := Run(t.Context(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           []byte("GET /search?q=hi HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		EnabledChecks: []string{"reflection"},
		CanaryTracker: func(token, sourceURL, param string) {
			canaryMu.Lock()
			recordedCanaries = append(recordedCanaries, token)
			canaryMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("XSS context run: %v", err)
	}
	var gotScriptXSS bool
	for _, f := range fXSS {
		if strings.Contains(f.Title, "script context") {
			gotScriptXSS = true
		}
	}
	if !gotScriptXSS || len(recordedCanaries) == 0 {
		t.Fatalf("expected script-context XSS finding and recorded canary, got findings=%+v canaries=%v", fXSS, recordedCanaries)
	}
}
