package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kjwt "github.com/vexar/vexar/internal/jwt"
)

func TestExtendedActiveChecksCORSJWTPathAndOAST(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tok, _ := kjwt.Sign([]byte(`{"alg":"HS256"}`), []byte(`{"sub":"1"}`), "HS256", []byte("secret"))
	host := strings.TrimPrefix(srv.URL, "http://")
	raw := []byte("GET /items/42?q=test HTTP/1.1\r\nHost: " + host + "\r\nCookie: sid=abc\r\nAuthorization: Bearer " + tok + "\r\n\r\n")

	var oastCalled bool
	findings, err := Run(context.Background(), Config{
		Scheme:        "http",
		Host:          host,
		Raw:           raw,
		Aggressive:    true,
		Plus:          true,
		EnabledChecks: []string{"cors", "jwt", "oast_blind"},
		OASTGenerator: func(flowID int64, ruleID string) string {
			oastCalled = true
			return host // harmless local callback simulation
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !oastCalled {
		t.Fatal("expected OASTGenerator callback during blind probe")
	}
	var sawCORS, sawJWT bool
	for _, f := range findings {
		if strings.Contains(f.Title, "CORS") {
			sawCORS = true
		}
		if strings.Contains(f.Title, "JWT") {
			sawJWT = true
		}
	}
	if !sawCORS || !sawJWT {
		t.Fatalf("expected CORS and JWT findings, got %+v", findings)
	}
}
