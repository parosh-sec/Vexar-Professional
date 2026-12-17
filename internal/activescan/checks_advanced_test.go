package activescan

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPhaseEActiveChecksAndJWTJWK(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hdr := b64urlEncode([]byte(`{"alg":"RS256","typ":"JWT"}`))
	pay := b64urlEncode([]byte(`{"sub":"alice"}`))
	sum := sha256.Sum256([]byte(hdr + "." + pay))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	validJWT := hdr + "." + pay + "." + b64urlEncode(sig)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/crossdomain.xml":
			fmt.Fprint(w, `<?xml version="1.0"?><cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>`)
		case "/api/graphql":
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "__typename") {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"data":{"__typename":"Query"}}`)
				return
			}
			w.WriteHeader(404)
		case "/jwt-jwk":
			auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if auth == validJWT {
				fmt.Fprint(w, `{"user":"alice"}`)
				return
			}
			// Vulnerable: accepts any RS256 token that embeds a self-signed jwk header.
			hB64, _, _, ok := jwtParts(auth)
			if ok && hasEmbeddedJWK(hB64) {
				var parsed map[string]any
				rawH, _ := b64urlDecode(hB64)
				_ = json.Unmarshal(rawH, &parsed)
				if parsed["alg"] == "RS256" {
					fmt.Fprint(w, `{"user":"alice"}`)
					return
				}
			}
			w.WriteHeader(401)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/"), "balanced", "legacy_policy_files"), "legacy_policy_files")
	assertHasCheck(t, runCheckOnly(t, seedFor(t, srv, "/"), "balanced", "graphql_endpoint_active"), "graphql_endpoint_active")

	host := strings.TrimPrefix(srv.URL, "http://")
	jwtRaw := fmt.Sprintf("GET /jwt-jwk HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", host, validJWT)
	jwtSeed := SeedRequest{Scheme: "http", Host: host, URL: srv.URL + "/jwt-jwk", Raw: []byte(jwtRaw)}
	jwtF := runCheckOnly(t, jwtSeed, "balanced", "jwt")
	assertHasCheck(t, jwtF, "jwt")
	if !strings.Contains(jwtF[0].Detail, "jwk") {
		t.Fatalf("expected embedded jwk finding detail, got %q", jwtF[0].Detail)
	}
}

func TestPhaseEHiddenHTTP2(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "https://")
	raw := "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	seed := SeedRequest{Scheme: "https", Host: host, URL: srv.URL + "/", Raw: []byte(raw)}
	h2F := runCheckOnly(t, seed, "balanced", "hidden_http2")
	assertHasCheck(t, h2F, "hidden_http2")
}
