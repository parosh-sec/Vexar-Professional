package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseJWKSToPEM(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaJWK := map[string]any{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.PublicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x00, 0x01}),
	}

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(ecPriv.PublicKey.X.Bytes()),
		"y":   base64.RawURLEncoding.EncodeToString(ecPriv.PublicKey.Y.Bytes()),
	}

	jwksRaw, err := json.Marshal(map[string]any{"keys": []any{
		rsaJWK,
		ecJWK,
		map[string]any{"kty": "OKP", "crv": "Ed25519"},
		map[string]any{"kty": "EC", "crv": "P-999", "x": "AA", "y": "AA"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	pems, err := ParseJWKSToPEM(string(jwksRaw))
	if err != nil {
		t.Fatalf("ParseJWKSToPEM(jwks): %v", err)
	}
	if len(pems) != 2 {
		t.Fatalf("len(pems) = %d, want 2", len(pems))
	}
	for _, p := range pems {
		if !strings.HasPrefix(p, "-----BEGIN PUBLIC KEY-----") {
			t.Fatalf("unexpected PEM block: %q", p)
		}
	}

	// Single JWK input
	singleRaw, _ := json.Marshal(ecJWK)
	singlePEMs, err := ParseJWKSToPEM(string(singleRaw))
	if err != nil || len(singlePEMs) != 1 {
		t.Fatalf("ParseJWKSToPEM(single) = (%v, %v)", singlePEMs, err)
	}

	// PEM passthrough
	pass, err := ParseJWKSToPEM("-----BEGIN PUBLIC KEY-----\nABC\n-----END PUBLIC KEY-----")
	if err != nil || len(pass) != 1 {
		t.Fatalf("ParseJWKSToPEM(pem) = (%v, %v)", pass, err)
	}

	// Error cases & invalid EC curve points ((0,0) and off-curve coordinates)
	for _, bad := range []string{
		"",
		"   ",
		"{not-json",
		`{"keys":[{"kty":"oct","k":"AA"}]}`,
		`{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`,
		`{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}`,
	} {
		if _, err := ParseJWKSToPEM(bad); err == nil {
			t.Fatalf("ParseJWKSToPEM(%q) expected error", bad)
		}
	}
}
