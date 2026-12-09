package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

const testSecret = "vexar-test-secret"

// hsSample is built at test time (never hardcode a "known-good" token whose
// bytes could drift with JSON key order; round-trip instead).
func mustSign(t *testing.T, alg string, payload map[string]any) string {
	t.Helper()
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	tok, err := Sign([]byte(`{"alg":"`+alg+`","typ":"JWT"}`), pb, alg, []byte(testSecret))
	if err != nil {
		t.Fatalf("sign %s: %v", alg, err)
	}
	return tok
}

func TestDecodeRoundTrip(t *testing.T) {
	tok := mustSign(t, "HS256", map[string]any{"sub": "123", "role": "user"})
	got, err := Decode(tok)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Algorithm != "HS256" || got.Payload["role"] != "user" {
		t.Fatalf("decoded wrong: %+v", got)
	}
	if got.Unsigned {
		t.Fatal("signed token reported unsigned")
	}
}

func TestVerifyAcceptsAndRejects(t *testing.T) {
	tok := mustSign(t, "HS384", map[string]any{"sub": "1"})
	ok, err := Verify(tok, []byte(testSecret))
	if err != nil || !ok {
		t.Fatalf("verify good = %v, %v", ok, err)
	}
	ok, err = Verify(tok, []byte("wrong"))
	if err != nil {
		t.Fatalf("verify wrong secret errored: %v", err)
	}
	if ok {
		t.Fatal("verify accepted a wrong secret")
	}
	// Tampered payload must fail.
	parts := strings.Split(tok, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]
	if ok, _ := Verify(tampered, []byte(testSecret)); ok {
		t.Fatal("verify accepted a tampered payload")
	}
}

func TestNoneHandling(t *testing.T) {
	tok, err := Sign([]byte(`{"typ":"JWT"}`), []byte(`{"admin":true}`), "none", nil)
	if err != nil {
		t.Fatalf("sign none: %v", err)
	}
	if !strings.HasSuffix(tok, ".") {
		t.Fatalf("none token should end with a dot: %q", tok)
	}
	got, err := Decode(tok)
	if err != nil || !got.Unsigned {
		t.Fatalf("decode none = %+v, %v", got, err)
	}
	if ok, _ := Verify(tok, []byte(testSecret)); ok {
		t.Fatal("unsigned token verified")
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", "a.b", "a.b.c.d", "!!!.e30.e30", strings.Repeat("x", maxTokenBytes+1)} {
		if _, err := Decode(bad); err == nil {
			t.Fatalf("Decode(%q) accepted garbage", bad[:min(8, len(bad))])
		}
	}
}

func TestSignRejectsAsymmetric(t *testing.T) {
	if _, err := Sign([]byte(`{}`), []byte(`{}`), "RS256", []byte("s")); err == nil {
		t.Fatal("Sign(RS256) should refuse (no key handling here)")
	}
}

func TestSignRejectsEmptyAlg(t *testing.T) {
	if _, err := Sign([]byte(`{"alg":"HS256"}`), []byte(`{}`), " ", []byte("s")); err == nil {
		t.Fatal("Sign accepted an empty alg")
	}
}

func TestLargeIntegerClaimsSurviveRoundTrip(t *testing.T) {
	// 9007199254740993 is 2^53+1: a float64 cannot represent it, so this claim
	// is the canary for precision loss on decode/re-sign.
	payloadJSON := `{"sub":9007199254740993,"nested":{"id":18446744073709551615}}`
	tok, err := Sign([]byte(`{"typ":"JWT"}`), []byte(payloadJSON), "HS256", []byte(testSecret))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	dec, err := Decode(tok)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.Contains(dec.PayloadJSON, `"sub":9007199254740993`) ||
		!strings.Contains(dec.PayloadJSON, `"id":18446744073709551615`) {
		t.Fatalf("payload JSON lost digits: %q", dec.PayloadJSON)
	}
	sub, ok := dec.Payload["sub"].(json.Number)
	if !ok || sub.String() != "9007199254740993" {
		t.Fatalf("sub lost precision: %#v", dec.Payload["sub"])
	}
	nested, ok := dec.Payload["nested"].(map[string]any)
	if !ok {
		t.Fatalf("nested not an object: %#v", dec.Payload["nested"])
	}
	id, ok := nested["id"].(json.Number)
	if !ok || id.String() != "18446744073709551615" {
		t.Fatalf("nested id lost precision: %#v", nested["id"])
	}
	// Re-sign the decoded raw payload: the bytes must stay identical.
	signedPayload := dec.PayloadJSON
	re, err := Sign([]byte(dec.HeaderJSON), []byte(signedPayload), "HS256", []byte(testSecret))
	if err != nil {
		t.Fatalf("re-sign: %v", err)
	}
	parts := strings.Split(re, ".")
	got, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode segment: %v", err)
	}
	if string(got) != signedPayload {
		t.Fatalf("re-signed payload drifted: %s", got)
	}
}

func TestAttackVariantsAndCrackHMAC(t *testing.T) {
	tok := mustSign(t, "HS256", map[string]any{"sub": "42", "role": "user"})
	variants, err := AttackVariants(tok, "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----")
	if err != nil {
		t.Fatalf("AttackVariants: %v", err)
	}
	if len(variants) < 5 {
		t.Fatalf("expected at least 5 attack variants, got %d", len(variants))
	}
	secret, found, err := CrackHMAC(tok, []string{"wrong", "secret", testSecret, "admin"})
	if err != nil || !found || secret != testSecret {
		t.Fatalf("CrackHMAC = (%q, %v, %v), want (%q, true, nil)", secret, found, err, testSecret)
	}
}

func TestAsymmetricSignVerifyAndConfusionPrevention(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPriv)})
	rsaPubDER, _ := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	rsaPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER})

	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		tok, err := Sign([]byte(`{"typ":"JWT"}`), []byte(`{"sub":"42"}`), alg, rsaPrivPEM)
		if err != nil {
			t.Fatalf("Sign(%s): %v", alg, err)
		}
		if ok, err := Verify(tok, rsaPubPEM); err != nil || !ok {
			t.Fatalf("Verify(%s) = (%v, %v)", alg, ok, err)
		}
		if ok, _ := Verify(tok+"x", rsaPubPEM); ok {
			t.Fatalf("Verify(%s) accepted tampered signature", alg)
		}
	}

	ec256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ec521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	for _, tc := range []struct {
		alg  string
		priv *ecdsa.PrivateKey
	}{
		{"ES256", ec256},
		{"ES384", ec384},
		{"ES512", ec521},
	} {
		der, _ := x509.MarshalECPrivateKey(tc.priv)
		ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		pubDER, _ := x509.MarshalPKIXPublicKey(&tc.priv.PublicKey)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

		tok, err := Sign([]byte(`{"typ":"JWT"}`), []byte(`{"sub":"ec"}`), tc.alg, ecPEM)
		if err != nil {
			t.Fatalf("Sign(%s): %v", tc.alg, err)
		}
		if ok, err := Verify(tok, pubPEM); err != nil || !ok {
			t.Fatalf("Verify(%s) = (%v, %v)", tc.alg, ok, err)
		}
	}

	// Curve mismatch must fail cleanly.
	tokES256, _ := SignWithKey([]byte(`{"typ":"JWT"}`), []byte(`{"sub":"1"}`), "ES256", ec256)
	if ok, err := VerifyWithKey(tokES256, &ec384.PublicKey); err == nil || ok {
		t.Fatalf("expected curve mismatch error for ES256 with P-384 key, got ok=%v err=%v", ok, err)
	}

	// EdDSA round-trip.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPKCS8, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	edPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPKCS8})
	edPubPKIX, _ := x509.MarshalPKIXPublicKey(edPub)
	edPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edPubPKIX})

	tokEd, err := Sign([]byte(`{"typ":"JWT"}`), []byte(`{"sub":"ed"}`), "EdDSA", edPrivPEM)
	if err != nil {
		t.Fatalf("Sign(EdDSA): %v", err)
	}
	if ok, err := Verify(tokEd, edPubPEM); err != nil || !ok {
		t.Fatalf("Verify(EdDSA) = (%v, %v)", ok, err)
	}

	// Algorithm confusion prevention: Verify must reject PEM public key on HS256 token.
	confusedTok, err := Sign([]byte(`{"typ":"JWT"}`), []byte(`{"admin":true}`), "HS256", rsaPubPEM)
	if err != nil {
		t.Fatalf("Sign(HS256 confused): %v", err)
	}
	if ok, err := Verify(confusedTok, rsaPubPEM); err == nil || ok {
		t.Fatalf("expected algorithm confusion rejection, got ok=%v err=%v", ok, err)
	}
	if ok, err := VerifyWithKey(confusedTok, &rsaPriv.PublicKey); err == nil || ok {
		t.Fatalf("expected key-type mismatch rejection in VerifyWithKey, got ok=%v err=%v", ok, err)
	}

	// Reject < 2048-bit RSA keys.
	smallRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := SignWithKey([]byte(`{"typ":"JWT"}`), []byte(`{"sub":"1"}`), "RS256", smallRSA); err == nil {
		t.Fatal("expected SignWithKey to reject 1024-bit RSA key")
	}
}
