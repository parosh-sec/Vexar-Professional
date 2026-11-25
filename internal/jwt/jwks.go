package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ParseJWKSToPEM converts a single JWK or a JWKS JSON document ({"keys":[...]})
// containing RSA or EC public keys into PKIX PEM public key blocks suitable for
// RS256/ES256 -> HS256 key confusion testing.
func ParseJWKSToPEM(input string) ([]string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("jwt: empty JWK/JWKS input")
	}
	if strings.HasPrefix(trimmed, "-----BEGIN ") {
		return []string{trimmed}, nil
	}

	var wrapper struct {
		Keys []map[string]any `json:"keys"`
	}
	var keys []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err == nil && len(wrapper.Keys) > 0 {
		keys = wrapper.Keys
	} else {
		var single map[string]any
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("jwt: invalid JWK/JWKS JSON: %w", err)
		}
		keys = []map[string]any{single}
	}

	var pems []string
	for _, k := range keys {
		kty, _ := k["kty"].(string)
		switch strings.ToUpper(kty) {
		case "RSA":
			nStr, _ := k["n"].(string)
			eStr, _ := k["e"].(string)
			nb, err1 := base64.RawURLEncoding.DecodeString(nStr)
			eb, err2 := base64.RawURLEncoding.DecodeString(eStr)
			if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 {
				continue
			}
			n := new(big.Int).SetBytes(nb)
			e := int(new(big.Int).SetBytes(eb).Int64())
			if e <= 0 {
				continue
			}
			der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: e})
			if err != nil {
				continue
			}
			pems = append(pems, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
		case "EC":
			crvName, _ := k["crv"].(string)
			xStr, _ := k["x"].(string)
			yStr, _ := k["y"].(string)
			xb, err1 := base64.RawURLEncoding.DecodeString(xStr)
			yb, err2 := base64.RawURLEncoding.DecodeString(yStr)
			if err1 != nil || err2 != nil {
				continue
			}
			var curve elliptic.Curve
			switch crvName {
			case "P-256":
				curve = elliptic.P256()
			case "P-384":
				curve = elliptic.P384()
			case "P-521":
				curve = elliptic.P521()
			default:
				continue
			}
			pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
			der, err := x509.MarshalPKIXPublicKey(pub)
			if err != nil {
				continue
			}
			pems = append(pems, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
		}
	}
	if len(pems) == 0 {
		return nil, errors.New("jwt: no RSA or EC public keys found in JWK/JWKS")
	}
	return pems, nil
}
