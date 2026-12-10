package mcp

// JWTCrackResult reports the outcome of an HMAC secret search.
type JWTCrackResult struct {
	Found  bool   `json:"found"`
	Secret string `json:"secret,omitempty"`
}
