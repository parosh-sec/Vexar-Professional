package mcp

// View types for the proxy-appliance control tools. They mirror the desktop
// app's structures but stay inside the mcp package so it never imports desktop.

// CAInfo describes the root certificate in use.
type CAInfo struct {
	Subject            string `json:"subject"`
	CommonName         string `json:"commonName"`
	Organization       string `json:"organization"`
	Serial             string `json:"serial"`
	Fingerprint        string `json:"fingerprint"`
	NotBefore          string `json:"notBefore"`
	NotAfter           string `json:"notAfter"`
	KeyType            string `json:"keyType"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	Path               string `json:"path"`
}

// TrustStatus reports whether the OS trusts the root certificate.
type TrustStatus struct {
	Supported bool   `json:"supported"`
	Trusted   bool   `json:"trusted"`
	Platform  string `json:"platform"`
}

// ClientCert is a per-host client certificate presented upstream.
type ClientCert struct {
	HostPattern string `json:"hostPattern"`
	CertPEM     string `json:"certPem"`
	KeyPEM      string `json:"keyPem"`
}

// NetworkSettings is the proxy listener and upstream configuration.
type NetworkSettings struct {
	ListenerAddr     string       `json:"listenerAddr"`
	InsecureUpstream bool         `json:"insecureUpstream"`
	UpstreamProxy    string       `json:"upstreamProxy,omitempty"`
	EnableHTTP2      bool         `json:"enableHttp2,omitempty"`
	InvisibleProxy   bool         `json:"invisibleProxy,omitempty"`
	SSLPassThrough   []string     `json:"sslPassThrough,omitempty"`
	ClientCerts      []ClientCert `json:"clientCerts,omitempty"`
}

// ExtraListenerView is one secondary listener.
type ExtraListenerView struct {
	Addr           string `json:"addr"`
	InvisibleProxy bool   `json:"invisibleProxy,omitempty"`
	EnableHTTP2    bool   `json:"enableHttp2,omitempty"`
}

// ArmedInterceptView is a request pattern armed to pause in Intercept.
type ArmedInterceptView struct {
	Host  string `json:"host"`
	Path  string `json:"path"`
	Count int    `json:"count"`
}
