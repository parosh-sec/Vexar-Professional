package proxy

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"time"
)

// TLSInfo is the upstream peer certificate/TLS summary captured during the
// outbound handshake. Attached to flows for passive certificate checks.
type TLSInfo struct {
	Version     string    `json:"version,omitempty"`
	Protocol    string    `json:"protocol,omitempty"` // negotiated ALPN
	ServerName  string    `json:"serverName,omitempty"`
	Subject     string    `json:"subject,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	Serial      string    `json:"serial,omitempty"`
	NotBefore   time.Time `json:"notBefore,omitempty"`
	NotAfter    time.Time `json:"notAfter,omitempty"`
	DNSNames    []string  `json:"dnsNames,omitempty"`
	IPAddresses []string  `json:"ipAddresses,omitempty"`
	Verified    bool      `json:"verified,omitempty"`
	PeerCount   int       `json:"peerCount,omitempty"`
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionSSL30:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func tlsInfoFromState(st tls.ConnectionState) *TLSInfo {
	info := &TLSInfo{
		Version:    tlsVersionName(st.Version),
		Protocol:   st.NegotiatedProtocol,
		ServerName: st.ServerName,
		Verified:   len(st.VerifiedChains) > 0,
		PeerCount:  len(st.PeerCertificates),
	}
	if len(st.PeerCertificates) == 0 {
		return info
	}
	leaf := st.PeerCertificates[0]
	info.Subject = leaf.Subject.String()
	info.Issuer = leaf.Issuer.String()
	info.Serial = leaf.SerialNumber.String()
	info.NotBefore = leaf.NotBefore
	info.NotAfter = leaf.NotAfter
	info.DNSNames = leaf.DNSNames
	for _, ip := range leaf.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	return info
}

// tlsRecorder retains the latest handshake summary per host. Flows read the
// snapshot for their host after the round trip; concurrent flows to one
// host normally share one certificate, so host-keyed last-seen is sound
// for passive certificate observations.
type tlsRecorder struct {
	mu     sync.Mutex
	states map[string]*TLSInfo
}

func newTLSRecorder() *tlsRecorder {
	return &tlsRecorder{states: map[string]*TLSInfo{}}
}

func (r *tlsRecorder) record(host string, st tls.ConnectionState) {
	if r == nil {
		return
	}
	key := strings.ToLower(hostOnly(host))
	info := tlsInfoFromState(st)
	r.mu.Lock()
	r.states[key] = info
	r.mu.Unlock()
}

func (r *tlsRecorder) snapshot(host string) *TLSInfo {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.states[strings.ToLower(hostOnly(host))]
}
