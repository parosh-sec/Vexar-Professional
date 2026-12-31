package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// ensureHostPort normalizes authority/host into a dialable host:port string,
// safely bracketing IPv6 addresses.
func ensureHostPort(host, scheme string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return host
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	stripped := strings.Trim(host, "[]")
	defaultPort := "80"
	if strings.EqualFold(scheme, "https") || strings.EqualFold(scheme, "wss") {
		defaultPort = "443"
	}
	return net.JoinHostPort(stripped, defaultPort)
}

// UpstreamRule routes matching target hosts through a specific upstream proxy URL
// (or directly when UpstreamURL is empty).
type UpstreamRule struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	HostPattern string `json:"hostPattern"`
	UpstreamURL string `json:"upstreamUrl"`
}

// HostOverride maps matching target hostnames to a target IP or hostname at dial time
// while preserving the HTTP Host header and TLS SNI server name.
type HostOverride struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	HostPattern string `json:"hostPattern"`
	ResolveTo   string `json:"resolveTo"`
}

var (
	globalRoutingMu     sync.RWMutex
	globalUpstreamRules []UpstreamRule
	globalHostOverrides []HostOverride
)

// SetGlobalRouting updates process-wide upstream routing and hostname override tables
// applied by DialUpstreamContext and newMTLSDialFunc.
func SetGlobalRouting(upstreamRules []UpstreamRule, hostOverrides []HostOverride) {
	globalRoutingMu.Lock()
	globalUpstreamRules = append([]UpstreamRule(nil), upstreamRules...)
	globalHostOverrides = append([]HostOverride(nil), hostOverrides...)
	globalRoutingMu.Unlock()
}

func snapshotGlobalRouting() ([]UpstreamRule, []HostOverride) {
	globalRoutingMu.RLock()
	ur := append([]UpstreamRule(nil), globalUpstreamRules...)
	ho := append([]HostOverride(nil), globalHostOverrides...)
	globalRoutingMu.RUnlock()
	return ur, ho
}

// ValidateUpstreamURL validates an upstream proxy URL (empty string is valid and means direct).
func ValidateUpstreamURL(raw string) error {
	up := strings.TrimSpace(raw)
	if up == "" {
		return nil
	}
	u, err := url.Parse(up)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid upstream proxy URL %q (expected http://host:port or socks5://host:port)", up)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return nil
	default:
		return fmt.Errorf("unsupported upstream proxy scheme %q", u.Scheme)
	}
}

// ValidateHostOverride validates a hostname resolution override entry.
func ValidateHostOverride(o HostOverride) error {
	if strings.TrimSpace(o.HostPattern) == "" {
		return fmt.Errorf("hostname override pattern is required")
	}
	target := strings.TrimSpace(o.ResolveTo)
	if target == "" {
		return fmt.Errorf("hostname override target for %q is required", o.HostPattern)
	}
	if strings.ContainsAny(target, " \t\r\n/\\") {
		return fmt.Errorf("invalid hostname override target %q for %q", target, o.HostPattern)
	}
	return nil
}

func matchRoutingHost(pattern, addr string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	addrLower := strings.ToLower(strings.TrimSpace(addr))
	host := strings.ToLower(hostOnly(addrLower))
	// Exact host:port pattern support.
	if _, _, err := net.SplitHostPort(pattern); err == nil {
		return addrLower == pattern
	}
	if strings.HasPrefix(pattern, "*.") {
		return host == pattern[2:] || strings.HasSuffix(host, pattern[1:])
	}
	return host == pattern
}

// ResolveUpstream returns the effective upstream proxy URL for addr using rules
// (first enabled match wins). An empty UpstreamURL on a matching rule bypasses
// the global upstream and forces a direct connection.
func ResolveUpstream(addr, globalUpstream string, rules []UpstreamRule) string {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if matchRoutingHost(r.HostPattern, addr) {
			return strings.TrimSpace(r.UpstreamURL)
		}
	}
	return strings.TrimSpace(globalUpstream)
}

// ResolveHostOverride returns addr with its host replaced by the first matching
// enabled HostOverride target, preserving the original port and bracketing IPv6.
func ResolveHostOverride(addr string, overrides []HostOverride) string {
	if len(overrides) == 0 {
		return addr
	}
	for _, o := range overrides {
		if !o.Enabled {
			continue
		}
		if !matchRoutingHost(o.HostPattern, addr) {
			continue
		}
		target := strings.Trim(strings.TrimSpace(o.ResolveTo), "[]")
		if target == "" {
			continue
		}
		if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
			return net.JoinHostPort(target, port)
		}
		return target
	}
	return addr
}

// DialUpstreamContext connects to addr directly or through an HTTP/HTTPS/SOCKS5 upstream proxy,
// honoring any process-wide upstream rules and hostname overrides set via SetGlobalRouting.
func DialUpstreamContext(ctx context.Context, addr, upstream string, timeout time.Duration) (net.Conn, error) {
	ur, ho := snapshotGlobalRouting()
	return DialUpstreamContextWithRules(ctx, addr, upstream, timeout, ur, ho)
}

// DialUpstreamContextWithRules connects to addr directly or through an upstream proxy using
// explicit per-host upstream routing rules and hostname resolution overrides.
func DialUpstreamContextWithRules(ctx context.Context, addr, upstream string, timeout time.Duration, upstreamRules []UpstreamRule, hostOverrides []HostOverride) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	resolvedUpstream := ResolveUpstream(addr, upstream, upstreamRules)
	dialer := &net.Dialer{Timeout: timeout}
	if resolvedUpstream == "" {
		dialAddr := ResolveHostOverride(addr, hostOverrides)
		return dialer.DialContext(ctx, "tcp", dialAddr)
	}
	u, err := url.Parse(resolvedUpstream)
	if err != nil {
		return nil, fmt.Errorf("proxy: invalid upstream proxy URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		d, err := xproxy.FromURL(u, dialer)
		if err != nil {
			return nil, fmt.Errorf("proxy: configure SOCKS5 upstream: %w", err)
		}
		if cd, ok := d.(xproxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", addr)
		}
		return d.Dial("tcp", addr)
	case "http", "https":
		proxyAddr := ensureHostPort(u.Host, u.Scheme)
		var pconn net.Conn
		if strings.EqualFold(u.Scheme, "https") {
			pconn, err = (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, "tcp", proxyAddr) //nolint:gosec
		} else {
			pconn, err = dialer.DialContext(ctx, "tcp", proxyAddr)
		}
		if err != nil {
			return nil, err
		}
		var reqBuf strings.Builder
		fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
		if u.User != nil {
			pw, _ := u.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pw))
			fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", cred)
		}
		reqBuf.WriteString("\r\n")
		if deadline, ok := ctx.Deadline(); ok {
			_ = pconn.SetDeadline(deadline)
			defer func() { _ = pconn.SetDeadline(time.Time{}) }()
		}
		if _, err := pconn.Write([]byte(reqBuf.String())); err != nil {
			_ = pconn.Close()
			return nil, err
		}
		br := bufio.NewReader(pconn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("upstream CONNECT %s: %w", addr, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = pconn.Close()
			return nil, fmt.Errorf("upstream CONNECT %s rejected: %s", addr, resp.Status)
		}
		if br.Buffered() > 0 {
			return &peekedConn{Conn: pconn, r: br}, nil
		}
		return pconn, nil
	default:
		return nil, fmt.Errorf("proxy: unsupported upstream proxy scheme %q", u.Scheme)
	}
}

type clientCertEntry struct {
	pattern string
	cert    tls.Certificate
}

// ValidateClientCert checks that a ClientCertConfig carries a valid X.509 certificate and private key pair.
func ValidateClientCert(cfg ClientCertConfig) error {
	if strings.TrimSpace(cfg.CertPEM) == "" {
		return fmt.Errorf("mTLS certificate PEM is required for %q", cfg.HostPattern)
	}
	if strings.TrimSpace(cfg.KeyPEM) == "" {
		return fmt.Errorf("mTLS private key PEM is required for %q", cfg.HostPattern)
	}
	if _, err := tls.X509KeyPair([]byte(cfg.CertPEM), []byte(cfg.KeyPEM)); err != nil {
		return fmt.Errorf("invalid mTLS certificate/key pair for %q: %w", cfg.HostPattern, err)
	}
	return nil
}

func parseClientCertEntries(configs []ClientCertConfig) ([]clientCertEntry, error) {
	if len(configs) == 0 {
		return nil, nil
	}
	out := make([]clientCertEntry, 0, len(configs))
	for _, cfg := range configs {
		if strings.TrimSpace(cfg.CertPEM) == "" || strings.TrimSpace(cfg.KeyPEM) == "" {
			continue
		}
		c, err := tls.X509KeyPair([]byte(cfg.CertPEM), []byte(cfg.KeyPEM))
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid mTLS cert for %q: %w", cfg.HostPattern, err)
		}
		out = append(out, clientCertEntry{
			pattern: strings.ToLower(strings.TrimSpace(cfg.HostPattern)),
			cert:    c,
		})
	}
	return out, nil
}

func matchClientCertHost(pattern, host string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	host = strings.ToLower(hostOnly(host))
	if strings.HasPrefix(pattern, "*.") {
		return host == pattern[2:] || strings.HasSuffix(host, pattern[1:])
	}
	return host == pattern
}

func certificatesForHost(entries []clientCertEntry, host string) []tls.Certificate {
	if len(entries) == 0 {
		return nil
	}
	var out []tls.Certificate
	for _, e := range entries {
		if matchClientCertHost(e.pattern, host) {
			out = append(out, e.cert)
		}
	}
	return out
}

// DialTLSContextHost builds a per-host mTLS DialTLSContext function if client certificates exist.
// When rec is non-nil, every handshake's ConnectionState is recorded by host.
func newMTLSDialFunc(upstream string, insecureUpstream bool, entries []clientCertEntry, protocol string, rec *tlsRecorder) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := DialUpstreamContext(ctx, addr, upstream, 15*time.Second)
		if err != nil {
			return nil, err
		}
		cfg := &tls.Config{
			ServerName:         hostOnly(addr),
			InsecureSkipVerify: insecureUpstream, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
			Certificates:       certificatesForHost(entries, addr),
		}
		switch protocol {
		case "http1":
			cfg.NextProtos = []string{"http/1.1"}
		case "http2":
			cfg.NextProtos = []string{"h2"}
		default:
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		tconn := tls.Client(conn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if rec != nil {
			rec.record(addr, tconn.ConnectionState())
		}
		return tconn, nil
	}
}

var errStreamCancelled = errors.New("proxy: context cancelled")
