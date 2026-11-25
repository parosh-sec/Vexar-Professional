package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// ClientCertConfig associates a PEM client cert+key pair with a target host pattern (mTLS).
type ClientCertConfig struct {
	HostPattern string `json:"hostPattern"`
	CertPEM     string `json:"certPem"`
	KeyPEM      string `json:"keyPem"`
}

func (p *Proxy) shouldPassThrough(authority string) bool {
	if len(p.cfg.SSLPassThrough) == 0 {
		return false
	}
	host := strings.ToLower(hostOnly(authority))
	for _, pat := range p.cfg.SSLPassThrough {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:]
			if host == pat[2:] || strings.HasSuffix(host, suffix) {
				return true
			}
		} else if host == pat {
			return true
		}
	}
	return false
}

func (p *Proxy) tunnelPassThrough(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	upConn, err := net.DialTimeout("tcp", r.Host, 15*time.Second)
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upConn, clientConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(clientConn, upConn); done <- struct{}{} }()
	<-done
}

func (p *Proxy) serveTunnelH2(conn net.Conn, authority string) {
	srv := &http2.Server{}
	srv.ServeConn(conn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(hw http.ResponseWriter, hr *http.Request) {
			if hr.URL.Scheme == "" {
				hr.URL.Scheme = "https"
			}
			if hr.URL.Host == "" {
				hr.URL.Host = authority
			}
			if hr.Host == "" {
				hr.Host = authority
			}
			if isBuiltinAuthority(authority) {
				hw.Header().Set("Content-Type", "text/plain")
				_, _ = fmt.Fprintf(hw, "VEXAR Proxy (HTTP/2): %s\n", authority)
				return
			}
			f := p.roundTrip("https", authority, hr)
			if f == nil {
				http.Error(hw, "dropped by interceptor", http.StatusForbidden)
				return
			}
			if f.Error != "" && f.StatusCode == 0 {
				http.Error(hw, f.Error, http.StatusBadGateway)
				return
			}
			f.Proto = "HTTP/2.0"
			writeCapturedResponse(hw, f)
		}),
	})
}

func loadClientCertificates(configs []ClientCertConfig) ([]tls.Certificate, error) {
	if len(configs) == 0 {
		return nil, nil
	}
	out := make([]tls.Certificate, 0, len(configs))
	for _, cfg := range configs {
		if strings.TrimSpace(cfg.CertPEM) == "" || strings.TrimSpace(cfg.KeyPEM) == "" {
			continue
		}
		cert, err := tls.X509KeyPair([]byte(cfg.CertPEM), []byte(cfg.KeyPEM))
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid mTLS cert for %q: %w", cfg.HostPattern, err)
		}
		out = append(out, cert)
	}
	return out, nil
}
