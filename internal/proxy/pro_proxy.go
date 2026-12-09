package proxy

import (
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

	targetAddr := ensureHostPort(r.Host, "https")
	upConn, err := DialUpstreamContext(r.Context(), targetAddr, p.cfg.UpstreamProxy, 15*time.Second)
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
			effAuthority := authority
			if effAuthority == "" {
				effAuthority = hr.Host
			}
			if hr.URL.Scheme == "" {
				hr.URL.Scheme = "https"
			}
			if hr.URL.Host == "" {
				hr.URL.Host = effAuthority
			}
			if hr.Host == "" {
				hr.Host = effAuthority
			}
			if isBuiltinAuthority(effAuthority) {
				p.serveBuiltin(hw, hr, true)
				return
			}
			hr.Proto = "HTTP/2.0"
			f := p.roundTrip("https", effAuthority, hr)
			if f == nil {
				http.Error(hw, "dropped by interceptor", http.StatusForbidden)
				return
			}
			if f.Error != "" && f.StatusCode == 0 {
				http.Error(hw, f.Error, http.StatusBadGateway)
				return
			}
			writeCapturedResponse(hw, f)
		}),
	})
}
