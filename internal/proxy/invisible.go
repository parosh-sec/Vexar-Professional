package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
)

// chanListener feeds non-TLS connections from the InvisibleProxy accept loop
// into net/http.Server without touching raw TLS ClientHellos.
type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		ch:     make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case <-l.closed:
		_ = c.Close()
		return false
	case l.ch <- c:
		return true
	}
}

func (p *Proxy) serveInvisibleAccept(ln net.Listener, plainLn *chanListener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.mu.Lock()
				if p.running {
					p.serveErr = err
				}
				p.mu.Unlock()
			}
			_ = plainLn.Close()
			return
		}
		go p.handleInvisibleConn(conn, plainLn)
	}
}

func (p *Proxy) handleInvisibleConn(rawConn net.Conn, plainLn *chanListener) {
	br := bufio.NewReader(rawConn)
	first, err := br.Peek(1)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	pc := &peekedConn{Conn: rawConn, r: br}
	if first[0] != tlsHandshakeRecord {
		plainLn.enqueue(pc)
		return
	}
	defer pc.Close()

	activeCA := p.getCA()
	if activeCA == nil {
		return
	}
	var nextProtos []string
	if p.cfg.EnableHTTP2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	var negotiatedSNI string
	tlsConn := tls.Server(pc, &tls.Config{
		NextProtos: nextProtos,
		MinVersion: tls.VersionTLS10,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			negotiatedSNI = hello.ServerName
			name := hello.ServerName
			if name == "" {
				name = "localhost"
			}
			return activeCA.CertForName(name)
		},
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		p.serveTunnelH2(tlsConn, negotiatedSNI)
		return
	}
	p.serveTunnel(tlsConn, negotiatedSNI, "https")
}
