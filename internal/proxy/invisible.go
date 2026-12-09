package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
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
	if sni := peekTLSClientHelloSNI(br); sni != "" && p.shouldPassThrough(sni) {
		defer pc.Close()
		upConn, err := DialUpstreamContext(context.Background(), ensureHostPort(sni, "https"), p.cfg.UpstreamProxy, 15*time.Second)
		if err != nil {
			return
		}
		defer upConn.Close()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(upConn, pc); done <- struct{}{} }()
		go func() { _, _ = io.Copy(pc, upConn); done <- struct{}{} }()
		<-done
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

// peekTLSClientHelloSNI reads the SNI server_name extension from a buffered TLS
// ClientHello without consuming bytes from br.
func peekTLSClientHelloSNI(br *bufio.Reader) string {
	hdr, err := br.Peek(5)
	if err != nil || hdr[0] != tlsHandshakeRecord {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > 16384 {
		return ""
	}
	rec, err := br.Peek(5 + recLen)
	if err != nil {
		return ""
	}
	b := rec[5:]
	if len(b) < 4 || b[0] != 0x01 { // HandshakeType ClientHello
		return ""
	}
	b = b[4:] // skip type(1) + length(3)
	if len(b) < 34 {
		return ""
	}
	b = b[34:] // version(2) + random(32)
	if len(b) < 1 {
		return ""
	}
	sidLen := int(b[0])
	if len(b) < 1+sidLen+2 {
		return ""
	}
	b = b[1+sidLen:]
	csLen := int(binary.BigEndian.Uint16(b[:2]))
	if len(b) < 2+csLen+1 {
		return ""
	}
	b = b[2+csLen:]
	cmLen := int(b[0])
	if len(b) < 1+cmLen+2 {
		return ""
	}
	b = b[1+cmLen:]
	extLen := int(binary.BigEndian.Uint16(b[:2]))
	b = b[2:]
	if len(b) < extLen {
		return ""
	}
	b = b[:extLen]
	for len(b) >= 4 {
		extType := binary.BigEndian.Uint16(b[:2])
		eLen := int(binary.BigEndian.Uint16(b[2:4]))
		b = b[4:]
		if len(b) < eLen {
			return ""
		}
		if extType == 0 && eLen >= 5 { // server_name
			extData := b[:eLen]
			listLen := int(binary.BigEndian.Uint16(extData[:2]))
			if listLen+2 <= len(extData) {
				extData = extData[2 : 2+listLen]
				for len(extData) >= 3 {
					nameType := extData[0]
					nameLen := int(binary.BigEndian.Uint16(extData[1:3]))
					extData = extData[3:]
					if len(extData) < nameLen {
						break
					}
					if nameType == 0 {
						return string(extData[:nameLen])
					}
					extData = extData[nameLen:]
				}
			}
			return ""
		}
		b = b[eLen:]
	}
	return ""
}
