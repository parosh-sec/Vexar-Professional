package oast

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"
)

// ResponderConfig configures a self-hosted local OAST HTTP/HTTPS/DNS/SMTP listener + custom HTTP response.
type ResponderConfig struct {
	Enabled    bool              `json:"enabled"`
	HTTPAddr   string            `json:"httpAddr"`
	HTTPSAddr  string            `json:"httpsAddr,omitempty"`
	DNSAddr    string            `json:"dnsAddr,omitempty"`
	SMTPAddr   string            `json:"smtpAddr,omitempty"`
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
}

// LocalStatus reports the active local OAST listener state.
type LocalStatus struct {
	Running   bool   `json:"running"`
	HTTPAddr  string `json:"httpAddr"`
	HTTPSAddr string `json:"httpsAddr,omitempty"`
	DNSAddr   string `json:"dnsAddr,omitempty"`
	SMTPAddr  string `json:"smtpAddr,omitempty"`
}

// LocalListener runs an embedded air-gap HTTP + optional HTTPS/UDP DNS/SMTP OAST callback server feeding Store.
type LocalListener struct {
	store *Store

	mu        sync.Mutex
	running   bool
	cfg       ResponderConfig
	correlate func(raw string) (flowID int64, ruleID string, ok bool)
	httpLn    net.Listener
	httpSrv   *http.Server
	httpsLn   net.Listener
	httpsSrv  *http.Server
	dnsConn   net.PacketConn
	smtpLn    net.Listener
	seq       int64
}

// SetCorrelator configures a lookup callback mapping incoming hosts/requests to
// active OAST payload FlowID and RuleID values for automated scanner promotion.
func (l *LocalListener) SetCorrelator(fn func(raw string) (int64, string, bool)) {
	l.mu.Lock()
	l.correlate = fn
	l.mu.Unlock()
}

// NewLocalListener creates a local OAST server wired to store.
func NewLocalListener(store *Store) *LocalListener {
	return &LocalListener{
		store: store,
		cfg: ResponderConfig{
			HTTPAddr:   "127.0.0.1:0",
			StatusCode: 200,
			Headers: map[string]string{
				"Content-Type":                "text/plain",
				"Access-Control-Allow-Origin": "*",
			},
			Body: "OK (VEXAR Local OAST)",
		},
	}
}

// SetConfig updates custom response fields dynamically while running or stopped.
func (l *LocalListener) SetConfig(cfg ResponderConfig) {
	if cfg.StatusCode <= 0 {
		cfg.StatusCode = 200
	}
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = "127.0.0.1:0"
	}
	l.mu.Lock()
	l.cfg = cfg
	l.mu.Unlock()
}

// Config returns current responder config.
func (l *LocalListener) Config() ResponderConfig {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := l.cfg
	cp.Headers = make(map[string]string, len(l.cfg.Headers))
	maps.Copy(cp.Headers, l.cfg.Headers)
	return cp
}

// Status returns live bound listener addresses.
func (l *LocalListener) Status() LocalStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	var hAddr, hsAddr, dAddr, sAddr string
	if l.httpLn != nil {
		hAddr = l.httpLn.Addr().String()
	}
	if l.httpsLn != nil {
		hsAddr = l.httpsLn.Addr().String()
	}
	if l.dnsConn != nil {
		dAddr = l.dnsConn.LocalAddr().String()
	}
	if l.smtpLn != nil {
		sAddr = l.smtpLn.Addr().String()
	}
	return LocalStatus{Running: l.running, HTTPAddr: hAddr, HTTPSAddr: hsAddr, DNSAddr: dAddr, SMTPAddr: sAddr}
}

// Start launches the local HTTP (and optional HTTPS, UDP DNS, SMTP) OAST callback listeners.
func (l *LocalListener) Start(cfg ResponderConfig) (LocalStatus, error) {
	l.Stop()
	l.SetConfig(cfg)

	addr := cfg.HTTPAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return LocalStatus{}, fmt.Errorf("oast local HTTP listen %s: %w", addr, err)
	}

	var httpsLn net.Listener
	var httpsSrv *http.Server
	if strings.TrimSpace(cfg.HTTPSAddr) != "" {
		cert, cerr := generateEphemeralOASTCert()
		if cerr != nil {
			_ = ln.Close()
			return LocalStatus{}, fmt.Errorf("oast local TLS cert: %w", cerr)
		}
		rawTLSLn, herr := net.Listen("tcp", cfg.HTTPSAddr)
		if herr != nil {
			_ = ln.Close()
			return LocalStatus{}, fmt.Errorf("oast local HTTPS listen %s: %w", cfg.HTTPSAddr, herr)
		}
		httpsLn = tls.NewListener(rawTLSLn, &tls.Config{Certificates: []tls.Certificate{cert}})
		httpsSrv = &http.Server{Handler: http.HandlerFunc(l.serveHTTPS)}
	}

	var dnsConn net.PacketConn
	if strings.TrimSpace(cfg.DNSAddr) != "" {
		dc, derr := net.ListenPacket("udp", cfg.DNSAddr)
		if derr != nil {
			_ = ln.Close()
			if httpsLn != nil {
				_ = httpsLn.Close()
			}
			return LocalStatus{}, fmt.Errorf("oast local DNS listen %s: %w", cfg.DNSAddr, derr)
		}
		dnsConn = dc
	}

	var smtpLn net.Listener
	if strings.TrimSpace(cfg.SMTPAddr) != "" {
		sl, serr := net.Listen("tcp", cfg.SMTPAddr)
		if serr != nil {
			_ = ln.Close()
			if httpsLn != nil {
				_ = httpsLn.Close()
			}
			if dnsConn != nil {
				_ = dnsConn.Close()
			}
			return LocalStatus{}, fmt.Errorf("oast local SMTP listen %s: %w", cfg.SMTPAddr, serr)
		}
		smtpLn = sl
	}

	srv := &http.Server{Handler: http.HandlerFunc(l.serveHTTP)}

	l.mu.Lock()
	l.httpLn = ln
	l.httpSrv = srv
	l.httpsLn = httpsLn
	l.httpsSrv = httpsSrv
	l.dnsConn = dnsConn
	l.smtpLn = smtpLn
	l.running = true
	l.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	if httpsSrv != nil && httpsLn != nil {
		go func() { _ = httpsSrv.Serve(httpsLn) }()
	}
	if dnsConn != nil {
		go l.serveDNS(dnsConn)
	}
	if smtpLn != nil {
		go l.serveSMTP(smtpLn)
	}
	return l.Status(), nil
}

// Stop shuts down local HTTP, HTTPS, DNS, and SMTP listeners gracefully.
func (l *LocalListener) Stop() {
	l.mu.Lock()
	srv := l.httpSrv
	ln := l.httpLn
	hsrv := l.httpsSrv
	hln := l.httpsLn
	dc := l.dnsConn
	sln := l.smtpLn
	l.httpSrv = nil
	l.httpLn = nil
	l.httpsSrv = nil
	l.httpsLn = nil
	l.dnsConn = nil
	l.smtpLn = nil
	l.running = false
	l.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if hsrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = hsrv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if hln != nil {
		_ = hln.Close()
	}
	if dc != nil {
		_ = dc.Close()
	}
	if sln != nil {
		_ = sln.Close()
	}
}

func (l *LocalListener) serveHTTP(w http.ResponseWriter, r *http.Request) {
	l.handleWeb(w, r, ProtocolHTTP, "local-http")
}

func (l *LocalListener) serveHTTPS(w http.ResponseWriter, r *http.Request) {
	l.handleWeb(w, r, ProtocolHTTPS, "local-https")
}

func (l *LocalListener) handleWeb(w http.ResponseWriter, r *http.Request, proto Protocol, defaultRule string) {
	rawReq, _ := httputil.DumpRequest(r, true)
	cfg := l.Config()
	for k, v := range cfg.Headers {
		w.Header().Set(k, v)
	}
	code := cfg.StatusCode
	if code <= 0 {
		code = 200
	}
	w.WriteHeader(code)
	_, _ = io.WriteString(w, cfg.Body)

	l.mu.Lock()
	l.seq++
	id := fmt.Sprintf("%s-%d", defaultRule, l.seq)
	corrFn := l.correlate
	l.mu.Unlock()

	corr, _, _ := strings.Cut(r.Host, ".")
	ruleID := defaultRule
	var flowID int64
	if corrFn != nil {
		if fid, rid, ok := corrFn(r.Host + " " + r.URL.RequestURI() + " " + string(rawReq)); ok {
			flowID = fid
			if rid != "" {
				ruleID = rid
			}
		}
	}
	rawResp := fmt.Sprintf("HTTP/1.1 %d %s\r\n\r\n%s", code, http.StatusText(code), cfg.Body)
	if l.store != nil {
		l.store.Add(Interaction{
			ID:            id,
			CorrelationID: corr,
			FlowID:        flowID,
			RuleID:        ruleID,
			Protocol:      proto,
			ClientIP:      r.RemoteAddr,
			RemoteAddr:    r.RemoteAddr,
			Timestamp:     time.Now().UTC(),
			QName:         r.Host + r.URL.RequestURI(),
			DecodedData:   DecodeDNSExfil(r.Host),
			RawRequest:    string(rawReq),
			RawResponse:   rawResp,
		})
	}
}

func (l *LocalListener) serveSMTP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go l.handleSMTPConn(conn)
	}
}

func (l *LocalListener) handleSMTPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = io.WriteString(conn, "220 vexar.local ESMTP ready\r\n")

	br := bufio.NewReader(conn)
	var transcript strings.Builder
	var mailFrom, rcptTo string
	inData := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		transcript.WriteString(line)
		trim := strings.TrimRight(line, "\r\n")
		if inData {
			if trim == "." {
				inData = false
				_, _ = io.WriteString(conn, "250 2.0.0 OK queued\r\n")
			}
			continue
		}
		upper := strings.ToUpper(trim)
		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			_, _ = io.WriteString(conn, "250-vexar.local\r\n250 OK\r\n")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			mailFrom = strings.TrimSpace(trim[len("MAIL FROM:"):])
			_, _ = io.WriteString(conn, "250 2.1.0 OK\r\n")
		case strings.HasPrefix(upper, "RCPT TO:"):
			rcptTo = strings.TrimSpace(trim[len("RCPT TO:"):])
			_, _ = io.WriteString(conn, "250 2.1.5 OK\r\n")
		case upper == "DATA":
			inData = true
			_, _ = io.WriteString(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
		case upper == "RSET":
			_, _ = io.WriteString(conn, "250 2.0.0 OK\r\n")
		case upper == "NOOP":
			_, _ = io.WriteString(conn, "250 2.0.0 OK\r\n")
		case upper == "QUIT":
			_, _ = io.WriteString(conn, "221 2.0.0 Bye\r\n")
			goto record
		default:
			_, _ = io.WriteString(conn, "250 OK\r\n")
		}
	}
record:
	raw := transcript.String()
	if raw == "" || l.store == nil {
		return
	}
	l.mu.Lock()
	l.seq++
	id := fmt.Sprintf("local-smtp-%d", l.seq)
	corrFn := l.correlate
	l.mu.Unlock()

	ruleID := "local-smtp"
	var flowID int64
	if corrFn != nil {
		if fid, rid, ok := corrFn(raw); ok {
			flowID = fid
			if rid != "" {
				ruleID = rid
			}
		}
	}
	qname := rcptTo
	if qname == "" {
		qname = mailFrom
	}
	l.store.Add(Interaction{
		ID:          id,
		FlowID:      flowID,
		RuleID:      ruleID,
		Protocol:    ProtocolSMTP,
		ClientIP:    conn.RemoteAddr().String(),
		RemoteAddr:  conn.RemoteAddr().String(),
		Timestamp:   time.Now().UTC(),
		QName:       qname,
		RawRequest:  raw,
		RawResponse: "250 2.0.0 OK queued",
	})
}

func generateEphemeralOASTCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vexar-local-oast"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "*.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (l *LocalListener) serveDNS(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		qname := parseDNSQName(buf[:n])
		if qname != "" && l.store != nil {
			l.mu.Lock()
			l.seq++
			id := fmt.Sprintf("local-dns-%d", l.seq)
			corrFn := l.correlate
			l.mu.Unlock()
			corr, _, _ := strings.Cut(qname, ".")
			ruleID := "local-dns"
			var flowID int64
			if corrFn != nil {
				if fid, rid, ok := corrFn(qname); ok {
					flowID = fid
					if rid != "" {
						ruleID = rid
					}
				}
			}
			l.store.Add(Interaction{
				ID:            id,
				CorrelationID: corr,
				FlowID:        flowID,
				RuleID:        ruleID,
				Protocol:      ProtocolDNS,
				ClientIP:      addr.String(),
				RemoteAddr:    addr.String(),
				Timestamp:     time.Now().UTC(),
				QType:         "A",
				QName:         qname,
				RawQuery:      qname + " A",
				DecodedData:   DecodeDNSExfil(qname),
			})
		}
		// Minimal valid DNS A reply (127.0.0.1) so internal targets don't block on lookup timeout
		resp := buildMinimalDNSReply(buf[:n])
		if len(resp) > 0 {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func parseDNSQName(pkt []byte) string {
	idx := 12
	var labels []string
	for idx < len(pkt) {
		l := int(pkt[idx])
		if l == 0 || idx+1+l > len(pkt) {
			break
		}
		labels = append(labels, string(pkt[idx+1:idx+1+l]))
		idx += 1 + l
	}
	return strings.Join(labels, ".")
}

func buildMinimalDNSReply(req []byte) []byte {
	if len(req) < 12 {
		return nil
	}
	idx := 12
	for idx < len(req) && req[idx] != 0 {
		idx += 1 + int(req[idx])
	}
	if idx+5 > len(req) {
		return nil
	}
	qEnd := idx + 5
	reply := make([]byte, qEnd+16)
	copy(reply[:qEnd], req[:qEnd])
	binary.BigEndian.PutUint16(reply[2:4], 0x8180)
	binary.BigEndian.PutUint16(reply[4:6], 1)   // QDCOUNT = 1
	binary.BigEndian.PutUint16(reply[6:8], 1)   // ANCOUNT = 1
	binary.BigEndian.PutUint16(reply[8:10], 0)  // NSCOUNT = 0
	binary.BigEndian.PutUint16(reply[10:12], 0) // ARCOUNT = 0 (strip EDNS0 OPT)
	// Answer: pointer to offset 12 (0xC00C), Type A (1), Class IN (1), TTL 60, RDLen 4, 127.0.0.1
	ans := reply[qEnd:]
	binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
	binary.BigEndian.PutUint16(ans[2:4], 1)
	binary.BigEndian.PutUint16(ans[4:6], 1)
	binary.BigEndian.PutUint32(ans[6:10], 60)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	ans[12], ans[13], ans[14], ans[15] = 127, 0, 0, 1
	return reply
}
