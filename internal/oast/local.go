package oast

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"
)

// ResponderConfig configures a self-hosted local OAST HTTP/DNS listener + custom HTTP response.
type ResponderConfig struct {
	Enabled    bool              `json:"enabled"`
	HTTPAddr   string            `json:"httpAddr"`
	DNSAddr    string            `json:"dnsAddr,omitempty"`
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
}

// LocalStatus reports the active local OAST listener state.
type LocalStatus struct {
	Running  bool   `json:"running"`
	HTTPAddr string `json:"httpAddr"`
	DNSAddr  string `json:"dnsAddr,omitempty"`
}

// LocalListener runs an embedded air-gap HTTP + UDP DNS OAST callback server feeding Store.
type LocalListener struct {
	store *Store

	mu        sync.Mutex
	running   bool
	cfg       ResponderConfig
	correlate func(raw string) (flowID int64, ruleID string, ok bool)
	httpLn    net.Listener
	httpSrv   *http.Server
	dnsConn   net.PacketConn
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
	var hAddr, dAddr string
	if l.httpLn != nil {
		hAddr = l.httpLn.Addr().String()
	}
	if l.dnsConn != nil {
		dAddr = l.dnsConn.LocalAddr().String()
	}
	return LocalStatus{Running: l.running, HTTPAddr: hAddr, DNSAddr: dAddr}
}

// Start launches the local HTTP (and optional UDP DNS) OAST callback listeners.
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

	var dnsConn net.PacketConn
	if strings.TrimSpace(cfg.DNSAddr) != "" {
		dc, derr := net.ListenPacket("udp", cfg.DNSAddr)
		if derr != nil {
			_ = ln.Close()
			return LocalStatus{}, fmt.Errorf("oast local DNS listen %s: %w", cfg.DNSAddr, derr)
		}
		dnsConn = dc
	}

	srv := &http.Server{Handler: http.HandlerFunc(l.serveHTTP)}

	l.mu.Lock()
	l.httpLn = ln
	l.httpSrv = srv
	l.dnsConn = dnsConn
	l.running = true
	l.mu.Unlock()

	go func() { _ = srv.Serve(ln) }()
	if dnsConn != nil {
		go l.serveDNS(dnsConn)
	}
	return l.Status(), nil
}

// Stop shuts down local HTTP and DNS listeners gracefully.
func (l *LocalListener) Stop() {
	l.mu.Lock()
	srv := l.httpSrv
	ln := l.httpLn
	dc := l.dnsConn
	l.httpSrv = nil
	l.httpLn = nil
	l.dnsConn = nil
	l.running = false
	l.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if dc != nil {
		_ = dc.Close()
	}
}

func (l *LocalListener) serveHTTP(w http.ResponseWriter, r *http.Request) {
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
	id := fmt.Sprintf("local-http-%d", l.seq)
	corrFn := l.correlate
	l.mu.Unlock()

	corr, _, _ := strings.Cut(r.Host, ".")
	ruleID := "local-http"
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
			Protocol:      ProtocolHTTP,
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
