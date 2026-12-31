package oast

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestLocalListenerResponderAndCapture(t *testing.T) {
	store := NewStore(50)
	ll := NewLocalListener(store)
	st, err := ll.Start(ResponderConfig{
		HTTPAddr:   "127.0.0.1:0",
		StatusCode: 201,
		Headers:    map[string]string{"X-Custom-OAST": "yes"},
		Body:       `{"canary":"caught"}`,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ll.Stop()

	resp, err := http.Get("http://" + st.HTTPAddr + "/ssrf-probe")
	if err != nil {
		t.Fatalf("GET local OAST: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("X-Custom-OAST") != "yes" || !strings.Contains(string(b), "canary") {
		t.Fatalf("unexpected custom response: status=%d hdr=%q body=%s", resp.StatusCode, resp.Header.Get("X-Custom-OAST"), string(b))
	}
	items := store.List()
	if len(items) != 1 || items[0].Protocol != ProtocolHTTP || !strings.Contains(items[0].RawRequest, "/ssrf-probe") {
		t.Fatalf("expected 1 captured interaction, got %+v", items)
	}
}

func TestLocalListenerCorrelationAndEDNS0ReplyZeroARCOUNT(t *testing.T) {
	store := NewStore(50)
	client, err := NewClient(Config{ServerURL: "local.test"}, store)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	payloadDomain := client.GeneratePayload(77, "ssrf.local")

	ll := NewLocalListener(store)
	ll.SetCorrelator(client.Correlate)
	st, err := ll.Start(ResponderConfig{
		HTTPAddr: "127.0.0.1:0",
		DNSAddr:  "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ll.Stop()

	// HTTP callback referencing payload correlation token must populate FlowID and RuleID.
	req, _ := http.NewRequest(http.MethodGet, "http://"+st.HTTPAddr+"/"+payloadDomain, nil)
	req.Host = payloadDomain
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP callback: %v", err)
	}
	_ = resp.Body.Close()

	// Build a minimal DNS A query WITH EDNS0 OPT additional record (ARCOUNT=1).
	corrPrefix, _, _ := strings.Cut(payloadDomain, ".")
	var qBuf []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1234) // TxID
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], 1)    // ARCOUNT=1 (EDNS0 OPT)
	qBuf = append(qBuf, hdr...)
	for _, lbl := range []string{corrPrefix, "local", "test"} {
		qBuf = append(qBuf, byte(len(lbl)))
		qBuf = append(qBuf, lbl...)
	}
	qBuf = append(qBuf, 0)                     // root
	qBuf = append(qBuf, 0, 1, 0, 1)            // QTYPE=A, QCLASS=IN
	qBuf = append(qBuf, 0, 0, 41, 16, 0, 0, 0) // trailing OPT RDATA

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpAddr, _ := net.ResolveUDPAddr("udp", st.DNSAddr)
	if _, err := pc.WriteTo(qBuf, udpAddr); err != nil {
		t.Fatalf("DNS send: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 512)
	rn, _, err := pc.ReadFrom(reply)
	if err != nil || rn < 12 {
		t.Fatalf("DNS reply err=%v n=%d", err, rn)
	}
	if ar := binary.BigEndian.Uint16(reply[10:12]); ar != 0 {
		t.Fatalf("expected EDNS0 reply ARCOUNT=0 when no OPT record included, got %d", ar)
	}

	items := store.List()
	if len(items) != 2 {
		t.Fatalf("expected 2 correlated interactions (HTTP + DNS), got %d", len(items))
	}
	for _, it := range items {
		if it.FlowID != 77 || it.RuleID != "ssrf.local" {
			t.Fatalf("expected FlowID=77 RuleID=ssrf.local on local interaction %+v", it)
		}
	}
}

func TestLocalListenerHTTPSAndSMTP(t *testing.T) {
	store := NewStore(50)
	client, err := NewClient(Config{ServerURL: "local.test"}, store)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	payloadDomain := client.GeneratePayload(88, "oast.tls.smtp")

	ll := NewLocalListener(store)
	ll.SetCorrelator(client.Correlate)
	st, err := ll.Start(ResponderConfig{
		HTTPAddr:  "127.0.0.1:0",
		HTTPSAddr: "127.0.0.1:0",
		SMTPAddr:  "127.0.0.1:0",
		Body:      "caught-tls",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ll.Stop()

	if st.HTTPSAddr == "" || st.SMTPAddr == "" {
		t.Fatalf("expected HTTPS and SMTP bound addresses, got %+v", st)
	}

	// HTTPS callback
	httpCli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec
	resp, err := httpCli.Get("https://" + st.HTTPSAddr + "/" + payloadDomain)
	if err != nil {
		t.Fatalf("HTTPS callback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "caught-tls" {
		t.Fatalf("HTTPS body = %q", body)
	}

	// SMTP callback
	conn, err := net.DialTimeout("tcp", st.SMTPAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("SMTP dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	cmds := []string{
		"EHLO probe.test\r\n",
		"MAIL FROM:<sender@probe.test>\r\n",
		"RCPT TO:<test@" + payloadDomain + ">\r\n",
		"DATA\r\n",
		"Subject: OAST\r\n\r\nhello " + payloadDomain + "\r\n.\r\n",
		"QUIT\r\n",
	}
	buf := make([]byte, 512)
	_, _ = conn.Read(buf) // banner
	for _, c := range cmds {
		_, _ = io.WriteString(conn, c)
		_, _ = conn.Read(buf)
	}
	_ = conn.Close()

	// Wait briefly for SMTP goroutine to persist interaction.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(store.List()) >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	items := store.List()
	var sawHTTPS, sawSMTP bool
	for _, it := range items {
		if it.Protocol == ProtocolHTTPS && it.FlowID == 88 && it.RuleID == "oast.tls.smtp" {
			sawHTTPS = true
		}
		if it.Protocol == ProtocolSMTP && it.FlowID == 88 && strings.Contains(it.RawRequest, "Subject: OAST") {
			sawSMTP = true
		}
	}
	if !sawHTTPS || !sawSMTP {
		t.Fatalf("expected correlated HTTPS+SMTP interactions, sawHTTPS=%v sawSMTP=%v items=%+v", sawHTTPS, sawSMTP, items)
	}
}
