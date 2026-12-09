package oast

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Protocol identifies the network service that captured an out-of-band interaction.
type Protocol string

const (
	ProtocolDNS   Protocol = "dns"
	ProtocolHTTP  Protocol = "http"
	ProtocolHTTPS Protocol = "https"
	ProtocolSMTP  Protocol = "smtp"
)

// Interaction records an incoming callback from a probed target.
type Interaction struct {
	ID            string    `json:"id"`
	CorrelationID string    `json:"correlationId"`
	FlowID        int64     `json:"flowId,omitempty"`
	RuleID        string    `json:"ruleId,omitempty"`
	Protocol      Protocol  `json:"protocol"`
	ClientIP      string    `json:"clientIp"`
	RemoteAddr    string    `json:"remoteAddr"`
	Timestamp     time.Time `json:"timestamp"`
	QueryType     string    `json:"queryType,omitempty"`
	QType         string    `json:"qType,omitempty"`
	RawQuery      string    `json:"rawQuery,omitempty"`
	QName         string    `json:"qName,omitempty"`
	DecodedData   string    `json:"decodedData,omitempty"`
	RawRequest    string    `json:"rawRequest,omitempty"`
	RawResponse   string    `json:"rawResponse,omitempty"`
	SMTPFrom      string    `json:"smtpFrom,omitempty"`
}

// PayloadRecord remembers a generated OAST callback domain for operator reuse.
type PayloadRecord struct {
	Domain    string    `json:"domain"`
	RuleID    string    `json:"ruleId"`
	FlowID    int64     `json:"flowId,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// Config configures connection to an OAST / Interactsh server.
type Config struct {
	ServerURL  string        `json:"serverUrl"`
	Token      string        `json:"token,omitempty"`
	PollPeriod time.Duration `json:"pollPeriod"`
	AutoPoll   bool          `json:"autoPoll"`
}

// DefaultConfig returns the recommended default OAST configuration.
func DefaultConfig() Config {
	return Config{
		ServerURL:  "oast.live",
		PollPeriod: 5 * time.Second,
		AutoPoll:   true,
	}
}

// Client manages out-of-band session registration, payload generation, and polling.
type Client struct {
	cfg        Config
	httpClient *http.Client
	store      *Store

	mu         sync.RWMutex
	running    bool
	stopChan   chan struct{}
	privKey    *rsa.PrivateKey
	pubKeyPEM  string
	sessionID  string
	secretKey  string
	serverHost string
	registered bool
	statusMsg  string

	// correlations maps token suffix -> correlation metadata
	correlations map[string]probeMeta
	payloads     []PayloadRecord
}

type probeMeta struct {
	flowID int64
	ruleID string
	at     time.Time
}

// NewClient initializes an OAST client.
func NewClient(cfg Config, store *Store) (*Client, error) {
	if cfg.ServerURL == "" {
		cfg.ServerURL = "oast.live"
	}
	if cfg.PollPeriod <= 0 {
		cfg.PollPeriod = 5 * time.Second
	}
	if store == nil {
		store = NewStore(1000)
	}

	return &Client{
		cfg:          cfg,
		httpClient:   &http.Client{Timeout: 15 * time.Second},
		store:        store,
		correlations: make(map[string]probeMeta),
		statusMsg:    "Ready",
	}, nil
}

// Store returns the underlying interaction store.
func (c *Client) Store() *Store {
	return c.store
}

// Start registers a session with the OAST server and launches the polling routine.
func (c *Client) Start() error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("generate rsa key: %w", err)
	}
	c.privKey = priv

	pubASN1, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("marshal public key: %w", err)
	}
	c.pubKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubASN1,
	}))

	if c.sessionID == "" {
		c.sessionID = randomString(20)
	}
	if c.secretKey == "" {
		c.secretKey = randomString(20)
	}
	c.serverHost = strings.TrimPrefix(c.cfg.ServerURL, "https://")
	c.serverHost = strings.TrimPrefix(c.serverHost, "http://")
	c.serverHost = strings.TrimRight(c.serverHost, "/")

	c.stopChan = make(chan struct{})
	c.running = true
	c.statusMsg = "Connecting..."
	c.mu.Unlock()

	// Initial registration in background so startup is non-blocking
	go func() {
		_ = c.registerSession()
	}()

	if c.cfg.AutoPoll {
		go c.pollLoop()
	}
	return nil
}

// Stop terminates the polling routine.
func (c *Client) Stop() {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	c.running = false
	c.statusMsg = "Stopped"
	if c.stopChan != nil {
		close(c.stopChan)
	}
	c.mu.Unlock()
}

// Running reports whether the OAST polling loop is active.
func (c *Client) Running() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.running
}

// Status returns the current status message and running state.
func (c *Client) Status() (string, bool, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.statusMsg, c.running, c.serverHost
}

// ServerHost returns the active server host.
func (c *Client) ServerHost() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverHost
}

func (c *Client) registerSession() error {
	c.mu.RLock()
	sessionID := c.sessionID
	secretKey := c.secretKey
	pubKeyPEM := c.pubKeyPEM
	serverHost := c.serverHost
	token := c.cfg.Token
	scheme := "https"
	if strings.HasPrefix(c.cfg.ServerURL, "http://") {
		scheme = "http"
	}
	c.mu.RUnlock()

	reqBody, _ := json.Marshal(map[string]string{
		"public-key":     base64.StdEncoding.EncodeToString([]byte(pubKeyPEM)),
		"secret-key":     secretKey,
		"correlation-id": sessionID,
	})

	url := fmt.Sprintf("%s://%s/register", scheme, serverHost)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.mu.Lock()
		c.statusMsg = "Registration offline (" + err.Error() + ")"
		c.mu.Unlock()
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		c.mu.Lock()
		c.statusMsg = fmt.Sprintf("Register status %d: %s", resp.StatusCode, string(b))
		c.mu.Unlock()
		return fmt.Errorf("register status %d: %s", resp.StatusCode, string(b))
	}

	c.mu.Lock()
	c.registered = true
	c.statusMsg = "Connected to " + serverHost
	c.mu.Unlock()
	return nil
}

// GeneratePayload creates a unique subdomain correlated with flowID and ruleID.
func (c *Client) GeneratePayload(flowID int64, ruleID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	marker := randomString(13)
	c.correlations[marker] = probeMeta{
		flowID: flowID,
		ruleID: ruleID,
		at:     time.Now(),
	}

	if c.sessionID == "" {
		c.sessionID = randomString(20)
	}
	host := c.serverHost
	if host == "" {
		host = "oast.live"
	}

	domain := fmt.Sprintf("%s%s.%s", c.sessionID, marker, host)
	c.payloads = append(c.payloads, PayloadRecord{
		Domain:    domain,
		RuleID:    ruleID,
		FlowID:    flowID,
		CreatedAt: time.Now(),
	})
	if len(c.payloads) > 200 {
		c.payloads = c.payloads[len(c.payloads)-200:]
	}
	return domain
}

// Payloads returns recently generated OAST callback domains, newest first.
func (c *Client) Payloads() []PayloadRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]PayloadRecord, len(c.payloads))
	for i, p := range c.payloads {
		out[len(c.payloads)-1-i] = p
	}
	return out
}

// RestorePayloads replaces stored payload history (newest-last internal order).
func (c *Client) RestorePayloads(records []PayloadRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.payloads = append([]PayloadRecord(nil), records...)
}

// DecodeDNSExfil extracts and decodes printable hex or base64url subdomains from a DNS QName.
func DecodeDNSExfil(qname string) string {
	labels := strings.Split(strings.TrimSuffix(qname, "."), ".")
	if len(labels) < 3 {
		return ""
	}
	// Prefix labels before session+server domain often carry exfiltrated hex/base64 data.
	for _, lbl := range labels[:len(labels)-2] {
		if len(lbl) >= 4 && len(lbl)%2 == 0 {
			if raw, err := hex.DecodeString(lbl); err == nil && utf8.Valid(raw) {
				return "hex: " + string(raw)
			}
		}
		if len(lbl) >= 4 {
			if raw, err := base64.RawURLEncoding.DecodeString(lbl); err == nil && utf8.Valid(raw) {
				s := strings.TrimSpace(string(raw))
				if s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < 32 }) {
					return "b64: " + s
				}
			}
		}
	}
	return ""
}

// Correlate inspects a domain or payload string and returns associated flow and rule IDs.
func (c *Client) Correlate(raw string) (int64, string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for marker, meta := range c.correlations {
		if strings.Contains(raw, marker) {
			return meta.flowID, meta.ruleID, true
		}
	}
	return 0, "", false
}

func (c *Client) pollLoop() {
	ticker := time.NewTicker(c.cfg.PollPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopChan:
			return
		case <-ticker.C:
			_ = c.PollOnce()
		}
	}
}

// PollOnce executes a single polling cycle against the configured OAST endpoint.
func (c *Client) PollOnce() error {
	c.mu.RLock()
	if !c.running {
		c.mu.RUnlock()
		return errors.New("client stopped")
	}
	registered := c.registered
	sessionID := c.sessionID
	secretKey := c.secretKey
	serverHost := c.serverHost
	token := c.cfg.Token
	privKey := c.privKey
	scheme := "https"
	if strings.HasPrefix(c.cfg.ServerURL, "http://") {
		scheme = "http"
	}
	c.mu.RUnlock()

	if !registered {
		if err := c.registerSession(); err != nil {
			return err
		}
	}

	url := fmt.Sprintf("%s://%s/poll?id=%s&secret=%s", scheme, serverHost, sessionID, secretKey)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.mu.Lock()
		c.statusMsg = "Poll error: " + err.Error()
		c.mu.Unlock()
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.mu.Lock()
		c.statusMsg = fmt.Sprintf("Poll status %d", resp.StatusCode)
		c.mu.Unlock()
		return fmt.Errorf("oast poll status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}

	var payload struct {
		Data   []string `json:"data"`
		Extra  []string `json:"extra"`
		AESKey string   `json:"aes_key"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return err
	}

	var aesKey []byte
	if payload.AESKey != "" && privKey != nil {
		decKey, err := rsaDecrypt(privKey, payload.AESKey)
		if err == nil {
			aesKey = decKey
		}
	}

	for _, entry := range payload.Data {
		var rawJson []byte
		if aesKey != nil {
			decrypted, err := decryptAES(entry, aesKey)
			if err == nil {
				rawJson = decrypted
			} else {
				rawJson = []byte(entry)
			}
		} else {
			rawJson = []byte(entry)
		}

		var item struct {
			Protocol  string    `json:"protocol"`
			UniqueId  string    `json:"unique-id"`
			FullId    string    `json:"full-id"`
			QType     string    `json:"q-type"`
			RawReq    string    `json:"raw-request"`
			RawResp   string    `json:"raw-response"`
			Remote    string    `json:"remote-address"`
			Timestamp time.Time `json:"timestamp"`
		}
		if err := json.Unmarshal(rawJson, &item); err != nil {
			continue
		}

		flowID, ruleID, _ := c.Correlate(item.UniqueId + " " + item.FullId + " " + item.RawReq)
		interaction := Interaction{
			ID:            randomString(16),
			CorrelationID: item.UniqueId,
			FlowID:        flowID,
			RuleID:        ruleID,
			Protocol:      Protocol(strings.ToLower(item.Protocol)),
			ClientIP:      item.Remote,
			RemoteAddr:    item.Remote,
			Timestamp:     item.Timestamp,
			QueryType:     item.QType,
			QType:         item.QType,
			RawQuery:      item.RawReq,
			QName:         item.FullId,
			DecodedData:   DecodeDNSExfil(item.FullId),
			RawRequest:    item.RawReq,
			RawResponse:   item.RawResp,
		}
		if interaction.Timestamp.IsZero() {
			interaction.Timestamp = time.Now()
		}
		if interaction.Protocol == "" {
			interaction.Protocol = ProtocolDNS
		}
		c.store.Add(interaction)
	}

	c.mu.Lock()
	c.statusMsg = fmt.Sprintf("Connected · %d interaction(s)", c.store.Count())
	c.mu.Unlock()
	return nil
}

func decryptAES(ciphertextBase64 string, key []byte) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertextBase64)
	if err != nil {
		return nil, err
	}
	if len(data) < aes.BlockSize {
		return nil, errors.New("ciphertext too short")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	iv := data[:aes.BlockSize]
	src := data[aes.BlockSize:]

	// Try AES-CTR (modern interactsh v1.3+)
	outCTR := make([]byte, len(src))
	streamCTR := cipher.NewCTR(block, iv)
	streamCTR.XORKeyStream(outCTR, src)
	if json.Valid(outCTR) {
		return outCTR, nil
	}

	// Try AES-CFB (legacy interactsh)
	outCFB := make([]byte, len(src))
	streamCFB := cipher.NewCFBDecrypter(block, iv)
	streamCFB.XORKeyStream(outCFB, src)
	if json.Valid(outCFB) {
		return outCFB, nil
	}

	if len(outCTR) > 0 && outCTR[0] == '{' {
		return outCTR, nil
	}
	return outCFB, nil
}

func randomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}

func rsaDecrypt(priv *rsa.PrivateKey, cipherTextBase64 string) ([]byte, error) {
	cipherText, err := base64.StdEncoding.DecodeString(cipherTextBase64)
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, cipherText, nil)
}
