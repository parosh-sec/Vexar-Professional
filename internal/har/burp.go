package har

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

type burpItems struct {
	XMLName xml.Name   `xml:"items"`
	Items   []burpItem `xml:"item"`
}

type burpItem struct {
	Time     string      `xml:"time"`
	URL      string      `xml:"url"`
	Host     burpHost    `xml:"host"`
	Port     string      `xml:"port"`
	Protocol string      `xml:"protocol"`
	Method   string      `xml:"method"`
	Path     string      `xml:"path"`
	Status   string      `xml:"status"`
	Comment  string      `xml:"comment"`
	Request  burpMessage `xml:"request"`
	Response burpMessage `xml:"response"`
}

type burpHost struct {
	IP   string `xml:"ip,attr"`
	Name string `xml:",chardata"`
}

type burpMessage struct {
	Base64 bool   `xml:"base64,attr"`
	Data   string `xml:",chardata"`
}

// ParseBurpXML parses a Burp Suite XML items export (<items><item>...</item></items>)
// into captured proxy flows suitable for importing into History and Site Map.
func ParseBurpXML(data []byte) ([]*proxy.Flow, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("burp xml: empty input")
	}
	var doc burpItems
	if err := xml.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("burp xml: parse: %w", err)
	}
	out := make([]*proxy.Flow, 0, len(doc.Items))
	for i, it := range doc.Items {
		f, err := burpItemToFlow(int64(i+1), it)
		if err != nil {
			return nil, fmt.Errorf("burp xml: item %d: %w", i+1, err)
		}
		out = append(out, f)
	}
	return out, nil
}

func burpItemToFlow(id int64, it burpItem) (*proxy.Flow, error) {
	reqRaw, err := decodeBurpMessage(it.Request)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	respRaw, err := decodeBurpMessage(it.Response)
	if err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}

	rawURL := strings.TrimSpace(it.URL)
	scheme := strings.ToLower(strings.TrimSpace(it.Protocol))
	host := strings.TrimSpace(it.Host.Name)
	port := strings.TrimSpace(it.Port)
	path := strings.TrimSpace(it.Path)
	method := strings.TrimSpace(it.Method)

	if u, perr := url.Parse(rawURL); perr == nil && u.Host != "" {
		if scheme == "" {
			scheme = strings.ToLower(u.Scheme)
		}
		if host == "" {
			host = u.Hostname()
		}
		if port == "" {
			port = u.Port()
		}
		if path == "" {
			path = u.RequestURI()
		}
	}
	if scheme == "" {
		scheme = "http"
	}
	if host != "" && port != "" && !strings.Contains(host, ":") {
		if (scheme == "http" && port != "80") || (scheme == "https" && port != "443") {
			host = host + ":" + port
		}
	}
	if path == "" {
		path = "/"
	}
	if rawURL == "" && host != "" {
		rawURL = scheme + "://" + host + path
	}

	reqHeaders, reqBody := parseRawRequestParts(reqRaw)
	if method == "" {
		if first, _, ok := bytes.Cut(reqRaw, []byte("\n")); ok {
			fields := strings.Fields(string(first))
			if len(fields) >= 1 {
				method = fields[0]
			}
		}
	}
	if method == "" {
		method = "GET"
	}

	status := 0
	if st, serr := strconv.Atoi(strings.TrimSpace(it.Status)); serr == nil {
		status = st
	}
	respStatus, respHeaders, respBody := parseRawResponseParts(respRaw)
	if status == 0 {
		status = respStatus
	}

	f := &proxy.Flow{
		ID:         id,
		Scheme:     scheme,
		Method:     method,
		Host:       host,
		Path:       path,
		URL:        rawURL,
		StatusCode: status,
		Started:    parseBurpTime(it.Time),
		Comment:    strings.TrimSpace(it.Comment),
		Request: proxy.Message{
			Raw:           reqRaw,
			Headers:       reqHeaders,
			Body:          reqBody,
			ContentLength: int64(len(reqBody)),
		},
		Response: proxy.Message{
			Raw:           respRaw,
			Headers:       respHeaders,
			Body:          respBody,
			ContentLength: int64(len(respBody)),
		},
	}
	return f, nil
}

func decodeBurpMessage(m burpMessage) ([]byte, error) {
	if m.Data == "" {
		return nil, nil
	}
	if m.Base64 {
		cleaned := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, m.Data)
		b, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			return nil, fmt.Errorf("invalid base64: %w", err)
		}
		return b, nil
	}
	return []byte(m.Data), nil
}

func parseRawRequestParts(raw []byte) (http.Header, []byte) {
	if len(raw) == 0 {
		return http.Header{}, nil
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err == nil {
		body, _ := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if len(body) == 0 {
			_, fallbackBody := splitHeadersFallback(raw)
			if len(fallbackBody) > 0 {
				body = fallbackBody
			}
		}
		return req.Header, body
	}
	return splitHeadersFallback(raw)
}

func parseRawResponseParts(raw []byte) (int, http.Header, []byte) {
	if len(raw) == 0 {
		return 0, http.Header{}, nil
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if len(body) == 0 {
			_, fallbackBody := splitHeadersFallback(raw)
			if len(fallbackBody) > 0 {
				body = fallbackBody
			}
		}
		return resp.StatusCode, resp.Header, body
	}
	hdrs, body := splitHeadersFallback(raw)
	status := 0
	if first, _, ok := bytes.Cut(raw, []byte("\n")); ok {
		fields := strings.Fields(string(first))
		if len(fields) >= 2 {
			if code, cerr := strconv.Atoi(fields[1]); cerr == nil {
				status = code
			}
		}
	}
	return status, hdrs, body
}

func splitHeadersFallback(raw []byte) (http.Header, []byte) {
	h := http.Header{}
	hdrPart, body, hasSep := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !hasSep {
		hdrPart, body, hasSep = bytes.Cut(raw, []byte("\n\n"))
	}
	if !hasSep {
		hdrPart = raw
		body = nil
	}
	lines := strings.Split(string(hdrPart), "\n")
	for i := 1; i < len(lines); i++ {
		ln := strings.TrimRight(lines[i], "\r")
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return h, body
}

func parseBurpTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		"Mon Jan 02 15:04:05 MST 2006",
		"Mon Jan _2 15:04:05 MST 2006",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
