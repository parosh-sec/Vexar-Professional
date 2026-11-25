package scanner

import (
	"regexp"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

// DiscoveryItem represents an endpoint, secret, or comment extracted passively from captured traffic.
type DiscoveryItem struct {
	Kind   string `json:"kind"` // "endpoint" | "secret" | "comment"
	Label  string `json:"label"`
	Value  string `json:"value"`
	Host   string `json:"host"`
	FlowID int64  `json:"flowId"`
}

var (
	endpointRe = regexp.MustCompile(`["'\x60]((?:/[a-zA-Z0-9._~:/?#@!$&'()*+,;=%-]{2,120}))["'\x60]`)
	commentRe  = regexp.MustCompile(`<!--([\s\S]{3,300}?)-->`)
	secretDefs = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"AWS Access Key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"JWT Token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b`)},
		{"Private Key Block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
		{"Bearer Secret", regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
		{"Generic API Key", regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token)["'\s:=]{1,4}([A-Za-z0-9_-]{16,64})`)},
	}
)

// ExtractDiscovery passively mines endpoints, potential secret tokens, and HTML comments across flows.
func ExtractDiscovery(flows []*proxy.Flow) []DiscoveryItem {
	seen := make(map[string]bool)
	var out []DiscoveryItem
	add := func(item DiscoveryItem) {
		key := item.Kind + "|" + item.Host + "|" + item.Value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, item)
	}

	for _, f := range flows {
		if f == nil || f.Error != "" {
			continue
		}
		ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
		isInspectable := strings.Contains(ct, "javascript") ||
			strings.Contains(ct, "json") ||
			strings.Contains(ct, "html") ||
			strings.Contains(ct, "text/") ||
			strings.HasSuffix(strings.ToLower(strings.SplitN(f.Path, "?", 2)[0]), ".js")
		if !isInspectable {
			continue
		}
		body := string(f.Response.DecodedBody())
		if len(body) > 512<<10 {
			body = body[:512<<10]
		}

		for _, m := range endpointRe.FindAllStringSubmatch(body, 80) {
			ep := m[1]
			if strings.HasPrefix(ep, "//") || strings.Contains(ep, " ") {
				continue
			}
			add(DiscoveryItem{Kind: "endpoint", Label: "Path / API Route", Value: ep, Host: f.Host, FlowID: f.ID})
		}
		for _, sd := range secretDefs {
			if m := sd.re.FindString(body); m != "" {
				val := m
				if len(val) > 96 {
					val = val[:96] + "..."
				}
				add(DiscoveryItem{Kind: "secret", Label: sd.label, Value: val, Host: f.Host, FlowID: f.ID})
			}
		}
		if strings.Contains(ct, "html") {
			for _, m := range commentRe.FindAllStringSubmatch(body, 25) {
				c := strings.TrimSpace(m[1])
				if c != "" {
					add(DiscoveryItem{Kind: "comment", Label: "HTML Comment", Value: c, Host: f.Host, FlowID: f.ID})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Value < out[j].Value
	})
	return out
}
