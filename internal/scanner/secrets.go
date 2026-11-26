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

const maxDiscoveryItems = 10000

// ExtractDiscovery passively mines endpoints, potential secret tokens, and HTML comments across flows.
func ExtractDiscovery(flows []*proxy.Flow) []DiscoveryItem {
	return ExtractDiscoveryStream(func(yield func(*proxy.Flow) bool) {
		for _, f := range flows {
			if !yield(f) {
				return
			}
		}
	})
}

// ExtractDiscoveryStream streams flows sequentially without pre-materializing
// all decompressed bodies simultaneously, capping retained items at maxDiscoveryItems.
func ExtractDiscoveryStream(iter func(yield func(*proxy.Flow) bool)) []DiscoveryItem {
	seen := make(map[string]bool)
	var out []DiscoveryItem
	add := func(item DiscoveryItem) bool {
		if len(out) >= maxDiscoveryItems {
			return false
		}
		key := item.Kind + "|" + item.Host + "|" + item.Value
		if seen[key] {
			return true
		}
		seen[key] = true
		out = append(out, item)
		return true
	}

	iter(func(f *proxy.Flow) bool {
		if len(out) >= maxDiscoveryItems {
			return false
		}
		if f == nil || f.Error != "" {
			return true
		}
		ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
		isInspectable := strings.Contains(ct, "javascript") ||
			strings.Contains(ct, "json") ||
			strings.Contains(ct, "html") ||
			strings.Contains(ct, "text/") ||
			strings.HasSuffix(strings.ToLower(strings.SplitN(f.Path, "?", 2)[0]), ".js")
		if !isInspectable {
			return true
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
			if !add(DiscoveryItem{Kind: "endpoint", Label: "Path / API Route", Value: ep, Host: f.Host, FlowID: f.ID}) {
				return false
			}
		}
		for _, sd := range secretDefs {
			if m := sd.re.FindString(body); m != "" {
				val := m
				if len(val) > 96 {
					val = val[:96] + "..."
				}
				if !add(DiscoveryItem{Kind: "secret", Label: sd.label, Value: val, Host: f.Host, FlowID: f.ID}) {
					return false
				}
			}
		}
		if strings.Contains(ct, "html") {
			for _, m := range commentRe.FindAllStringSubmatch(body, 25) {
				c := strings.TrimSpace(m[1])
				if c != "" {
					if !add(DiscoveryItem{Kind: "comment", Label: "HTML Comment", Value: c, Host: f.Host, FlowID: f.ID}) {
						return false
					}
				}
			}
		}
		return true
	})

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
