package intruder

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// Response signatures used to turn raw Intruder rows into findings. These are
// deliberately conservative: a signature that fires on ordinary pages would
// train the operator to ignore signals.
var (
	sqlErrRE = regexp.MustCompile(`(?i)(SQL syntax.*MySQL|Warning.*mysqli|valid MySQL result|MySqlClient\.|ORA-[0-9]{5}|PostgreSQL.*ERROR|Warning.*\bpg_|SQLite/JDBCDriver|SQLite.Exception|Unclosed quotation mark after the character string|Microsoft OLE DB Provider for ODBC Drivers|Incorrect syntax near)`)

	cmdOutRE = regexp.MustCompile(`(?i)(uid=[0-9]+\([^)]+\)|root:x:0:0:|Volume in drive [A-Z]|Directory of [A-Z]:\\|Microsoft Windows \[Version|nt authority\\system)`)

	traversalRE = regexp.MustCompile(`(?m)(root:x:0:0:root|/bin/(ba)?sh$|\[extensions\]|; for 16-bit app support|daemon:x:1:1)`)

	deserRE = regexp.MustCompile(`(?i)(java\.io\.InvalidClassException|java\.lang\.ClassNotFoundException|__PHP_Incomplete_Class|Cannot deserialize|ObjectInputStream|pickle\.loads|Marshal\.load|BinaryFormatter|CommonsCollections|ysoserial)`)
)

// analyzeSignals inspects one response against the payloads that produced it.
// It never mutates the flow and never sends traffic, so it is safe to run for
// every result.
func analyzeSignals(payloads []string, f *proxy.Flow) []Signal {
	if f == nil || f.Error != "" {
		return nil
	}
	body := string(f.Response.DecodedBody())
	var out []Signal
	add := func(s Signal) { out = append(out, s) }

	if m := sqlErrRE.FindString(body); m != "" {
		add(Signal{Kind: "sqli_error", Severity: scanner.High, Confidence: "high", Detail: clipSignal(m)})
	}
	if m := cmdOutRE.FindString(body); m != "" {
		add(Signal{Kind: "command_output", Severity: scanner.Critical, Confidence: "high", Detail: clipSignal(m)})
	}
	if m := traversalRE.FindString(body); m != "" {
		add(Signal{Kind: "file_read", Severity: scanner.High, Confidence: "high", Detail: clipSignal(m)})
	}
	if m := deserRE.FindString(body); m != "" {
		add(Signal{Kind: "deserialization", Severity: scanner.High, Confidence: "high", Detail: clipSignal(m)})
	}

	// Reflection: exact or URL-decoded payload in the response body.
	for _, p := range payloads {
		cand := strings.TrimSpace(p)
		if len(cand) < 6 {
			continue
		}
		matched := ""
		if strings.Contains(body, cand) {
			matched = cand
		} else if dec := decodeOnce(cand); dec != cand && strings.Contains(body, dec) {
			matched = dec
		}
		if matched == "" {
			continue
		}
		sev, conf := scanner.Medium, "medium"
		if looksExecutable(matched) && isHTMLOrExecutableCT(f.Response.Headers.Get("Content-Type")) {
			sev, conf = scanner.High, "high"
		}
		add(Signal{Kind: "reflection", Severity: sev, Confidence: conf, Detail: clipSignal(matched)})
		break
	}

	// Open redirect: the Location header authority points at one of the payload hosts.
	if loc := f.Response.Headers.Get("Location"); loc != "" {
		if lu, err := url.Parse(strings.TrimSpace(loc)); err == nil && lu.Host != "" {
			for _, p := range payloads {
				if h := payloadHost(p); h != "" && (strings.EqualFold(lu.Host, h) || strings.EqualFold(lu.Hostname(), h)) {
					add(Signal{Kind: "open_redirect", Severity: scanner.Medium, Confidence: "high", Detail: clipSignal(loc)})
					break
				}
			}
		}
	}

	// CORS: attacker origin reflected, or wildcard with credentials.
	if acao := f.Response.Headers.Get("Access-Control-Allow-Origin"); acao != "" {
		acac := strings.EqualFold(f.Response.Headers.Get("Access-Control-Allow-Credentials"), "true")
		reflected := false
		for _, p := range payloads {
			if h := payloadHost(p); h != "" && strings.Contains(acao, h) {
				reflected = true
				break
			}
		}
		if acao == "null" || reflected || (acac && acao == "*") {
			sev, conf := scanner.Medium, "medium"
			if acac {
				sev, conf = scanner.High, "high"
			}
			add(Signal{Kind: "cors", Severity: sev, Confidence: conf, Detail: acao})
		}
	}

	// SSTI: a distinctive arithmetic expression evaluated in the response.
	for _, p := range payloads {
		for expr, want := range map[string]string{
			"1337*1337":  "1787569",
			"{{7*7}}":    "49",
			"${7*7}":     "49",
			"#{7*7}":     "49",
			"<%= 7*7 %>": "49",
		} {
			if strings.Contains(p, expr) && strings.Contains(body, want) {
				conf := "high"
				if want == "49" {
					conf = "medium"
				}
				add(Signal{Kind: "ssti", Severity: scanner.High, Confidence: conf, Detail: expr + " => " + want})
				break
			}
		}
	}

	return out
}

// summarizeConfidence reduces a signal list to a single confidence label.
func summarizeConfidence(signals []Signal) (string, bool) {
	if len(signals) == 0 {
		return "", false
	}
	rank := map[string]int{"confirmed": 4, "high": 3, "medium": 2, "low": 1}
	best := ""
	for _, s := range signals {
		if rank[s.Confidence] > rank[best] {
			best = s.Confidence
		}
	}
	if best == "" {
		return "low", false
	}
	return best, best == "confirmed"
}

func isHTMLOrExecutableCT(ct string) bool {
	low := strings.ToLower(strings.TrimSpace(ct))
	if low == "" {
		return true
	}
	return strings.Contains(low, "html") || strings.Contains(low, "svg") || strings.Contains(low, "xml")
}

func looksExecutable(s string) bool {
	low := strings.ToLower(s)
	for _, marker := range []string{"<script", "javascript:", "onerror=", "onload=", "<svg", "\"><", "'><", "<img", "<iframe", "<body"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// payloadHost extracts a host from an absolute or scheme-relative URL payload.
func payloadHost(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "//") {
		p = "http:" + p
	}
	u, err := url.Parse(p)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}

func decodeOnce(s string) string {
	if dec, err := url.QueryUnescape(s); err == nil {
		return dec
	}
	return s
}

func clipSignal(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
