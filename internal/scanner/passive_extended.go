package scanner

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

var (
	prssiLinkRE = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*["']?[^"'>]*stylesheet[^>]*>`)
	linkHrefRE  = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))`)
	fileInputRE = regexp.MustCompile(`(?is)<input\b[^>]*\btype\s*=\s*["']?file\b`)

	javaSerRE   = regexp.MustCompile(`(?:rO0AB[A-Za-z0-9+/=]{6,}|aced0005[0-9a-fA-F]{4,})`)
	phpSerRE    = regexp.MustCompile(`(?:^|[=&;\s])O:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{`)
	pyPickleRE  = regexp.MustCompile(`gASV[A-Za-z0-9+/=_-]{8,}`)
	dotnetSerRE = regexp.MustCompile(`AAEAAAD/////[A-Za-z0-9+/=]{8,}`)
	rubySerRE   = regexp.MustCompile(`BAh7[A-Za-z0-9+/=]{6,}`)

	dbConnRE     = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s"'<>]{6,}|Server=[^;\s]+;Database=[^;\s]+;(?:Pwd|Password)=[^;\s]+`)
	privKeyRE    = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	emailRE      = regexp.MustCompile(`\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b`)
	privateIPRE  = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	ssnContextRE = regexp.MustCompile(`(?i)\b(?:ssn|social[\s_-]*security)\b[^0-9]{0,20}\b(\d{3}-\d{2}-\d{4})\b`)
	ccRE         = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)

	vulnJSREs = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"jQuery < 3.5.0", regexp.MustCompile(`(?i)jquery[-./](?:1\.\d+(?:\.\d+)?|2\.\d+(?:\.\d+)?|3\.[0-4]\.\d+)(?:\.min)?\.js`)},
		{"Lodash < 4.17.21", regexp.MustCompile(`(?i)lodash[-./]4\.17\.(?:[0-9]|1\d|20)(?:\.min)?\.js`)},
		{"AngularJS 1.x (EOL)", regexp.MustCompile(`(?i)angular(?:\.min)?\.js\?v=1\.|angular[-./]1\.\d+\.\d+`)},
		{"Bootstrap < 3.4.1", regexp.MustCompile(`(?i)bootstrap[-./]3\.[0-3]\.\d+(?:\.min)?\.js`)},
		{"Moment.js < 2.29.4", regexp.MustCompile(`(?i)moment[-./]2\.(?:[0-9]|1\d|2[0-8])\.\d+(?:\.min)?\.js|moment(?:\.min)?\.js\?v=2\.29\.[0-3]`)},
		{"Handlebars < 4.7.7", regexp.MustCompile(`(?i)handlebars[-./](?:[1-3]\.\d+\.\d+|4\.[0-6]\.\d+|4\.7\.[0-6])(?:\.min)?\.js`)},
		{"DOMPurify < 2.4.0", regexp.MustCompile(`(?i)purify[-./](?:[01]\.\d+\.\d+|2\.[0-3]\.\d+)(?:\.min)?\.js`)},
	}

	knownCSPDirectives = map[string]bool{
		"default-src": true, "script-src": true, "script-src-elem": true, "script-src-attr": true,
		"style-src": true, "style-src-elem": true, "style-src-attr": true, "img-src": true,
		"connect-src": true, "font-src": true, "object-src": true, "media-src": true,
		"frame-src": true, "child-src": true, "worker-src": true, "manifest-src": true,
		"frame-ancestors": true, "form-action": true, "base-uri": true, "sandbox": true,
		"report-uri": true, "report-to": true, "upgrade-insecure-requests": true,
		"block-all-mixed-content": true, "navigate-to": true, "prefetch-src": true,
	}
)

func phaseECandidates(f *proxy.Flow) []candidate {
	var out []candidate
	h := f.Response.Headers
	ct := strings.ToLower(h.Get("Content-Type"))
	body := ""
	if len(f.Response.Body) > 0 {
		body = f.Response.DecodedBodyString()
	}

	// 1. Granular CSP rules.
	csp := strings.TrimSpace(h.Get("Content-Security-Policy"))
	cspRO := strings.TrimSpace(h.Get("Content-Security-Policy-Report-Only"))
	if csp == "" && cspRO != "" {
		out = append(out, candidate{Info, "Content security policy: not enforced",
			"Content-Security-Policy-Report-Only is present without an enforcing Content-Security-Policy header."})
		csp = cspRO
	}
	if csp != "" {
		out = append(out, analyzeCSPGranular(csp, body)...)
	}

	// 2. Content type not specified.
	if f.StatusCode == 200 && len(f.Response.Body) > 0 && strings.TrimSpace(h.Get("Content-Type")) == "" {
		out = append(out, candidate{Info, "Content type is not specified",
			"HTTP 200 response with non-empty body omits the Content-Type header; MIME sniffing may occur."})
	}

	// 3. Password submitted using GET method.
	if strings.EqualFold(f.Method, "GET") && strings.Contains(f.Path, "?") {
		if q := f.Path[strings.IndexByte(f.Path, '?')+1:]; formPasswordValueRE.MatchString(q) {
			out = append(out, candidate{Low, "Password submitted using GET method",
				"Password parameter appears in a GET request query string; credentials leak via URLs, logs, and Referer."})
		}
	}

	// 4. File upload functionality.
	reqCT := strings.ToLower(f.Request.Headers.Get("Content-Type"))
	if strings.Contains(reqCT, "multipart/form-data") && strings.Contains(string(f.Request.Raw), "filename=") {
		out = append(out, candidate{Info, "File upload functionality",
			"Multipart file upload request observed; verify extension, MIME, size, and storage isolation."})
	} else if strings.Contains(ct, "html") && fileInputRE.MatchString(body) {
		out = append(out, candidate{Info, "File upload functionality",
			"HTML response contains <input type=\"file\"> upload control."})
	}

	// 5. Path-relative style sheet import (PRSSI).
	if strings.Contains(ct, "html") && body != "" {
		pathOnly := f.Path
		if i := strings.IndexByte(pathOnly, '?'); i >= 0 {
			pathOnly = pathOnly[:i]
		}
		if pathOnly != "" && pathOnly != "/" {
			for _, tag := range prssiLinkRE.FindAllString(body, 10) {
				if m := linkHrefRE.FindStringSubmatch(tag); m != nil {
					href := firstNonEmpty(m[1], m[2], m[3])
					low := strings.ToLower(strings.TrimSpace(href))
					if low != "" && !strings.HasPrefix(low, "/") && !strings.HasPrefix(low, "http://") &&
						!strings.HasPrefix(low, "https://") && !strings.HasPrefix(low, "//") && !strings.HasPrefix(low, "data:") {
						out = append(out, candidate{Info, "Path-relative style sheet import",
							"Stylesheet <link> uses path-relative href " + strconv.Quote(href) + " on " + pathOnly + "."})
						break
					}
				}
			}
		}
	}

	// 6. Serialized object in HTTP message.
	reqStr := string(f.Request.Raw)
	if sig := detectSerializedObject(reqStr); sig != "" {
		out = append(out, candidate{High, "Serialized object in HTTP message",
			"Detected " + sig + " serialized payload in HTTP request."})
	} else if sig := detectSerializedObject(body); sig != "" {
		out = append(out, candidate{High, "Serialized object in HTTP message",
			"Detected " + sig + " serialized payload in HTTP response."})
	}

	// 7. Vulnerable JavaScript dependency (offline version fingerprinting).
	if strings.Contains(ct, "html") || strings.Contains(ct, "javascript") {
		target := f.Path + "\n" + body
		for _, lib := range vulnJSREs {
			if m := lib.re.FindString(target); m != "" {
				out = append(out, candidate{Low, "Vulnerable JavaScript dependency",
					"Detected potentially outdated client library " + lib.name + " (" + m + ")."})
				break
			}
		}
	}

	// 8. Secret & PII Findings in response body.
	if body != "" && !strings.Contains(ct, "image/") && !strings.Contains(ct, "font/") {
		if m := dbConnRE.FindString(body); m != "" {
			out = append(out, candidate{Medium, "Database connection string disclosed",
				"Response body contains what appears to be a database connection string."})
		}
		if privKeyRE.MatchString(body) {
			out = append(out, candidate{High, "Private key disclosed",
				"PEM private key header detected in HTTP response body."})
		}
		if m := emailRE.FindString(body); m != "" {
			out = append(out, candidate{Info, "Email addresses disclosed",
				"Email address (" + m + ") observed in response body."})
		}
		if m := privateIPRE.FindString(body); m != "" {
			out = append(out, candidate{Info, "Private IP addresses disclosed",
				"RFC1918 private IP address (" + m + ") disclosed in response body."})
		}
		if m := ssnContextRE.FindStringSubmatch(body); m != nil {
			out = append(out, candidate{Info, "Social security numbers disclosed",
				"Pattern matching a US Social Security Number appeared near SSN context."})
		}
		if hasLuhnPAN(body) {
			out = append(out, candidate{Info, "Credit card numbers disclosed",
				"Luhn-valid payment card number pattern detected in response body."})
		}
	}

	return out
}

func analyzeCSPGranular(csp, body string) []candidate {
	var out []candidate
	dirs := map[string][]string{}
	malformed := false
	for _, rawDir := range strings.Split(csp, ";") {
		rawDir = strings.TrimSpace(rawDir)
		if rawDir == "" {
			continue
		}
		fields := strings.Fields(rawDir)
		name := strings.ToLower(fields[0])
		if !knownCSPDirectives[name] {
			malformed = true
		}
		vals := fields[1:]
		dirs[name] = vals
		if len(vals) > 1 {
			for _, v := range vals {
				if strings.EqualFold(v, "'none'") {
					malformed = true
				}
			}
		}
		for _, v := range vals {
			lv := strings.ToLower(v)
			if lv == "unsafe-inline" || lv == "unsafe-eval" || lv == "self" || lv == "none" {
				malformed = true // missing required single quotes
			}
		}
	}
	if malformed {
		out = append(out, candidate{Info, "Content security policy: malformed syntax",
			"CSP contains unrecognized directive(s) or unquoted keywords (self/none/unsafe-inline/unsafe-eval)."})
	}

	scriptVals := dirs["script-src"]
	if len(scriptVals) == 0 {
		scriptVals = dirs["default-src"]
	}
	for _, v := range scriptVals {
		lv := strings.ToLower(v)
		if lv == "'unsafe-inline'" || lv == "'unsafe-eval'" || lv == "*" || lv == "data:" || lv == "http:" || lv == "https:" || lv == "blob:" {
			out = append(out, candidate{Info, "Content security policy: allows untrusted script execution",
				"CSP script policy permits " + v + "."})
			break
		}
	}
	for _, v := range scriptVals {
		lv := strings.ToLower(v)
		if strings.Contains(lv, "googleapis.com") || strings.Contains(lv, "unpkg.com") ||
			strings.Contains(lv, "jsdelivr.net") || strings.Contains(lv, "cdnjs.") || strings.HasPrefix(lv, "*.") {
			out = append(out, candidate{Info, "Content security policy: allowlisted script resources",
				"CSP allowlists broad/CDN script source " + v + "; verify JSONP/AngularJS bypass risk."})
			break
		}
	}

	styleVals := dirs["style-src"]
	if len(styleVals) == 0 {
		styleVals = dirs["default-src"]
	}
	for _, v := range styleVals {
		lv := strings.ToLower(v)
		if lv == "'unsafe-inline'" || lv == "*" {
			out = append(out, candidate{Info, "Content security policy: allows untrusted style execution",
				"CSP style policy permits " + v + "."})
			break
		}
	}

	fa, hasFA := dirs["frame-ancestors"]
	if !hasFA || (len(fa) == 1 && fa[0] == "*") {
		out = append(out, candidate{Info, "Content security policy: allows clickjacking",
			"CSP does not restrict framing via frame-ancestors."})
	}
	fact, hasFormAct := dirs["form-action"]
	if (hasFormAct && len(fact) == 1 && fact[0] == "*") || (!hasFormAct && strings.Contains(strings.ToLower(body), "<form")) {
		out = append(out, candidate{Info, "Content security policy: allows form hijacking",
			"CSP does not restrict form submissions via form-action."})
	}
	return out
}

func detectSerializedObject(s string) string {
	switch {
	case javaSerRE.MatchString(s):
		return "Java ObjectInputStream"
	case phpSerRE.MatchString(s):
		return "PHP serialize()"
	case pyPickleRE.MatchString(s):
		return "Python pickle"
	case dotnetSerRE.MatchString(s):
		return ".NET BinaryFormatter"
	case rubySerRE.MatchString(s):
		return "Ruby Marshal"
	default:
		return ""
	}
}

func hasLuhnPAN(body string) bool {
	for _, m := range ccRE.FindAllString(body, 20) {
		var digits []int
		for i := 0; i < len(m); i++ {
			if m[i] >= '0' && m[i] <= '9' {
				digits = append(digits, int(m[i]-'0'))
			}
		}
		if len(digits) < 13 || len(digits) > 19 {
			continue
		}
		// Require common card prefix (Visa 4, MC 51-55, Amex 34/37, Discover 6011/65).
		if digits[0] != 4 && digits[0] != 5 && digits[0] != 3 && digits[0] != 6 {
			continue
		}
		if luhnValid(digits) {
			return true
		}
	}
	return false
}

func luhnValid(d []int) bool {
	sum := 0
	alt := false
	for i := len(d) - 1; i >= 0; i-- {
		n := d[i]
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
