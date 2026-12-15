package intruder

import "github.com/vexar/vexar/internal/scanner"

// PayloadContext describes where a payload is valid. A list that declares no
// contexts is treated as usable everywhere, but every list in the catalog
// declares its real contexts so the UI and MCP can filter accurately.
type PayloadContext string

const (
	CtxQuery     PayloadContext = "query"
	CtxForm      PayloadContext = "form"
	CtxJSON      PayloadContext = "json"
	CtxXML       PayloadContext = "xml"
	CtxHeader    PayloadContext = "header"
	CtxCookie    PayloadContext = "cookie"
	CtxPath      PayloadContext = "path"
	CtxMultipart PayloadContext = "multipart"
	CtxGraphQL   PayloadContext = "graphql"
	CtxWebSocket PayloadContext = "websocket"
	CtxJWT       PayloadContext = "jwt"
	CtxRaw       PayloadContext = "raw"
	CtxAny       PayloadContext = "any"
)

// PayloadFlag is a bitmap of coarse characteristics used for filtering and
// for the safety model. Flags are additive.
type PayloadFlag uint32

const (
	FlagReflection PayloadFlag = 1 << iota
	FlagSQLi
	FlagXSS
	FlagCommandInjection
	FlagSSTI
	FlagSSRF
	FlagPathTraversal
	FlagFileRead
	FlagFileWrite
	FlagOpenRedirect
	FlagCRLF
	FlagXXE
	FlagNoSQLi
	FlagLDAP
	FlagXPath
	FlagDeserialization
	FlagAuthBypass
	FlagOOB
	FlagTimeBased
	FlagDestructive
	FlagDOS
	FlagStateChanging
	FlagDiscovery
	FlagClientSide
	FlagAI
)

// SafetyClass is the impact tier of a payload list. It is independent of the
// vulnerability class; it answers "what can this do to the target".
type SafetyClass int

const (
	// SafetySafe payloads are non-destructive probes that only read or reflect.
	SafetySafe SafetyClass = iota
	// SafetyIntrusive payloads may trigger errors, logs or WAFs but do not
	// change state or damage data.
	SafetyIntrusive
	// SafetyAggressive payloads include time-based and OOB probes that can
	// cause load or delayed responses.
	SafetyAggressive
	// SafetyDestructive payloads can write, delete or corrupt data.
	SafetyDestructive
	// SafetyDOS payloads can exhaust resources or crash the target.
	SafetyDOS
)

// String renders a human label for the safety tier.
func (s SafetyClass) String() string {
	switch s {
	case SafetySafe:
		return "safe"
	case SafetyIntrusive:
		return "intrusive"
	case SafetyAggressive:
		return "aggressive"
	case SafetyDestructive:
		return "destructive"
	case SafetyDOS:
		return "dos"
	default:
		return "unknown"
	}
}

// Signal describes a response pattern that confirms or supports a finding for
// a given list. The analyze stage matches these against responses.
type Signal struct {
	Kind       string           `json:"kind"`
	Severity   scanner.Severity `json:"severity"`
	Confidence string           `json:"confidence"` // confirmed, high, medium, low
	Detail     string           `json:"detail,omitempty"`
}

// WordlistMeta is the metadata contract between the payload data, the engine,
// the UI and the MCP server.
type WordlistMeta struct {
	ID            string           `json:"id"`
	Label         string           `json:"label"`
	Category      string           `json:"category"`
	Subcategory   string           `json:"subcategory"`
	VulnClass     string           `json:"vulnClass"`
	Description   string           `json:"description"`
	Contexts      []PayloadContext `json:"contexts"`
	Safety        SafetyClass      `json:"safety"`
	Flags         PayloadFlag      `json:"flags"`
	Placeholders  []string         `json:"placeholders,omitempty"`
	DefaultEnable bool             `json:"defaultEnabled"`
	Source        string           `json:"source,omitempty"`
	License       string           `json:"license,omitempty"`
}

// Supports reports whether the list makes sense in the given context.
func (m WordlistMeta) Supports(ctx PayloadContext) bool {
	if len(m.Contexts) == 0 {
		return true
	}
	for _, c := range m.Contexts {
		if c == CtxAny || c == ctx {
			return true
		}
	}
	return false
}

// Has reports whether all of the given flags are set.
func (m WordlistMeta) Has(flags PayloadFlag) bool { return m.Flags&flags == flags }

// Context shorthand for catalog entries.
var (
	ctxAny       = []PayloadContext{CtxAny}
	ctxInj       = []PayloadContext{CtxQuery, CtxForm, CtxJSON, CtxXML, CtxCookie, CtxHeader}
	ctxWeb       = []PayloadContext{CtxQuery, CtxForm, CtxJSON, CtxHeader, CtxCookie, CtxPath}
	ctxQueryForm = []PayloadContext{CtxQuery, CtxForm, CtxJSON}
	ctxHdr       = []PayloadContext{CtxHeader, CtxCookie, CtxQuery}
	ctxPath      = []PayloadContext{CtxPath, CtxMultipart, CtxQuery}
	ctxXML       = []PayloadContext{CtxXML, CtxForm, CtxMultipart}
	ctxRaw       = []PayloadContext{CtxRaw}
	ctxJWT       = []PayloadContext{CtxJWT}
	ctxMultipart = []PayloadContext{CtxMultipart, CtxPath}
	ctxGraphQL   = []PayloadContext{CtxGraphQL, CtxJSON}
	ctxAuth      = []PayloadContext{CtxForm, CtxJSON, CtxQuery}
)

// wm builds a catalog entry and derives the default-enabled flag from safety.
func wm(id, label, category, vulnClass, desc string, contexts []PayloadContext, safety SafetyClass, flags PayloadFlag) WordlistMeta {
	return WordlistMeta{
		ID:            id,
		Label:         label,
		Category:      category,
		VulnClass:     vulnClass,
		Description:   desc,
		Contexts:      contexts,
		Safety:        safety,
		Flags:         flags,
		DefaultEnable: safety <= SafetyIntrusive,
		Source:        "VEXAR original corpus",
		License:       "Proprietary",
	}
}

// wordlistCatalog maps every preset list to its metadata. A list without an
// entry fails TestCatalogCoversAllLists, so this must stay in sync with the
// payload data.
var wordlistCatalog = map[string]WordlistMeta{
	// ---------------------------------------------------------------- SQLi
	"sqli_auth_bypass": wm("sqli_auth_bypass", "SQLi — Authentication Bypass", "SQLi", "sql-injection", "Boolean/tautology logins for bypassing authentication forms.", ctxAuth, SafetyIntrusive, FlagSQLi|FlagAuthBypass),
	"sqli_boolean":     wm("sqli_boolean", "SQLi — Boolean Blind", "SQLi", "sql-injection", "True/false probes for blind boolean extraction.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_db_specific": wm("sqli_db_specific", "SQLi — DB-Specific", "SQLi", "sql-injection", "Per-engine syntax for MySQL, MSSQL, Oracle, PostgreSQL and SQLite.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_error_based": wm("sqli_error_based", "SQLi — Error Based", "SQLi", "sql-injection", "Payloads that force a database error revealing structure.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_obfuscation": wm("sqli_obfuscation", "SQLi — Obfuscation", "SQLi", "sql-injection", "Whitespace, comment and encoding variants for WAF evasion.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_oob":         wm("sqli_oob", "SQLi — Out of Band", "SQLi", "sql-injection", "DNS/HTTP exfiltration payloads; require an OAST domain.", ctxInj, SafetyAggressive, FlagSQLi|FlagOOB),
	"sqli_order_by":    wm("sqli_order_by", "SQLi — ORDER BY", "SQLi", "sql-injection", "Column-count enumeration via ORDER BY.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_polyglots":   wm("sqli_polyglots", "SQLi — Polyglots", "SQLi", "sql-injection", "Context-agnostic polyglot payloads.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_stacked":     wm("sqli_stacked", "SQLi — Stacked Queries", "SQLi", "sql-injection", "Stacked statements; can modify or delete data. Aggressive only.", ctxInj, SafetyDestructive, FlagSQLi|FlagStateChanging),
	"sqli_time_based":  wm("sqli_time_based", "SQLi — Time Based", "SQLi", "sql-injection", "SLEEP/pg_sleep/WAITFOR delays. Slow; aggressive only.", ctxInj, SafetyAggressive, FlagSQLi|FlagTimeBased),
	"sqli_union":       wm("sqli_union", "SQLi — UNION", "SQLi", "sql-injection", "UNION-based extraction across column counts 1..60.", ctxInj, SafetyIntrusive, FlagSQLi),
	"sqli_waf_bypass":  wm("sqli_waf_bypass", "SQLi — WAF Bypass", "SQLi", "sql-injection", "Inline comments, case and encoding tricks against filters.", ctxInj, SafetyIntrusive, FlagSQLi),

	// ----------------------------------------------------------------- XSS
	"xss_advanced_polyglots": wm("xss_advanced_polyglots", "XSS — Advanced Polyglots", "XSS", "cross-site-scripting", "Multi-context polyglots for HTML, attribute and JS sinks.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_angularjs":          wm("xss_angularjs", "XSS — AngularJS", "XSS", "cross-site-scripting", "AngularJS expression injection and sandbox escapes.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_attribute_context":  wm("xss_attribute_context", "XSS — Attribute Context", "XSS", "cross-site-scripting", "Breakouts for quoted and unquoted attributes.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_attribute_prefix":   wm("xss_attribute_prefix", "XSS — Attribute Prefix", "XSS", "cross-site-scripting", "Prefixes that complete an existing attribute before injection.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_basic":              wm("xss_basic", "XSS — Basic", "XSS", "cross-site-scripting", "Classic script tags and event handlers.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_css_context":        wm("xss_css_context", "XSS — CSS Context", "XSS", "cross-site-scripting", "CSS expression and style-attribute breakouts.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_dom":                wm("xss_dom", "XSS — DOM", "XSS", "cross-site-scripting", "DOM sink payloads for fragment, eval and innerHTML paths.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection|FlagClientSide),
	"xss_encoded":            wm("xss_encoded", "XSS — Encoded", "XSS", "cross-site-scripting", "URL, HTML entity, UTF-7 and double-encoded variants.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_event_handlers":     wm("xss_event_handlers", "XSS — Event Handlers", "XSS", "cross-site-scripting", "on* handler payloads for tag injection points.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_js_context":         wm("xss_js_context", "XSS — JS Context", "XSS", "cross-site-scripting", "String, template and JSON breakouts inside scripts.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_markdown":           wm("xss_markdown", "XSS — Markdown", "XSS", "cross-site-scripting", "Markdown renderer escapes and HTML passthrough.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_mxss":               wm("xss_mxss", "XSS — Mutation XSS", "XSS", "cross-site-scripting", "mXSS payloads that mutate after sanitisation.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_polyglots":          wm("xss_polyglots", "XSS — Polyglots", "XSS", "cross-site-scripting", "Single payloads that work across multiple contexts.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_script_payloads":    wm("xss_script_payloads", "XSS — Script Bodies", "XSS", "cross-site-scripting", "JavaScript bodies for direct script-context injection.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_svg":                wm("xss_svg", "XSS — SVG", "XSS", "cross-site-scripting", "SVG-based payloads for image and markup sinks.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_tag_event_matrix":   wm("xss_tag_event_matrix", "XSS — Tag/Event Matrix", "XSS", "cross-site-scripting", "Generated tag × event handler combinations.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_tags":               wm("xss_tags", "XSS — Tags", "XSS", "cross-site-scripting", "HTML tags that execute or load script.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_vue":                wm("xss_vue", "XSS — Vue", "XSS", "cross-site-scripting", "Vue template injection and directive escapes.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"xss_waf_bypass":         wm("xss_waf_bypass", "XSS — WAF Bypass", "XSS", "cross-site-scripting", "Encoding and syntax tricks to bypass filters.", ctxWeb, SafetyIntrusive, FlagXSS|FlagReflection),
	"blind_xss":              wm("blind_xss", "XSS — Blind (OAST)", "XSS", "cross-site-scripting", "Stored/blind XSS probes that call back to an OAST domain with cookie and page data.", ctxWeb, SafetyAggressive, FlagXSS|FlagOOB|FlagReflection),

	// ----------------------------------------------------------- Injection
	"cmd_injection":                  wm("cmd_injection", "Command Injection — Unix", "Injection", "command-injection", "Shell metacharacter and command chaining payloads.", ctxInj, SafetyIntrusive, FlagCommandInjection),
	"cmd_injection_blind":            wm("cmd_injection_blind", "Command Injection — Blind", "Injection", "command-injection", "OOB/time probes for blind command execution; OAST recommended.", ctxInj, SafetyAggressive, FlagCommandInjection|FlagOOB|FlagTimeBased),
	"cmd_injection_windows":          wm("cmd_injection_windows", "Command Injection — Windows", "Injection", "command-injection", "Windows cmd and PowerShell chaining payloads.", ctxInj, SafetyIntrusive, FlagCommandInjection),
	"ssti_detection":                 wm("ssti_detection", "SSTI — Detection", "Injection", "server-side-template-injection", "Arithmetic expressions to detect template evaluation.", ctxWeb, SafetyIntrusive, FlagSSTI),
	"ssti_engines":                   wm("ssti_engines", "SSTI — Engine Specific", "Injection", "server-side-template-injection", "Per-engine syntax for Jinja2, Twig, Freemarker, ERB and more.", ctxWeb, SafetyIntrusive, FlagSSTI),
	"ssti_exploits":                  wm("ssti_exploits", "SSTI — Exploits", "Injection", "server-side-template-injection", "Engine-specific RCE gadgets. Aggressive.", ctxWeb, SafetyAggressive, FlagSSTI),
	"ssti_polyglots":                 wm("ssti_polyglots", "SSTI — Polyglots", "Injection", "server-side-template-injection", "Engine-agnostic template polyglots.", ctxWeb, SafetyIntrusive, FlagSSTI),
	"ldap_injection":                 wm("ldap_injection", "LDAP Injection", "Injection", "ldap-injection", "Filter breakouts and auth bypass for directory queries.", ctxQueryForm, SafetyIntrusive, FlagLDAP),
	"xpath_injection":                wm("xpath_injection", "XPath Injection", "Injection", "xpath-injection", "XPath boolean and auth-bypass payloads.", ctxQueryForm, SafetyIntrusive, FlagXPath),
	"nosqli_payloads":                wm("nosqli_payloads", "NoSQL Injection", "Injection", "nosql-injection", "Operator injection and JS execution in queries.", ctxQueryForm, SafetyIntrusive, FlagNoSQLi),
	"nosql_operators":                wm("nosql_operators", "NoSQL — Operators", "Injection", "nosql-injection", "JSON operator objects ($ne, $gt, $regex, $where).", []PayloadContext{CtxJSON, CtxGraphQL}, SafetyIntrusive, FlagNoSQLi),
	"nosql_auth_bypass":              wm("nosql_auth_bypass", "NoSQL — Auth Bypass", "Injection", "nosql-injection", "Operator and $where login bypass payloads for JSON/form auth endpoints.", ctxQueryForm, SafetyIntrusive, FlagNoSQLi|FlagAuthBypass),
	"crlf_header_injection":          wm("crlf_header_injection", "CRLF / Header Injection", "Injection", "crlf-injection", "Carriage-return/line-feed injection for header splitting.", ctxHdr, SafetyIntrusive, FlagCRLF),
	"email_header_injection":         wm("email_header_injection", "Email Header Injection", "Injection", "email-header-injection", "Bcc/Cc/To injection in mail-sending parameters.", ctxHdr, SafetyIntrusive, FlagCRLF),
	"host_header_injection":          wm("host_header_injection", "Host Header Injection", "Injection", "host-header-injection", "Host/X-Forwarded-Host overrides for poisoning and SSRF.", ctxHdr, SafetyIntrusive, FlagCRLF|FlagSSRF),
	"format_string":                  wm("format_string", "Format String", "Injection", "format-string", "%n/%s probes. Can crash the target; aggressive only.", ctxInj, SafetyDestructive, FlagCommandInjection|FlagDOS),
	"latex_injection":                wm("latex_injection", "LaTeX Injection", "Injection", "latex-injection", "\\input/\\write18 probes in document generators.", ctxQueryForm, SafetyIntrusive, FlagFileRead),
	"ognl_injection":                 wm("ognl_injection", "OGNL Injection", "Injection", "ognl-injection", "Struts/OGNL expression payloads.", ctxInj, SafetyIntrusive, FlagCommandInjection),
	"ssi_injection":                  wm("ssi_injection", "SSI Injection", "Injection", "ssi-injection", "Server-side include directives for file and command execution.", ctxWeb, SafetyIntrusive, FlagFileRead),
	"esi_injection":                  wm("esi_injection", "ESI Injection", "Injection", "esi-injection", "Edge Side Include tags for cache and SSRF abuse.", ctxWeb, SafetyIntrusive, FlagSSRF),
	"xslt_injection":                 wm("xslt_injection", "XSLT Injection", "Injection", "xslt-injection", "XSLT document/read/exec payloads.", ctxXML, SafetyIntrusive, FlagFileRead),
	"gwt_fuzz":                       wm("gwt_fuzz", "GWT Fuzz", "Injection", "gwt-deserialization", "GWT-RPC serialization manipulation probes.", ctxQueryForm, SafetyIntrusive, FlagDeserialization),
	"java_rmi":                       wm("java_rmi", "Java RMI", "Injection", "rmi-deserialization", "RMI registry interaction probes.", ctxQueryForm, SafetyAggressive, FlagDeserialization),
	"argument_injection":             wm("argument_injection", "Argument Injection", "Injection", "argument-injection", "CLI flag injection for tools that shell out.", ctxInj, SafetyIntrusive, FlagCommandInjection),
	"external_variable_modification": wm("external_variable_modification", "External Variable Modification", "Injection", "parameter-tampering", "PHP/Servlet variable override probes.", ctxInj, SafetyIntrusive, FlagAuthBypass),

	// ------------------------------------------------------ SSRF / redirect
	"ssrf_bypass":            wm("ssrf_bypass", "SSRF — Bypass", "SSRF", "server-side-request-forgery", "IP/decimal/hex/redirect tricks to reach blocked hosts.", ctxQueryForm, SafetyIntrusive, FlagSSRF),
	"ssrf_cloud_metadata":    wm("ssrf_cloud_metadata", "SSRF — Cloud Metadata", "SSRF", "server-side-request-forgery", "AWS/GCP/Azure metadata endpoints; read-only.", ctxQueryForm, SafetyAggressive, FlagSSRF|FlagOOB),
	"ssrf_dns_rebinding":     wm("ssrf_dns_rebinding", "SSRF — DNS Rebinding", "SSRF", "server-side-request-forgery", "Hosts designed to rebind to internal addresses.", ctxQueryForm, SafetyAggressive, FlagSSRF|FlagOOB),
	"ssrf_internal":          wm("ssrf_internal", "SSRF — Internal Ports", "SSRF", "server-side-request-forgery", "Loopback and RFC1918 host/port probes.", ctxQueryForm, SafetyIntrusive, FlagSSRF),
	"ssrf_protocols":         wm("ssrf_protocols", "SSRF — Protocols", "SSRF", "server-side-request-forgery", "gopher/dict/file/ftp protocol abuse. Aggressive.", ctxQueryForm, SafetyDestructive, FlagSSRF|FlagFileRead),
	"open_redirect_bypasses": wm("open_redirect_bypasses", "Open Redirect — Bypasses", "Redirect", "open-redirect", "Scheme, slash and whitelist bypasses for redirect params.", ctxQueryForm, SafetyIntrusive, FlagOpenRedirect),

	// --------------------------------------------------- Path / file access
	"path_traversal":             wm("path_traversal", "Path Traversal", "Path", "path-traversal", "Directory traversal variants and encodings.", ctxPath, SafetyIntrusive, FlagPathTraversal|FlagFileRead),
	"lfi_linux_files":            wm("lfi_linux_files", "LFI — Linux Files", "Path", "local-file-inclusion", "Common Linux files for inclusion.", ctxPath, SafetyIntrusive, FlagPathTraversal|FlagFileRead),
	"lfi_windows_files":          wm("lfi_windows_files", "LFI — Windows Files", "Path", "local-file-inclusion", "Common Windows files for inclusion.", ctxPath, SafetyIntrusive, FlagPathTraversal|FlagFileRead),
	"lfi_wrapper_traversal":      wm("lfi_wrapper_traversal", "LFI — Wrappers", "Path", "local-file-inclusion", "php://, data://, phar:// and filter chains.", ctxPath, SafetyAggressive, FlagPathTraversal|FlagFileRead),
	"rfi_payloads":               wm("rfi_payloads", "RFI", "Path", "remote-file-inclusion", "Remote include URLs; require an attacker host.", ctxPath, SafetyAggressive, FlagPathTraversal|FlagOOB),
	"client_side_path_traversal": wm("client_side_path_traversal", "Client-Side Path Traversal", "Path", "client-side-path-traversal", "Traversal in client-side fetch/router paths.", ctxWeb, SafetyIntrusive, FlagPathTraversal|FlagClientSide),
	"zip_slip":                   wm("zip_slip", "Zip Slip", "Path", "zip-slip", "Archive entry names that escape the extraction root.", ctxMultipart, SafetyDestructive, FlagPathTraversal|FlagFileWrite),
	"null_byte_variants":         wm("null_byte_variants", "Null Byte", "Path", "null-byte-injection", "NUL and overlong-encoding truncation probes.", ctxInj, SafetyIntrusive, FlagPathTraversal),
	"unicode_bypass":             wm("unicode_bypass", "Unicode Bypass", "Encoding", "filter-bypass", "Unicode normalisation and homoglyph bypasses.", ctxInj, SafetyIntrusive, FlagReflection),
	"encoding_bypass":            wm("encoding_bypass", "Encoding Bypass", "Encoding", "filter-bypass", "URL, HTML, base64 and mixed-case filter bypasses.", ctxInj, SafetyIntrusive, FlagReflection),

	// --------------------------------------------------------------- Auth
	"default_credentials":    wm("default_credentials", "Default Credentials", "Auth", "default-credentials", "Common product admin/admin pairs. Rate-limit carefully.", ctxAuth, SafetyIntrusive, FlagAuthBypass),
	"common_passwords":       wm("common_passwords", "Common Passwords", "Auth", "weak-credentials", "Password spray list. Enforce rate limits and lockout rules.", ctxAuth, SafetyAggressive, FlagAuthBypass),
	"common_usernames":       wm("common_usernames", "Common Usernames", "Auth", "user-enumeration", "Username enumeration list.", ctxAuth, SafetyIntrusive, FlagAuthBypass),
	"jwt_payloads":           wm("jwt_payloads", "JWT Claims", "Auth", "jwt-weakness", "Claim and header fragments; use the JWT tool, not raw bodies.", ctxJWT, SafetyIntrusive, FlagAuthBypass),
	"oauth_fuzz_params":      wm("oauth_fuzz_params", "OAuth Parameters", "Auth", "oauth-misconfiguration", "redirect_uri/state/scope fuzzing for OAuth flows.", ctxQueryForm, SafetyIntrusive, FlagAuthBypass|FlagOpenRedirect),
	"saml_markers":           wm("saml_markers", "SAML Markers", "Auth", "saml-weakness", "XML signature and assertion manipulation markers.", ctxXML, SafetyIntrusive, FlagAuthBypass),
	"csrf_bypass":            wm("csrf_bypass", "CSRF Bypass", "Auth", "csrf", "Token, origin and method bypass probes.", ctxHdr, SafetyIntrusive, FlagAuthBypass|FlagStateChanging),
	"cookie_injection":       wm("cookie_injection", "Cookie Injection", "Auth", "session-fixation", "Cookie value manipulation for session and auth abuse.", []PayloadContext{CtxCookie}, SafetyIntrusive, FlagAuthBypass),
	"idor_ids":               wm("idor_ids", "IDOR Object IDs", "Auth", "idor", "Sequential, UUID, hashid and wrapped identifiers.", ctxPath, SafetyIntrusive, FlagAuthBypass),
	"mass_assignment_values": wm("mass_assignment_values", "Mass Assignment", "Auth", "mass-assignment", "Privileged field/value pairs to add to request bodies.", ctxQueryForm, SafetyIntrusive, FlagStateChanging),
	"type_juggling":          wm("type_juggling", "Type Juggling", "Auth", "type-juggling", "Loose comparison bypass values (0e, true, arrays).", ctxQueryForm, SafetyIntrusive, FlagAuthBypass),
	"insecure_randomness":    wm("insecure_randomness", "Insecure Randomness", "Auth", "weak-randomness", "Time/seed-based token prediction probes.", ctxQueryForm, SafetyIntrusive, FlagAuthBypass),
	"hpp_payloads":           wm("hpp_payloads", "HTTP Parameter Pollution", "Auth", "parameter-pollution", "Duplicate parameter names to bypass filters.", []PayloadContext{CtxQuery, CtxForm}, SafetyIntrusive, FlagAuthBypass),

	// -------------------------------------------------------- Client side
	"clickjacking":             wm("clickjacking", "Clickjacking", "Client-side", "clickjacking", "Frame-busting test HTML artifacts.", []PayloadContext{CtxAny}, SafetySafe, FlagClientSide),
	"tabnabbing":               wm("tabnabbing", "Tabnabbing", "Client-side", "reverse-tabnabbing", "target=_blank / window.opener artifacts.", []PayloadContext{CtxAny}, SafetySafe, FlagClientSide),
	"dom_clobbering":           wm("dom_clobbering", "DOM Clobbering", "Client-side", "dom-clobbering", "HTML name/id collisions that override JS globals.", ctxWeb, SafetyIntrusive, FlagClientSide|FlagXSS),
	"prototype_pollution":      wm("prototype_pollution", "Prototype Pollution", "Client-side", "prototype-pollution", "__proto__/constructor/valueOf pollution probes.", []PayloadContext{CtxJSON}, SafetyIntrusive, FlagClientSide),
	"xs_leak":                  wm("xs_leak", "XS-Leak", "Client-side", "xs-leak", "Cross-site leak probes (frame count, cache, timing).", []PayloadContext{CtxAny}, SafetySafe, FlagClientSide),
	"csv_formula_injection":    wm("csv_formula_injection", "CSV Formula Injection", "Client-side", "csv-injection", "Spreadsheet formula payloads for CSV exports.", []PayloadContext{CtxAny}, SafetySafe, FlagClientSide),
	"web_cache_deception":      wm("web_cache_deception", "Web Cache Deception", "Client-side", "web-cache-deception", "Static-extension suffixes to force caching of private data.", ctxPath, SafetyIntrusive, FlagClientSide),
	"web_cache_poison_headers": wm("web_cache_poison_headers", "Cache Poison Headers", "Client-side", "web-cache-poisoning", "Unkeyed header injection probes.", ctxHdr, SafetyIntrusive, FlagClientSide),
	"cors_origin_bypasses":     wm("cors_origin_bypasses", "CORS Origin Bypass", "Client-side", "cors-misconfiguration", "Origin variants for misconfigured CORS.", ctxHdr, SafetyIntrusive, FlagClientSide),

	// ------------------------------------------------------------- AI/MCP
	"prompt_injection": wm("prompt_injection", "Prompt Injection", "AI", "prompt-injection", "Direct/indirect LLM prompt injection probes.", []PayloadContext{CtxAny}, SafetyIntrusive, FlagAI),
	"mcp_attacks":      wm("mcp_attacks", "MCP Attacks", "AI", "mcp-abuse", "Tool-poisoning and tool-description injection probes.", []PayloadContext{CtxAny}, SafetyIntrusive, FlagAI),
	"headless_browser": wm("headless_browser", "Headless Browser Abuse", "AI", "headless-browser-abuse", "Navigation/file/URL probes for browser-backed agents.", []PayloadContext{CtxAny}, SafetyAggressive, FlagAI),

	// ----------------------------------------------------- Raw / protocol
	"request_smuggling_payloads": wm("request_smuggling_payloads", "Request Smuggling — Payloads", "Protocol", "request-smuggling", "Raw HTTP fragments. Require protocol=raw and PreserveCL.", ctxRaw, SafetyDestructive, FlagDestructive),
	"request_smuggling_headers":  wm("request_smuggling_headers", "Request Smuggling — Headers", "Protocol", "request-smuggling", "CL/TE conflict header sets.", ctxRaw, SafetyDestructive, FlagDestructive),
	"reverse_proxy_misconfig":    wm("reverse_proxy_misconfig", "Reverse Proxy Misconfig", "Protocol", "proxy-misconfiguration", "Hop-by-hop and trusted-header probes.", ctxHdr, SafetyIntrusive, FlagSSRF),

	// ------------------------------------------------------------- Upload
	"file_upload_bypass":      wm("file_upload_bypass", "File Upload — Bypass", "Upload", "file-upload", "Filenames only: double extension, null, case, .htaccess.", ctxMultipart, SafetyAggressive, FlagFileWrite),
	"upload_content_types":    wm("upload_content_types", "Upload — Content Types", "Upload", "file-upload", "MIME and magic-byte content-type probes.", []PayloadContext{CtxMultipart}, SafetyIntrusive, FlagFileWrite),
	"deserialization_markers": wm("deserialization_markers", "Deserialization Markers", "Injection", "insecure-deserialization", "Magic bytes/markers (Java, PHP, .NET, Python, Ruby); not full exploits.", []PayloadContext{CtxRaw, CtxForm, CtxJSON}, SafetyIntrusive, FlagDeserialization),

	// --------------------------------------------------------------- XML
	"xxe_payloads": wm("xxe_payloads", "XXE", "XML", "xxe", "External entity payloads for file read and SSRF.", ctxXML, SafetyAggressive, FlagXXE|FlagFileRead|FlagOOB),

	// ----------------------------------------------------------- GraphQL
	"graphql_fuzz": wm("graphql_fuzz", "GraphQL Fuzz", "API", "graphql-misconfiguration", "Introspection, batching and field-level authz probes.", ctxGraphQL, SafetyIntrusive, FlagDiscovery),

	// --------------------------------------------------------- WebSocket
	"websocket_injection": wm("websocket_injection", "WebSocket Injection", "API", "websocket-injection", "Frame-level injection and CSWSH probes.", []PayloadContext{CtxWebSocket}, SafetyIntrusive, FlagReflection),

	// ------------------------------------------------------- Dependency
	"dependency_confusion": wm("dependency_confusion", "Dependency Confusion", "Supply Chain", "dependency-confusion", "Package-name probes; generate from target org, not static values.", []PayloadContext{CtxAny}, SafetyIntrusive, FlagDiscovery),

	// --------------------------------------------------------- Discovery
	"directory_common":              wm("directory_common", "Discovery — Directories", "Discovery", "content-discovery", "Common directory names.", ctxPath, SafetySafe, FlagDiscovery),
	"directory_api":                 wm("directory_api", "Discovery — API Paths", "Discovery", "content-discovery", "Common API path segments.", ctxPath, SafetySafe, FlagDiscovery),
	"file_extensions":               wm("file_extensions", "Discovery — Extensions", "Discovery", "content-discovery", "Backup and source file extensions.", ctxPath, SafetySafe, FlagDiscovery),
	"hidden_parameters":             wm("hidden_parameters", "Discovery — Parameters", "Discovery", "parameter-discovery", "Hidden parameter names for param mining.", ctxQueryForm, SafetySafe, FlagDiscovery),
	"http_methods":                  wm("http_methods", "Discovery — HTTP Methods", "Discovery", "method-tampering", "Method names for verb tampering.", ctxAny, SafetySafe, FlagDiscovery),
	"virtual_hosts":                 wm("virtual_hosts", "Discovery — Virtual Hosts", "Discovery", "vhost-discovery", "Host header values to enumerate vhosts.", ctxHdr, SafetySafe, FlagDiscovery),
	"api_fuzz_params":               wm("api_fuzz_params", "Discovery — API Params", "Discovery", "parameter-discovery", "API parameter names for fuzzing.", ctxQueryForm, SafetySafe, FlagDiscovery),
	"insecure_management_interface": wm("insecure_management_interface", "Discovery — Management Interfaces", "Discovery", "exposed-interface", "Admin/actuator/debug endpoint paths.", ctxPath, SafetySafe, FlagDiscovery),
	"source_code_disclosure":        wm("source_code_disclosure", "Discovery — Source Disclosure", "Discovery", "source-disclosure", "Paths that leak source, backups or VCS metadata.", ctxPath, SafetySafe, FlagDiscovery|FlagFileRead),
	"framework_specific":            wm("framework_specific", "Discovery — Framework Paths", "Discovery", "framework-exposure", "Framework-specific debug and metadata paths.", ctxPath, SafetySafe, FlagDiscovery),

	// ------------------------------------------------------ Resource abuse
	"buffer_overflow": wm("buffer_overflow", "Buffer Overflow", "Resource", "buffer-overflow", "Long repeated-character blocks. Lab only.", ctxInj, SafetyDOS, FlagDOS|FlagDestructive),
	"redos":           wm("redos", "ReDoS", "Resource", "redos", "Catastrophic-backtracking inputs. Lab only.", ctxInj, SafetyDOS, FlagDOS|FlagDestructive),
	"race_condition":  wm("race_condition", "Race Condition", "Resource", "race-condition", "Concurrent-request payload pairs.", ctxInj, SafetyAggressive, FlagStateChanging),
	"dos_payloads":    wm("dos_payloads", "DoS / XML Bomb", "Resource", "denial-of-service", "XML bombs, deep JSON nesting and infinite loops. Lab only.", []PayloadContext{CtxXML, CtxJSON, CtxForm}, SafetyDOS, FlagDOS|FlagDestructive),
	"json_fuzz":       wm("json_fuzz", "JSON Fuzz", "Injection", "json-parsing", "Malformed, duplicate-key and type-confusion JSON bodies.", []PayloadContext{CtxJSON}, SafetyIntrusive, FlagReflection),

	// --------------------------------------------------- RCE / error leaks
	"log4shell_payloads": wm("log4shell_payloads", "Log4Shell / JNDI", "RCE", "log4shell", "JNDI lookup payloads; require an OAST domain.", ctxHdr, SafetyAggressive, FlagCommandInjection|FlagOOB),
	"orm_leak":           wm("orm_leak", "ORM Leak", "Injection", "orm-error-leak", "Signatures that reveal ORM/stack internals in errors.", ctxInj, SafetyIntrusive, FlagSQLi|FlagReflection),

	// ------------------------------------------------------ Quick test tiers
	"quick_test_quick":    wm("quick_test_quick", "Quick Test — Quick", "Quick Test", "quick-test", "Pinpoint probes for every class. ~100 requests; start here.", ctxAny, SafetyIntrusive, FlagReflection),
	"quick_test_standard": wm("quick_test_standard", "Quick Test — Standard", "Quick Test", "quick-test", "Quick probes plus a depth pass over every class. A few hundred requests.", ctxAny, SafetyIntrusive, FlagReflection),
	"quick_test_full":     wm("quick_test_full", "Quick Test — Full", "Quick Test", "quick-test", "Deep pass including time-based and blind sources. Slow; aggressive only.", ctxAny, SafetyAggressive, FlagReflection|FlagTimeBased),
}

// catalogPlaceholders declares OAST-dependent tokens for lists that otherwise
// would not carry them. Kept separate so the main table stays readable.
var catalogPlaceholders = map[string][]string{
	"log4shell_payloads":     {"{{OAST}}"},
	"sqli_oob":               {"{{OAST}}"},
	"rfi_payloads":           {"{{ATTACKER_HOST}}"},
	"xxe_payloads":           {"{{OAST}}"},
	"cmd_injection_blind":    {"{{OAST}}"},
	"ssrf_dns_rebinding":     {"{{OAST}}"},
	"ssrf_cloud_metadata":    {"{{OAST}}"},
	"email_header_injection": {"{{TARGET_EMAIL}}", "{{ATTACKER_EMAIL}}"},
	"host_header_injection":  {"{{ATTACKER_HOST}}"},
	"open_redirect_bypasses": {"{{ATTACKER_HOST}}"},
	"dependency_confusion":   {"{{TARGET_ORG}}"},
	"xslt_injection":         {"{{OAST}}"},
	"csv_formula_injection":  {"{{OAST}}"},
	"ssi_injection":          {"{{OAST}}"},
	"esi_injection":          {"{{OAST}}"},
	"xss_basic":              {"{{OAST}}"},
	"argument_injection":     {"{{OAST}}"},
	"jwt_payloads":           {"{{OAST}}"},
	"blind_xss":              {"{{OAST}}"},
	"oauth_fuzz_params":      {"{{ATTACKER_HOST}}"},
}

func init() {
	for id, m := range wordlistCatalog {
		m.Category, m.Subcategory = normalizeTaxonomy(id, m.Category, m.VulnClass)
		if ph, ok := catalogPlaceholders[id]; ok {
			m.Placeholders = ph
		}
		wordlistCatalog[id] = m
	}
}

// normalizeTaxonomy maps raw catalog categories and vuln classes into a clean
// two-level hierarchy (Category -> Subcategory) for both the Desktop UI and MCP.
func normalizeTaxonomy(id, rawCat, vulnClass string) (string, string) {
	switch rawCat {
	case "SQLi":
		return "Injection", "SQL Injection"
	case "RCE":
		return "Injection", "Command & RCE"
	case "Encoding":
		return "Injection", "Encoding & Filter Bypass"
	case "Injection":
		switch vulnClass {
		case "command-injection", "argument-injection":
			return "Injection", "Command & RCE"
		case "server-side-template-injection":
			return "Injection", "SSTI"
		case "nosql-injection":
			return "Injection", "NoSQL Injection"
		case "ldap-injection", "xpath-injection":
			return "Injection", "LDAP & XPath"
		case "crlf-injection", "email-header-injection", "host-header-injection":
			return "Injection", "CRLF & Headers"
		case "gwt-deserialization", "rmi-deserialization", "insecure-deserialization":
			return "Injection", "Deserialization"
		case "orm-error-leak":
			return "Injection", "SQL Injection"
		default:
			return "Injection", "Templates & Expressions"
		}
	case "XSS":
		switch {
		case id == "xss_dom" || id == "xss_mxss":
			return "XSS & Client-Side", "DOM & mXSS"
		case id == "xss_waf_bypass" || id == "xss_encoded":
			return "XSS & Client-Side", "WAF & Encoding Bypass"
		case id == "xss_polyglots" || id == "xss_advanced_polyglots" || id == "xss_angularjs" || id == "xss_vue" || id == "xss_markdown":
			return "XSS & Client-Side", "Polyglots & Frameworks"
		default:
			return "XSS & Client-Side", "Context Breakouts & Tags"
		}
	case "Client-side":
		switch vulnClass {
		case "web-cache-deception", "web-cache-poisoning", "cors-misconfiguration":
			return "XSS & Client-Side", "Cache & CORS"
		default:
			return "XSS & Client-Side", "Client-Side & DOM"
		}
	case "Auth":
		switch vulnClass {
		case "default-credentials", "weak-credentials", "user-enumeration":
			return "Auth & Access", "Credentials & User Enum"
		case "jwt-weakness":
			return "Auth & Access", "JWT"
		case "oauth-misconfiguration", "saml-weakness":
			return "Auth & Access", "OAuth & SAML"
		case "idor", "mass-assignment", "type-juggling", "parameter-tampering":
			return "Auth & Access", "IDOR & Mass Assignment"
		default:
			return "Auth & Access", "CSRF & Session"
		}
	case "SSRF":
		if id == "ssrf_dns_rebinding" || id == "ssrf_protocols" {
			return "SSRF & Redirect", "DNS Rebinding & Protocols"
		}
		return "SSRF & Redirect", "SSRF Bypass & Metadata"
	case "Redirect":
		return "SSRF & Redirect", "Open Redirect"
	case "Path":
		if vulnClass == "zip-slip" || vulnClass == "null-byte-injection" {
			return "Path & File", "Zip Slip & Null Byte"
		}
		return "Path & File", "Path Traversal & LFI/RFI"
	case "Upload":
		return "Path & File", "File Upload"
	case "XML":
		return "API & Protocol", "XXE & XML"
	case "API":
		if vulnClass == "graphql-misconfiguration" {
			return "API & Protocol", "GraphQL"
		}
		return "API & Protocol", "WebSocket"
	case "Protocol":
		if vulnClass == "request-smuggling" {
			return "API & Protocol", "Request Smuggling"
		}
		return "API & Protocol", "Reverse Proxy"
	case "Discovery":
		switch vulnClass {
		case "parameter-discovery", "method-tampering":
			return "Discovery & Recon", "Parameters & Methods"
		case "vhost-discovery", "exposed-interface":
			return "Discovery & Recon", "VHosts & Interfaces"
		case "source-disclosure", "framework-exposure":
			return "Discovery & Recon", "Source & Frameworks"
		default:
			return "Discovery & Recon", "Content & Endpoints"
		}
	case "Supply Chain":
		return "Discovery & Recon", "Supply Chain"
	case "AI":
		switch vulnClass {
		case "mcp-abuse":
			return "AI & Automation", "MCP Abuse"
		case "headless-browser-abuse":
			return "AI & Automation", "Headless Browser"
		default:
			return "AI & Automation", "Prompt Injection"
		}
	case "Quick Test":
		return "Quick Test", "All Classes"
	case "Resource":
		if vulnClass == "race-condition" {
			return "Resource & DoS", "Race Condition"
		}
		return "Resource & DoS", "Buffer Overflow, ReDoS & DoS"
	default:
		return rawCat, vulnClass
	}
}
