package mcp

const (
	defaultMaxBody = 20000
	maxToolBody    = 100000
	fullRawDefBody = 512 << 10
	fullRawMaxBody = 4 << 20
)

type tool struct {
	Name         string         `json:"name"`
	Title        string         `json:"title"`
	Description  string         `json:"description"`
	InputSchema  map[string]any `json:"inputSchema"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations"`
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var (
	readOnly = map[string]any{"readOnlyHint": true, "openWorldHint": false}
	recorder = map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
	prober   = map[string]any{"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true}
)

var maxBodyProp = map[string]any{"type": "integer", "minimum": 0, "maximum": fullRawMaxBody, "description": "Truncate each body to this many bytes (default 20000, up to 100000 standard or 4 MiB in Full Raw mode)."}

var toolDefs = []tool{
	{
		Name: "search_history", Title: "Search structured HTTP history",
		Description: "Page captured exchanges using method, HTTPQL query, JavaScript Bambda expression, custom columns, deduplication, scope, text, status, length, duration, MIME, extension, parameter, and annotation filters. Returns structured entries with stable flow IDs.",
		InputSchema: obj(map[string]any{
			"query":             map[string]any{"type": "string", "description": "Optional HTTPQL boolean query (e.g. req.method:POST AND resp.code>=400)."},
			"bambda":            map[string]any{"type": "string", "description": "Optional JS filter predicate receiving (flow, e)."},
			"custom_col_script": map[string]any{"type": "string", "description": "Optional JS expression computing custom column output per row."},
			"deduplicate":       map[string]any{"type": "boolean"},
			"in_scope_only":     map[string]any{"type": "boolean"},
			"hide_status":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"text":              map[string]any{"type": "string"}, "methods": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"search_bodies": map[string]any{"type": "boolean"}, "min_status": map[string]any{"type": "integer"}, "max_status": map[string]any{"type": "integer"},
			"min_length": map[string]any{"type": "integer"}, "max_length": map[string]any{"type": "integer"},
			"min_duration_ms": map[string]any{"type": "integer"}, "max_duration_ms": map[string]any{"type": "integer"},
			"mime": map[string]any{"type": "string"}, "extension": map[string]any{"type": "string"},
			"has_parameters": map[string]any{"type": "boolean"}, "annotated": map[string]any{"type": "boolean"},
			"edited": map[string]any{"type": "boolean"}, "listener": map[string]any{"type": "string"},
			"offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000},
		}), Annotations: readOnly,
	},
	{
		Name: "list_flows", Title: "List captured requests",
		Description: "List HTTP(S) transactions captured by VEXAR, newest first: ID, method, URL, status, size and type. Use filter to narrow by method, host or path (and bodies with search_bodies).",
		InputSchema: obj(map[string]any{
			"filter":        map[string]any{"type": "string", "description": "Case-insensitive text matched against method, host and path."},
			"search_bodies": map[string]any{"type": "boolean", "description": "Also match filter against request and response bodies."},
			"host":          map[string]any{"type": "string", "description": "Only flows to this host (or its subdomains)."},
			"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Default 50."},
			"offset":        map[string]any{"type": "integer", "minimum": 0},
		}),
		Annotations: readOnly,
	},
	{
		Name: "get_flow", Title: "Read a captured request and response",
		Description: "Read a flow as display text. Bodies may be decoded, summarized or truncated; use get_flow_bytes for exact captured bytes.",
		InputSchema: obj(map[string]any{
			"id":             map[string]any{"type": "integer", "description": "Flow ID from list_flows."},
			"max_body_bytes": maxBodyProp,
		}, "id"),
		Annotations: readOnly,
	},
	{
		Name: "get_flow_bytes", Title: "Read exact captured HTTP bytes",
		Description: "Read a bounded byte chunk from the original captured request or response, returned as base64. Supports binary content and paging past get_flow's text limit. Raw bytes are unavailable while credential masking is enabled.",
		InputSchema: obj(map[string]any{
			"id":     map[string]any{"type": "integer", "description": "Flow ID from list_flows."},
			"part":   map[string]any{"type": "string", "enum": []string{"request", "response"}},
			"offset": map[string]any{"type": "integer", "minimum": 0},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 65536, "description": "Default 4096 bytes."},
		}, "id", "part"),
		OutputSchema: obj(map[string]any{
			"id":                map[string]any{"type": "integer"},
			"part":              map[string]any{"type": "string"},
			"offset":            map[string]any{"type": "integer"},
			"total":             map[string]any{"type": "integer"},
			"data_base64":       map[string]any{"type": "string"},
			"capture_truncated": map[string]any{"type": "boolean"},
		}, "id", "part", "offset", "total", "data_base64", "capture_truncated"),
		Annotations: readOnly,
	},
	{
		Name: "get_sitemap", Title: "Show the site map",
		Description: "The endpoints observed through the proxy, as a tree per host, with the last method and status seen and how many times each path was hit.",
		InputSchema: obj(map[string]any{
			"host": map[string]any{"type": "string", "description": "Only this host."},
		}),
		Annotations: readOnly,
	},
	{
		Name: "list_findings", Title: "List findings",
		Description: "List tested issues and active scan leads by default (excluding passive observations). Set kind to issue, lead, observation, or all to filter explicitly. Results are paginated and include severity, status, occurrence count and flow ID.",
		InputSchema: obj(map[string]any{
			"kind":     map[string]any{"type": "string", "enum": []string{"issue", "lead", "observation", "all"}, "description": "Default: issues and active leads."},
			"severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}},
			"status":   map[string]any{"type": "string", "enum": []string{"new", "confirmed", "resolved", "false-positive"}},
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Default 50."},
			"offset":   map[string]any{"type": "integer", "minimum": 0},
		}),
		OutputSchema: obj(map[string]any{
			"total":    map[string]any{"type": "integer"},
			"offset":   map[string]any{"type": "integer"},
			"findings": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
		}, "total", "offset", "findings"),
		Annotations: readOnly,
	},
	{
		Name: "get_scope", Title: "Show target scope, rules, and permissions",
		Description: "Show the user's targets, structured include/exclude scope rules, your access level, and how many requests you have left.",
		InputSchema: obj(map[string]any{}),
		Annotations: readOnly,
	},
	{
		Name: "send_request", Title: "Send a request",
		Description: "Send an HTTP/1.1, HTTP/2, or raw TCP socket request to an in-scope target and return the response. Recorded in VEXAR's history marked as sent by AI. Supply raw (text) or raw_base64 (exact binary/malformed bytes). Supports preserve_cl for smuggling/duplicate Content-Length tests, follow_redirects, skip_middleware, and compare_to_flow_id for instant baseline anomaly diffing. Keep [[VEXAR_SECRET_n]] placeholders as they are. DELETE is refused unless allowed in VEXAR's AI settings.",
		InputSchema: obj(map[string]any{
			"raw":                map[string]any{"type": "string", "description": "The full HTTP request: request line, headers, blank line, optional body."},
			"raw_base64":         map[string]any{"type": "string", "description": "Optional base64-encoded exact raw request bytes (sent verbatim when protocol='raw' or preserve_cl=true). Alternative to raw."},
			"from_flow_id":       map[string]any{"type": "integer", "description": "Use this flow's scheme and host as defaults."},
			"inherit_cookies":    map[string]any{"type": "boolean", "description": "When true with from_flow_id, copy the flow's Cookie header if raw omits one."},
			"scheme":             map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":               map[string]any{"type": "string", "description": "host:port to connect to; defaults to the Host header."},
			"protocol":           map[string]any{"type": "string", "enum": []string{"auto", "http1", "http2", "raw"}, "description": "Wire transport mode: auto (default), http1, http2, or raw TCP/TLS socket."},
			"follow_redirects":   map[string]any{"type": "boolean", "description": "Follow 3xx redirects automatically (default false). Prefer redirect_policy for granular control."},
			"redirect_policy":    map[string]any{"type": "string", "enum": []string{"never", "same-site", "in-scope", "always"}, "description": "Redirect following policy: never (default), same-site, in-scope, or always."},
			"max_redirects":      map[string]any{"type": "integer", "minimum": 1, "maximum": 25, "description": "Maximum redirect hops when following redirects (default 10)."},
			"preserve_cl":        map[string]any{"type": "boolean", "description": "Preserve user-supplied Content-Length and ambiguous/duplicate headers instead of recalculating Content-Length (needed for request smuggling)."},
			"skip_middleware":    map[string]any{"type": "boolean", "description": "Bypass Cookie Jar, Session Macros, Match & Replace, and Tamper middleware for this request."},
			"timeout_ms":         map[string]any{"type": "integer", "minimum": 100, "maximum": 120000, "description": "Optional request timeout in milliseconds."},
			"compare_to_flow_id": map[string]any{"type": "integer", "description": "Optional baseline flow ID; appends status, length delta, header changes, and changed response lines."},
			"max_body_bytes":     maxBodyProp,
		}),
		Annotations: prober,
	},
	{
		Name: "add_finding", Title: "Record a finding",
		Description: "Add an issue you found to VEXAR's Findings, marked as from AI, for the user to review. Include the evidence: which flows, what you changed and what the response showed.",
		InputSchema: obj(map[string]any{
			"severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}},
			"title":    map[string]any{"type": "string", "description": "Short, e.g. \"IDOR in /api/users id\"."},
			"detail":   map[string]any{"type": "string", "description": "Evidence and how to reproduce."},
			"flow_id":  map[string]any{"type": "integer", "description": "The flow that demonstrates it."},
			"host":     map[string]any{"type": "string", "description": "Host, when there is no flow_id."},
		}, "severity", "title", "detail"),
		Annotations: recorder,
	},
	{
		Name: "annotate_flow", Title: "Annotate a captured flow",
		Description: "Set a comment and color on a captured request in Proxy History. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"id":        map[string]any{"type": "integer"},
			"comment":   map[string]any{"type": "string"},
			"highlight": map[string]any{"type": "string", "enum": []string{"", "red", "orange", "yellow", "green", "blue", "purple"}},
		}, "id"), Annotations: recorder,
	},
	{
		Name: "set_finding_status", Title: "Triage a finding",
		Description: "Set a finding to new, confirmed, resolved, or false positive. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"id":     map[string]any{"type": "integer"},
			"status": map[string]any{"type": "string", "enum": []string{"new", "confirmed", "resolved", "false-positive"}},
		}, "id", "status"), Annotations: recorder,
	},
	{
		Name: "list_repeater_tabs", Title: "List Repeater tabs",
		Description: "Show open Repeater tabs, their targets and send counts.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "get_repeater_tab", Title: "Read a Repeater tab",
		Description: "Read the editable request and latest response from a Repeater tab. Secrets are masked when enabled.",
		InputSchema: obj(map[string]any{"id": map[string]any{"type": "integer"}, "max_body_bytes": maxBodyProp}, "id"), Annotations: readOnly,
	},
	{
		Name: "create_repeater_tab", Title: "Create a Repeater tab",
		Description: "Copy a captured in-scope request into a Repeater tab. Requires read-and-test access.",
		InputSchema: obj(map[string]any{"from_flow_id": map[string]any{"type": "integer"}, "name": map[string]any{"type": "string"}}, "from_flow_id"), Annotations: recorder,
	},
	{
		Name: "update_repeater_request", Title: "Edit a Repeater request",
		Description: "Replace a tab's raw request and optionally its target. Sending is separate. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"id": map[string]any{"type": "integer"}, "raw": map[string]any{"type": "string"},
			"scheme":      map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":        map[string]any{"type": "string"},
			"preserve_cl": map[string]any{"type": "boolean"},
		}, "id", "raw"), Annotations: recorder,
	},
	{
		Name: "send_repeater_tab", Title: "Send a Repeater tab",
		Description: "Send an in-scope Repeater request with optional protocol/redirect/header overrides, save its response in the tab and Proxy History, and count it against the MCP request budget.",
		InputSchema: obj(map[string]any{
			"id":               map[string]any{"type": "integer"},
			"protocol":         map[string]any{"type": "string", "enum": []string{"auto", "http1", "http2", "raw"}},
			"follow_redirects": map[string]any{"type": "boolean"},
			"redirect_policy":  map[string]any{"type": "string", "enum": []string{"never", "same-site", "in-scope", "always"}},
			"max_redirects":    map[string]any{"type": "integer", "minimum": 1, "maximum": 25},
			"preserve_cl":      map[string]any{"type": "boolean"},
			"skip_middleware":  map[string]any{"type": "boolean"},
			"timeout_ms":       map[string]any{"type": "integer", "minimum": 100, "maximum": 120000},
			"max_body_bytes":   maxBodyProp,
		}, "id"), Annotations: prober,
	},
	{
		Name: "list_websocket_sessions", Title: "List captured WebSocket sessions",
		Description: "List captured WebSocket connections, their state, and frame counts.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "get_websocket_frames", Title: "Read captured WebSocket frames",
		Description: "Read a page of frames from one captured WebSocket session. Binary payloads are summarized; text frames are masked when credential masking is enabled.",
		InputSchema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"},
			"offset":     map[string]any{"type": "integer", "minimum": 0},
			"limit":      map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
			"filter":     map[string]any{"type": "string", "description": "Case-insensitive match against text frame contents."},
		}, "session_id"), Annotations: readOnly,
	},
	{
		Name: "get_websocket_handshake", Title: "Inspect a WebSocket upgrade handshake",
		Description: "Return the WebSocket handshake request as sent upstream (after Match & Replace rules) and the server's response for a captured session. Use it to verify header manipulation, Origin/auth checks or upgrade rejection.",
		InputSchema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"},
		}, "session_id"), Annotations: readOnly,
	},
	{
		Name: "get_websocket_frame_bytes", Title: "Read WebSocket frame bytes",
		Description: "Read a bounded base64 chunk of one captured frame, including binary data. Unavailable while credential masking is enabled; large frames report truncation.",
		InputSchema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"}, "index": map[string]any{"type": "integer", "minimum": 0},
			"offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 65536},
		}, "session_id", "index"), Annotations: readOnly,
	},
	{
		Name: "oast_generate_payload", Title: "Generate Out-of-Band (OAST) callback payload",
		Description: "Generate a unique DNS/HTTP/HTTPS callback domain (using OAST) for blind vulnerability detection (e.g. blind SSRF, XXE, blind SQLi, command injection DNS exfiltration). Any interaction received will be correlated by its identifier.",
		InputSchema: obj(map[string]any{
			"rule_id": map[string]any{"type": "string", "description": "Optional label or vulnerability check name (e.g., 'blind-ssrf', 'xxe')."},
			"flow_id": map[string]any{"type": "integer", "description": "Optional source flow ID that this probe is testing."},
		}),
		Annotations: recorder,
	},
	{
		Name: "oast_get_interactions", Title: "Get Out-of-Band (OAST) interactions",
		Description: "Query captured out-of-band DNS queries and HTTP/HTTPS callbacks received by the OAST server. Returns timestamps, client IPs, protocols, and raw query/request details.",
		InputSchema: obj(map[string]any{
			"correlation_id": map[string]any{"type": "string", "description": "Filter interactions by correlation ID or rule label."},
		}),
		Annotations: readOnly,
	},
	{
		Name: "oast_clear_interactions", Title: "Clear Out-of-Band (OAST) interactions",
		Description: "Clear all recorded out-of-band interactions. Requires read-and-test access.",
		InputSchema: obj(map[string]any{}),
		Annotations: recorder,
	},
	{
		Name: "send_race_group", Title: "Send synchronized race condition attack",
		Description: "Dispatch multiple HTTP requests simultaneously to exploit race conditions, TOCTOU vulnerabilities, or limit overruns. Supports HTTP/2 single-packet attack (multiplexed streams with synchronized final TCP frames) and HTTP/1.1 barrier synchronization. Each target is scope-checked and counts against the request budget.",
		InputSchema: obj(map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"description": "List of HTTP targets to send in the synchronized race burst.",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"raw":         map[string]any{"type": "string", "description": "Full raw HTTP request string."},
						"raw_base64":  map[string]any{"type": "string", "description": "Optional base64-encoded exact request bytes (alternative to raw)."},
						"preserve_cl": map[string]any{"type": "boolean", "description": "Preserve original Content-Length header when using raw text."},
						"scheme":      map[string]any{"type": "string", "enum": []string{"http", "https"}},
						"host":        map[string]any{"type": "string", "description": "Target host:port."},
					},
					"required": []string{"host"},
				},
			},
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"single_packet", "single_packet_h2", "last_byte_h1", "parallel"},
				"description": "Race mode: 'single_packet' uses HTTP/2 single-packet attack if supported or falls back to barrier synchronization. 'last_byte_h1' uses HTTP/1.1 last-byte synchronization. 'parallel' uses concurrent barrier sync.",
			},
		}, "targets"),
		Annotations: prober,
	},
	{
		Name: "get_tamper_script", Title: "Get active JavaScript tamper script",
		Description: "Retrieve the current JavaScript tamper script applied to proxied and sent HTTP traffic.",
		InputSchema: obj(map[string]any{}),
		Annotations: readOnly,
	},
	{
		Name: "set_tamper_script", Title: "Set JavaScript tamper script",
		Description: "Configure or update the JavaScript tamper script. The script can inspect and modify request/response headers, body, or drop requests. Compiles and validates syntax before saving.",
		InputSchema: obj(map[string]any{
			"script": map[string]any{"type": "string", "description": "JavaScript code implementing onRequest and/or onResponse hooks."},
		}, "script"),
		Annotations: recorder,
	},
	{
		Name: "add_scope_rule", Title: "Manage target scope include/exclude rules",
		Description: "Add, remove, or clear target host, wildcard, or URL prefix scope rules (and optionally toggle scope enforcement). Requires AllowScopeMutation (or AllowAllScope) and read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"add", "remove", "clear", "enable", "disable"}, "description": "Default 'add'."},
			"exclude": map[string]any{"type": "boolean"},
			"pattern": map[string]any{"type": "string", "description": "Host, wildcard (*.example.com), URL prefix (https://app.example.com/api), or rule ID to remove."},
			"enabled": map[string]any{"type": "boolean", "description": "Optional: enable or disable scope enforcement."},
		}), Annotations: prober,
	},
	{
		Name: "configure_proxy", Title: "Inspect or configure global proxy settings",
		Description: "Read current listener, upstream proxy, and interception state, or set upstream_proxy (http/https/socks5 URL or '' to clear), insecure_upstream, intercept_requests, or intercept_responses. Mutations require read-and-test access and AllowScopeMutation (or AllowAllScope).",
		InputSchema: obj(map[string]any{
			"upstream_proxy":      map[string]any{"type": "string", "description": "Upstream proxy URL (e.g. http://127.0.0.1:8888, socks5://127.0.0.1:9050) or '' to clear."},
			"insecure_upstream":   map[string]any{"type": "boolean"},
			"intercept_requests":  map[string]any{"type": "boolean"},
			"intercept_responses": map[string]any{"type": "boolean"},
		}), Annotations: prober,
	},
	{
		Name: "start_intruder_attack", Title: "Start an Intruder fuzzing job",
		Description: "Full Intruder control: either supply raw template with marker pairs (default '§') OR pass from_flow_id (+ optional selections substrings to wrap in '§...§'), configure payload lists (payload_refs with offset/processors, literal payloads, or generator specs), threads/delay/pool_id, encoder/insertion_context, grep_match/extract_grep(s)/extract_rules, recursive chaining, per-attack match_replace rules, preserve_cl, redirects/protocol/baseline/max_requests, and launch against an in-scope target. Syncs live to VEXAR Intruder UI.",
		InputSchema: obj(map[string]any{
			"from_flow_id":        map[string]any{"type": "integer", "description": "Optional captured flow ID used for scheme/host defaults and (when template is omitted) base raw request."},
			"selections":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional exact substrings in the request to automatically wrap with marker pairs (e.g. '§value§')."},
			"type":                map[string]any{"type": "string", "enum": []string{"sniper", "battering_ram", "pitchfork", "cluster_bomb"}},
			"scheme":              map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":                map[string]any{"type": "string"},
			"template":            map[string]any{"type": "string"},
			"marker":              map[string]any{"type": "string", "description": "Position delimiter token (default '§')."},
			"payloads":            map[string]any{"type": "array", "items": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}},
			"specs":               map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Optional structured PayloadSpec objects ({list, numbers:{from,to,step,pad}, charBlocks:{char,start,end,step}, bruteForce:{charset,minLen,maxLen}, processors:[...]}). Takes precedence over payloads."},
			"payload_refs":        map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"}, "offset": map[string]any{"type": "integer", "description": "Skip first N payloads."}, "processors": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"url", "urldecode", "base64", "base64decode", "hex", "hexdecode", "lower", "upper", "reverse", "md5", "sha1", "sha256"}}}, "processor_steps": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"op": map[string]any{"type": "string"}, "arg1": map[string]any{"type": "string"}, "arg2": map[string]any{"type": "string"}}}}}}, "description": "Catalog payload lists to run, e.g. [{id:'xss_basic',limit:50,processors:['url']}]. Resolved, transformed and safety-gated before launch."},
			"vars":                map[string]any{"type": "object", "description": "Placeholder values: {oast_domain, oast_url, attacker_host, target_org, target_email, extra}. OAST-dependent payloads are skipped when no domain is supplied."},
			"safety_max":          map[string]any{"type": "string", "enum": []string{"safe", "intrusive", "aggressive", "destructive", "dos"}, "description": "Maximum payload safety tier (default aggressive). Destructive/DoS require allow_destructive/allow_dos."},
			"allow_destructive":   map[string]any{"type": "boolean", "description": "Permit destructive payload lists (stacked SQLi, file write, zip slip)."},
			"allow_dos":           map[string]any{"type": "boolean", "description": "Permit DoS payload lists (XML bomb, buffer overflow, ReDoS)."},
			"grep_match":          map[string]any{"type": "string", "description": "Optional regex to flag matching response bodies."},
			"extract_grep":        map[string]any{"type": "string", "description": "Optional regex to extract captured values into each result."},
			"extract_greps":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"extract_rules":       map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "type": map[string]any{"type": "string", "enum": []string{"regex", "delim"}}, "regex": map[string]any{"type": "string"}, "startDelim": map[string]any{"type": "string"}, "endDelim": map[string]any{"type": "string"}}}, "description": "Named multi-column extraction rules (regex capture group 1, or start/end delimiters). Results carry extractedMap."},
			"chaining":            map[string]any{"type": "object", "properties": map[string]any{"enabled": map[string]any{"type": "boolean"}, "extractIndex": map[string]any{"type": "integer"}, "targetPos": map[string]any{"type": "integer"}, "initialValue": map[string]any{"type": "string"}}, "description": "Recursive chaining: feed extracted value from response N into targetPos of request N+1."},
			"pool_id":             map[string]any{"type": "string", "description": "Named resource pool (shared concurrency + RPS limit) configured in VEXAR settings."},
			"preserve_cl":         map[string]any{"type": "boolean", "description": "Do not auto-fix Content-Length (required for request-smuggling payloads)."},
			"name":                map[string]any{"type": "string", "description": "Optional run name shown in the Intruder UI."},
			"match_replace":       map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "phase": map[string]any{"type": "string", "enum": []string{"request", "response"}}, "part": map[string]any{"type": "string", "enum": []string{"first_line", "headers", "body"}}, "match": map[string]any{"type": "string", "description": "Go regexp, $1 expansion in replace."}, "replace": map[string]any{"type": "string"}, "host": map[string]any{"type": "string"}, "enabled": map[string]any{"type": "boolean", "description": "Default true."}}}, "description": "Per-attack Match & Replace rules applied only to this run's traffic (global rules via add_rule still apply). Phase defaults to request, part to body."},
			"follow_redirects":    map[string]any{"type": "boolean"},
			"redirect_policy":     map[string]any{"type": "string", "enum": []string{"never", "same-site", "in-scope", "always"}},
			"max_redirects":       map[string]any{"type": "integer", "minimum": 1, "maximum": 25},
			"retry_on_rate_limit": map[string]any{"type": "boolean"},
			"protocol":            map[string]any{"type": "string", "enum": []string{"", "auto", "http1", "http2", "raw", "single_packet"}},
			"include_baseline":    map[string]any{"type": "boolean", "description": "Set true to dispatch an unmodified baseline probe at index 0 so lengthDelta and statusChanged (only_changed) are populated."},
			"max_requests":        map[string]any{"type": "integer"},
			"threads":             map[string]any{"type": "integer"},
			"delay_ms":            map[string]any{"type": "integer"},
			"encoder":             map[string]any{"type": "string", "enum": []string{"", "none", "auto", "url", "json", "xml", "html", "header", "cookie", "path", "base64", "hex"}, "description": "Payload encoding. 'auto' picks a structure-preserving encoder from each position's insertion context (query/form/json/xml/header/cookie/path). Default none."},
			"insertion_context":   map[string]any{"type": "string", "enum": []string{"query", "form", "json", "xml", "header", "cookie", "path", "multipart", "graphql", "raw"}, "description": "Force one insertion context for every position instead of detecting it."},
		}), Annotations: prober,
	},
	{
		Name: "list_intruder_payloads", Title: "List Intruder payload catalog",
		Description: "Browse the built-in payload catalog with metadata: category, subcategory, vuln class, supported contexts, safety tier, required placeholders and payload count. Filter by category/subcategory/context/safety/query. Does not return full payload bodies.",
		InputSchema: obj(map[string]any{
			"category":          map[string]any{"type": "string", "description": "Optional category filter (Injection, XSS & Client-Side, Auth & Access, SSRF & Redirect, Path & File, API & Protocol, Discovery & Recon, AI & Automation, Resource & DoS)."},
			"subcategory":       map[string]any{"type": "string", "description": "Optional subcategory filter (SQL Injection, SSTI, Command & RCE, JWT, GraphQL, ...)."},
			"context":           map[string]any{"type": "string", "enum": []string{"query", "form", "json", "xml", "header", "cookie", "path", "multipart", "graphql", "websocket", "jwt", "raw", "any"}},
			"safety_max":        map[string]any{"type": "string", "enum": []string{"safe", "intrusive", "aggressive", "destructive", "dos"}, "description": "Maximum safety tier to return."},
			"allow_destructive": map[string]any{"type": "boolean", "description": "Required to list destructive-tier lists."},
			"allow_dos":         map[string]any{"type": "boolean", "description": "Required to list DoS-tier lists."},
			"query":             map[string]any{"type": "string", "description": "Substring match on id, label, category, subcategory, vuln class or description."},
			"limit":             map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
		}), Annotations: readOnly,
	},
	{
		Name: "get_intruder_payload_list", Title: "Return one Intruder payload list",
		Description: "Return one catalog payload list by id, optionally resolving {{OAST}}/{{ATTACKER_HOST}}/{{TARGET_HOST}}/{{TARGET_EMAIL}} placeholders against supplied vars. Unresolved payloads are skipped and reported.",
		InputSchema: obj(map[string]any{
			"id":      map[string]any{"type": "string"},
			"resolve": map[string]any{"type": "boolean", "description": "Resolve placeholders before returning."},
			"vars":    map[string]any{"type": "object", "description": "{oast_domain, oast_url, attacker_host, target_org, target_email, extra:{}}"},
			"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 5000},
		}, "id"), Annotations: readOnly,
	},
	{
		Name: "preview_payload_resolution", Title: "Preview resolved Intruder payloads",
		Description: "Expand payload_refs exactly as start_intruder_attack would: reports payload counts, resolved samples, skipped payloads and unresolved placeholders before anything is sent.",
		InputSchema: obj(map[string]any{
			"refs":              map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"}, "offset": map[string]any{"type": "integer"}, "processors": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "processor_steps": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}}}, "description": "Array of {id, limit, offset, processors, processor_steps} payload refs."},
			"vars":              map[string]any{"type": "object"},
			"context":           map[string]any{"type": "string"},
			"safety_max":        map[string]any{"type": "string", "enum": []string{"safe", "intrusive", "aggressive", "destructive", "dos"}},
			"allow_destructive": map[string]any{"type": "boolean"},
			"allow_dos":         map[string]any{"type": "boolean"},
			"scheme":            map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":              map[string]any{"type": "string"},
		}, "refs"), Annotations: readOnly,
	},
	{
		Name: "correlate_intruder_oast", Title: "Correlate Intruder results with OAST callbacks",
		Description: "Join an Intruder run's payloads with collected OAST interactions. When a callback host or correlation ID appears in a payload, the target executed that payload out of band — the strongest confirmation for blind SSRF, XXE, SQLi and Log4Shell. Poll OAST first; interactions may take a few seconds.",
		InputSchema: obj(map[string]any{
			"run_id":      map[string]any{"type": "string", "description": "Optional run id; omit to correlate the active run."},
			"max_results": map[string]any{"type": "integer", "minimum": 1, "maximum": 10000, "description": "Maximum results to scan (default 5000)."},
			"only_new":    map[string]any{"type": "boolean", "description": "Deduplicate repeated interactions by id."},
		}), Annotations: readOnly,
	},
	{
		Name: "verify_intruder_result", Title: "Verify an Intruder result in headless Chromium",
		Description: "Replay one Intruder result request in VEXAR's headless browser and report dialogs, DOM-XSS findings, console errors and CSP violations. A dialog or DOM finding upgrades a reflected payload to a confirmed XSS. Cookies and form fields are carried over from the captured request.",
		InputSchema: obj(map[string]any{
			"run_id":      map[string]any{"type": "string"},
			"index":       map[string]any{"type": "integer", "minimum": 0},
			"wait_ms":     map[string]any{"type": "integer", "minimum": 0, "maximum": 15000},
			"capture_dom": map[string]any{"type": "boolean", "description": "Include a bounded DOM snippet in the result."},
		}, "index"), Annotations: prober,
	},
	{
		Name: "get_intruder_results", Title: "Page Intruder attack results",
		Description: "Inspect status and responses of an Intruder run (or set list_runs=true to list all concurrent runs). Supports filtering by only_matched, only_changed (status or body length delta), status codes, and run_id.",
		InputSchema: obj(map[string]any{
			"run_id":         map[string]any{"type": "string", "description": "Optional run_id returned by start_intruder_attack (defaults to active/latest run)."},
			"list_runs":      map[string]any{"type": "boolean", "description": "If true, list all active and completed Intruder runs with their run_id."},
			"only_matched":   map[string]any{"type": "boolean", "description": "Return only items matching grep_match."},
			"only_changed":   map[string]any{"type": "boolean", "description": "Return only items where status changed or length delta != 0."},
			"only_confirmed": map[string]any{"type": "boolean", "description": "Return only results whose signals confirmed an issue."},
			"min_confidence": map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "confirmed"}, "description": "Minimum signal confidence to include."},
			"signal_kind":    map[string]any{"type": "string", "description": "Only include results with this signal kind (sqli_error, command_output, file_read, reflection, open_redirect, cors, ssti, deserialization)."},
			"status":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Filter by exact HTTP status codes (e.g. [200, 302, 500])."},
			"offset":         map[string]any{"type": "integer", "minimum": 0},
			"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
		}), Annotations: readOnly,
	},
	{
		Name: "get_intruder_flow", Title: "Read full request and response of an Intruder result",
		Description: "Inspect the full HTTP request and response headers/body for a specific Intruder result index (identified via get_intruder_results). Secrets are masked when enabled.",
		InputSchema: obj(map[string]any{
			"run_id":         map[string]any{"type": "string", "description": "Optional run_id (defaults to active/latest run)."},
			"index":          map[string]any{"type": "integer", "minimum": 0, "description": "Result index from get_intruder_results."},
			"max_body_bytes": maxBodyProp,
		}, "index"), Annotations: readOnly,
	},
	{
		Name: "compare_flows", Title: "Diff two captured HTTP flows",
		Description: "Compare the request or response bytes between flow_a and flow_b using line, word, or byte granularity.",
		InputSchema: obj(map[string]any{
			"flow_a": map[string]any{"type": "integer"},
			"flow_b": map[string]any{"type": "integer"},
			"part":   map[string]any{"type": "string", "enum": []string{"response", "request"}},
			"mode":   map[string]any{"type": "string", "enum": []string{"lines", "words", "bytes"}},
		}, "flow_a", "flow_b"), Annotations: readOnly,
	},
	{
		Name: "decode_jwt", Title: "Decode a JSON Web Token",
		Description: "Decode a JWT header, payload claims, algorithm, and signature presence.",
		InputSchema: obj(map[string]any{"token": map[string]any{"type": "string"}}, "token"), Annotations: readOnly,
	},
	{
		Name: "list_organizer_items", Title: "List bookmarked Organizer items",
		Description: "List flows and endpoints bookmarked into VEXAR's Organizer with status, priority, and tester notes.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "add_to_organizer", Title: "Bookmark a flow into Organizer",
		Description: "Save a captured HTTP flow into Organizer for manual follow-up or reporting. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"flow_id":  map[string]any{"type": "integer"},
			"title":    map[string]any{"type": "string"},
			"priority": map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
			"notes":    map[string]any{"type": "string"},
		}, "flow_id"), Annotations: recorder,
	},
	{
		Name: "list_rules", Title: "List Match and Replace rules",
		Description: "Inspect all active and disabled HTTP Match & Replace rules applied by the proxy and outbound tools.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "add_rule", Title: "Manage Match and Replace rules",
		Description: "Add, enable, disable, remove, or clear HTTP/WebSocket Match & Replace rules (action defaults to 'add'). Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"add", "enable", "disable", "remove", "clear"}, "description": "Default 'add'."},
			"rule_id": map[string]any{"type": "integer", "description": "Target rule ID for enable/disable/remove."},
			"name":    map[string]any{"type": "string"},
			"phase":   map[string]any{"type": "string", "enum": []string{"request", "response", "ws_client", "ws_server"}},
			"part":    map[string]any{"type": "string", "enum": []string{"headers", "body", "first_line"}},
			"match":   map[string]any{"type": "string"},
			"replace": map[string]any{"type": "string"},
			"host":    map[string]any{"type": "string", "description": "Optional host filter."},
			"enabled": map[string]any{"type": "boolean"},
		}), Annotations: recorder,
	},
	{
		Name: "manage_session_rules", Title: "Manage automatic Session Handling rules",
		Description: "List, add, enable, disable, remove, replace, or clear persistent session handling rules (auto-CSRF/re-login macros triggered before_send or on_status across Repeater/Intruder/MCP). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"list", "add", "enable", "disable", "remove", "replace", "clear"}},
			"rule_id": map[string]any{"type": "string", "description": "Rule ID or name for enable/disable/remove."},
			"rule":    map[string]any{"type": "object", "description": "session.Rule object (id, name, enabled, tools, scopeHost, trigger, matchStatuses, matchRegex, macro) for action='add'."},
			"rules":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Full rule list for action='replace'."},
		}, "action"), Annotations: recorder,
	},
	{
		Name: "intercept_control", Title: "Inspect and control Proxy Intercept queue",
		Description: "Inspect and drive Proxy Intercept. Actions: status/list, forward (id, optional raw/raw_base64), drop (id), forward_all, set_enabled, arm (flow_id pauses every future request with that shape), armed_list, cancel_armed (host, path), rules_get, rules_set (rules array), responses_get, responses_set. Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":              map[string]any{"type": "string", "enum": []string{"status", "list", "forward", "drop", "forward_all", "set_enabled", "arm", "armed_list", "cancel_armed", "rules_get", "rules_set", "responses_get", "responses_set"}},
			"id":                  map[string]any{"type": "integer", "description": "Held item ID for forward/drop."},
			"flow_id":             map[string]any{"type": "integer", "description": "Captured flow whose request shape to arm."},
			"host":                map[string]any{"type": "string", "description": "Host for cancel_armed."},
			"path":                map[string]any{"type": "string", "description": "Path for cancel_armed."},
			"raw":                 map[string]any{"type": "string", "description": "Optional edited raw HTTP message when forwarding."},
			"raw_base64":          map[string]any{"type": "string", "description": "Optional base64-encoded edited raw HTTP message when forwarding."},
			"preserve_cl":         map[string]any{"type": "boolean", "description": "Preserve Content-Length when forwarding edited raw."},
			"intercept_requests":  map[string]any{"type": "boolean"},
			"intercept_responses": map[string]any{"type": "boolean"},
			"rules":               map[string]any{"type": "array", "items": map[string]any{"type": "object", "additionalProperties": true}, "description": "Conditional intercept rules: id, enabled, direction, field, operator, value, action."},
		}, "action"), Annotations: prober,
	},
	{
		Name: "get_session_state", Title: "Inspect Cookie Jar and session rules",
		Description: "Read whether VEXAR's automatic Cookie Jar is active along with stored cookies and configured session handling rules.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "set_cookie_jar", Title: "Configure the shared Cookie Jar",
		Description: "Toggle VEXAR's shared Cookie Jar injection/capture, write cookies into it (authenticated crawling/scanning), or clear it. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"enabled": map[string]any{"type": "boolean"},
			"cookies": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
				"name":     map[string]any{"type": "string"},
				"value":    map[string]any{"type": "string"},
				"domain":   map[string]any{"type": "string"},
				"path":     map[string]any{"type": "string"},
				"secure":   map[string]any{"type": "boolean"},
				"httpOnly": map[string]any{"type": "boolean"},
				"hostOnly": map[string]any{"type": "boolean"},
			}, "required": []string{"name", "value", "domain", "path"}}},
			"clear": map[string]any{"type": "boolean"},
		}), Annotations: recorder,
	},
	{
		Name: "send_websocket_frame", Title: "Send live WebSocket frame",
		Description: "Inject a text or binary frame into an open, in-scope WebSocket session. Requires read-and-test access and counts against session budget.",
		InputSchema: obj(map[string]any{
			"session_id":  map[string]any{"type": "integer"},
			"opcode":      map[string]any{"type": "string", "enum": []string{"text", "binary"}},
			"text":        map[string]any{"type": "string"},
			"data_base64": map[string]any{"type": "string"},
		}, "session_id"), Annotations: prober,
	},
	{
		Name: "run_auth_compare", Title: "Compare multi-role authorization matrix",
		Description: "Replay captured HTTP flows under alternative cookies, Authorization headers, custom headers, or unauthenticated state to surface BOLA/IDOR/BAC vulnerabilities using JSON-structural & status comparison.",
		InputSchema: obj(map[string]any{
			"flow_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"roles": map[string]any{"type": "array", "items": obj(map[string]any{
				"name":            map[string]any{"type": "string"},
				"source_flow_id":  map[string]any{"type": "integer"},
				"cookie":          map[string]any{"type": "string"},
				"authorization":   map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object"},
				"strip_headers":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"unauthenticated": map[string]any{"type": "boolean"},
			}, "name")},
		}, "flow_ids", "roles"), Annotations: prober,
	},
	{
		Name: "configure_auth_watch", Title: "Configure live multi-account AuthZ Watch",
		Description: "Enable or disable Live AuthZ Watch so every new unique 2xx proxy flow is automatically replayed with alternative roles (supports source_flow_id, cookie, authorization, headers, or unauthenticated).",
		InputSchema: obj(map[string]any{
			"enabled":       map[string]any{"type": "boolean"},
			"in_scope_only": map[string]any{"type": "boolean"},
			"skip_static":   map[string]any{"type": "boolean"},
			"roles": map[string]any{"type": "array", "items": obj(map[string]any{
				"name":            map[string]any{"type": "string"},
				"source_flow_id":  map[string]any{"type": "integer"},
				"cookie":          map[string]any{"type": "string"},
				"authorization":   map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object"},
				"strip_headers":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"unauthenticated": map[string]any{"type": "boolean"},
			}, "name")},
		}, "enabled"), Annotations: prober,
	},
	{
		Name: "get_auth_watch_results", Title: "Read Live AuthZ Watch results",
		Description: "Return Live AuthZ Watch status and recorded BOLA/BAC comparison rows (optionally filtered to SAME_ACCESS bypass leads only).",
		InputSchema: obj(map[string]any{
			"only_bypass": map[string]any{"type": "boolean"},
			"limit":       map[string]any{"type": "integer"},
		}), Annotations: readOnly,
	},
	{
		Name: "jwt_attack_variants", Title: "Generate JWT attack variants",
		Description: "Generate alg=none, empty-secret, kid traversal, and optional RS->HS key-confusion variants for a JSON Web Token.",
		InputSchema: obj(map[string]any{
			"token":      map[string]any{"type": "string"},
			"public_pem": map[string]any{"type": "string"},
		}, "token"), Annotations: readOnly,
	},
	{
		Name: "import_openapi", Title: "Parse OpenAPI/Swagger spec into requests",
		Description: "Parse an OpenAPI 3.x or Swagger 2.0 JSON specification into HTTP/1.1 request seeds and optionally open them as Repeater tabs.",
		InputSchema: obj(map[string]any{
			"spec_json":   map[string]any{"type": "string"},
			"create_tabs": map[string]any{"type": "boolean"},
		}, "spec_json"), Annotations: recorder,
	},
	{
		Name: "import_graphql", Title: "Parse GraphQL introspection schema",
		Description: "Parse a GraphQL __schema introspection JSON document into query/mutation/subscription requests and optionally open Repeater tabs.",
		InputSchema: obj(map[string]any{
			"schema_json":  map[string]any{"type": "string"},
			"endpoint_url": map[string]any{"type": "string"},
			"create_tabs":  map[string]any{"type": "boolean"},
		}, "schema_json", "endpoint_url"), Annotations: recorder,
	},
	{
		Name: "run_session_macro", Title: "Execute a multi-step session macro",
		Description: "Run a sequence of HTTP macro steps, extract response variables, and substitute them into an optional target HTTP request.",
		InputSchema: obj(map[string]any{
			"macro":      map[string]any{"type": "object"},
			"target_raw": map[string]any{"type": "string"},
		}, "macro"), Annotations: prober,
	},
	{
		Name: "jwt_sign", Title: "Sign or forge a JWT with HMAC or alg=none",
		Description: "Build and sign a JWT from raw JSON header/payload objects using HS256, HS384, HS512, or unsigned alg=none.",
		InputSchema: obj(map[string]any{
			"header_json":  map[string]any{"type": "string"},
			"payload_json": map[string]any{"type": "string"},
			"alg":          map[string]any{"type": "string", "enum": []string{"HS256", "HS384", "HS512", "none"}},
			"secret":       map[string]any{"type": "string"},
		}, "payload_json", "alg"), Annotations: readOnly,
	},
	{
		Name: "jwt_verify", Title: "Verify an HMAC JWT signature",
		Description: "Verify an HS256/HS384/HS512 JSON Web Token signature against a candidate secret.",
		InputSchema: obj(map[string]any{
			"token":  map[string]any{"type": "string"},
			"secret": map[string]any{"type": "string"},
		}, "token", "secret"), Annotations: readOnly,
	},
	{
		Name: "intruder_stop", Title: "Stop a running Intruder attack",
		Description: "Cancel an active Intruder fuzzing campaign (pass run_id to target one specific concurrent attack, or omit to stop current attacks). Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"run_id": map[string]any{"type": "string", "description": "Optional run_id returned by start_intruder_attack."},
		}), Annotations: recorder,
	},
	{
		Name: "grep_flows", Title: "Regex grep across captured HTTP traffic",
		Description: "Search decoded request/response headers and bodies across captured flows using regex or literal text, returning exact matching line numbers and bounded snippets.",
		InputSchema: obj(map[string]any{
			"pattern":        map[string]any{"type": "string", "description": "Regex (default) or literal text to search for."},
			"regex":          map[string]any{"type": "boolean", "description": "Treat pattern as Go regex (default true); false for literal match."},
			"case_sensitive": map[string]any{"type": "boolean", "description": "Case-sensitive match (default false)."},
			"part":           map[string]any{"type": "string", "enum": []string{"both", "request", "response", "headers", "body"}},
			"host":           map[string]any{"type": "string"},
			"in_scope_only":  map[string]any{"type": "boolean"},
			"flow_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Max recent flows to scan (default 100)."},
			"max_matches":    map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "Max matching hits returned (default 50)."},
		}, "pattern"), Annotations: readOnly,
	},
	{
		Name: "extract_attack_surface", Title: "Extract forms, parameters, JS routes & secrets",
		Description: "Deterministically parse HTML forms (action, method, inputs, CSRF indicators), URL/JSON/form parameters, JS fetch/axios/XHR API routes, and secret indicators from captured flows.",
		InputSchema: obj(map[string]any{
			"flow_id":       map[string]any{"type": "integer", "description": "Analyze a single flow ID."},
			"flow_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"host":          map[string]any{"type": "string"},
			"in_scope_only": map[string]any{"type": "boolean"},
			"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "description": "Max flows to analyze when flow_ids not specified (default 20)."},
		}), Annotations: readOnly,
	},
	{
		Name: "browser_verify", Title: "Verify XSS, DOM taint & CSP in headless Chromium",
		Description: "Launch headless Chromium routed through VEXAR against an in-scope URL (GET or auto-submitted POST form_fields), capturing alert/confirm/prompt dialogs, CSP/console violations, runtime DOM-XSS source->sink flows, and DOM snippet.",
		InputSchema: obj(map[string]any{
			"url":          map[string]any{"type": "string", "description": "Target http:// or https:// URL to open (or form action URL when method='POST')."},
			"from_flow_id": map[string]any{"type": "integer", "description": "Optional flow ID to default URL and inherit session Cookie header."},
			"method":       map[string]any{"type": "string", "enum": []string{"GET", "POST"}},
			"form_fields":  map[string]any{"type": "object", "description": "Optional POST form fields rendered into an auto-submitting PoC page."},
			"cookies":      map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"wait_ms":      map[string]any{"type": "integer", "minimum": 200, "maximum": 15000},
			"capture_dom":  map[string]any{"type": "boolean", "description": "Include bounded document.body.innerHTML snapshot in result."},
		}), Annotations: prober,
	},
	{
		Name: "browser_navigate", Title: "Navigate persistent CDP browser to URL",
		Description: "Open or reuse VEXAR's persistent Chromium CDP session (routed through VEXAR proxy with DOM taint hooks), navigate to an in-scope http/https URL, and return a compact Accessibility-tree snapshot with numeric [ref] IDs, new History flow_ids, dialogs, console/CSP violations, and DOM taint hits.",
		InputSchema: obj(map[string]any{
			"url":     map[string]any{"type": "string", "description": "Target http:// or https:// URL (must be in scope)."},
			"visible": map[string]any{"type": "boolean", "description": "Launch a visible window (when starting fresh) for human 2FA/CAPTCHA handoff."},
		}, "url"), Annotations: prober,
	},
	{
		Name: "browser_snapshot", Title: "Capture compact AX-tree snapshot of active tab",
		Description: "Return a token-efficient Accessibility-tree snapshot with numbered [ref] element IDs plus any pending console/CSP/dialog/DOM-taint events.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "browser_interact", Title: "Click, type, select, hover, press key, upload, or navigate history",
		Description: "Interact with an element by numeric [ref] (from browser_snapshot) or CSS selector, upload local files to <input type=file>, or run back/forward/reload. Waits for network idle and returns delta events (new flow_ids, dialogs, CSP/console, DOM taint) plus updated AX snapshot.",
		InputSchema: obj(map[string]any{
			"action":   map[string]any{"type": "string", "enum": []string{"click", "type", "select", "hover", "press_key", "upload", "back", "forward", "reload"}},
			"ref":      map[string]any{"type": "integer", "description": "Numeric element ref from the latest AX snapshot."},
			"selector": map[string]any{"type": "string", "description": "Optional CSS selector fallback when ref is not supplied."},
			"value":    map[string]any{"type": "string", "description": "Text to type or option value to select."},
			"key":      map[string]any{"type": "string", "description": "Key name for press_key (default Enter)."},
			"files":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Absolute local file path(s) for action='upload'."},
			"clear":    map[string]any{"type": "boolean", "description": "Clear existing input value before typing."},
			"submit":   map[string]any{"type": "boolean", "description": "Submit owning form after typing."},
			"wait_ms":  map[string]any{"type": "integer", "minimum": 100, "maximum": 15000},
		}, "action"), Annotations: prober,
	},
	{
		Name: "browser_wait", Title: "Wait for selector, text, URL, dialog, or idle",
		Description: "Block up to timeout_ms until a condition holds in the active tab, returning the resulting delta and AX snapshot (eliminates busy-polling).",
		InputSchema: obj(map[string]any{
			"kind":       map[string]any{"type": "string", "enum": []string{"idle", "selector", "text", "url_contains", "dialog"}},
			"value":      map[string]any{"type": "string"},
			"timeout_ms": map[string]any{"type": "integer", "minimum": 100, "maximum": 30000},
		}), Annotations: readOnly,
	},
	{
		Name: "browser_eval", Title: "Evaluate JavaScript in the active browser tab",
		Description: "Run JavaScript inside the active tab via CDP Runtime.evaluate (awaitPromise, returnByValue) and return the serialized value plus delta events.",
		InputSchema: obj(map[string]any{
			"expression": map[string]any{"type": "string", "description": "JavaScript expression to evaluate."},
		}, "expression"), Annotations: prober,
	},
	{
		Name: "browser_state", Title: "Inspect or manage browser cookies, storage, and tabs",
		Description: "Read cookies (filtered to current tab domain by default), localStorage, sessionStorage, dialogs, taint findings, and open tabs; or set/delete/clear cookies, sync_to_jar (import browser cookies into VEXAR Cookie Jar), mutate storage, and create/switch/close tabs for multi-role testing.",
		InputSchema: obj(map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"get", "set_cookie", "delete_cookie", "clear_cookies", "sync_to_jar", "set_local_storage", "set_session_storage", "list_tabs", "new_tab", "switch_tab", "close_tab", "set_dialog_policy"}},
			"key":         map[string]any{"type": "string"},
			"value":       map[string]any{"type": "string"},
			"url":         map[string]any{"type": "string"},
			"domain":      map[string]any{"type": "string", "description": "Optional domain filter for get/clear_cookies (defaults to current tab host)."},
			"all_domains": map[string]any{"type": "boolean", "description": "When true, get returns all profile cookies or clear_cookies wipes all cookies."},
			"accept":      map[string]any{"type": "boolean", "description": "For set_dialog_policy: true to accept confirm/prompt dialogs (with optional value as promptText)."},
			"tab_id":      map[string]any{"type": "string"},
			"cookie":      map[string]any{"type": "object"},
		}), Annotations: prober,
	},
	{
		Name: "browser_screenshot", Title: "Capture PNG screenshot of active browser tab",
		Description: "Opt-in visual PNG screenshot capture (base64) of the active tab viewport or full page.",
		InputSchema: obj(map[string]any{
			"full_page": map[string]any{"type": "boolean"},
		}), Annotations: readOnly,
	},
	{
		Name: "transform_data", Title: "Stateless payload encoder, decoder & hash pipeline",
		Description: "Losslessly run chained encoding, compression, or hashing transformations (url_encode, url_decode, base64_encode, base64_decode, base64url_encode, base64url_decode, hex_encode, hex_decode, html_encode, html_decode, gzip_compress, gzip_decompress, md5, sha1, sha256, hmac_sha256, json_escape, unicode_escape).",
		InputSchema: obj(map[string]any{
			"input":        map[string]any{"type": "string", "description": "Text input (or supply input_base64 for binary input)."},
			"input_base64": map[string]any{"type": "string"},
			"op":           map[string]any{"type": "string", "description": "Single transform operation."},
			"ops":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Ordered pipeline of transform operations (max 16)."},
			"key":          map[string]any{"type": "string", "description": "Secret key for hmac_sha256."},
		}), Annotations: readOnly,
	},
	{
		Name: "start_crawl_task", Title: "Start a target Crawler task",
		Description: "Launch HTTP Spider, headless Browser (CDP) crawl, or zero-request Passive History crawl against an in-scope seed URL.",
		InputSchema: obj(map[string]any{
			"task_id":             map[string]any{"type": "string", "description": "Optional isolated task identifier (default 'mcp-crawl')."},
			"seed_url":            map[string]any{"type": "string"},
			"mode":                map[string]any{"type": "string", "enum": []string{"http", "browser", "passive"}},
			"max_depth":           map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
			"max_pages":           map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
			"concurrency":         map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
			"rate_limit_ms":       map[string]any{"type": "integer", "minimum": 0, "maximum": 10000},
			"auto_throttle":       map[string]any{"type": "boolean"},
			"skip_static":         map[string]any{"type": "boolean"},
			"parse_robots":        map[string]any{"type": "boolean"},
			"exclude_patterns":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"submit_forms":        map[string]any{"type": "boolean", "description": "Replay every discovered HTML form so POST-only endpoints (search, login, API writes) are crawled. Destructive forms stay skipped unless submit_unsafe_forms is true."},
			"submit_unsafe_forms": map[string]any{"type": "boolean", "description": "Also submit forms whose action or fields look state-changing (delete, logout, payment). Off by default."},
			"submit_files":        map[string]any{"type": "boolean", "description": "Include file inputs in multipart form submissions using a harmless placeholder file."},
			"max_forms":           map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"form_marker":         map[string]any{"type": "string", "description": "Value used for empty text fields so form responses are traceable (default vexar1)."},
			"fetch_scripts":       map[string]any{"type": "boolean", "description": "Fetch same-origin JS bundles and mine them for API routes (default true)."},
			"max_scripts":         map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"resume_urls":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Frontier from a previous crawl run; in-scope URLs are re-enqueued so a stopped crawl continues instead of restarting."},
		}, "seed_url"), Annotations: prober,
	},
	{
		Name: "control_crawl_task", Title: "Monitor, pause, resume, or stop a crawl task",
		Description: "Read live crawl progress or pause/resume/stop/clear a crawler task.",
		InputSchema: obj(map[string]any{
			"task_id": map[string]any{"type": "string"},
			"action":  map[string]any{"type": "string", "enum": []string{"status", "pause", "resume", "stop", "clear"}},
		}), Annotations: prober,
	},
	{
		Name: "get_crawl_entries", Title: "Read crawled URLs and full request/response logs",
		Description: "Page live crawl visits or pass entry_id to inspect full raw HTTP request and response.",
		InputSchema: obj(map[string]any{
			"task_id":        map[string]any{"type": "string"},
			"entry_id":       map[string]any{"type": "integer"},
			"offset":         map[string]any{"type": "integer", "minimum": 0},
			"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"max_body_bytes": maxBodyProp,
		}), Annotations: readOnly,
	},
	{
		Name: "start_discovery_task", Title: "Start calibrated Content Discovery",
		Description: "Run soft-404 calibrated directory & endpoint discovery using built-in presets, SecLists paths, or custom paths.",
		InputSchema: obj(map[string]any{
			"task_id":          map[string]any{"type": "string"},
			"base_url":         map[string]any{"type": "string"},
			"preset":           map[string]any{"type": "string"},
			"wordlist_path":    map[string]any{"type": "string"},
			"custom_paths":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"extensions":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"hide_statuses":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"follow_redirects": map[string]any{"type": "boolean"},
			"concurrency":      map[string]any{"type": "integer", "minimum": 1, "maximum": 16},
			"rate_limit_ms":    map[string]any{"type": "integer", "minimum": 0, "maximum": 5000},
			"auto_throttle":    map[string]any{"type": "boolean"},
			"max_requests":     map[string]any{"type": "integer", "minimum": 1, "maximum": 5000},
			"wait":             map[string]any{"type": "boolean", "description": "Set true to wait synchronously for discovery completion."},
		}, "base_url"), Annotations: prober,
	},
	{
		Name: "control_discovery_task", Title: "Monitor, pause, resume, or stop Content Discovery",
		Description: "Read live content discovery probe counts or pause/resume/stop/clear a discovery task.",
		InputSchema: obj(map[string]any{
			"task_id": map[string]any{"type": "string"},
			"action":  map[string]any{"type": "string", "enum": []string{"status", "pause", "resume", "stop", "clear"}},
		}), Annotations: prober,
	},
	{
		Name: "get_discovery_entries", Title: "Read Content Discovery probes and full exchanges",
		Description: "List discovered hits or all probes, or pass entry_id to inspect raw HTTP request/response.",
		InputSchema: obj(map[string]any{
			"task_id":        map[string]any{"type": "string"},
			"entry_id":       map[string]any{"type": "integer"},
			"only_hits":      map[string]any{"type": "boolean"},
			"offset":         map[string]any{"type": "integer", "minimum": 0},
			"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"max_body_bytes": maxBodyProp,
		}), Annotations: readOnly,
	},
	{
		Name: "search_wordlists", Title: "Search built-in presets and SecLists wordlists",
		Description: "Inspect built-in Content Discovery presets or search local SecLists wordlist files.",
		InputSchema: obj(map[string]any{
			"root":     map[string]any{"type": "string"},
			"category": map[string]any{"type": "string"},
			"query":    map[string]any{"type": "string"},
			"presets":  map[string]any{"type": "boolean"},
		}), Annotations: readOnly,
	},
	{
		Name: "run_passive_audit", Title: "Run zero-request Passive Security Audit",
		Description: "Analyze captured traffic against passive checks and custom rules, optionally extracting secrets/endpoints.",
		InputSchema: obj(map[string]any{
			"target":            map[string]any{"type": "string"},
			"extract_discovery": map[string]any{"type": "boolean"},
		}), Annotations: readOnly,
	},
	{
		Name: "list_active_scan_checks", Title: "List active scanner checks and presets",
		Description: "Return the active check catalog (id, title, severity, depth levels) and scan presets (lightweight/fast/balanced/deep).",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "start_active_scan", Title: "Start an active vulnerability scan",
		Description: "Run active checks against captured flows (flow_ids) or one raw request. Insertion points (query/path/form/JSON values) are detected automatically; findings land in the shared Findings store. Configure checks[], preset (lightweight=detect only, fast/balanced=confirm, deep=+time/OOB), pool_id or concurrency+requests_per_sec for throttling.",
		InputSchema: obj(map[string]any{
			"flow_ids":           map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"raw_request":        map[string]any{"type": "string"},
			"scheme":             map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":               map[string]any{"type": "string"},
			"checks":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Check IDs (see list_active_scan_checks). Empty = preset default."},
			"preset":             map[string]any{"type": "string", "enum": []string{"lightweight", "fast", "balanced", "deep"}},
			"pool_id":            map[string]any{"type": "string", "description": "Named resource pool (desktop)."},
			"concurrency":        map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
			"requests_per_sec":   map[string]any{"type": "integer", "minimum": 0, "description": "0 = unlimited (concurrency-bound)."},
			"oast_domain":        map[string]any{"type": "string", "description": "OAST callback domain for blind SSRF/OOB probes (generated automatically when an OAST client is configured)."},
			"attacker_host":      map[string]any{"type": "string", "description": "Attacker host for open-redirect probes (defaults to oast_domain)."},
			"crawl_task_id":      map[string]any{"type": "string", "description": "Seed from this crawl task's captured requests (Crawl & Audit)."},
			"max_seeds":          map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Cap on crawl-derived seeds (default 100)."},
			"jwt_public_key_pem": map[string]any{"type": "string", "description": "RSA public key (PEM) for RS256→HS256 confusion probes."},
			"jwks_url":           map[string]any{"type": "string", "description": "JWKS URL to fetch RSA public keys from for confusion probes."},
			"forced_points":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Manual insertion points: exact substrings of the seed request(s) to fuzz instead of auto-detected parameters. Launch fails fast if a substring is absent."},
			"include_point_types":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Restrict auto-discovered insertion points to these locations (e.g. query, form, json, xml, cookie, header, path, multipart)."},
			"exclude_params":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Skip insertion points matching these parameter names (case-insensitive)."},
			"include_state_tokens":      map[string]any{"type": "boolean", "description": "Opt into fuzzing anti-CSRF and session tokens/cookies. Default false (skipped automatically)."},
			"disable_auto_refresh_csrf": map[string]any{"type": "boolean", "description": "Disable automatic single-use anti-CSRF token refresh + retry when a probe receives a CSRF-invalid 400/403 response."},
			"name":                      map[string]any{"type": "string"},
		}), Annotations: prober,
	},
	{
		Name: "list_active_scans", Title: "List active scan tasks",
		Description: "List recent active scan tasks with status, progress and finding counts.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "get_active_scan_detail", Title: "Inspect active scan detail and logger",
		Description: "Inspect an active scan task's stage, counters, audit items, skipped check reasons, and recent scan logger transactions.",
		InputSchema: obj(map[string]any{
			"run_id":   map[string]any{"type": "string"},
			"tx_limit": map[string]any{"type": "integer"},
		}, "run_id"), Annotations: readOnly,
	},
	{
		Name: "export_finding_report", Title: "Export redacted Markdown finding report",
		Description: "Render a submission-ready, credential-redacted Markdown PoC report for a finding ID with curl reproducer and evidence excerpts.",
		InputSchema: obj(map[string]any{
			"finding_id": map[string]any{"type": "integer", "minimum": 1},
		}, "finding_id"), Annotations: readOnly,
	},
	{
		Name: "stop_active_scan", Title: "Control an active scan task (stop, pause, resume)",
		Description: "Stop (default), pause, or resume an active scan by run_id.",
		InputSchema: obj(map[string]any{
			"run_id": map[string]any{"type": "string"},
			"action": map[string]any{"type": "string", "enum": []string{"stop", "pause", "resume"}, "description": "Lifecycle action (default stop)."},
		}, "run_id"), Annotations: prober,
	},
	{
		Name: "set_live_scan_target", Title: "Enable live active scanning for a host",
		Description: "Live audit task: automatically audit captured flows for this host (deduplicated by request shape) using the given preset/checks/pool. Persistent across restarts in desktop mode.",
		InputSchema: obj(map[string]any{
			"host":             map[string]any{"type": "string"},
			"preset":           map[string]any{"type": "string", "enum": []string{"lightweight", "fast", "balanced", "deep"}},
			"checks":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"pool_id":          map[string]any{"type": "string"},
			"concurrency":      map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
			"requests_per_sec": map[string]any{"type": "integer", "minimum": 0},
		}, "host"), Annotations: prober,
	},
	{
		Name: "remove_live_scan_target", Title: "Disable live active scanning for a host",
		Description: "Stop automatic auditing for the host (queued scans in flight are unaffected).",
		InputSchema: obj(map[string]any{
			"host": map[string]any{"type": "string"},
		}, "host"), Annotations: prober,
	},
	{
		Name: "list_live_scan_targets", Title: "List live scan targets",
		Description: "List hosts configured for automatic active auditing.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "save_scan_config", Title: "Save a named scan configuration",
		Description: "Persist a reusable scan configuration (preset, checks, pool, forced points, OAST/JWT settings) to the configuration library.",
		InputSchema: obj(map[string]any{
			"name":               map[string]any{"type": "string"},
			"checks":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"preset":             map[string]any{"type": "string", "enum": []string{"lightweight", "fast", "balanced", "deep"}},
			"pool_id":            map[string]any{"type": "string"},
			"concurrency":        map[string]any{"type": "integer", "minimum": 0, "maximum": 50},
			"requests_per_sec":   map[string]any{"type": "integer", "minimum": 0},
			"forced_points":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"oast_domain":        map[string]any{"type": "string"},
			"attacker_host":      map[string]any{"type": "string"},
			"jwt_public_key_pem": map[string]any{"type": "string"},
			"jwks_url":           map[string]any{"type": "string"},
		}, "name"), Annotations: recorder,
	},
	{
		Name: "list_scan_configs", Title: "List saved scan configurations",
		Description: "List configurations in the scan configuration library.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "delete_scan_config", Title: "Delete a saved scan configuration",
		Description: "Remove a configuration from the library by name.",
		InputSchema: obj(map[string]any{
			"name": map[string]any{"type": "string"},
		}, "name"), Annotations: prober,
	},
	{
		Name: "control_intruder_run", Title: "Pause, resume, stop, or close an Intruder run",
		Description: "Manage lifecycle of any concurrent Intruder run by run_id.",
		InputSchema: obj(map[string]any{
			"run_id": map[string]any{"type": "string"},
			"action": map[string]any{"type": "string", "enum": []string{"pause", "resume", "stop", "close"}},
		}, "action"), Annotations: prober,
	},
	{
		Name: "filter_intruder_results", Title: "Full-text, regex & status search over Intruder results",
		Description: "Search across all retained Intruder payloads, Request/Response raw bodies, extracted values, grep matches, and status expressions (e.g. '200, 3xx, !404').",
		InputSchema: obj(map[string]any{
			"run_id":      map[string]any{"type": "string"},
			"query":       map[string]any{"type": "string"},
			"regex":       map[string]any{"type": "boolean"},
			"scope":       map[string]any{"type": "string", "enum": []string{"all", "payload", "request", "response", "extracted"}},
			"match_only":  map[string]any{"type": "boolean"},
			"has_extract": map[string]any{"type": "boolean"},
			"status_expr": map[string]any{"type": "string"},
			"offset":      map[string]any{"type": "integer", "minimum": 0},
			"limit":       map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
		}), Annotations: readOnly,
	},
	{
		Name: "oast_poll", Title: "Poll OAST collaborator or inspect OAST status/payloads",
		Description: "Trigger an immediate OAST poll, inspect OAST configuration/status, or list generated OAST callback domains.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"poll", "status", "payloads"}},
		}), Annotations: readOnly,
	},
	{
		Name: "set_tamper_enabled", Title: "Enable or disable VEXAR's HTTP/WS Tamper engine",
		Description: "Toggle the JS Tamper hook on or off cleanly.",
		InputSchema: obj(map[string]any{
			"enabled": map[string]any{"type": "boolean"},
		}, "enabled"), Annotations: recorder,
	},
	{
		Name: "extract_target_discovery", Title: "Extract passive secrets, endpoints & HTML comments",
		Description: "Mine captured traffic for deduplicated API routes, secrets/tokens, and interesting HTML/JS comments.",
		InputSchema: obj(map[string]any{
			"kind":  map[string]any{"type": "string"},
			"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
		}), Annotations: readOnly,
	},
	{
		Name: "sequencer_analyze", Title: "Analyze token entropy and statistical randomness",
		Description: "Analyze token samples (provided directly or extracted from Proxy History flow_ids) for Shannon entropy, duplicates, charset, monobit/runs balance, and chi-squared uniformity with explicit sample-size confidence and limitations.",
		InputSchema: obj(map[string]any{
			"samples":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"flow_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"extract_mode":   map[string]any{"type": "string", "enum": []string{"cookie", "header", "json", "regex"}},
			"extract_param":  map[string]any{"type": "string"},
			"extract_target": map[string]any{"type": "string", "enum": []string{"response", "headers", "body"}},
		}), Annotations: readOnly,
	},
	{
		Name: "get_capabilities", Title: "Describe this VEXAR MCP server",
		Description: "Return the running version, access level, live scope, session state, OAST status and the exact number of callable tools. Set include_tools=true to list every advertised tool with its access level and title. Use this first when you need to know what the server can do right now.",
		InputSchema: obj(map[string]any{
			"include_tools": map[string]any{"type": "boolean", "description": "Include the full tool catalog in the response."},
		}), Annotations: readOnly,
	},
	{
		Name: "manage_test_plan", Title: "Manage living AI attack tree",
		Description: "Maintain a living, branching attack-coverage tree (target, vuln_class, hypothesis, fallback approach, priority: high|medium|low, suggested tool, parent_id, status: pending|testing|clean|blocked|vulnerable, attempts, flow_ids, note). On update, pass spawn_items[] to branch follow-up tests whenever a discovery or block happens. Always prioritizes highest-priority pending items and warns when to pivot.",
		InputSchema: obj(map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"list", "set", "add", "update", "clear"}},
			"items":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"spawn_items": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Child follow-up hypotheses linked to id via parent_id when updating/expanding."},
			"id":          map[string]any{"type": "string"},
			"status":      map[string]any{"type": "string", "enum": []string{"pending", "testing", "clean", "blocked", "vulnerable"}},
			"priority":    map[string]any{"type": "string", "enum": []string{"high", "medium", "low"}},
			"fallback":    map[string]any{"type": "string"},
			"note":        map[string]any{"type": "string"},
			"tool":        map[string]any{"type": "string"},
			"flow_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		}), Annotations: recorder,
	},
	{
		Name: "confirm_differential", Title: "Confirm a marker is real evidence, not baseline noise",
		Description: "Compare a probe flow against its baseline and report whether a pattern appears only in the probe. This is the false-positive gate for stored/reflected markers (for example 'solved' inside 'is-notsolved') and for evidence quoted in findings.",
		InputSchema: obj(map[string]any{
			"baseline_flow_id": map[string]any{"type": "integer", "description": "Captured flow that represents the unmodified baseline."},
			"probe_flow_id":    map[string]any{"type": "integer", "description": "Captured flow that contains the candidate marker."},
			"pattern":          map[string]any{"type": "string", "description": "Literal or regular expression to search for."},
			"part":             map[string]any{"type": "string", "enum": []string{"body", "headers", "request", "response", "all"}},
			"ignore_case":      map[string]any{"type": "boolean"},
		}, "baseline_flow_id", "probe_flow_id", "pattern"), Annotations: readOnly,
	},
}
