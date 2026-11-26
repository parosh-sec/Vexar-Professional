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
		Name: "list_scan_jobs", Title: "Inspect request scan jobs",
		Description: "Show status and progress for request scans, including paused and completed jobs.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "cancel_scan_job", Title: "Stop a request scan",
		Description: "Stop a running request scan by its source flow ID. Requires read-and-test access.",
		InputSchema: obj(map[string]any{"flow_id": map[string]any{"type": "integer"}}, "flow_id"), Annotations: prober,
	},
	{
		Name: "pause_scan_job", Title: "Pause or resume a request scan",
		Description: "Pause or resume a running request scan. Requires read-and-test access.",
		InputSchema: obj(map[string]any{"flow_id": map[string]any{"type": "integer"}, "paused": map[string]any{"type": "boolean"}}, "flow_id", "paused"), Annotations: recorder,
	},
	{
		Name: "list_scan_activity", Title: "Read scanner activity log",
		Description: "Page recent scanner progress and error messages, including request and site audits.",
		InputSchema: obj(map[string]any{"offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}}), Annotations: readOnly,
	},
	{
		Name: "list_scan_exchanges", Title: "List scanner probe exchanges",
		Description: "Page recent scanner requests and responses with check name, status, length and duration. Use get_scan_exchange for exact evidence.",
		InputSchema: obj(map[string]any{"flow_id": map[string]any{"type": "integer"}, "offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}}), Annotations: readOnly,
	},
	{
		Name: "get_scan_exchange", Title: "Read a scanner probe exchange",
		Description: "Read a retained scanner request and response. With masking off, exact captured bytes are returned as base64; with masking on, preview text is masked.",
		InputSchema: obj(map[string]any{"id": map[string]any{"type": "integer"}}, "id"), Annotations: readOnly,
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
		Description: "List tested issues by default. Set kind to all, observation or lead to include passive hardening notes and unverified leads. Results are paginated and include severity, status, occurrence count and flow ID.",
		InputSchema: obj(map[string]any{
			"kind":     map[string]any{"type": "string", "enum": []string{"issue", "observation", "lead", "all"}, "description": "Default issue."},
			"severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high"}},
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
		Name: "get_scope", Title: "Show what may be tested",
		Description: "The user's targets (the only hosts you may send requests to or scan), your access level, and how many requests you have left.",
		InputSchema: obj(map[string]any{}),
		Annotations: readOnly,
	},
	{
		Name: "send_request", Title: "Send a request",
		Description: "Send a raw HTTP/1.1 request to one of the user's targets (like VEXAR Repeater) and return the response. It is recorded in VEXAR's history marked as sent by AI. Start from a captured flow (get_flow) and change one thing at a time. Content-Length is recomputed. Keep [[VEXAR_SECRET_n]] placeholders as they are. DELETE is refused unless the user has allowed it in VEXAR's AI settings.",
		InputSchema: obj(map[string]any{
			"raw":            map[string]any{"type": "string", "description": "The full request: request line, headers, blank line, optional body."},
			"from_flow_id":   map[string]any{"type": "integer", "description": "Use this flow's scheme and host as defaults."},
			"scheme":         map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":           map[string]any{"type": "string", "description": "host:port to connect to; defaults to the Host header."},
			"max_body_bytes": maxBodyProp,
		}, "raw"),
		Annotations: prober,
	},
	{
		Name: "active_scan", Title: "Run VEXAR's active scanner",
		Description: "Probe one captured request's parameters for reflected XSS, SQL injection, path traversal, open redirect, template injection and CRLF injection. aggressive adds boolean/time-based SQL injection, command injection and SSRF checks, which make the target do work. plus adds the checks ported from ActiveScan++: Host header poisoning, Edge Side Includes, suspicious input transformations, XML and SAML handling, exposed files and known CVEs (Rails, Next.js, PHP, GitLab), at the cost of more requests. Each probe counts against the session's request budget (a scan sends from a few to a few hundred requests, depending on the parameters). Findings are added to VEXAR and returned. A captured DELETE is refused unless the user has allowed DELETE in VEXAR's AI settings.",
		InputSchema: obj(map[string]any{
			"flow_id":    map[string]any{"type": "integer"},
			"aggressive": map[string]any{"type": "boolean", "description": "Default false."},
			"plus":       map[string]any{"type": "boolean", "description": "Run the ActiveScan++ checks too. Default false."},
			"skip_query": map[string]any{"type": "boolean", "description": "Skip query-string parameters. Default false."},
			"skip_body":  map[string]any{"type": "boolean", "description": "Skip form-body parameters. Default false."},
			"skip_json":  map[string]any{"type": "boolean", "description": "Skip JSON-body fields. Default false."},
		}, "flow_id"),
		Annotations: prober,
	},
	{
		Name: "add_finding", Title: "Record a finding",
		Description: "Add an issue you found to VEXAR's Findings, marked as from AI, for the user to review. Include the evidence: which flows, what you changed and what the response showed.",
		InputSchema: obj(map[string]any{
			"severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high"}},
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
			"scheme": map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":   map[string]any{"type": "string"},
		}, "id", "raw"), Annotations: recorder,
	},
	{
		Name: "send_repeater_tab", Title: "Send a Repeater tab",
		Description: "Send an in-scope Repeater request, save its response in the tab and Proxy History, and count it against the MCP request budget.",
		InputSchema: obj(map[string]any{"id": map[string]any{"type": "integer"}, "max_body_bytes": maxBodyProp}, "id"), Annotations: prober,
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
						"raw":    map[string]any{"type": "string", "description": "Full raw HTTP request string."},
						"scheme": map[string]any{"type": "string", "enum": []string{"http", "https"}},
						"host":   map[string]any{"type": "string", "description": "Target host:port."},
					},
					"required": []string{"raw", "host"},
				},
			},
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"single_packet", "single_packet_h2", "parallel"},
				"description": "Race mode: 'single_packet' uses HTTP/2 single-packet attack if supported or falls back to barrier synchronization. 'parallel' uses concurrent barrier sync.",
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
		Name: "list_scope", Title: "List configured scope rules",
		Description: "Return structured include and exclude scope rules plus in-scope host list.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "add_scope_rule", Title: "Add target scope include or exclude rule",
		Description: "Add a host, domain pattern, or URL prefix to VEXAR's include or exclude scope rules.",
		InputSchema: obj(map[string]any{
			"exclude": map[string]any{"type": "boolean"},
			"pattern": map[string]any{"type": "string"},
		}, "pattern"), Annotations: prober,
	},
	{
		Name: "start_intruder_attack", Title: "Start an Intruder fuzzing job",
		Description: "Launch a Sniper, Battering Ram, Pitchfork, or Cluster Bomb attack against an in-scope target.",
		InputSchema: obj(map[string]any{
			"type":     map[string]any{"type": "string", "enum": []string{"sniper", "battering_ram", "pitchfork", "cluster_bomb"}},
			"scheme":   map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"host":     map[string]any{"type": "string"},
			"template": map[string]any{"type": "string"},
			"payloads": map[string]any{"type": "array", "items": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}},
			"threads":  map[string]any{"type": "integer"},
			"delay_ms": map[string]any{"type": "integer"},
		}, "host", "template", "payloads"), Annotations: prober,
	},
	{
		Name: "get_intruder_results", Title: "Page Intruder attack results",
		Description: "Inspect status and responses of the active or most recent Intruder run.",
		InputSchema: obj(map[string]any{
			"offset": map[string]any{"type": "integer"},
			"limit":  map[string]any{"type": "integer"},
		}), Annotations: readOnly,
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
		Name: "export_scan_report", Title: "Export scanner findings report",
		Description: "Export all recorded VEXAR scanner findings in markdown, html, or sarif format.",
		InputSchema: obj(map[string]any{
			"format": map[string]any{"type": "string", "enum": []string{"markdown", "html", "sarif"}},
		}), Annotations: readOnly,
	},
	{
		Name: "crawl_target", Title: "Crawl in-scope target URL",
		Description: "Spider an in-scope target URL to discover links, scripts, and forms within configured Scope and capture flows into History.",
		InputSchema: obj(map[string]any{
			"url":         map[string]any{"type": "string"},
			"max_depth":   map[string]any{"type": "integer", "minimum": 1, "maximum": 5},
			"max_pages":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"use_browser": map[string]any{"type": "boolean"},
		}, "url"), Annotations: prober,
	},
	{
		Name: "run_content_discovery", Title: "Discover endpoints with soft-404 calibration",
		Description: "Probe common API, config, and actuator paths under an in-scope base URL after calibrating wildcard soft-404 responses.",
		InputSchema: obj(map[string]any{
			"base_url":     map[string]any{"type": "string"},
			"preset":       map[string]any{"type": "string", "enum": []string{"common", "actuator"}},
			"custom_paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}, "base_url"), Annotations: prober,
	},
	{
		Name: "run_bcheck", Title: "Run declarative YAML/JSON active check",
		Description: "Parse a BCheck YAML or JSON template rule and execute it against an in-scope captured Flow.",
		InputSchema: obj(map[string]any{
			"flow_id":   map[string]any{"type": "integer"},
			"yaml_rule": map[string]any{"type": "string"},
		}, "flow_id", "yaml_rule"), Annotations: prober,
	},
	{
		Name: "configure_oast_responder", Title: "Configure local OAST responder",
		Description: "Start or update the embedded self-hosted HTTP/DNS OAST callback listener with custom HTTP status and body.",
		InputSchema: obj(map[string]any{
			"http_addr":   map[string]any{"type": "string"},
			"dns_addr":    map[string]any{"type": "string"},
			"status_code": map[string]any{"type": "integer"},
			"body":        map[string]any{"type": "string"},
		}), Annotations: prober,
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
		Name: "add_rule", Title: "Add a Match and Replace rule",
		Description: "Add a Match & Replace rule for proxy requests or responses. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"name":    map[string]any{"type": "string"},
			"phase":   map[string]any{"type": "string", "enum": []string{"request", "response", "ws_client", "ws_server"}},
			"part":    map[string]any{"type": "string", "enum": []string{"headers", "body", "first_line"}},
			"match":   map[string]any{"type": "string"},
			"replace": map[string]any{"type": "string"},
			"enabled": map[string]any{"type": "boolean"},
		}, "name", "phase", "part", "match"), Annotations: recorder,
	},
	{
		Name: "get_session_state", Title: "Inspect Cookie Jar and session rules",
		Description: "Read whether VEXAR's automatic Cookie Jar is active along with stored cookies and configured session handling rules.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "set_cookie_jar", Title: "Enable or disable automatic Cookie Jar",
		Description: "Toggle VEXAR's shared Cookie Jar injection/capture across outbound tools. Requires read-and-test access.",
		InputSchema: obj(map[string]any{"enabled": map[string]any{"type": "boolean"}}, "enabled"), Annotations: recorder,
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
		Name: "fuzz_websocket", Title: "Fuzz open WebSocket session",
		Description: "Sequentially send a batch of text or binary base64 payloads on an open in-scope WebSocket session. Requires read-and-test access and reserves request budget per payload.",
		InputSchema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"},
			"opcode":     map[string]any{"type": "string", "enum": []string{"text", "binary"}},
			"payloads":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"delay_ms":   map[string]any{"type": "integer"},
		}, "session_id", "payloads"), Annotations: prober,
	},
	{
		Name: "run_auth_compare", Title: "Compare multi-role authorization matrix",
		Description: "Replay captured HTTP flows under alternative cookies, Authorization headers, custom headers, or unauthenticated state to surface BOLA/IDOR/BAC vulnerabilities using JSON-structural & status comparison.",
		InputSchema: obj(map[string]any{
			"flow_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"roles": map[string]any{"type": "array", "items": obj(map[string]any{
				"name":            map[string]any{"type": "string"},
				"cookie":          map[string]any{"type": "string"},
				"authorization":   map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object"},
				"strip_headers":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"unauthenticated": map[string]any{"type": "boolean"},
			}, "name")},
		}, "flow_ids", "roles"), Annotations: prober,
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
		Name: "jwt_crack_hmac", Title: "Test candidate HMAC secrets for JWT",
		Description: "Test candidate HMAC secrets (or built-in common weak secrets when omitted) offline against an HS256/HS384/HS512 JWT.",
		InputSchema: obj(map[string]any{
			"token":      map[string]any{"type": "string"},
			"candidates": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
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
		Name: "list_bchecks", Title: "List saved active BCheck templates",
		Description: "List configured declarative YAML/JSON active BCheck rules registered in VEXAR.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "save_bchecks", Title: "Save active BCheck YAML rules",
		Description: "Parse and install declarative YAML/JSON BCheck rules for subsequent active scans. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"yaml_source": map[string]any{"type": "string"},
			"append":      map[string]any{"type": "boolean"},
		}, "yaml_source"), Annotations: recorder,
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
		Name: "site_scan", Title: "Active-scan all captured endpoints on a host",
		Description: "Run active vulnerability probes across captured in-scope endpoints for a target host. Requires read-and-test access.",
		InputSchema: obj(map[string]any{
			"host":           map[string]any{"type": "string"},
			"aggressive":     map[string]any{"type": "boolean"},
			"plus":           map[string]any{"type": "boolean"},
			"include_unsafe": map[string]any{"type": "boolean"},
			"skip_query":     map[string]any{"type": "boolean"},
			"skip_body":      map[string]any{"type": "boolean"},
			"skip_json":      map[string]any{"type": "boolean"},
		}, "host"), Annotations: prober,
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
		Name: "ws_intercept", Title: "Inspect or control WebSocket frame interception",
		Description: "Toggle live WebSocket frame interception, list held frames, or forward/drop a held frame.",
		InputSchema: obj(map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"status", "enable", "disable", "list", "forward", "drop"}},
			"frame_id":    map[string]any{"type": "integer"},
			"opcode":      map[string]any{"type": "string", "enum": []string{"text", "binary"}},
			"text":        map[string]any{"type": "string"},
			"data_base64": map[string]any{"type": "string"},
		}, "action"), Annotations: recorder,
	},
	{
		Name: "intruder_stop", Title: "Stop a running Intruder attack",
		Description: "Cancel any currently running Intruder fuzzing campaign. Requires read-and-test access.",
		InputSchema: obj(map[string]any{}), Annotations: recorder,
	},
}
