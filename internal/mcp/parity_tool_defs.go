package mcp

// Desktop-parity tool definitions: actions exposed to MCP clients.
// They are appended after the core registry so the catalog stays readable.

func init() {
	toolDefs = append(toolDefs, parityToolDefs...)
}

var parityToolDefs = []tool{
	{
		Name: "start_crawl_audit", Title: "Start a full Crawl & Audit workflow",
		Description: "Crawl a seed URL with the desktop Crawl & Audit engine and queue every discovered endpoint for active scanning. Unlike start_site_scan (captured flows only), this performs a fresh crawl with optional headless browser rendering, robots.txt parsing and static-asset skipping.",
		InputSchema: obj(map[string]any{
			"seed_url":            map[string]any{"type": "string", "description": "Absolute http(s) URL to crawl."},
			"task_id":             map[string]any{"type": "string"},
			"max_depth":           map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
			"max_pages":           map[string]any{"type": "integer", "minimum": 1, "maximum": 5000},
			"concurrency":         map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
			"rate_limit_ms":       map[string]any{"type": "integer", "minimum": 0, "maximum": 60000},
			"use_browser":         map[string]any{"type": "boolean", "description": "Render pages in headless Chromium to discover JS-driven routes."},
			"auto_browser":        map[string]any{"type": "boolean", "description": "Use the browser only when static HTML yields nothing."},
			"parse_robots":        map[string]any{"type": "boolean"},
			"skip_static":         map[string]any{"type": "boolean"},
			"exclude_patterns":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"submit_forms":        map[string]any{"type": "boolean", "description": "Replay discovered HTML forms (GET and POST) so the crawl reaches form-only endpoints. Destructive forms are skipped unless submit_unsafe_forms is true."},
			"submit_unsafe_forms": map[string]any{"type": "boolean", "description": "Also submit state-changing forms (delete, logout, payment). Off by default."},
			"submit_files":        map[string]any{"type": "boolean", "description": "Include file inputs in multipart submissions with a harmless placeholder."},
			"max_forms":           map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"form_marker":         map[string]any{"type": "string"},
			"fetch_scripts":       map[string]any{"type": "boolean", "description": "Fetch same-origin JS bundles and mine them for API routes (default true)."},
			"max_scripts":         map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			"resume_urls":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Frontier from a previous crawl run; in-scope URLs are re-enqueued so a stopped crawl continues instead of restarting."},
			"site_options":        map[string]any{"type": "object", "description": "Scan options forwarded to the audit phase (aggressive, plus, maxParams, enabledChecks, ...)."},
		}, "seed_url"), Annotations: prober,
	},
	{
		Name: "control_crawl_audit", Title: "Pause, resume, stop or proceed Crawl & Audit",
		Description: "Control the active Crawl & Audit run. 'proceed' moves from the crawl phase into the audit phase when crawling has finished.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"pause", "resume", "stop", "proceed"}},
		}, "action"), Annotations: recorder,
	},
	{
		Name: "get_crawl_audit_state", Title: "Read Crawl & Audit state",
		Description: "Return the active Crawl & Audit task id, phase (idle/crawling/paused/auditing/completed/stopped/error), seed URL and host.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "run_idor_probe", Title: "Run an IDOR probe across captured flows",
		Description: "Replay selected flows with mutated object identifiers and compare responses to find broken object-level authorization. Results arrive as findings.",
		InputSchema: obj(map[string]any{
			"flow_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Captured flow IDs to probe."},
		}, "flow_ids"), Annotations: prober,
	},
	{
		Name: "jwt_crack_hmac", Title: "Crack a JWT HMAC secret from candidates",
		Description: "Test candidate secrets against an HS256/384/512 token. Pair with jwt_attack_variants and jwt_sign to demonstrate full token forgery.",
		InputSchema: obj(map[string]any{
			"token":      map[string]any{"type": "string"},
			"candidates": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}, "token", "candidates"), Annotations: prober,
	},
	{
		Name: "jwks_to_pem", Title: "Convert a JWKS document to PEM public keys",
		Description: "Parse a JWKS (or single JWK) and return PEM-encoded public keys for offline signature verification or key-confusion tests.",
		InputSchema: obj(map[string]any{
			"input": map[string]any{"type": "string", "description": "JWKS JSON, a single JWK object, or a base64 body."},
		}, "input"), Annotations: readOnly,
	},
	{
		Name: "record_login", Title: "Log in and store the session in the Cookie Jar",
		Description: "Fetch a login page, fill its form with the given credentials (hidden CSRF fields are preserved), submit it, and store the resulting cookies in the Cookie Jar. After this, crawler, scanner, Intruder and Repeater requests are authenticated. Field names are auto-detected unless supplied.",
		InputSchema: obj(map[string]any{
			"url":            map[string]any{"type": "string", "description": "Absolute login page URL."},
			"username":       map[string]any{"type": "string"},
			"password":       map[string]any{"type": "string"},
			"username_field": map[string]any{"type": "string"},
			"password_field": map[string]any{"type": "string"},
			"extra_fields":   map[string]any{"type": "object", "description": "Additional form values (e.g. a TOTP or remember-me flag)."},
			"store_in_jar":   map[string]any{"type": "boolean", "description": "Store cookies in the Cookie Jar (default true)."},
			"follow_login":   map[string]any{"type": "boolean", "description": "Follow the post-login redirect once to check success (default true)."},
		}, "url", "username", "password"), Annotations: prober,
	},
	{
		Name: "connect_websocket", Title: "Connect to an arbitrary WebSocket endpoint",
		Description: "Open a WebSocket connection initiated by VEXAR to any ws(s) or http(s) URL, with optional extra headers. The connection is captured as a session so frames can be inspected, replayed and fuzzed.",
		InputSchema: obj(map[string]any{
			"url":     map[string]any{"type": "string", "description": "ws://, wss://, http:// or https:// URL."},
			"headers": map[string]any{"type": "object", "description": "Extra handshake headers (Origin, Authorization, Cookie, ...)."},
		}, "url"), Annotations: prober,
	},
	{
		Name: "disconnect_websocket", Title: "Disconnect a VEXAR-initiated WebSocket",
		Description: "Close a connection opened with connect_websocket.",
		InputSchema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"},
		}, "session_id"), Annotations: recorder,
	},
	{
		Name: "replay_websocket_frame", Title: "Replay a captured WebSocket frame (optionally edited)",
		Description: "Send-to-Repeater for WebSockets: replay one captured frame into its live session, optionally with edited text/data or a replace_from/replace_to substitution. Use it to test a captured message under modified input.",
		InputSchema: obj(map[string]any{
			"session_id":   map[string]any{"type": "integer"},
			"index":        map[string]any{"type": "integer", "minimum": 0, "description": "Frame index within the session."},
			"text":         map[string]any{"type": "string", "description": "Replacement payload text."},
			"data_base64":  map[string]any{"type": "string", "description": "Replacement payload (base64)."},
			"opcode":       map[string]any{"type": "string", "enum": []string{"text", "binary"}},
			"replace_from": map[string]any{"type": "string"},
			"replace_to":   map[string]any{"type": "string"},
		}, "session_id", "index"), Annotations: prober,
	},
	{
		Name: "list_ws_intercept_queue", Title: "List held WebSocket intercept frames",
		Description: "Return frames currently held by WebSocket Intercept, with ids for resolve_ws_intercept.",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "resolve_ws_intercept", Title: "Forward or drop a held WebSocket frame",
		Description: "Forward a held frame (optionally edited via text/data_base64/opcode) or drop it.",
		InputSchema: obj(map[string]any{
			"id":          map[string]any{"type": "integer"},
			"action":      map[string]any{"type": "string", "enum": []string{"forward", "drop"}},
			"opcode":      map[string]any{"type": "string", "enum": []string{"text", "binary"}},
			"text":        map[string]any{"type": "string"},
			"data_base64": map[string]any{"type": "string"},
		}, "id", "action"), Annotations: recorder,
	},
	{
		Name: "send_ws_batch", Title: "Send a WebSocket frame batch or fuzz series",
		Description: "Send many WebSocket messages in one call. With template set, each payload replaces the {{PAYLOAD}} token in the template (batch fuzz); otherwise payloads are sent verbatim.",
		InputSchema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"},
			"opcode":     map[string]any{"type": "string", "enum": []string{"text", "binary", "ping", "pong"}},
			"payloads":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"template":   map[string]any{"type": "string", "description": "Optional message template containing {{PAYLOAD}}."},
			"delay_ms":   map[string]any{"type": "integer", "minimum": 0, "maximum": 60000},
		}, "session_id", "payloads"), Annotations: prober,
	},
	{
		Name: "site_scan_from_schema", Title: "Queue a site scan from an OpenAPI or GraphQL schema",
		Description: "Turn a spec into audit targets and queue them for scanning, giving an API-first path into active testing.",
		InputSchema: obj(map[string]any{
			"schema_json":  map[string]any{"type": "string"},
			"is_graphql":   map[string]any{"type": "boolean"},
			"endpoint_url": map[string]any{"type": "string"},
			"options":      map[string]any{"type": "object"},
		}, "schema_json"), Annotations: prober,
	},
	{
		Name: "export_har", Title: "Export captured history as HAR",
		Description: "Write every captured flow as a HAR archive to path, or return the HAR document inline when path is omitted (bounded by max_bytes).",
		InputSchema: obj(map[string]any{
			"path":      map[string]any{"type": "string", "description": "Destination file. Omit to return the HAR inline."},
			"max_bytes": map[string]any{"type": "integer", "minimum": 1, "maximum": 8388608, "description": "Inline size cap (default 1 MiB)."},
		}), Annotations: readOnly,
	},
	{
		Name: "import_har", Title: "Import a HAR archive",
		Description: "Load flows from a HAR file on disk or an inline HAR document. Replaces the current captured history, matching the desktop Import HAR action.",
		InputSchema: obj(map[string]any{
			"path": map[string]any{"type": "string"},
			"har":  map[string]any{"type": "string", "description": "Inline HAR JSON. Supply exactly one of path or har."},
		}), Annotations: recorder,
	},
	{
		Name: "save_project", Title: "Save the workspace to a project file",
		Description: "Persist flows, rules, findings, scope and scan state to a .vexar.db (SQLite), .vexar.gz or .json project at path.",
		InputSchema: obj(map[string]any{
			"path": map[string]any{"type": "string"},
		}, "path"), Annotations: recorder,
	},
	{
		Name: "load_project", Title: "Load a project file into the workspace",
		Description: "Replace the current workspace with a saved project. Destructive to unsaved state: requires confirm=true.",
		InputSchema: obj(map[string]any{
			"path":    map[string]any{"type": "string"},
			"confirm": map[string]any{"type": "boolean", "description": "Must be true; loading replaces the workspace."},
		}, "path", "confirm"), Annotations: prober,
	},
	{
		Name: "generate_csrf_poc", Title: "Generate a CSRF proof-of-concept page",
		Description: "Build a self-contained HTML PoC that re-issues a captured request cross-site: a real form for GET/form/multipart requests, a fetch snippet for JSON bodies. Analysis only; it sends nothing.",
		InputSchema: obj(map[string]any{
			"flow_id":     map[string]any{"type": "integer"},
			"auto_submit": map[string]any{"type": "boolean", "description": "Include a script that submits immediately."},
		}, "flow_id"), Annotations: readOnly,
	},
	{
		Name: "get_engagement_summary", Title: "Get compact engagement summary",
		Description: "Return a single-call overview of scope, captured traffic hosts, findings by severity, active background tasks, OAST status/hits, and authentication session health (401/403/login-redirect detection).",
		InputSchema: obj(map[string]any{}), Annotations: readOnly,
	},
	{
		Name: "replay_with_role", Title: "Replay a flow with a different role or stripped auth",
		Description: "Replay a captured flow with replaced Cookie/Authorization/headers or strip_auth=true and return status, byte delta, JSON key diff, and access-control suspicion.",
		InputSchema: obj(map[string]any{
			"flow_id":       map[string]any{"type": "integer"},
			"role_name":     map[string]any{"type": "string"},
			"cookie":        map[string]any{"type": "string"},
			"authorization": map[string]any{"type": "string"},
			"headers":       map[string]any{"type": "object"},
			"strip_auth":    map[string]any{"type": "boolean"},
		}, "flow_id"), Annotations: prober,
	},
	{
		Name: "fuzz_parameter", Title: "Fuzz one parameter with catalog payloads",
		Description: "Locate param_name in location (query, form, json, header, cookie), mark §...§ automatically, pick matching catalog lists + context encoder, and start an Intruder attack.",
		InputSchema: obj(map[string]any{
			"flow_id":      map[string]any{"type": "integer"},
			"location":     map[string]any{"type": "string", "enum": []string{"query", "form", "json", "header", "cookie"}},
			"param_name":   map[string]any{"type": "string"},
			"vuln_classes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"payload_refs": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"safety_max":   map[string]any{"type": "string", "enum": []string{"safe", "intrusive", "aggressive"}},
			"vars":         map[string]any{"type": "object"},
			"auto_encode":  map[string]any{"type": "boolean"},
		}, "flow_id", "param_name"), Annotations: prober,
	},
}
