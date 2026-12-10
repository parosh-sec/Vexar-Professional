# VEXAR MCP Tool Catalog

> Generated from the MCP registry (`internal/mcp`). Do not edit by hand.
> Regenerate with `go run ./cmd/mcpdoc`.

**113 tools** — every one has a handler and is covered by the registry contract test.

| Tool | Access | Description |
|---|---|---|
| `add_finding` | write | Add an issue you found to VEXAR's Findings, marked as from AI, for the user to review. Include the evidence: which flows, what you changed and what the response showed. |
| `add_rule` | write | Add, enable, disable, remove, or clear HTTP/WebSocket Match & Replace rules (action defaults to 'add'). Requires read-and-test access. |
| `add_scope_rule` | write | Add, remove, or clear target host, wildcard, or URL prefix scope rules (and optionally toggle scope enforcement). Requires AllowScopeMutation (or AllowAllScope) and read-and-test access. |
| `add_to_organizer` | write | Save a captured HTTP flow into Organizer for manual follow-up or reporting. Requires read-and-test access. |
| `annotate_flow` | write | Set a comment and color on a captured request in Proxy History. Requires read-and-test access. |
| `browser_verify` | write | Launch headless Chromium routed through VEXAR against an in-scope URL (GET or auto-submitted POST form_fields), capturing alert/confirm/prompt dialogs, CSP/console violations, runtime DOM-XSS source->sink flows, and DOM snippet. |
| `compare_flows` | read | Compare the request or response bytes between flow_a and flow_b using line, word, or byte granularity. |
| `configure_proxy` | write | Read current listener, upstream proxy, and interception state, or set upstream_proxy (http/https/socks5 URL or '' to clear), insecure_upstream, intercept_requests, or intercept_responses. Mutations require read-and-test access and AllowScopeMutation (or AllowAllScope). |
| `confirm_differential` | read | Compare a probe flow against its baseline and report whether a pattern appears only in the probe. This is the false-positive gate for stored/reflected markers (for example 'solved' inside 'is-notsolved') and for evidence quoted in findings. |
| `connect_websocket` | write | Open a WebSocket connection initiated by VEXAR to any ws(s) or http(s) URL, with optional extra headers. The connection is captured as a session so frames can be inspected, replayed and fuzzed. |
| `control_crawl_audit` | write | Control the active Crawl & Audit run. 'proceed' moves from the crawl phase into the audit phase when crawling has finished. |
| `control_crawl_task` | write | Read live crawl progress or pause/resume/stop/clear a crawler task. |
| `control_discovery_task` | write | Read live content discovery probe counts or pause/resume/stop/clear a discovery task. |
| `control_intruder_run` | write | Manage lifecycle of any concurrent Intruder run by run_id. |
| `control_scan` | write | Inspect running scan jobs or pause/resume/stop active request scans or site scans. |
| `correlate_intruder_oast` | read | Join an Intruder run's payloads with collected OAST interactions. When a callback host or correlation ID appears in a payload, the target executed that payload out of band — the strongest confirmation for blind SSRF, XXE, SQLi and Log4Shell. Poll OAST first; interactions may take a few seconds. |
| `create_repeater_tab` | write | Copy a captured in-scope request into a Repeater tab. Requires read-and-test access. |
| `decode_jwt` | read | Decode a JWT header, payload claims, algorithm, and signature presence. |
| `disconnect_websocket` | write | Close a connection opened with connect_websocket. |
| `export_har` | read | Write every captured flow as a HAR archive to path, or return the HAR document inline when path is omitted (bounded by max_bytes). |
| `export_scan_report` | read | Export all recorded VEXAR scanner findings in markdown, html, or sarif format. |
| `extract_attack_surface` | read | Deterministically parse HTML forms (action, method, inputs, CSRF indicators), URL/JSON/form parameters, JS fetch/axios/XHR API routes, and secret indicators from captured flows. |
| `extract_target_discovery` | read | Mine captured traffic for deduplicated API routes, secrets/tokens, and interesting HTML/JS comments. |
| `filter_intruder_results` | read | Search across all retained Intruder payloads, Request/Response raw bodies, extracted values, grep matches, and status expressions (e.g. '200, 3xx, !404'). |
| `fuzz_parameter` | write | Locate param_name in location (query, form, json, header, cookie), mark §...§ automatically, pick matching catalog lists + context encoder, and start an Intruder attack. |
| `generate_csrf_poc` | read | Build a self-contained HTML PoC that re-issues a captured request cross-site: a real form for GET/form/multipart requests, a fetch snippet for JSON bodies. Analysis only; it sends nothing. |
| `get_capabilities` | read | Return the running version, access level, live scope, session state, OAST status and the exact number of callable tools. Set include_tools=true to list every advertised tool with its access level and title. Use this first when you need to know what the server can do right now. |
| `get_crawl_audit_state` | read | Return the active Crawl & Audit task id, phase (idle/crawling/paused/auditing/completed/stopped/error), seed URL and host. |
| `get_crawl_entries` | read | Page live crawl visits or pass entry_id to inspect full raw HTTP request and response. |
| `get_discovery_entries` | read | List discovered hits or all probes, or pass entry_id to inspect raw HTTP request/response. |
| `get_engagement_summary` | read | Return a single-call overview of scope, captured traffic hosts, findings by severity, active background tasks, OAST status/hits, and authentication session health (401/403/login-redirect detection). |
| `get_flow` | read | Read a flow as display text. Bodies may be decoded, summarized or truncated; use get_flow_bytes for exact captured bytes. |
| `get_flow_bytes` | read | Read a bounded byte chunk from the original captured request or response, returned as base64. Supports binary content and paging past get_flow's text limit. Raw bytes are unavailable while credential masking is enabled. |
| `get_intruder_flow` | read | Inspect the full HTTP request and response headers/body for a specific Intruder result index (identified via get_intruder_results). Secrets are masked when enabled. |
| `get_intruder_payload_list` | read | Return one catalog payload list by id, optionally resolving {{OAST}}/{{ATTACKER_HOST}}/{{TARGET_HOST}}/{{TARGET_EMAIL}} placeholders against supplied vars. Unresolved payloads are skipped and reported. |
| `get_intruder_results` | read | Inspect status and responses of an Intruder run (or set list_runs=true to list all concurrent runs). Supports filtering by only_matched, only_changed (status or body length delta), status codes, and run_id. |
| `get_repeater_tab` | read | Read the editable request and latest response from a Repeater tab. Secrets are masked when enabled. |
| `get_scan_traffic` | read | List active scanner probes sent by Request Scans or Site Audits, or pass entry_id to inspect full Request/Response. |
| `get_scope` | read | Show the user's targets, structured include/exclude scope rules, your access level, and how many requests you have left. |
| `get_session_state` | read | Read whether VEXAR's automatic Cookie Jar is active along with stored cookies and configured session handling rules. |
| `get_sitemap` | read | The endpoints observed through the proxy, as a tree per host, with the last method and status seen and how many times each path was hit. |
| `get_tamper_script` | read | Retrieve the current JavaScript tamper script applied to proxied and sent HTTP traffic. |
| `get_websocket_frame_bytes` | read | Read a bounded base64 chunk of one captured frame, including binary data. Unavailable while credential masking is enabled; large frames report truncation. |
| `get_websocket_frames` | read | Read a page of frames from one captured WebSocket session. Binary payloads are summarized; text frames are masked when credential masking is enabled. |
| `get_websocket_handshake` | read | Return the WebSocket handshake request as sent upstream (after Match & Replace rules) and the server's response for a captured session. Use it to verify header manipulation, Origin/auth checks or upgrade rejection. |
| `grep_flows` | read | Search decoded request/response headers and bodies across captured flows using regex or literal text, returning exact matching line numbers and bounded snippets. |
| `import_graphql` | write | Parse a GraphQL __schema introspection JSON document into query/mutation/subscription requests and optionally open Repeater tabs. |
| `import_har` | write | Load flows from a HAR file on disk or an inline HAR document. Replaces the current captured history, matching the desktop Import HAR action. |
| `import_openapi` | write | Parse an OpenAPI 3.x or Swagger 2.0 JSON specification into HTTP/1.1 request seeds and optionally open them as Repeater tabs. |
| `intercept_control` | write | Inspect and drive Proxy Intercept. Actions: status/list, forward (id, optional raw/raw_base64), drop (id), forward_all, set_enabled, arm (flow_id pauses every future request with that shape), armed_list, cancel_armed (host, path), rules_get, rules_set (rules array), responses_get, responses_set. Mutations require read-and-test access. |
| `intruder_stop` | write | Cancel an active Intruder fuzzing campaign (pass run_id to target one specific concurrent attack, or omit to stop current attacks). Requires read-and-test access. |
| `jwks_to_pem` | read | Parse a JWKS (or single JWK) and return PEM-encoded public keys for offline signature verification or key-confusion tests. |
| `jwt_attack_variants` | read | Generate alg=none, empty-secret, kid traversal, and optional RS->HS key-confusion variants for a JSON Web Token. |
| `jwt_crack_hmac` | write | Test candidate secrets against an HS256/384/512 token. Pair with jwt_attack_variants and jwt_sign to demonstrate full token forgery. |
| `jwt_sign` | read | Build and sign a JWT from raw JSON header/payload objects using HS256, HS384, HS512, or unsigned alg=none. |
| `jwt_verify` | read | Verify an HS256/HS384/HS512 JSON Web Token signature against a candidate secret. |
| `list_findings` | read | List tested issues and active scan leads by default (excluding passive observations). Set kind to issue, lead, observation, or all to filter explicitly. Results are paginated and include severity, status, occurrence count and flow ID. |
| `list_flows` | read | List HTTP(S) transactions captured by VEXAR, newest first: ID, method, URL, status, size and type. Use filter to narrow by method, host or path (and bodies with search_bodies). |
| `list_intruder_payloads` | read | Browse the built-in payload catalog with metadata: category, subcategory, vuln class, supported contexts, safety tier, required placeholders and payload count. Filter by category/subcategory/context/safety/query. Does not return full payload bodies. |
| `list_organizer_items` | read | List flows and endpoints bookmarked into VEXAR's Organizer with status, priority, and tester notes. |
| `list_repeater_tabs` | read | Show open Repeater tabs, their targets and send counts. |
| `list_rules` | read | Inspect all active and disabled HTTP Match & Replace rules applied by the proxy and outbound tools. |
| `list_websocket_sessions` | read | List captured WebSocket connections, their state, and frame counts. |
| `list_ws_intercept_queue` | read | Return frames currently held by WebSocket Intercept, with ids for resolve_ws_intercept. |
| `load_project` | write | Replace the current workspace with a saved project. Destructive to unsaved state: requires confirm=true. |
| `manage_bchecks` | write | Read configured BCheck rules, validate BCheck YAML, or install BCheck rules cleanly. |
| `manage_live_audit` | write | Live audit tasks continuously audit captured flows matching a tools/URL scope (deduplicated by method+path+parameters when enabled). Actions: list, create (config: name, toolsScope [proxy,repeater,intruder], urlScopeMode [everything,scope,custom], customHosts, dedup, options {aggressive,plus,skipQuery,skipBody,skipJson,rateLimitMs,maxRequests,enabledChecks,poolId}), pause, resume, stop, delete, items. Mutations require read-and-test access. |
| `manage_oast_local` | write | Run or inspect the air-gap OAST callback server and configure remote OAST. Actions: status (local listener plus responder), start (config with httpAddr, dnsAddr, statusCode, headers, body), stop, responder_get, responder_set (config), configure (server_url, token, auto_poll). Mutations require read-and-test access. |
| `manage_organizer` | write | Manage bookmarked organizer items beyond add/list. Actions: list, update (item object with id), delete (id), clear. Mutations require read-and-test access. |
| `manage_proxy` | write | Inspect or change the local proxy runtime. Actions: info (CA, trust, network, listeners, performance), install_ca, export_ca, regenerate_ca, listeners, listener_start (addr, invisible, enable_http2), listener_stop (addr), network_get, network_set (settings), performance_get, performance_set (settings), performance_preset (preset). Mutations require read-and-test access. |
| `manage_repeater` | write | Manage repeater tab lifecycle. Actions: list, close (id), abort (id), abort_all, send_group (ids, in_parallel). Mutations require read-and-test access. |
| `manage_scan_config` | write | Read or write scanner configuration. Actions: profiles, profile_save (profile object with name and options), profile_delete (name), pools_get, pools_set (pools array), rules_get, rules_set (rules array), defaults_get, defaults_set (options object), retention_get, retention_set (retention). Mutations require read-and-test access. |
| `manage_scripts` | write | Read or change in-process scripting. Actions: bambda_list, bambda_set (rules array), bambda_validate (filter, columns), tamper_get, tamper_set (script), tamper_enable (enabled), tamper_logs, tamper_clear_logs, tamper_test, library_get, library_set (library array). Mutations require read-and-test access. |
| `manage_sequencer` | write | Drive the token sequencer. Actions: status, analyze, start_live (raw request, protocol, extract_mode/param/target, count, concurrency), stop, clear, import (samples_text, append_existing), extract_history (flow_ids, extract settings), export (format json\|csv). Mutations require read-and-test access. |
| `manage_session_rules` | write | List, add, enable, disable, remove, replace, or clear persistent session handling rules (auto-CSRF/re-login macros triggered before_send or on_status across Repeater/Intruder/MCP). Mutations require read-and-test access. |
| `manage_wordlists` | read | Inspect and read local wordlist data. Actions: roots (allowed roots plus detected SecLists folders), presets (built-in Intruder payload presets and counts), read (path inside an allowed root, max_lines up to 5000), detect. Use search_wordlists to search file names. |
| `oast_clear_interactions` | write | Clear all recorded out-of-band interactions. Requires read-and-test access. |
| `oast_generate_payload` | write | Generate a unique DNS/HTTP/HTTPS callback domain (using OAST) for blind vulnerability detection (e.g. blind SSRF, XXE, blind SQLi, command injection DNS exfiltration). Any interaction received will be correlated by its identifier. |
| `oast_get_interactions` | read | Query captured out-of-band DNS queries and HTTP/HTTPS callbacks received by the OAST server. Returns timestamps, client IPs, protocols, and raw query/request details. |
| `oast_poll` | read | Trigger an immediate OAST poll, inspect OAST configuration/status, or list generated OAST callback domains. |
| `plan_scan` | read | Compute the insertion points, applicable checks and estimated request count for one captured flow (flow_id) or a raw request (raw + scheme + host). Sends nothing. Use it to approve scope and cost, then call start_active_scan. |
| `preview_payload_resolution` | read | Expand payload_refs exactly as start_intruder_attack would: reports payload counts, resolved samples, skipped payloads and unresolved placeholders before anything is sent. |
| `record_login` | write | Fetch a login page, fill its form with the given credentials (hidden CSRF fields are preserved), submit it, and store the resulting cookies in the Cookie Jar. After this, crawler, scanner, Intruder and Repeater requests are authenticated. Field names are auto-detected unless supplied. |
| `replay_websocket_frame` | write | Send-to-Repeater for WebSockets: replay one captured frame into its live session, optionally with edited text/data or a replace_from/replace_to substitution. Use it to test a captured message under modified input. |
| `replay_with_role` | write | Replay a captured flow with replaced Cookie/Authorization/headers or strip_auth=true and return status, byte delta, JSON key diff, and access-control suspicion. |
| `resolve_ws_intercept` | write | Forward a held frame (optionally edited via text/data_base64/opcode) or drop it. |
| `run_auth_compare` | write | Replay captured HTTP flows under alternative cookies, Authorization headers, custom headers, or unauthenticated state to surface BOLA/IDOR/BAC vulnerabilities using JSON-structural & status comparison. |
| `run_idor_probe` | write | Replay selected flows with mutated object identifiers and compare responses to find broken object-level authorization. Results arrive as findings. |
| `run_passive_audit` | read | Analyze captured traffic against passive checks and custom rules, optionally extracting secrets/endpoints. |
| `run_session_macro` | write | Run a sequence of HTTP macro steps, extract response variables, and substitute them into an optional target HTTP request. |
| `save_project` | write | Persist flows, rules, findings, scope and scan state to a .vexar.db (SQLite), .vexar.gz or .json project at path. |
| `search_history` | read | Page captured exchanges using method, HTTPQL query, JavaScript Bambda expression, custom columns, deduplication, scope, text, status, length, duration, MIME, extension, parameter, and annotation filters. Returns structured entries with stable flow IDs. |
| `search_wordlists` | read | Inspect built-in Content Discovery presets or search local SecLists wordlist files. |
| `send_race_group` | write | Dispatch multiple HTTP requests simultaneously to exploit race conditions, TOCTOU vulnerabilities, or limit overruns. Supports HTTP/2 single-packet attack (multiplexed streams with synchronized final TCP frames) and HTTP/1.1 barrier synchronization. Each target is scope-checked and counts against the request budget. |
| `send_repeater_tab` | write | Send an in-scope Repeater request with optional protocol/redirect/header overrides, save its response in the tab and Proxy History, and count it against the MCP request budget. |
| `send_request` | write | Send an HTTP/1.1, HTTP/2, or raw TCP socket request to an in-scope target and return the response. Recorded in VEXAR's history marked as sent by AI. Supply raw (text) or raw_base64 (exact binary/malformed bytes). Supports preserve_cl for smuggling/duplicate Content-Length tests, follow_redirects, skip_middleware, and compare_to_flow_id for instant baseline anomaly diffing. Keep [[VEXAR_SECRET_n]] placeholders as they are. DELETE is refused unless allowed in VEXAR's AI settings. |
| `send_websocket_frame` | write | Inject a text or binary frame into an open, in-scope WebSocket session. Requires read-and-test access and counts against session budget. |
| `send_ws_batch` | write | Send many WebSocket messages in one call. With template set, each payload replaces the {{PAYLOAD}} token in the template (batch fuzz); otherwise payloads are sent verbatim. |
| `sequencer_analyze` | read | Analyze token samples (provided directly or extracted from Proxy History flow_ids) for Shannon entropy, duplicates, charset, monobit/runs balance, and chi-squared uniformity with explicit sample-size confidence and limitations. |
| `set_cookie_jar` | write | Toggle VEXAR's shared Cookie Jar injection/capture, write cookies into it (authenticated crawling/scanning), or clear it. Requires read-and-test access. |
| `set_finding_status` | write | Set a finding to new, confirmed, resolved, or false positive. Requires read-and-test access. |
| `set_tamper_enabled` | write | Toggle the JS Tamper hook on or off cleanly. |
| `set_tamper_script` | write | Configure or update the JavaScript tamper script. The script can inspect and modify request/response headers, body, or drop requests. Compiles and validates syntax before saving. |
| `site_scan_from_schema` | write | Turn a spec into audit targets and queue them for scanning, giving an API-first path into active testing. |
| `start_active_scan` | write | Run VEXAR's active vulnerability scanner against one captured in-scope flow. |
| `start_crawl_audit` | write | Crawl a seed URL with the desktop Crawl & Audit engine and queue every discovered endpoint for active scanning. Unlike start_site_scan (captured flows only), this performs a fresh crawl with optional headless browser rendering, robots.txt parsing and static-asset skipping. |
| `start_crawl_task` | write | Launch HTTP Spider, headless Browser (CDP) crawl, or zero-request Passive History crawl against an in-scope seed URL. |
| `start_discovery_task` | write | Run soft-404 calibrated directory & endpoint discovery using built-in presets, SecLists paths, or custom paths. |
| `start_intruder_attack` | write | Full Intruder control: either supply raw template with marker pairs (default '§') OR pass from_flow_id (+ optional selections substrings to wrap in '§...§'), configure payload lists or generator specs (numbers/char_blocks/brute_force/processors), threads, delay, grep_match/extract_grep, and launch against an in-scope target. Syncs live to VEXAR Intruder UI. |
| `start_site_scan` | write | Preview captured scan plan (plan_only=true) or start a rate-limited site audit on an authorized target host. |
| `transform_data` | read | Losslessly run chained encoding, compression, or hashing transformations (url_encode, url_decode, base64_encode, base64_decode, base64url_encode, base64url_decode, hex_encode, hex_decode, html_encode, html_decode, gzip_compress, gzip_decompress, md5, sha1, sha256, hmac_sha256, json_escape, unicode_escape). |
| `update_repeater_request` | write | Replace a tab's raw request and optionally its target. Sending is separate. Requires read-and-test access. |
| `verify_intruder_result` | write | Replay one Intruder result request in VEXAR's headless browser and report dialogs, DOM-XSS findings, console errors and CSP violations. A dialog or DOM finding upgrades a reflected payload to a confirmed XSS. Cookies and form fields are carried over from the captured request. |
