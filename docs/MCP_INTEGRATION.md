# VEXAR MCP

VEXAR exposes captured HTTP traffic, findings, Repeater tabs, Intruder, and WebSocket frames to MCP clients. It can also send targeted requests, run Intruder attacks, and configure targets, rules, and global proxy settings when the operator enables **Read and test**.

## Start the server

Open **MCP** in VEXAR and enable the server. It listens on `127.0.0.1:8765/mcp` by default and requires a bearer token. The settings file is `~/.vexar/mcp.json` (mode `0600`). The default permission is **Read only**, with credential masking off. Add target hosts in **Scanner → Targets** before allowing network actions.

The `mcp-stdio` command is a local bridge to the running VEXAR application. It reads the current address and token from the settings file. VEXAR must remain open with MCP enabled.

## Connect a client

Use the absolute VEXAR executable path shown in the MCP screen if `vexar` is not on `PATH`.

### Codex CLI and IDE

Run the command displayed in **MCP → Client Setup**. Its form is:

```sh
codex mcp add vexar -- /absolute/path/to/vexar mcp-stdio
codex mcp list
```

The CLI and IDE share MCP configuration. The stdio bridge keeps the bearer token out of Codex configuration. See the [Codex MCP documentation](https://developers.openai.com/codex/mcp).

### Claude Code and Claude Desktop

The MCP screen provides a Claude Code registration command. It contains the bearer token; treat the copied command as a credential. Claude Desktop can be configured from the MCP screen, or with a standard `mcpServers.vexar` stdio entry using the VEXAR executable and `mcp-stdio` argument.

### OpenCode and other local clients

The MCP screen provides a local `opencode.json` entry and an optional remote HTTP entry. Prefer local stdio when the client runs on the same computer. Other clients can use the same executable with the `mcp-stdio` argument or connect to the loopback HTTP endpoint with the token.

### ChatGPT

ChatGPT cannot connect directly to a local loopback MCP server. A supported ChatGPT workspace can use [Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) with the VEXAR stdio command shown in the MCP screen, then add that tunnel as a custom MCP server. Tunnel setup and the ChatGPT workspace connection happen outside VEXAR. This repository does not provision a tunnel or publish a ChatGPT plugin automatically.

## Permissions, Budgets & Full Raw Automation

- **Read only:** Clients can read captured traffic, findings, scope, Repeater tabs, Organizer bookmarks, Match & Replace rules, Session/Cookie Jar state, and WebSocket frames. They cannot mutate state, open network listeners, or send requests.
- **Read and test:** Clients can send targeted requests, Repeater tabs, auth comparisons, race attacks, and Intruder fuzzing runs against in-scope targets. Session request budgets default to `500` and can be raised (`2,500`, `10,000`) or set to **Unlimited** in **MCP Settings** (or via `-mcp-budget` / `-mcp-unlimited`). `DELETE` is disabled separately by default.
- **Allow Modifying Target Scope & Global Proxy (`AllowScopeMutation`):** Explicit opt-in toggle in **MCP Settings** allowing connected assistants to add/remove/clear scope rules (`add_scope_rule`) and configure upstream proxy or request/response interception (`configure_proxy`).
- **Full Raw Automation Mode:** Optional toggle in **MCP Settings** (or `--mcp-full-raw` in CLI) that keeps credential masking **off**, raises default/maximum body inspection limits up to **4 MiB**, and disables silent clipping on `oast_get_interactions`, `get_websocket_frames`, and `export_scan_report` for full-context automated testing.
- **Masking:** Off by default. If enabled (`--mcp-mask`), VEXAR replaces recognized credentials with stable `[[VEXAR_SECRET_n]]` placeholders across flow renders, diffs (`compare_flows`), OAST previews (`oast_get_interactions`), Session state (`get_session_state`, `record_login`), WebSocket frames, and scan exchanges, and substitutes them back cleanly on outbound sends.
- **Allow All Scope (Labs Only):** Off by default (`AllowAllScope` toggle or `--mcp-allow-all-scope`), allowing outbound testing without pre-registering hosts in Target Scope during isolated lab assessments.
- **Middleware Parity:** Outbound MCP requests honor VEXAR's active Cookie Jar, Session Handling Rules, Match & Replace rules, JS Tamper script, and Upstream Proxy configuration.
- **Activity:** The MCP screen shows a bounded log of tool calls. Restarting the MCP endpoint resets the request counter and activity log.

## Tools (170 Total)

| Category | Read and Inspect | Edit or Test (`ReadWrite`) |
| --- | --- | --- |
| **Proxy History, Search & Diff** | `list_flows`, `search_history` (HTTPQL, JS Bambda, Dedup, Scope), `grep_flows`, `extract_attack_surface`, `get_flow`, `get_flow_bytes`, `compare_flows`, `get_sitemap` | `annotate_flow` |
| **Global Proxy, Intercept & Schemas** | `get_scope`, `configure_proxy` (read state), `intercept_control` (`status`/`list`) | `add_scope_rule` (`add`/`remove`/`clear`, requires `AllowScopeMutation`), `configure_proxy` (requires `AllowScopeMutation`), `intercept_control` (`forward`/`drop`/`forward_all`/`set_enabled`), `run_auth_compare`, `import_openapi`, `import_graphql` |
| **Manual Replay, Browser & Race** | `list_repeater_tabs`, `get_repeater_tab`, `transform_data` | `send_request` (`protocol`, `preserve_cl`, `raw_base64`, `compare_to_flow_id`), `create_repeater_tab`, `update_repeater_request`, `send_repeater_tab`, `send_race_group`, `browser_verify` (live Chromium DOM/XSS/CSP verifier) |
| **Intruder, Wordlists & WebSocket** | `get_intruder_results` (`run_id`/`list_runs`/filters/confidence), `filter_intruder_results`, `get_intruder_flow`, `list_intruder_payloads`, `get_intruder_payload_list`, `preview_payload_resolution`, `search_wordlists`, `list_websocket_sessions`, `get_websocket_handshake`, `connect_websocket`, `disconnect_websocket`, `get_websocket_frames`, `get_websocket_frame_bytes` | `start_intruder_attack` (full UI parity + flow selections + markers/specs/payload_refs/vars/grep), `control_intruder_run`, `intruder_stop`, `send_websocket_frame` |
| **Crawler, Content Discovery & Scanner** | `get_crawl_entries`, `get_discovery_entries`, `get_scan_traffic`, `get_scan_traffic_entry`, `extract_target_discovery` | `start_crawl_task`, `control_crawl_task`, `start_discovery_task`, `control_discovery_task`, `run_passive_audit`, `start_active_scan`, `start_site_scan`, `control_scan`, `manage_bchecks` |
| **Findings & Reports** | `list_findings`, `export_scan_report` | `add_finding`, `set_finding_status` |
| **OAST Callbacks** | `oast_get_interactions` | `oast_generate_payload`, `oast_poll`, `oast_clear_interactions` |
| **Session, JWT, Rules & Organizer** | `get_tamper_script`, `list_rules`, `list_organizer_items`, `get_session_state`, `record_login`, `decode_jwt`, `jwks_to_pem` | `set_tamper_script`, `set_tamper_enabled`, `add_rule` (`add`/`enable`/`disable`/`remove`/`clear`), `manage_session_rules`, `add_to_organizer`, `set_cookie_jar`, `run_session_macro`, `jwt_sign`, `jwt_verify`, `jwt_attack_variants`, `jwt_crack_hmac` |
| **Crawl & Audit, IDOR & Schema Scans** | `get_crawl_audit_state` | `start_crawl_audit`, `control_crawl_audit` (`pause`/`resume`/`stop`/`proceed`), `run_idor_probe`, `site_scan_from_schema` |
| **Workspace Files, CA & Browser** | `get_ca_info`, `export_root_ca`, `export_har` (inline or to `path`) | `install_ca`, `regenerate_ca`, `import_har` (`path` or inline), `save_project`, `load_project` (requires `confirm`), `open_browser` |
| **Scan Configuration** | `list_scan_profiles`, `get_resource_pools`, `get_custom_scan_rules` | `save_scan_profile`, `delete_scan_profile`, `set_resource_pools`, `set_custom_scan_rules` |
| **OAST Local, Sequencer Live & WS Batches** | `get_oast_local_status`, `get_oast_responder`, `sequencer_status` | `start_oast_local`, `stop_oast_local`, `set_oast_responder`, `sequencer_start_live`, `sequencer_stop`, `sequencer_export`, `sequencer_import_samples`, `sequencer_extract_from_history`, `send_ws_batch` (batch or `{{PAYLOAD}}` template fuzz), `replay_websocket_frame`, `list_ws_intercept_queue`, `resolve_ws_intercept` |
| **Intercept Arming, PoCs & Capabilities** | `get_armed_intercepts`, `get_capabilities`, `generate_csrf_poc`, `confirm_differential` | `arm_intercept`, `cancel_armed_intercept` |
| **Settings, Intercept & Tamper** | `get_network_settings`, `list_extra_listeners`, `get_intercept_rules`, `get_intercept_responses`, `get_ws_intercept`, `get_cookie_jar_enabled`, `get_performance_settings`, `get_scan_defaults`, `get_scan_retention`, `get_bambda_rules`, `get_tamper_library`, `get_tamper_logs` | `set_network_settings`, `start_extra_listener`, `stop_extra_listener`, `set_intercept_rules`, `set_intercept_responses`, `set_ws_intercept`, `set_cookie_jar_enabled`, `set_performance_settings`, `apply_performance_preset`, `set_scan_defaults`, `set_scan_retention`, `set_bambda_rules`, `validate_bambda`, `set_tamper_library`, `clear_tamper_logs`, `test_tamper` |
| **Repeater Workspace, History & Wordlists** | `get_history_stats`, `test_scope_url`, `validate_history_query`, `preview_wordlist_file`, `load_wordlist_file` | `close_repeater_tab`, `repeater_abort`, `send_repeater_group`, `clear_history` (confirm), `organizer_update`, `organizer_delete`, `organizer_clear`, `sequencer_clear`, `import_openapi_to_repeater`, `import_graphql_to_repeater` |

All edit and network tools require **Read and test**. Live WebSocket sends depend on active Desktop/proxy sessions. `send_repeater_tab` and `send_request` log exchanges into Proxy History tagged `MCP`.

`get_flow` provides readable display text and can truncate or decode bodies. `get_flow_bytes` returns bounded base64 chunks of the exact captured request or response for binary data and longer messages. It is disabled when credential masking is on, so masking cannot be bypassed. `list_findings` returns tested issues by default; request `kind: "all"`, `"observation"`, or `"lead"` to include passive results. It supports `limit` and `offset`, and provides structured output alongside readable text.

The server supports MCP stdio and stateless Streamable HTTP with JSON responses. It negotiates protocol versions through `2025-11-25`; it does not offer server-initiated SSE, OAuth, or the `2026-07-28` stateless lifecycle.
