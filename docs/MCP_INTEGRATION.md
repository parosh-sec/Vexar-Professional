# VEXAR MCP

VEXAR exposes captured HTTP traffic, findings, Repeater tabs, and WebSocket frames to MCP clients. It can also send scoped requests and run active scans when the operator enables **Read and test**.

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
- **Read and test:** Clients can send requests and active scans against in-scope targets. Session request budgets default to `500` and can be raised (`2,500`, `10,000`) or set to **Unlimited** in **MCP Settings** (or via `-mcp-budget` / `-mcp-unlimited`). `DELETE` is disabled separately by default.
- **Full Raw Automation Mode:** Optional toggle in **MCP Settings** (or `--mcp-full-raw` in CLI) that keeps credential masking **off**, raises default/maximum body inspection limits up to **4 MiB**, and disables silent clipping on `oast_get_interactions`, `get_websocket_frames`, and `export_scan_report` for full-context automated testing.
- **Masking:** Off by default. If enabled (`--mcp-mask`), VEXAR replaces recognized credentials with stable `[[VEXAR_SECRET_n]]` placeholders across flow renders, diffs (`compare_flows`), OAST previews (`oast_get_interactions`), Session state (`get_session_state`), WebSocket frames, and scan exchanges, and substitutes them back cleanly on outbound sends.
- **Allow All Scope (Labs Only):** Off by default (`AllowAllScope` toggle or `--mcp-allow-all-scope`), allowing outbound testing without pre-registering hosts in Target Scope during isolated lab assessments.
- **Middleware Parity:** Outbound MCP requests honor VEXAR's active Cookie Jar, Session Handling Rules, Match & Replace rules, JS Tamper script, and Upstream Proxy configuration.
- **Activity:** The MCP screen shows a bounded log of tool calls. Restarting the MCP endpoint resets the request counter and activity log.

## Tools (64 Total)

| Category | Read and Inspect | Edit or Test (`ReadWrite`) |
| --- | --- | --- |
| **Proxy History & Diff** | `list_flows`, `search_history` (HTTPQL, JS Bambda, Dedup, Scope), `get_flow`, `get_flow_bytes`, `compare_flows`, `get_sitemap` | `annotate_flow` |
| **Target Scope, Recon & Auth** | `get_scope`, `list_scope` | `add_scope_rule` (requires opt-in `AllowScopeMutation`), `crawl_target` (with persistent CDP DOM-taint when `use_browser=true`), `run_content_discovery`, `run_auth_compare`, `import_openapi`, `import_graphql` |
| **Manual Replay & Race** | `list_repeater_tabs`, `get_repeater_tab` | `send_request`, `create_repeater_tab`, `update_repeater_request`, `send_repeater_tab`, `send_race_group` |
| **Intruder & WebSocket** | `get_intruder_results`, `list_websocket_sessions`, `get_websocket_frames`, `get_websocket_frame_bytes` | `start_intruder_attack`, `intruder_stop`, `send_websocket_frame`, `fuzz_websocket`, `ws_intercept` |
| **Scanner & BChecks** | `list_findings`, `list_scan_jobs`, `list_scan_activity`, `list_scan_exchanges`, `get_scan_exchange`, `export_scan_report`, `list_bchecks` | `active_scan`, `site_scan`, `run_bcheck`, `save_bchecks`, `pause_scan_job`, `cancel_scan_job`, `add_finding`, `set_finding_status` |
| **OAST Callbacks** | `oast_get_interactions` | `oast_generate_payload`, `oast_clear_interactions`, `configure_oast_responder` |
| **Session, JWT, Rules & Organizer** | `get_tamper_script`, `list_rules`, `list_organizer_items`, `get_session_state`, `decode_jwt` | `set_tamper_script`, `add_rule`, `add_to_organizer`, `set_cookie_jar`, `run_session_macro`, `jwt_sign`, `jwt_verify`, `jwt_attack_variants`, `jwt_crack_hmac` |

All edit and network tools require **Read and test**. Scan job and live WS send availability depends on active Desktop/proxy sessions. `send_repeater_tab` and `send_request` log exchanges into Proxy History tagged `MCP`.

`get_flow` provides readable display text and can truncate or decode bodies. `get_flow_bytes` returns bounded base64 chunks of the exact captured request or response for binary data and longer messages. It is disabled when credential masking is on, so masking cannot be bypassed. `list_findings` returns tested issues by default; request `kind: "all"`, `"observation"`, or `"lead"` to include passive results. It supports `limit` and `offset`, and provides structured output alongside readable text.

The server supports MCP stdio and stateless Streamable HTTP with JSON responses. It negotiates protocol versions through `2025-11-25`; it does not offer server-initiated SSE, OAuth, or the `2026-07-28` stateless lifecycle.
