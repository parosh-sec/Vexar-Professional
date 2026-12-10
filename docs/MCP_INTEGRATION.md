# VEXAR MCP

VEXAR exposes captured HTTP traffic, findings, Repeater tabs, Intruder, and WebSocket frames to MCP clients. It can also send targeted requests, run Intruder attacks, and configure targets, rules, and global proxy settings when the operator enables **Read and test**.

## Start the server

Open **MCP** in VEXAR and enable the server. It listens on `127.0.0.1:8765/mcp` by default and requires a bearer token. The settings file is `~/.vexar/mcp.json` (mode `0600`). The default permission is **Read only**, with credential masking off. Add target hosts in **Target → Scope** before allowing network actions.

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
- **Full Raw Automation Mode:** Optional toggle in **MCP Settings** (or `--mcp-full-raw` in CLI) that keeps credential masking **off**, raises default/maximum body inspection limits up to **4 MiB**, and disables silent clipping on `oast_get_interactions`, `get_websocket_frames` for full-context automated testing.
- **Masking:** Off by default. If enabled (`--mcp-mask`), VEXAR replaces recognized credentials with stable `[[VEXAR_SECRET_n]]` placeholders across flow renders, diffs (`compare_flows`), OAST previews (`oast_get_interactions`), Session state (`get_session_state`, `record_login`), WebSocket frames, and related previews, and substitutes them back cleanly on outbound sends.
- **Allow All Scope (Labs Only):** Off by default (`AllowAllScope` toggle or `--mcp-allow-all-scope`), allowing outbound testing without pre-registering hosts in Target Scope during isolated lab assessments.
- **Middleware Parity:** Outbound MCP requests honor VEXAR's active Cookie Jar, Session Handling Rules, Match & Replace rules, JS Tamper script, and Upstream Proxy configuration.
- **Activity:** The MCP screen shows a bounded log of tool calls. Restarting the MCP endpoint resets the request counter and activity log.

## Tools

The active scanner and its MCP tools are removed from this branch. Passive audit and findings remain available.

The live catalog is generated from the MCP registry and kept in [`MCP_TOOLS.md`](MCP_TOOLS.md), which states the exact tool count. Every advertised tool has a handler and is covered by the registry contract test, and the release smoke check compares it with the live tool list.

All edit and network tools require **Read and test**. Live WebSocket sends depend on active Desktop/proxy sessions. `send_repeater_tab` and `send_request` log exchanges into Proxy History tagged `MCP`.

`get_flow` provides readable display text and can truncate or decode bodies. `get_flow_bytes` returns bounded base64 chunks of the exact captured request or response for binary data and longer messages. It is disabled when credential masking is on,. `list_findings` returns tested issues by default; request `kind: "all"`, `"observation"`, or `"lead"` to include passive results. It supports `limit` and `offset`, and provides structured output alongside readable text.

The server supports MCP stdio and stateless Streamable HTTP with JSON responses. It negotiates protocol versions through `2025-11-25`; it does not offer server-initiated SSE, OAuth, or the `2026-07-28` stateless lifecycle.
