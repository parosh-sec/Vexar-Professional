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

## Permissions and data

- **Read only:** Clients can read captured traffic, findings, scope, Repeater tabs, and WebSocket frames. They cannot send requests or change project data.
- **Read and test:** Clients can send requests and active scans to configured target hosts. Each outbound request counts against the session budget (500 by default). `DELETE` is disabled separately by default.
- **Masking:** Off by default, so MCP clients receive real captured credentials and bodies within the tool's documented size limits. If enabled, VEXAR replaces recognized credential fields with stable `[[VEXAR_SECRET_n]]` placeholders in tool output and restores those placeholders when a client sends a request. Existing saved settings keep their selected value.
- **Captured traffic:** Read tools can see all retained captures, including hosts outside target scope. Scope restricts outbound testing, not read access.
- **Activity:** The MCP screen shows a bounded log of tool calls. Restarting the MCP endpoint resets the request budget and activity log.

## Tools

| Read and inspect | Edit or test |
| --- | --- |
| `list_flows`, `search_history`, `get_flow`, `get_flow_bytes`, `get_sitemap` | `send_request`, `active_scan` |
| `list_findings`, `get_scope` | `add_finding`, `set_finding_status`, `annotate_flow` |
| `list_repeater_tabs`, `get_repeater_tab` | `create_repeater_tab`, `update_repeater_request`, `send_repeater_tab` |
| `list_websocket_sessions`, `get_websocket_frames`, `get_websocket_frame_bytes` | — |
| `list_scan_jobs`, `list_scan_activity`, `list_scan_exchanges`, `get_scan_exchange` | `pause_scan_job`, `cancel_scan_job` |

All edit and network tools require **Read and test**. Scan job and scan traffic access depends on the desktop backend. `send_repeater_tab` writes the exchange to the tab's history and Proxy History. The UI refreshes when MCP changes history annotations, finding status, or Repeater tabs.

`get_flow` provides readable display text and can truncate or decode bodies. `get_flow_bytes` returns bounded base64 chunks of the exact captured request or response for binary data and longer messages. It is disabled when credential masking is on, so masking cannot be bypassed. `list_findings` returns tested issues by default; request `kind: "all"`, `"observation"`, or `"lead"` to include passive results. It supports `limit` and `offset`, and provides structured output alongside readable text.

The server supports MCP stdio and stateless Streamable HTTP with JSON responses. It negotiates protocol versions through `2025-11-25`; it does not offer server-initiated SSE, OAuth, or the `2026-07-28` stateless lifecycle.
