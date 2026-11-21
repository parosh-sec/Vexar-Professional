# VEXAR Professional — Model Context Protocol (MCP) Integration

VEXAR Professional includes a built-in **Model Context Protocol (MCP)** server, enabling local and cloud AI assistants (such as Claude Desktop, Cursor, Opencode, and custom agents) to collaborate directly with your web application security testing workflows.

---

## 1. Safety & Security Guarantees

Security testing with AI assistants requires strict boundaries. VEXAR enforces multiple layers of safety:

- **Strict Scope Enforcement**: An AI assistant is restricted exclusively to hosts explicitly defined in your **Target Scope**. Out-of-scope transactions are never returned to the model, and requests targeting out-of-scope hosts are blocked.
- **Automated Credential Masking**: Authorization headers, Bearer tokens, passwords, and sensitive session cookies are masked (`vx_mask_...`) before being shared with the model, preventing credential leakage to LLM providers.
- **Read-Only Mode**: Configure the MCP server in read-only mode to allow assistants to analyze recorded traffic and vulnerability findings without permitting them to transmit HTTP requests.
- **Audit Logging**: Every query, inspection, and action executed by an AI assistant is logged in **CA / Settings → AI Assistant** for complete visibility.

---

## 2. Integration Modes

VEXAR supports two connection methods:
1. **Remote HTTP Endpoint**: Listens on `http://127.0.0.1:8765/mcp` authenticated via a Bearer token.
2. **Local Stdio Bridge**: Launches the `vexar` binary with `mcp-stdio`, communicating over standard I/O pipes without opening network ports.

---

## 3. Configuration Examples

### Claude Desktop
Add VEXAR to your Claude Desktop configuration file:
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "vexar": {
      "command": "vexar",
      "args": ["mcp-stdio"]
    }
  }
}
```

*Note: You can also click **Add to Claude Desktop** directly in VEXAR under **AI Assistant** to configure this automatically.*

---

### Opencode Configuration
In `opencode.json` (Remote HTTP bridge):
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "vexar": {
      "type": "remote",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer {env:VEXAR_MCP_TOKEN}"
      },
      "oauth": false,
      "enabled": true
    }
  }
}
```

Or using the local stdio bridge in `opencode.local.json`:
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "vexar": {
      "type": "local",
      "command": ["vexar", "mcp-stdio"],
      "enabled": true
    }
  }
}
```

---

### Cursor / VS Code MCP Plugins
Configure the server command in your workspace settings:
- **Name**: `vexar`
- **Type**: `stdio`
- **Command**: `vexar`
- **Args**: `["mcp-stdio"]`

---

## 4. Available MCP Tools

When connected, AI assistants can invoke the following tools:

| Tool Name | Description |
|---|---|
| `get_proxy_status` | Returns the current proxy listener status and target scope. |
| `list_history` | Searches and filters recorded HTTP flows matching target criteria. |
| `get_flow` | Retrieves the complete request and response of a specific transaction. |
| `send_request` | Sends a crafted HTTP request to an in-scope target and returns the response. |
| `get_findings` | Lists passive and active vulnerability findings identified by the scanner. |
| `get_sitemap` | Retrieves the hierarchical endpoint tree for a given target domain. |
| `decode_jwt` | Decodes and analyzes claims and header structure of a JSON Web Token. |
| `diff_flows` | Compares two HTTP transactions and computes a line-level diff. |
