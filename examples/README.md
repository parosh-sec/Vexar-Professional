# VEXAR Professional — Example Configurations

This directory contains integration templates and example configuration files for connecting third-party tools, IDEs, and AI assistants to **VEXAR Professional**.

---

## Model Context Protocol (MCP) Integration Templates

Located in [`examples/mcp/`](./mcp/):

| File | Purpose | Connection Mode |
|---|---|---|
| [`claude_desktop_config.json.example`](./mcp/claude_desktop_config.json.example) | Configuration for Anthropic Claude Desktop | Local Stdio Bridge (`vexar mcp-stdio`) |
| [`opencode.json.example`](./mcp/opencode.json.example) | Remote HTTP configuration for Opencode AI | Authenticated HTTP (`http://127.0.0.1:8765/mcp`) |
| [`opencode.local.json.example`](./mcp/opencode.local.json.example) | Local Stdio configuration for Opencode AI | Local Stdio Bridge (`vexar mcp-stdio`) |

For comprehensive documentation on security guarantees, credential masking, target scoping, and available MCP tools, see [docs/MCP_INTEGRATION.md](../docs/MCP_INTEGRATION.md).
