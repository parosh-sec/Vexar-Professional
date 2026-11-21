# VEXAR Professional v1.0.1 — MCP Expansion, Workspace Persistence & Upstream Networking

**VEXAR Professional v1.0.1** introduces a major expansion of the Model Context Protocol (MCP) server, full Repeater workspace persistence across project files, upstream proxy networking, and automated release verification.

---

### Key Additions & Improvements

#### 1. Expanded Model Context Protocol (MCP) Suite (17 Tools)
* **WebSocket Inspection**:
  * `list_ws_sessions`: Enumerate all captured RFC 6455 WebSocket handshakes and active connections.
  * `get_ws_frames`: Retrieve directional frame streams (client ⇄ server) with opcode, payload, length, and timestamp details.
* **Repeater Automation via AI**:
  * `list_repeater_tabs`: Query open tabs, group classifications, and target endpoints.
  * `get_repeater_tab`: Inspect tab request bodies and past response history.
  * `create_repeater_tab`: Programmatically seed new Repeater tabs from findings or assistant suggestions.
  * `send_repeater_tab`: Trigger live server re-evaluations directly through the Repeater engine.
* **Codex CLI, Claude Code & OpenCode stdio Bridges**:
  * Built-in `mcp-stdio` command mode allowing local AI CLIs (OpenAI Codex, Claude Code, OpenCode) to interact with VEXAR over standard I/O without opening external listening ports.
  * One-click copyable client configuration snippets directly in the **AI / MCP** tab.
* **Credential Redaction Engine (`-mcp-mask`)**:
  * Automated redaction of Bearer tokens, basic auth credentials, session cookies, and API keys before traffic is handed to AI assistants.

#### 2. Repeater Workspace & Project Persistence
* **Full Session Serialization**:
  * Repeater workspaces are now serialized into project files (`.vexar`), preserving tab names, raw payloads, custom tab groups, and response histories.
  * Automatically syncs editor states before project exports and restores tabs seamlessly on project load.
* **Triage-Preserving Scanner Restoration**:
  * Saved findings and custom triage statuses (`confirmed`, `false_positive`, `ignored`) are retained across restarts without ID collisions.

#### 3. Upstream Network & TLS Settings
* **Upstream Proxy Support**: Configure intermediate HTTP / SOCKS5 proxies to route outbound traffic through upstream proxies, Tor, or internal tunnels.
* **Upstream TLS Controls**: Dedicated toggle to bypass or enforce strict upstream TLS certificate verification for self-signed development environments.

#### 4. Raw Editor & UI Polish
* **Configurable Editor**: Integrated line numbers, word-wrapping toggle, and font scaling options across request and response message viewers.
* **Reliable Send Popover**: Fixed popover clipping via React portals with direct fixed-screen coordinate anchoring.
* **Context Menu Standardization**: Standardized icon slots for consistent text alignment across tab and traffic context menus.

#### 5. Automated Verification Suite
* Added [`scripts/smoke-release.py`](scripts/smoke-release.py) covering CLI proxy capture, stdio MCP handshakes, credential masking, WebSocket streams, and scanner triage.

---

### Downloads & Release Artifacts

| Artifact | Format | Description |
| :--- | :--- | :--- |
| **`vexar_1.0.1_amd64.deb`** | `.deb` Package | Native Debian / Ubuntu / Kali package (`sudo apt install ./vexar_1.0.1_amd64.deb`) |
| **`vexar-linux-amd64`** | Standalone Binary | Direct Linux x86_64 GUI executable (`chmod +x` & run) |
| **`vexar-cli-linux-amd64`** | Standalone Binary | Direct Linux x86_64 Headless CLI executable |
| **`vexar-v1.0.1-linux-amd64.tar.gz`** | Tarball Archive | Full desktop bundle with `.desktop` launcher and vector icons |
| **`vexar-cli-v1.0.1-linux-amd64.tar.gz`** | Tarball Archive | Standalone CLI tool bundle |
| **`vexar-extension-v1.0.1.zip`** | Zip Archive | Chrome / Chromium companion extension (Manifest v3) |
| **`checksums.txt`** | Plain Text | SHA256 integrity verification hashes |

---

### Quick Installation

#### Debian / Ubuntu / Kali (.deb package)
```bash
# Download and install via apt
sudo apt install ./vexar_1.0.1_amd64.deb

# Launch GUI from terminal or application launcher
vexar
```

#### Standalone Executable (Zero-installation)
```bash
chmod +x vexar-linux-amd64
./vexar-linux-amd64
```

#### Headless CLI Proxy
```bash
chmod +x vexar-cli-linux-amd64
./vexar-cli-linux-amd64 -addr 127.0.0.1:8080 -scope "example.com"
```
