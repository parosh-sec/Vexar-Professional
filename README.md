<p align="center">
  <img src="assets/banner.svg" alt="VEXAR Professional — Web Application Security Testing Desktop Application" width="100%">
</p>

<p align="center">
  <a href="https://github.com/cypher-21/Vexar-Professional.git"><img src="https://img.shields.io/badge/VEXAR-Professional-orange?style=flat-square" alt="VEXAR Professional"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go Version"></a>
  <a href="desktop/frontend/package.json"><img src="https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React 18"></a>
  <a href="desktop/wails.json"><img src="https://img.shields.io/badge/Wails-v2-DF1A29?style=flat-square" alt="Wails v2"></a>
</p>

<p align="center">
  <a href="#quickstart-building-from-source"><b>Quickstart</b></a> •
  <a href="#screenshots"><b>Screenshots</b></a> •
  <a href="docs/INSTALLATION.md"><b>Installation Guide</b></a> •
  <a href="docs/USER_GUIDE.md"><b>User Guide</b></a> •
  <a href="docs/MCP_INTEGRATION.md"><b>AI / MCP Setup</b></a> •
  <a href="RELEASE_NOTES.md"><b>Release Notes</b></a> •
  <a href="docs/IMPROVEMENT_PLAN.md"><b>Improvement Plan</b></a> •
  <a href="docs/CONTRIBUTING.md"><b>Contributing</b></a>
</p>

---

# VEXAR Professional

**VEXAR Professional** is a desktop HTTP/HTTPS intercepting proxy and web security testing workbench. It includes traffic history, an editable Repeater, Intruder, passive observations, active scan checks, and a local MCP server.

> ⚠️ **Authorised Testing Only**: VEXAR Professional decrypts, inspects, and tampers with network traffic. Use it strictly against targets you own or have explicit, documented authorization to assess. You are responsible for complying with all applicable legal and regulatory requirements.

---

## Screenshots

These images show the current interface with local sample data. The [User Guide](docs/USER_GUIDE.md) covers the workflows in detail.

### OAST
Review correlated callback interactions and inspect the captured wire data.

![VEXAR OAST workbench with local sample callbacks](docs/screenshots/01-oast.png)

---

### Scanner
Passive observations and bounded active probes for common vulnerability classes. Scan results are leads to review and verify.

![VEXAR Scanner](docs/screenshots/05-scanner.png)

---

### Tamper Script
Edit request and response transformations and review the local execution console.

![VEXAR Tamper Script with local sample code](docs/screenshots/03-tamper.png)

---

### Target & Site Map
Browse captured sites by origin and path, manage Burp-style Include/Exclude scope rules, and inspect each exchange's request, response, status, size, and duration.

![VEXAR Target Site Map](docs/screenshots/02-sitemap.png)

---

### Scope Configuration
Define Include and Exclude scope rules by protocol, host/IP, port, or path prefix (with optional regex mode), test candidate URLs live, and right-click any host, branch, or history row to add or exclude it from scope.

![VEXAR Target Scope](docs/screenshots/08-scope.png)

---

### Intruder
Edit the request and review results in one workspace. Use the layout button to switch between stacked and side-by-side panes, and open Payload Sets or Settings from the setup tabs.

![VEXAR Intruder](docs/screenshots/04-intruder.png)

---

### Certificate Authority
Manage the local ECDSA root CA and choose whether to trust it through a dedicated browser profile or the operating system.

![VEXAR CA Settings](docs/screenshots/06-ca-settings.png)

---

### Decoder
Multi-layer pipeline transformations for URL, Base64, Hex, HTML, Unicode, and ROT13 with step inspection and live hash calculations.

![VEXAR Decoder Workbench](docs/screenshots/07-decoder.png)

---

## Key Modules & Capabilities

| Module | Description |
|---|---|
| **Live Proxy & Intercept** | HTTP/1.1 and HTTP/2 cleartext/TLS interception with selective response interception and targeted armed requests. |
| **Proxy History** | Captured HTTP exchanges with timing, search, filtering, and annotations. |
| **WebSocket Inspector** | RFC 6455 frame-level bridge, inspection, session history, and live frame injection (`SendWebSocketFrame`). |
| **Repeater** | Multi-tab request editor with response diffing, hex dumps, and sequential or concurrent group sends (race conditions). |
| **Intruder** | Syntax-colored request editor, inline setup tabs, and a sortable results table with an exchange inspector. |
| **Scanner & ActiveScan++** | ActiveScan++ detection, background scan jobs, rate-limited scan gates, scan profiles, and live probe traffic inspector. |
| **Target & Scope** | Searchable origin tree, paged captured exchanges, Burp-style Include/Exclude URL scope rules (prefix & regex), URL tester, and Request/Response/Side-by-Side inspection. |
| **Settings** | Vertical settings navigation (`Certificates`, `Proxy`, `Scope`, `Scanning`, `Appearance`, `Shortcuts`, `Browser`) with root CA management, proxy listener configuration, and scope rules. |
| **Decoder** | Multi-layer encoder/decoder for URL, Base64, Hex, HTML Entities, Unicode, Gzip, and MD5/SHA hashes. |
| **JWT Workbench** | Decode, modify, sign, and verify JSON Web Tokens (HS256/384/512 and `none` unsigned attack simulation). |
| **Comparer** | Side-by-side differential comparison of requests, responses, or raw text payloads with additions/deletions statistics. |
| **Match & Replace** | Header and body modification engine with live simulation preview and User-Agent / CSP presets. |
| **MCP Suite** | Local MCP endpoint and stdio bridge for captured traffic, findings, and related tools, with optional credential masking. |
| **Theme System** | Information-dense slate design with instant Dark, Light, and System theme switching. |

---

## Keyboard Shortcuts

The top header provides one-click access to primary tools and **Settings**, while the hamburger navigation menu (<kbd>Ctrl+B</kbd>) opens an overlay drawer for all proxy, tamper, decoder, and MCP modules without resizing the workspace.

| Shortcut | Action | Where it Works |
| :--- | :--- | :--- |
| <kbd>Ctrl+R</kbd> | **Send to Repeater** | Proxy History, Intercept, Site Map, Scanner findings |
| <kbd>Ctrl+I</kbd> | **Send to Intruder** | Proxy History, Intercept, Repeater active tab, Site Map |
| <kbd>Ctrl+Space</kbd> / <kbd>Ctrl+Enter</kbd> | **Send Request / Forward** | Sends in Repeater; Forwards held item in Intercept |
| <kbd>Ctrl+T</kbd> | **Toggle Intercept** | Globally toggles request interception on / off |
| <kbd>Ctrl+Shift+D</kbd> / <kbd>Alt+D</kbd> | **Drop / Batch Duplicate** | Drops held transaction in Intercept; Batch duplicates in Repeater |
| <kbd>Ctrl+D</kbd> | **Duplicate Tab** | Clones active Repeater tab |
| <kbd>Ctrl+W</kbd> | **Close Tab** | Closes active Repeater tab |
| <kbd>Ctrl+1</kbd> .. <kbd>Ctrl+9</kbd> | **Switch Top Tool** | 1: History, 2: WS, 3: Intercept, 4: Site Map, 5: Repeater, 6: Intruder, 7: Scanner, 8: Decoder, 9: JWT |
| <kbd>Ctrl+K</kbd> | **Focus Search / Filter** | Focuses table search and filter drawers |
| <kbd>Ctrl+F</kbd> | **Find in Message** | In-message search across headers and bodies |
| <kbd>?</kbd> | **Shortcuts Cheat Sheet** | Opens keyboard shortcuts modal dialog |

---

## Installation & Downloads

See the [GitHub Releases page](https://github.com/cypher-21/Vexar-Professional/releases) for published Linux x86_64 packages. Build from source to use changes in your local checkout.

### Option 1: Debian / Ubuntu / Kali (.deb package)
Installs `vexar` and `vexar-cli` directly into `/usr/bin/` and registers the application menu launcher with high-resolution vector icons:
```bash
# Download vexar_1.0.6_amd64.deb from its Release page first.
# Install via apt (automatically resolves any GTK/WebKit dependencies)
sudo apt install ./vexar_1.0.6_amd64.deb

# Launch GUI from terminal or search "VEXAR" in your application menu
vexar
```

### Option 2: Standalone Binary
Download the executable from the release assets, make it executable, and run it. The desktop binary needs GTK3 and WebKitGTK 4.1 on the system.
```bash
# Desktop GUI Application
chmod +x vexar-linux-amd64
./vexar-linux-amd64

# Headless CLI Tool
chmod +x vexar-cli-linux-amd64
./vexar-cli-linux-amd64 -addr 127.0.0.1:8080
```

### Option 3: Tarball Archive (.tar.gz)
```bash
tar -xzvf vexar-v1.0.6-linux-amd64.tar.gz
chmod +x vexar
./vexar
```

---

## Quickstart (Building from Source)

### Prerequisites
- **Go**: 1.25 or newer for the desktop app. The standalone CLI uses Go 1.24 or newer.
- **Node.js**: 20.19+ in the 20.x series, or 22.12+, with npm.
- **Wails v2 CLI**:
  ```bash
  go install github.com/wailsapp/wails/v2/cmd/wails@latest
  ```
- **Linux Packages** (Debian / Ubuntu / Kali):
  ```bash
  sudo apt install -y build-essential libgtk-3-dev libwebkit2gtk-4.1-dev libnss3-tools
  ```
  *(For Fedora, Arch, macOS, or Windows setup, see the complete [Installation Guide](docs/INSTALLATION.md)).*

---

### Building & Running

#### 1. Compile the Desktop Application
```bash
cd desktop
wails build -tags webkit2_41 -clean
```
Launch the native desktop interface:
```bash
./build/bin/vexar
```

#### 2. Compile the Headless CLI
```bash
cd ..
go build -o vexar-cli ./cmd/vexar
```
Run the headless proxy:
```bash
./vexar-cli -addr 127.0.0.1:8080 -scope "target.internal"
```

Rebuild both executables from the same source before packaging. Then package and verify the local 1.0.6 build from the repository root:
```bash
./scripts/package-release.sh v1.0.6
cd dist-release && sha256sum -c checksums.txt && cd ..
python3 scripts/smoke-release.py
```
Set `VEXAR_DATA_DIR` to use an isolated data directory for the desktop app, CLI, and their MCP stdio bridges. Keep generated packages, real captures, project exports, and local credentials out of source contributions.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│               Frontend Interface (React 18 + TypeScript)        │
│          Information-Dense Slate Design • CSS Grid • Vite       │
└────────────────────────────────┬────────────────────────────────┘
                                 │ IPC Bridge (Wails v2)
┌────────────────────────────────┴────────────────────────────────┐
│               Desktop Shell (Go + Wails Runtime)                │
│       Window Lifecycle • Menus • System Trust Integration       │
└────────────────────────────────┬────────────────────────────────┘
                                 │ Direct Go Package Imports
┌────────────────────────────────┴────────────────────────────────┐
│                   Core Interception Engine                      │
│   internal/proxy     internal/cert     internal/history         │
│   internal/repeater  internal/intruder internal/scanner         │
│   internal/activescan internal/sitemap internal/jwt             │
│   internal/mcp       internal/rules    internal/trust           │
└─────────────────────────────────────────────────────────────────┘
```

---

## Keyboard Shortcuts

Press <kbd>?</kbd> anywhere in the application to display the shortcuts modal:

| Action | Linux / Windows | macOS |
|---|---|---|
| **Send in Repeater** | <kbd>Ctrl</kbd> + <kbd>Enter</kbd> | <kbd>Cmd</kbd> + <kbd>Enter</kbd> |
| **Focus Filter / Search** | <kbd>Ctrl</kbd> + <kbd>K</kbd> | <kbd>Cmd</kbd> + <kbd>K</kbd> |
| **Cycle Appearance Theme** | <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>L</kbd> | <kbd>Cmd</kbd> + <kbd>Shift</kbd> + <kbd>L</kbd> |
| **Switch Tabs (1–9)** | <kbd>Ctrl</kbd> + <kbd>1</kbd>–<kbd>9</kbd> | <kbd>Cmd</kbd> + <kbd>1</kbd>–<kbd>9</kbd> |
| **Show Shortcuts Reference** | <kbd>?</kbd> | <kbd>?</kbd> |

---

## CLI Options

```
Usage of vexar:
  -addr string
        Proxy listen address (default "127.0.0.1:8080")
  -browser
        Launch dedicated Chromium/Chrome profile routed through the proxy
  -cadir string
        Directory holding the root CA and keys (default "~/.vexar")
  -export-ca string
        Write the root CA certificate (PEM) to this path and exit
  -insecure-upstream
        Skip upstream TLS certificate verification (default true)
  -max-flows int
        Maximum number of retained transactions in memory (default 100000)
  -mcp
        Enable local Model Context Protocol (MCP) server on 127.0.0.1:8765
  -mcp-mask
        Mask recognized credentials and session tokens in MCP responses (off by default)
  -mcp-readonly
        Restrict AI assistants to read-only queries (blocks active HTTP requests)
  -scope string
        Comma-separated list of in-scope target hosts (e.g. "target.internal,*.target.internal")
```

---

## Documentation Index

- [Comprehensive Installation Guide](docs/INSTALLATION.md)
- [Module-by-Module User Guide](docs/USER_GUIDE.md)
- [Model Context Protocol (AI) Setup](docs/MCP_INTEGRATION.md)
- [Developer & Contributing Guide](docs/CONTRIBUTING.md)
- [Release Notes](RELEASE_NOTES.md)

---

## License

Copyright (c) 2026 cypher-21. The stated license is MIT. This checkout does not include the license text.
