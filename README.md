<p align="center">
  <img src="assets/banner.svg" alt="VEXAR Professional — Web Application Security Testing Desktop Application" width="100%">
</p>

<p align="center">
  <a href="https://github.com/cypher-21/Vexar-Professional.git"><img src="https://img.shields.io/badge/VEXAR-Professional-orange?style=flat-square" alt="VEXAR Professional"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go Version"></a>
  <a href="desktop/frontend/package.json"><img src="https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black" alt="React 18"></a>
  <a href="desktop/wails.json"><img src="https://img.shields.io/badge/Wails-v2-DF1A29?style=flat-square" alt="Wails v2"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Quickstart</b></a> •
  <a href="#screenshots"><b>Screenshots</b></a> •
  <a href="docs/INSTALLATION.md"><b>Installation Guide</b></a> •
  <a href="docs/USER_GUIDE.md"><b>User Guide</b></a> •
  <a href="docs/MCP_INTEGRATION.md"><b>AI / MCP Setup</b></a> •
  <a href="docs/IMPROVEMENT_PLAN.md"><b>Improvement Plan</b></a> •
  <a href="docs/CONTRIBUTING.md"><b>Contributing</b></a>
</p>

---

# VEXAR Professional

**VEXAR Professional** is a desktop HTTP/HTTPS intercepting proxy and web security testing workbench. It includes traffic history, an editable Repeater, Intruder, passive observations, active scan checks, and a local MCP server.

> ⚠️ **Authorised Testing Only**: VEXAR Professional decrypts, inspects, and tampers with network traffic. Use it strictly against targets you own or have explicit, documented authorization to assess. You are responsible for complying with all applicable legal and regulatory requirements.

---

## Screenshots

### 1. Proxy History & Real-Time Traffic Inspection
Filter and inspect captured HTTP/1.1 requests and responses with timing information, search, and syntax highlighting.

![VEXAR Proxy History](docs/screenshots/01-proxy-history.png)

---

### 2. Repeater & Parallel Race Condition Testing
Edit and replay HTTP requests in tabbed workspaces. Send groups sequentially or concurrently over separate connections.

![VEXAR Repeater](docs/screenshots/03-repeater.png)

---

### 3. Vulnerability Scanner & ActiveScan++
Passive observations and bounded active probes for common vulnerability classes. Scan results are leads to review and verify.

![VEXAR Scanner](docs/screenshots/05-scanner.png)

---

### 4. Hierarchical Site Map & Discovery Tree
Organize observed traffic into an interactive endpoint tree with status codes, directory folding, and recursive scanning triggers.

![VEXAR Site Map](docs/screenshots/02-sitemap.png)

---

### 5. Intruder — Automated Parameter Fuzzing
High-throughput parameter fuzzing supporting **Sniper**, **Battering Ram**, **Pitchfork**, and **Cluster Bomb** attack modes with payload transformations.

![VEXAR Intruder](docs/screenshots/04-intruder.png)

---

### 6. Certificate Authority & One-Click System Trust
Manage your local ECDSA Root CA with zero-friction browser launches or one-click automated operating system trust registration.

![VEXAR CA Settings](docs/screenshots/06-ca-settings.png)

---

### 7. Decoder & Transformation Workbench
Multi-layer pipeline transformations for URL, Base64, Hex, HTML, Unicode, and ROT13 with step inspection and live hash calculations.

![VEXAR Decoder Workbench](docs/screenshots/07-decoder.png)

---

## Key Modules & Capabilities

| Module | Description |
|---|---|
| **Live Proxy & Intercept** | HTTP/1.1 and HTTP/2 cleartext/TLS interception with selective response interception and targeted armed requests. |
| **WebSocket Inspector** | RFC 6455 frame-level bridge, inspection, session history, and live frame injection (`SendWebSocketFrame`). |
| **Repeater** | Multi-tab request editor with response diffing, hex dumps, and sequential or concurrent group sends (race conditions). |
| **Intruder** | Parameter attack engine with Sniper, Battering Ram, Pitchfork, and Cluster Bomb modes with live attack metrics. |
| **Scanner & ActiveScan++** | ActiveScan++ detection, background scan jobs, rate-limited scan gates, scan profiles, and live probe traffic inspector. |
| **Site Map** | Hierarchical discovery tree categorized by origin and paths with safe vs. unsafe site scan planning and armed request triggers. |
| **Decoder** | Multi-layer encoder/decoder for URL, Base64, Hex, HTML Entities, Unicode, Gzip, and MD5/SHA hashes. |
| **JWT Workbench** | Decode, modify, sign, and verify JSON Web Tokens (HS256/384/512 and `none` unsigned attack simulation). |
| **Comparer** | Side-by-side differential comparison of requests, responses, or raw text payloads with additions/deletions statistics. |
| **Match & Replace** | Header and body modification engine with live simulation preview and User-Agent / CSP presets. |
| **MCP Suite** | Local MCP server (HTTP & Stdio) with 18+ tools, credential masking, and automated assistant orchestration. |
| **Theme System** | Information-dense slate design with instant Dark, Light, and System theme switching. |

---

## Keyboard Shortcuts (Burp Suite Style)

VEXAR Professional incorporates standard Burp Suite shortcuts across all testing views:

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

Pre-built binaries and native packages for Linux x86_64 are available on the [GitHub Releases Page](https://github.com/cypher-21/Vexar-Professional/releases/latest).

### Option 1: Debian / Ubuntu / Kali (.deb package)
Installs `vexar` and `vexar-cli` directly into `/usr/bin/` and registers the application menu launcher with high-resolution vector icons:
```bash
# Download latest .deb package
curl -LO https://github.com/cypher-21/Vexar-Professional/releases/latest/download/vexar_1.0.5_amd64.deb

# Install via apt (automatically resolves any GTK/WebKit dependencies)
sudo apt install ./vexar_1.0.5_amd64.deb

# Launch GUI from terminal or search "VEXAR" in your application menu
vexar
```

### Option 2: Direct Standalone Binary (Zero-installation)
Download the standalone executable directly, mark as executable, and run immediately:
```bash
# Desktop GUI Application
curl -LO https://github.com/cypher-21/Vexar-Professional/releases/latest/download/vexar-linux-amd64
chmod +x vexar-linux-amd64
./vexar-linux-amd64

# Headless CLI Tool
curl -LO https://github.com/cypher-21/Vexar-Professional/releases/latest/download/vexar-cli-linux-amd64
chmod +x vexar-cli-linux-amd64
./vexar-cli-linux-amd64 -addr 127.0.0.1:8080
```

### Option 3: Tarball Archive (.tar.gz)
```bash
tar -xzvf vexar-v1.0.5-linux-amd64.tar.gz
chmod +x vexar
./vexar
```

---

## Quickstart (Building from Source)

### Prerequisites
- **Go**: Version `1.24+`
- **Node.js**: Version `20+` LTS and `npm`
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

Package and verify the local 1.0.5 build from the repository root:
```bash
./scripts/package-release.sh v1.0.5
cd dist-release && sha256sum -c checksums.txt && cd ..
python3 scripts/smoke-release.py
```
Set `VEXAR_DATA_DIR` to use an isolated data directory for the desktop app, CLI, and their MCP stdio bridges.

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

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.  
Original Copyright (c) 2026 cypher-21.
