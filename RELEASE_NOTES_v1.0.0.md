# VEXAR Professional v1.0.0 — Initial Release

**VEXAR Professional** is an enterprise-grade, high-performance web application security testing suite and intercepting proxy built with Go and modern desktop webview technologies.

---

### Highlights & Key Features

* **Intercepting Proxy Core**:
  * Real-time HTTP/1.1 and HTTP/2 traffic interception and tampering.
  * Ephemeral and persistent root CA generation with one-click OS trust store integration.
  * In-scope target isolation with regex and wildcard domain matching.
* **Repeater & Race Condition Workbench**:
  * Tab groups with color coding, instant group filtering, and group-level execution.
  * Single-Packet Attack engine: goroutine synchronization barrier for simultaneous release down to the microsecond.
  * Quick race duplication helpers (`+2`, `+5`, `+10` tabs) and batch cloning (<kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>D</kbd>).
  * Real-time in-flight execution cancellation (`✕ Cancel` button) with Go network socket aborts.
  * Side-by-side race results table tracking latency in milliseconds, status codes, and lengths.
* **Proxy History & Traffic Analysis**:
  * Instant keyboard shortcuts: <kbd>Ctrl</kbd>+<kbd>R</kbd> (Send to Repeater) and <kbd>Ctrl</kbd>+<kbd>I</kbd> (Send to Intruder).
  * Multi-selection and batch operations: export to HAR 1.2, cURL shell scripts, CSV spreadsheets, raw HTTP streams, and JSON.
  * CSRF PoC generator producing auto-submitting HTML forms with proper encoding.
* **Intruder & Fuzzing Engine**:
  * Sniper, Battering Ram, Pitchfork, and Cluster Bomb attack models.
  * Real-time payload replacement and result analysis.
* **Active & Passive Vulnerability Scanner**:
  * Continuous passive security auditing during normal browsing.
  * Active testing engine with ActiveScan++ rules (Host header injection, blind SQLi, SSRF, command injection, and sensitive file disclosure).
* **Cryptographic & Decoding Workbench**:
  * Multi-step transformation pipelines (URL, Base64, Hex, HTML, Unicode, Binary, ROT13).
  * Smart automatic decoder and side-by-side hash inspector (MD5, SHA-1, SHA-256, SHA-512).
* **JWT Security Workbench**:
  * Interactive JSON Web Token parser, signature verification, and algorithm confusion tampering.
* **AI & MCP Server Integration**:
  * Native Model Context Protocol (MCP) server integration supporting external AI agents (Claude Desktop, OpenCode).
* **Browser Companion Extension**:
  * Manifest v3 companion extension for one-click browser proxy routing.

---

### Downloads & Release Artifacts

| Artifact | Architecture | Description |
| :--- | :--- | :--- |
| **`vexar_1.0.0_amd64.deb`** | Debian / Ubuntu / Kali | Native installable package (`apt install ./vexar_1.0.0_amd64.deb`) |
| **`vexar-linux-amd64`** | Linux x86_64 | Direct standalone GUI binary (`chmod +x` & run) |
| **`vexar-cli-linux-amd64`** | Linux x86_64 | Direct standalone CLI binary |
| **`vexar-v1.0.0-linux-amd64.tar.gz`** | Linux x86_64 | Desktop GUI + Desktop entry launcher + Icons |
| **`vexar-cli-v1.0.0-linux-amd64.tar.gz`** | Linux x86_64 | Standalone Command-Line Interface (CLI) archive |
| **`vexar-extension-v1.0.0.zip`** | All | Chrome / Chromium companion extension |
| **`checksums.txt`** | — | SHA256 integrity verification hashes |

---

### Quick Installation

#### Option 1: Debian / Ubuntu / Kali (.deb package)
```bash
sudo apt install ./vexar_1.0.0_amd64.deb
vexar
```

#### Option 2: Standalone Executable (Zero-installation)
```bash
chmod +x vexar-linux-amd64
./vexar-linux-amd64
```

#### Option 3: Tarball Archive
```bash
tar -xzvf vexar-v1.0.0-linux-amd64.tar.gz
chmod +x vexar
./vexar
```
