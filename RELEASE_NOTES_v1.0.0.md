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
| `vexar-v1.0.0-linux-amd64.tar.gz` | Linux x86_64 | Full Desktop GUI application + Desktop entry + Icons |
| `vexar-cli-v1.0.0-linux-amd64.tar.gz` | Linux x86_64 | Standalone Command-Line Interface (CLI) binary |
| `vexar-extension-v1.0.0.zip` | All | Chrome / Chromium companion extension |
| `checksums.txt` | — | SHA256 integrity checksums |

---

### Quick Installation (Linux GUI)

```bash
tar -xzvf vexar-v1.0.0-linux-amd64.tar.gz
chmod +x vexar
./vexar
```

To install as a system application:
```bash
sudo cp vexar /usr/local/bin/
sudo cp vexar.desktop /usr/share/applications/
sudo cp assets/logo.svg /usr/share/icons/hicolor/scalable/apps/vexar.svg
```
