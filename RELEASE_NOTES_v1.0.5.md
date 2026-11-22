# VEXAR Professional v1.0.5 — Navigation Overhaul, Response Interception & Scan Profiles

**VEXAR Professional v1.0.5** brings comprehensive built-in keyboard shortcuts across all views, a redesigned tool navigation order prioritizing live traffic (moving WebSocket early), selective response interception, targeted armed requests, live active scan probe inspection, reusable scan profiles, and WebSocket frame injection.

---

### Key Highlights & What's New

#### 1. Productivity Keyboard Shortcuts
* **Cross-Tool Dispatch**:
  * <kbd>Ctrl+R</kbd> (**Send to Repeater**): Instantly sends selected or focused requests from Proxy History, Intercept, or Site Map directly to Repeater.
  * <kbd>Ctrl+I</kbd> (**Send to Intruder**): Seeds Intruder with requests from Proxy History, Intercept, active Repeater tabs, or Site Map.
* **Repeater Controls**:
  * <kbd>Ctrl+Space</kbd> or <kbd>Ctrl+Enter</kbd>: Fires the active request.
  * <kbd>Ctrl+D</kbd>: Clones the active tab.
  * <kbd>Ctrl+Shift+D</kbd>: Batch duplicates the active tab with a quantity prompt (e.g., 10, 20, 30 for race condition tests).
  * <kbd>Ctrl+W</kbd>: Closes the active tab.
* **Intercept Controls**:
  * <kbd>Ctrl+Space</kbd>: Immediately forwards the held transaction.
  * <kbd>Ctrl+Shift+D</kbd> or <kbd>Alt+D</kbd>: Drops the held transaction.
  * <kbd>Ctrl+T</kbd>: Toggles request interception globally on or off.
* **Navigation & Quick Find**:
  * <kbd>Ctrl+1</kbd> through <kbd>Ctrl+9</kbd>: Instantly jumps to tools 1 through 9.
  * <kbd>Ctrl+K</kbd>: Focuses table search and filter drawers.
  * <kbd>Ctrl+F</kbd>: In-message keyword search across request/response headers and bodies.
  * <kbd>?</kbd>: Opens the keyboard shortcuts cheat sheet.

#### 2. Reorganized Tool Navigation Layout
Tools are now ordered according to natural penetration testing workflows:
1. **Proxy History** (<kbd>Ctrl+1</kbd>)
2. **WebSocket** (<kbd>Ctrl+2</kbd>) — moved early alongside HTTP history for live socket monitoring
3. **Intercept** (<kbd>Ctrl+3</kbd>)
4. **Site Map** (<kbd>Ctrl+4</kbd>)
5. **Repeater** (<kbd>Ctrl+5</kbd>)
6. **Intruder** (<kbd>Ctrl+6</kbd>)
7. **Scanner** (<kbd>Ctrl+7</kbd>)
8. **Decoder** (<kbd>Ctrl+8</kbd>)
9. **JWT** (<kbd>Ctrl+9</kbd>)
10. **Comparer**
11. **Match/Replace**
12. **MCP**
13. **Settings**

#### 3. Selective Response Interception & Armed Requests
* **Response Interception**: Check "Hold this response" on any forwarded request to hold only that server's response before delivery to the browser.
* **Targeted Armed Requests**: Right-click any URL in Site Map or History and select "Intercept next matching request" to pause only that specific route without freezing all background browser traffic.

#### 4. Active Scan Traffic Inspector & Reusable Scan Profiles
* **Probe Traffic Inspector**: Full visibility into active scanner probes with headers, injected payloads, latency, and status codes.
* **Scan Profiles**: Save up to 30 custom scan configurations (concurrency, timeout, delay, parameter limits, and check profiles).
* **Scan Gates**: Cooperative pausing and per-host rate limiting.
* **Site Scan Planner**: Automatically groups target endpoints into safe (GET/HEAD) and state-changing unsafe operations.

#### 5. WebSocket Frame Injection & Live Replay
* Inject custom client text or binary frames directly into open WebSocket connections without desynchronizing active streams (`SendWebSocketFrame`).

#### 6. Match/Replace Simulation & Deep Project Snapshots
* **Rule Simulation Preview**: Test proposed regex/literal replacement rules step-by-step against sample payloads in memory before activating on live traffic.
* **Compressed Project State**: Export complete sessions into `.vexar` project files with gzip-compressed scan jobs, activity logs, probe traffic, and intruder configurations.

---

### Release Binaries & Packages

| Asset File | Package Type | Platform / Architecture | Description |
| :--- | :--- | :--- | :--- |
| **`vexar_1.0.5_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer with desktop launcher and app icon |
| **`vexar-linux-amd64`** | Standalone Executable | Linux `x86_64` | 1-click standalone desktop application (no installation needed) |
| **`vexar-cli-linux-amd64`** | Standalone Executable | Linux `x86_64` | Headless intercepting proxy CLI, scanner & MCP daemon |
| **`vexar-v1.0.5-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Full GUI bundle containing desktop launcher and icon assets |
| **`vexar-cli-v1.0.5-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI tool bundle |
| **`vexar-extension-v1.0.5.zip`** | Zip Archive | All Platforms (Chromium) | Companion browser extension (Manifest v3) |
| **`checksums.txt`** | Text File | — | Official SHA256 integrity checksums |

---

### SHA256 Checksums

```text
a325a73bf02f171171f3e5ffc13996bf37fda4b54d32e655cd30d150c1709b17  vexar-linux-amd64
f0d33300aeff8f00d3a90d80a40c52826226b4315e32174429c549a369fdb42e  vexar-cli-linux-amd64
d28f499159ed925399b45e6bcb28dc415c0e27813248786cfda9d864589f1a1e  vexar_1.0.5_amd64.deb
75600bef29035423e3e7ac60dc5c40aa96827e23dc23aac378c28d313ec0a808  vexar-cli-v1.0.5-linux-amd64.tar.gz
13d5b4b7fca2d54850f5b68903d3a44c91deb61cff0e8081b9284e3dbed763cf  vexar-v1.0.5-linux-amd64.tar.gz
f596a675c0b6b233943145560ef0533111ab33bf923cf9f943fee277a003db1d  vexar-extension-v1.0.5.zip
```

---

### Quick Installation

#### 1. Debian / Ubuntu / Kali Linux (`.deb`)
```bash
sudo apt install ./vexar_1.0.5_amd64.deb
vexar
```

#### 2. Standalone Portable Binary (Zero Setup)
```bash
chmod +x vexar-linux-amd64
./vexar-linux-amd64
```

#### 3. Headless Intercepting Proxy & MCP Daemon
```bash
chmod +x vexar-cli-linux-amd64
./vexar-cli-linux-amd64 -addr 127.0.0.1:8080 -mcp -scope "target.local"
```
