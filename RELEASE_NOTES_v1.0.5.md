# VEXAR Professional v1.0.5 — Workspace and Traffic Inspection

VEXAR Professional v1.0.5 updates the Intruder and Site Map workspaces and adds keyboard shortcuts, selective response interception, scan traffic inspection, and saved scan profiles.

---

### Key Highlights & What's New

#### Intruder and Site Map

- Intruder keeps setup and Results together. A single button switches between Top / Bottom and Side by Side. **Request**, **Payload Sets**, and **Settings** share the setup pane. The layout and divider sizes are saved locally.
- The request editor highlights HTTP syntax and position markers. Edit the `Host` header directly and use the context menu for scheme and marker actions. The results inspector has separate Raw and Formatted views, both with syntax colors.
- Site Map adds origin filtering, independent branch expansion and selection, and a paged exchange table with response status, size, and duration. The inspector shows the request, response, or both.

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
The module bar stays on one row when switching tools. Labels stay beside their icons, scroll arrows appear at the right end when space is limited, and Settings opens from the three-dot menu.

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

#### 3. Selective Response Interception & Armed Requests
* **Response Interception**: Check "Hold this response" on any forwarded request to hold only that server's response before delivery to the browser.
* **Targeted Armed Requests**: Right-click any URL in Site Map or History and select "Intercept next matching request" to pause only that specific route without freezing all background browser traffic.

#### 4. Active Scan Traffic Inspector & Reusable Scan Profiles
* **Probe Traffic Inspector**: Review retained scanner requests and responses alongside status, latency, and response size. Long messages are marked when truncated.
* **Scan Profiles**: Save up to 30 profiles for check selection, request and parameter limits, and timing settings.
* **Scan Gates**: Cooperative pausing and per-host rate limiting.
* **Site Scan Planner**: Groups GET and HEAD requests separately from methods that may change state.

#### 5. WebSocket Frame Injection & Live Replay
* Inject custom client text or binary frames directly into open WebSocket connections without desynchronizing active streams (`SendWebSocketFrame`).

#### 6. Match/Replace Simulation & Deep Project Snapshots
* **Rule Simulation Preview**: Test proposed regex/literal replacement rules step-by-step against sample payloads in memory before activating on live traffic.
* **Compressed Project State**: Save projects as `session.vexar.json` files with compressed scan jobs, activity, retained probe exchanges, and Intruder state.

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
| **`checksums.txt`** | Text File | — | SHA256 checksums for the accompanying build |

---

### SHA256 Checksums

Use the `checksums.txt` that accompanies the binaries. The packaging script writes a new manifest for each build. Install instructions are in the [Installation Guide](docs/INSTALLATION.md).

---

### Quick Installation

#### 1. Debian / Ubuntu / Kali Linux (`.deb`)
```bash
sudo apt install ./vexar_1.0.5_amd64.deb
vexar
```

#### 2. Standalone Desktop Binary (GTK3 and WebKitGTK 4.1)
```bash
chmod +x vexar-linux-amd64
./vexar-linux-amd64
```

#### 3. Headless Intercepting Proxy & MCP Daemon
```bash
chmod +x vexar-cli-linux-amd64
./vexar-cli-linux-amd64 -addr 127.0.0.1:8080 -mcp -scope "target.local"
```
