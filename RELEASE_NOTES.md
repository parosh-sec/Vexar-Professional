# VEXAR Professional — Release Notes

Current version: **1.0.6**. Update this file for each release rather than creating a new version-named notes file. Keep older version sections here when there are verified notes to preserve.

## Version 1.0.6

VEXAR Professional v1.0.6 introduces the Out-of-Band (OAST) interaction engine, a JavaScript Tamper scripting engine with an integrated code editor and dry-run execution console, an expanded Intruder payload generator suite, and a streamlined navigation architecture.

---

### Release Artifacts

| Artifact | Type | Target Platform | Description |
|---|---|---|---|
| **`vexar_1.0.6_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer registering `/usr/bin/vexar` and `/usr/bin/vexar-cli` with desktop launcher and vector icon |
| **`vexar-v1.0.6-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Portable GUI application bundle with desktop entry and assets |
| **`vexar-cli-v1.0.6-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI proxy and security scanner tool bundle |
| **`vexar-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone desktop GUI executable |
| **`vexar-cli-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone CLI executable |
| **`vexar-extension-v1.0.6.zip`** | Zip Archive | All Chromium Browsers | Companion browser extension (Manifest v3) for 1-click proxy routing |

---

### What's New in v1.0.6

#### 1. Out-of-Band (OAST) Interaction Engine
- **Correlated Callback Domains**: Generates unique, non-colliding subdomains powered by the Interactsh protocol to detect blind SSRF, out-of-band XXE, blind SQL injection, and DNS exfiltration.
- **Payload State Persistence**: Correlated domains and polling states persist across tab navigation and application reloads via backend synchronization and local caching.
- **Structured Interaction Inspector**:
  - **Overview & Headers**: Structured parsing of inbound HTTP requests with HTTP method badges, paths, protocol versions, structured key-value header tables with copyable values, and request bodies.
  - **DNS Query Analysis**: Distinct view showing query names, record types (`A`, `AAAA`, `TXT`, `CNAME`), resolver IP addresses, and correlation IDs.
  - **Raw Wire Traffic**: Monospace payload viewer showing exact wire bytes.
  - **Send to Repeater**: One-click action to forward captured HTTP callbacks directly into a new Repeater workspace tab.
  - **Connection Metadata**: Detailed properties grid displaying client IPs, protocol channels, correlation tokens, and timestamps.
- **Interactive Payload Presets**: One-click quick cheat presets for SSRF (`http://<domain>/`), XXE (`<!ENTITY % oast SYSTEM ...>`), cURL, and DNS nslookup.
- **Protocol Filtering**: Segmented filter tabs for `All`, `HTTP`, `DNS`, and `SMTP` with live callback counters and search filter.

#### 2. JavaScript Tamper Scripting Engine
- **High-Performance ECMAScript Runtime**: Integrated synchronous Goja ECMAScript engine for live request and response transformations directly in the proxy data path.
- **Line-Numbered Code Editor**: Synchronized line-numbering gutter with active line tracking, caret position counter (`Ln X, Col Y`), script statistics, and tab indentation handling.
- **Multi-Layout Workspace Modes**:
  - `Split View`: Code editor on left, execution console on right.
  - `Full Screen Editor`: Maximizes editor to 100% of pane width and height, collapsing console to a status bar.
  - `Stacked View`: Vertical split with editor on top and console on bottom.
- **Dry-Run Simulation**: Integrated `TamperTestRun` endpoint simulating mock HTTP requests and responses to verify syntax, transformations, and log outputs without requiring live proxy traffic.
- **Security Templates Popover**: Categorized security presets:
  - *Signature & Authentication*: HMAC-SHA256 request signer, dynamic bearer token injector.
  - *Access Control & Origin Spoofing*: Admin IP header bypass (`X-Forwarded-For`, `X-Real-IP`), CORS origin reflection probe.
  - *Traffic Hygiene*: Automated filtering and dropping of telemetry noise (Sentry, Datadog, Google Analytics).
  - *Security Bypasses*: Stripping CSP, HSTS, and X-Frame-Options security response headers.
  - *Data Manipulation*: Rewriting JSON response bodies and header canary probe injection.
- **Execution Console**: DevTools-styled terminal output with log level chips (`ALL`, `INFO`, `WARN`, `ERROR`), search filtering, auto-scroll toggle, and copy utilities.

#### 3. Intruder Fuzzing & Payload Generators
- **Payload Sources and Generators**:
  - *Simple Text List & Curated Presets*: Custom wordlist entry and built-in security wordlists (SQL injection, XSS, Path Traversal, SSRF, Command Injection).
  - *Number Ranges*: Sequential and stepped numeric iteration with format strings.
  - *Null Payloads*: Repeat requests with an empty payload, with a configurable count capped at 10,000.
  - *Character Blocks*: Generates repeated character sequences for buffer overflow and memory corruption fuzzing.
  - *Brute Forcer*: Permutation generator over custom character sets with configurable min/max lengths.
  - *Dates Sequence*: Date iteration between start/end ranges with custom date formats (`YYYY-MM-DD`, `DD/MM/YYYY`).
- **Expanded Encoders & Decoders**: URL encode/decode, Base64 encode/decode, Hex encode/decode, and string reversal.

#### 4. Navigation Architecture, Target Scope & UI Polish
- **Hidden-by-Default Navigation Overlay**: Left navigation stays hidden until clicking the menu button (`Ctrl+B`), revealing a grouped overlay drawer with tool names, icons, and shortcuts without shifting workspace panes.
- **Streamlined Header Controls**: Top header displays `History`, `Intercept`, `WebSocket`, `Target`, `Repeater`, `Intruder`, `Scanner`, `OAST`, and `Settings` cleanly separated from right-side `MCP Active`, `Proxy`, and `Browser` controls (`Tamper` and `MCP` live in the navigation overlay).
- **Burp-Style Target Scope & Context Menus**: Integrated `Site map` + `Scope` sub-views in **Target** and **Settings → Scope** featuring Include/Exclude rules (`Protocol`, `Host/IP`, `Port`, `File/Path`), Basic prefix & Advanced regex matching, Static Asset presets, a dedicated `Test URL` evaluator, and right-click context menus across Scope tables (rows and empty space), Site Map tree nodes, Proxy History, and Scanner targets.
- **Vertical Settings Navigation**: Left sidebar inside Settings (`Certificates`, `Proxy`, `Scope`, `Scanning`, `Appearance`, `Shortcuts`, `Browser`) paired with crisp outlined forms and balanced contrast across Dark and Light themes.
- **Enhanced OAST & Tamper Workspaces**: Larger Callback Domain bar, 10 outlined Quick Payload snippet buttons (`HTTP`, `HTTPS`, `cURL`, `nslookup`, `dig`, `XXE`, `Blind XSS`, `JNDI`, `Host Header`, `SVG`), right-click context actions on OAST interactions, and flush edge-to-edge split panes.
- **Decoder Icon & Brand Identity**: Custom cipher/decode transformation icon and consistent `VEXAR PRO` branding.

---

### Installation & Verification

#### Debian / Ubuntu / Kali Installation
```bash
sudo apt install ./vexar_1.0.6_amd64.deb
vexar
```

#### Checksums Verification
```bash
sha256sum -c checksums.txt
```
