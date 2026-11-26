# VEXAR Professional — Release Notes

Current version: **2.0.0**. Update this file for each release rather than creating a new version-named notes file. Keep older version sections here when there are verified notes to preserve.

## Version 2.0.0

VEXAR Professional v2.0.0 introduces a disk-spooled, compressed traffic engine built for large-scale assessments and low-end hardware smoothness, **Full Raw Automation Mode** across a hardened **59-tool MCP suite** (including Auth Compare, JWT attacks/cracking, OpenAPI/GraphQL import, BChecks, session macros, and WebSocket fuzzing), shared core engines, hardware-tuned Performance Profiles, compressed `.vexar.gz` project archives, CI headless `-scan` + `-project` CLI support, and streamlined navigation & UI polish.

---

### Release Artifacts

| Artifact | Type | Target Platform | Description |
|---|---|---|---|
| **`vexar_2.0.0_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer registering `/usr/bin/vexar` and `/usr/bin/vexar-cli` with desktop launcher and vector icon |
| **`vexar-v2.0.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Portable GUI application bundle with desktop entry and assets |
| **`vexar-cli-v2.0.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI proxy and security scanner tool bundle |
| **`vexar-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone desktop GUI executable |
| **`vexar-cli-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone CLI executable |
| **`vexar-extension-v2.0.0.zip`** | Zip Archive | All Chromium Browsers | Companion browser extension (Manifest v3, v2.0.0) for 1-click proxy routing |

### What's New in v2.0.0

#### 1. High-Speed Hybrid History Engine & Low-End Device Scaling
- **Two-Tier Compressed & Disk-Spooled `history.Store`**: Keeps hot flow metadata (`100,000`–`500,000` flows) in RAM for sub-5ms queries while gzip-compressing and transparently spooling aged payloads to disk (`~/.vexar/spool`), preventing OOM spikes on 16 GB and 4–8 GB machines alike.
- **Incremental Site Map Index (`sitemap.Index`)**: Eliminates per-packet full-tree rebuilds (`Snapshot()` + `sitemap.Build()`), updating tree branches incrementally in O(path depth).
- **Zero-Allocation `ListPage` & Pooled Bambda VM**: Short-circuits entry projection and JS column evaluation outside the active page window, reuses a single Goja runtime per query, supports both `flow` and `e` (including `e.reqHeader` / `e.respHeader`) in Bambda scripts, and removes per-body UTF-8 string lowercasing overhead.
- **Tab-Visibility Gating & Configurable History Paging**: Background tabs defer IPC refreshes until active; History supports `200 / 500 / 1,000 / 2,000` rows per page; `.vexar.gz` gzip-compressed project saves raise practical session limits to `512 MiB` raw data with backward-compatible v0/v1/v2 loading.
- **Higher Scanner, Intruder, WebSocket & OAST Retention**: Raised default limits cleanly (`2,500` scan exchanges / up to `25,000`, `2,000` scan activity logs, `1,000` Intruder raw exchanges, `5,000` WS frames/session, `2,500` OAST interactions).

#### 2. Performance Profiles & Reduced Effects Mode (`Settings → Performance` & `Appearance`)
- **One-Click Profiles**: `Low-End / Low RAM (4–8 GB)`, `Balanced (16 GB / i5 12th Gen)`, and `Heavy Automation / MCP (250k+)` plus live **History Memory & Spool** telemetry (`Hot RAM`, `Compressed`, `Disk Spooled`).
- **Reduced Effects Toggle**: Disables backdrop blur and CSS transitions/animations for snappy responsiveness on integrated or low-end GPUs.

#### 3. Hardened 59-Tool MCP Suite, Shared Offensive Engines & CI CLI Parity
- **Full Raw Unfiltered Mode & Configurable Budgets**: Disables masking and expands body inspection limits up to `4 MiB` (removing `500`-char OAST and `2,000`-char WebSocket clipping), adds configurable/unlimited session budgets (`500 / 2,500 / 10,000 / Unlimited`), adds explicit untrusted-data framing around captured HTTP/WS text payloads to defend against prompt injection, and optional unrestricted target scope for authorized lab automation.
- **59-Tool MCP Suite & Zero-Duplication Shared Engines**: Extracted shared `internal/authcompare` and `internal/apischema` engines wired uniformly to Desktop, CLI, and MCP (`run_auth_compare`, `jwt_attack_variants`, `jwt_crack_hmac`, `import_openapi`, `import_graphql`, `list_bchecks`, `save_bchecks`, `run_session_macro`, `fuzz_websocket`) alongside `list_organizer_items`, `add_to_organizer`, `list_rules`, `add_rule`, `get_session_state`, `set_cookie_jar`, `send_websocket_frame`, and upgraded `search_history`.
- **Upgraded Auth Compare, WebSocket, Scanner & Bambda Auto-Tagging**: JSON-structural access comparison + arbitrary custom headers + response previews in Auth Compare; live WebSocket Match & Replace rules (`ws_client`/`ws_server`) + inline Protobuf frame view; GraphQL batching/field-suggestion checks + OAuth/OIDC checks; passive Bambda Auto-Tag Rules persisted in `.vexar` projects; and headless CLI `-project`, `-hot-flows`, `-spool-dir`, and CI `-scan ... -export sarif -fail-on` flags.

#### Installation (`v2.0.0`)
```bash
sudo apt install ./vexar_2.0.0_amd64.deb
sha256sum -c checksums.txt
```

---

## Version 1.0.6

VEXAR Professional v1.0.6 upgrades the proxy core, scanner, intruder, session handling, CLI, and MCP toolset alongside a clean obsidian-slate desktop interface with frosted-glass floating overlays and zero visual clutter.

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
- **Target Scope & Context Menus**: Integrated `Site map` + `Scope` sub-views in **Target** and **Settings → Scope** featuring Include/Exclude rules (`Protocol`, `Host/IP`, `Port`, `File/Path`), Basic prefix & Advanced regex matching, Static Asset presets, a dedicated `Test URL` evaluator, and right-click context menus across Scope tables (rows and empty space), Site Map tree nodes, Proxy History, and Scanner targets.
- **Vertical Settings Navigation**: Left sidebar inside Settings (`Certificates`, `Proxy`, `Scope`, `Scanning`, `Appearance`, `Shortcuts`, `Browser`) paired with crisp outlined forms and balanced contrast across Dark and Light themes.
- **OAST & Tamper Enhancements**: Larger Callback Domain bar, 10 outlined Quick Payload snippet buttons (`HTTP`, `HTTPS`, `cURL`, `nslookup`, `dig`, `XXE`, `Blind XSS`, `JNDI`, `Host Header`, `SVG`), DNS hex/base64url subdomain exfiltration decoder (`DecodedData`), recent payload history (`OASTGetPayloads`), multi-script Tamper library (`TamperGetLibrary` / sequential execution), synchronous `vexar.http()` helper, and flush edge-to-edge split panes.
- **Decoder Icon & Brand Identity**: Custom cipher/decode transformation icon, Gzip compress/decompress, shared codec workbench, and consistent `VEXAR PRO` branding.

#### 5. Pro Workbench Upgrades (Repeater, HTTPQL, Conditional Intercept, Organizer, Scanner v2 & MCP)
- **Repeater Pro & Message Context Tools**: Collapsible `RequestInspector` side panel (live Query, Body, Cookies, Headers editing and per-tab Notes), protocol selector (`Auto`, `HTTP/1.1`, `HTTP/2`, `Raw Wire`), `Follow Redirects`, `Auto CL`, `GET <-> POST` and `Form <-> JSON` conversions, timing phase breakdown (`DNS`/`TCP`/`TLS`/`TTFB`/`Total`), Upstream Proxy routing (`http://`, `https://`, `socks5://`), inline selection transform context menu, and code export (`cURL`, `Python requests`, `Fetch`, `Go`).
- **HTTPQL Search, Bambda JS Filter, Conditional Intercept Rules & Organizer**: Boolean HTTPQL query engine (`req.*`, `resp.*`, `flow.*`), Goja JS `Bambda` filter + custom expression column + endpoint deduplication in Proxy History, programmable Intercept Rules bypassing static assets by default, and persistent Investigation Organizer workspaces inside `.vexar` project files.
- **Intruder Single-Packet Burst, Resource Pools, Processors & Live WebSocket Workbench**: Memory-bounded job streaming, `H2 Single-Packet Attack` synchronized race burst mode, reusable `Resource Pools` (`concurrency` & `requestsPerSec` throttling), baseline response delta column, `Custom Iterator`, `Character Frobber`, and `Username Generator` payload sources, ordered multi-step payload processors, live WebSocket frame interception, and batch WebSocket fuzzing.
- **Session Engine, Autonomous Crawler, Content Discovery & Scanner v2.5**: Cross-tool Cookie Jar and multi-step Session Handling Rules & Macros across Proxy/Repeater/Intruder/Scanner; headless Chromium CDP crawler with HTTP fallback; soft-404 calibrated Content Discovery (`common`, `actuator`); GraphQL introspection import to Repeater; declarative YAML/JSON active `BChecks`; passive CSRF analyzer; Cache Poisoning, GraphQL, and opt-in Request Smuggling probes; Custom Passive Regex Rules; and `HTML`/`Markdown`/`SARIF v2.1.0` reports.
- **HTTP/2 MITM, Invisible Proxy, Self-Hosted OAST, Codecs, JWKS & MCP Suite (43 Tools)**: Client/upstream HTTP/2 MITM, Invisible Proxy (Host/SNI routing), SSL Pass-Through, multi-listener management, and client mTLS certificates; embedded air-gap HTTP+DNS OAST listener & responder; JWK/JWKS to PEM conversion; Protobuf/gRPC wire, SSE stream, Timestamp, and SQL/JS CharCode codecs; live Appearance customization (accent colors, UI typography, density, frosted surface depth, corner styles); CLI `-upstream`, `-tamper`, and `-cookies` flags; and 43 MCP tools (`list_scope`, `add_scope_rule`, `start_intruder_attack`, `get_intruder_results`, `compare_flows`, `decode_jwt`, `export_scan_report`, `crawl_target`, `run_content_discovery`, `run_bcheck`, `configure_oast_responder`).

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
