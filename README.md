<p align="center">
  <img src="assets/banner.svg" alt="VEXAR Professional — Web Application Security Testing Desktop Application" width="100%">
</p>

# VEXAR Professional

VEXAR is an open-source desktop HTTP/HTTPS proxy and workbench for authorized web security testing. Capture traffic, find the exchange you need, inspect or replay it, and keep the evidence in a local project.

[Downloads](https://github.com/cypher-21/Vexar-Professional/releases) · [Installation](docs/INSTALLATION.md) · [User guide](docs/USER_GUIDE.md) · [MCP setup](docs/MCP_INTEGRATION.md) · [Release notes](RELEASE_NOTES.md)

**Start here**

1. [Install and launch VEXAR](#installation--downloads).
2. Start a project and open the managed browser to capture a request.
3. Select the exchange in **History** to inspect the request and response. Use **Repeater** to keep an edited copy alongside the original.

Projects can retain traffic in a local SQLite workspace. History supports filters and full-text search, and the desktop app includes tools for replay, comparison, decoding, notes, and reporting.

## Workflow & Screenshots

These screenshots capture the current interface with local synthetic sample data, ordered around a typical web assessment workflow.

### 1. Proxy History (`HTTPQL`, `Bambda JS`, `Dedup` & Filters)
Inspect every proxied HTTP request and response in real time, search wire messages, apply boolean `HTTPQL` queries, evaluate custom JavaScript `Bambda` expressions and custom columns, or collapse duplicate polling endpoints with `Dedup`.

![VEXAR Proxy History](docs/screenshots/09-history.png)

<details>
<summary>More workspace screenshots</summary>

### 2. Intercept & Conditional Interception Rules
Pause HTTP requests and responses in flight before they reach the server or browser, or configure rule-based **Bypass / Intercept** filters for specific hosts, paths, methods, headers, bodies, status codes, or static assets.

![VEXAR Intercept with Conditional Rules](docs/screenshots/10-intercept.png)

### 3. Target & Site Map
Organise captured sites hierarchically by scheme, host, and path, inspect captured exchanges inline, run the **Autonomous Crawler**, execute soft-404 calibrated **Content Discovery**, import **OpenAPI / GraphQL** schemas, and run multi-role **Auth Compare** access-control checks.

![VEXAR Target Site Map](docs/screenshots/02-sitemap.png)

### 4. Scope Configuration
Define **Include** and **Exclude** scope rules by protocol, host/wildcard/IP, port, or path prefix (with optional Regex matching and static-asset exclusion presets), validate URLs live with the **Test URL** evaluator, and drop out-of-scope recording from history.

![VEXAR Target Scope](docs/screenshots/08-scope.png)

### 5. Repeater (Tab Groups, Group Send & Race Condition Testing)
Edit raw or structured HTTP requests iteratively, manage multi-tab testing groups (`Default`, `Race Test`), run **All-Tab / Group Send** attacks (**H2 Single-Packet Attack**, **Parallel**, **Sequence**), and inspect phase timing (`DNS`/`TCP`/`TLS`/`TTFB`/`Total`).

![VEXAR Repeater](docs/screenshots/11-repeater.png)

### 6. Intruder
Mark insertion points (`§`), combine 9 payload generators (`Text List`, `Number Range`, `Null Payloads`, `Character Blocks`, `Brute Forcer`, `Dates`, `Custom Iterator`, `Character Frobber`, `Username Generator`) with ordered payload processors, throttle via **Resource Pools**, and compare baseline byte deltas.

![VEXAR Intruder](docs/screenshots/04-intruder.png)

### 7. Scanner (Passive Audits, ActiveScan++, BChecks & Triage)
Monitor bounded per-request scans and site audits, inspect every probe's sent request and response in **Scan traffic**, manage custom passive regex rules and declarative YAML/JSON **BChecks**, and export `CSV`, `HTML`, `Markdown`, or `SARIF v2.1.0` reports.

![VEXAR Scanner](docs/screenshots/05-scanner.png)

### 8. Tamper Script Engine
Write synchronous Goja JavaScript `onRequest(req)` / `onResponse(res)` hooks executed directly in the traffic pipeline across Proxy, Repeater, Intruder, and Scanner, test scripts immediately with **Dry Run**, or load built-in security templates.

![VEXAR Tamper Script](docs/screenshots/03-tamper.png)

### 9. Decoder & Codec Workbench
Chain reversible multi-step transformations (`URL`, `Double URL`, `Base64`, `Base64URL`, `Hex`, `HTML Entities`, `Unicode`, `Binary`, `ROT13`, `Gzip`, `SQL/JS CharCode`, `Timestamp`, `SSE Stream`, `Protobuf / gRPC Wire`, `JWT`), unwrap nested encodings with **Smart Decode**, and compute live hashes (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`).

![VEXAR Decoder Workbench](docs/screenshots/07-decoder.png)

### 10. Settings, Certificates & UI Customization
Manage the local ECDSA Root CA and system trust, configure HTTP/2 MITM, Invisible Proxy, SSL Pass-Through, and extra listeners, manage **Session Handling & Cookie Jar**, tune **Resource Pools**, and customise accent, interface font, density, surface finish, and corner style under **Settings → Appearance**.

![VEXAR Settings and Root CA](docs/screenshots/06-ca-settings.png)

### 11. Out-of-Band Testing (OAST)
Detect blind SSRF, XXE, blind XSS, and DNS exfiltration using correlated Interactsh callback domains or VEXAR's built-in air-gap local HTTP/DNS listener with a custom HTTP responder and automatic subdomain hex/base64url decoding.

![VEXAR OAST Workbench](docs/screenshots/01-oast.png)

### 12. Appearance

Preview typography, density, and editor colors with a sample exchange before returning to your workspace.

![VEXAR Appearance and HTTP editor preview](docs/screenshots/12-appearance.png)

### 13. MCP access

Configure client access and review permissions. **Live Calls** shows recorded client activity.

![VEXAR MCP access](docs/screenshots/13-mcp.png)

### 14. WebSocket

Inspect captured sessions and their frames.

![VEXAR WebSocket workspace](docs/screenshots/14-websocket.png)

</details>

## Module Reference & Workflows

### Proxy History (`HTTPQL`, `Bambda JS` & `Dedup`)
- **Quick Search & Filters Drawer**: Search host, path, method, or request/response bodies; narrow traffic by HTTP method, min/max status code, excluded status codes, byte length, latency, MIME type, file extension, parameters, annotations, edited status, listener address, and Scope; save and recall named filter presets.
- **HTTPQL Query Bar (`HTTPQL`)**: Filter using structured boolean expressions:
  - Request fields: `req.method:POST`, `req.host:api.example.com`, `req.path:/v1/`, `req.ext:.json`, `req.body:password`, `req.header:Authorization`
  - Response & state fields: `resp.code>=400`, `resp.len>1024`, `resp.time>=250`, `resp.mime:json`, `flow.edited:true`, `flow.annotated:true`
  - Boolean grouping & negation: `(req.method:POST OR req.method:PUT) AND resp.code>=400 AND -req.ext:.js`
- **Bambda JavaScript Filtering & Custom Columns (`Bambda`)**: Write safe sandboxed JavaScript expressions evaluated against each captured transaction `e`:
  - **Filter expression example**: `e.statusCode >= 500 || (e.method === "POST" && e.path.includes("admin"))`
  - **Custom column expression example**: `e.reqHeader("X-Request-Id")` or `e.respHeader("Content-Type")` — adds a live **Custom** column to the Proxy History table.
- **Endpoint Deduplication (`Dedup`)**: A single-click toggle that collapses repeated requests sharing the same `method + host + path` so noisy polling or analytics calls never bury unique API endpoints.

### Live Intercept & Conditional Rules
- Toggle global interception with **Ctrl+T** or the toolbar button (**Intercept requests** / **Stop intercepting**).
- Edit raw requests or responses inline, update `Content-Length` automatically (**Auto CL**), toggle `GET <-> POST`, forward (**Ctrl+Space**), drop (**Ctrl+Shift+D**), or check **Hold this response** to pause only the response for that forwarded request.
- Use **Rules** to maintain ordered **Conditional Interception Rules**: choose **Intercept** or **Do Not Intercept** (Bypass takes priority), direction (**Request**, **Response**, **Both**), target field (`Host`, `Path`, `Method`, `Full URL`, `Extension`, `Headers`, `Body`, `Response Status`, `Content-Type`), operator (`Contains`, `Does not contain`, `Equals`, `Regex`, `Static assets list`), and pattern.
- Right-click any endpoint in Proxy History or Site Map to set **Armed Intercepts** that pause only the next live browser hit matching that path.

### WebSocket Inspector & Fuzzer
- Captures RFC 6455 client-to-server (`up`) and server-to-client (`down`) frames across proxied WebSocket connections with inline text and hex previews.
- Toggle **WebSocket Intercept** to **Hold**, **Forward**, **Edit**, or **Drop** live frames, inject ad-hoc `text` or `binary` frames into an open socket, or run batch payload fuzzing across captured connections.

### Target & Scope (`Site map`, `Scope`, `Discovery & OpenAPI`, `Auth Compare`)
- **Site map**: Browse discovered origins and tree branches; inspect request/response pairs inline; right-click any node to add/exclude from Scope, run targeted scans, copy URLs, or arm interception.
- **Scope**: Combine **Include** and **Exclude** rules (Protocol, Host/IP/Wildcard, Port, Path prefix, Regex mode) with static-asset exclusion presets, a live **Test URL** checker, and **Drop out-of-scope traffic from Proxy History**.
- **Discovery & OpenAPI / Crawler**:
  - Passive endpoint, secret, API key, and HTML/JS comment extraction across captured flows.
  - **Autonomous Crawler**: Headless Chromium CDP spidering (with automatic HTTP HTML/JS fallback) strictly constrained to Scope.
  - **Content Discovery**: Soft-404 baseline calibrated brute-forcing (`common` and `actuator` wordlists).
  - **OpenAPI / Swagger & GraphQL Import**: Parses OpenAPI 3 / Swagger 2 JSON or GraphQL introspection schemas directly into ready-to-send Repeater tabs.
- **Auth Compare (Authorization Matrix)**: Populate recent flows (`Load Recent Flows`), define role header sets (`+ Unauthenticated`, custom `Cookie` / `Authorization` overrides), run automated matrix comparisons highlighting `SAME_ACCESS` (potential IDOR/broken access control leads), `DIFF`, and `DENIED`, and send any flagged flow straight to Repeater.

---

### Target & Scope vs Scanner
Why are **Target & Scope** and **Scanner** separate tools?

| Responsibility | Target & Scope | Scanner |
|---|---|---|
| **Primary Role** | **Boundary definition & attack-surface mapping** | **Vulnerability detection, probing & triage** |
| **What you do here** | Define what hosts/paths you are authorised to test (`Include` / `Exclude` rules, Regex, URL tester), inspect the Site Map, crawl pages, discover hidden paths, import OpenAPI/GraphQL specs, and run Auth Compare role checks. | Configure and launch passive checks, single-request active scans, or bounded site audits against authorised targets; inspect raw probe requests/responses in **Scan traffic**; author custom passive regex rules or YAML/JSON active **BChecks**; triage finding statuses (`new`, `confirmed`, `resolved`, `false-positive`); and export reports (`CSV`, `HTML`, `Markdown`, `SARIF v2.1.0`). |
| **How they connect** | **Scope** acts as the safety guardrail across the entire app: Scanner refuses active probing on out-of-scope hosts unless explicitly added to Scope. | Every passive observation and active probe generated during browsing or site audits aggregates in **Scanner** alongside reproducible probe evidence. |

---

### Repeater (Tab Groups, All-Tab / Group Send & Race Testing)
- **Organised Tab Groups**: Keep requests grouped across colored lanes (`Default`, `Race Test`, or custom groups created from the strip).
- **Group Send / All-Tab Execution Modes**: Use the dropdown arrow next to **Send** to execute either the active tab or every tab in the current group simultaneously:
  - **Send group (Single-Packet Attack)**: Packs and flushes all group requests over multiplexed HTTP/2 / synchronised barriers within microseconds to expose TOCTOU race conditions.
  - **Send group in parallel**: Fires all tabs in the group concurrently over separate connections to test rate limits and distributed concurrency.
  - **Send group in sequence**: Replays group tabs in strict order for multi-step state workflows.
  - Quick-duplicate tabs (`+2`, `+5`, `+10` Tabs) right inside the menu for instant race setup.
- **Editing & Inspection**: Toggle the collapsible **Inspector** panel to edit Query parameters, Body fields, Cookies, Headers, and per-tab Notes without fighting raw wire formatting; switch `Proto` (`Auto`, `HTTP/1.1`, `HTTP/2`, `Raw Wire`), toggle `Redirects` and `Auto CL`, convert `GET <-> POST` or `Form <-> JSON`, export snippets (`cURL`, `Python requests`, `Fetch`, `Go`), and compare response timing phases (`DNS`, `TCP`, `TLS`, `TTFB`, `Total`).

### Intruder
- Highlight parameters and insert `§` payload markers (**Mark selection**, **Clear markers**), choose attack strategies (`Sniper`, `Battering Ram`, `Pitchfork`, `Cluster Bomb`), and configure per-set generators via **Payload Sets**:
  - `Text List` (built-in security presets, clipboard paste, or file import)
  - `Number Range`, `Null Payloads`, `Character Blocks`, `Brute Forcer`, `Dates Sequence`
  - `Custom Iterator`, `Character Frobber`, and `Username Generator`
- Chain ordered **Payload Processors** (`prefix`, `suffix`, `replace`, `regex_replace`, `hash`, `base64`, `url_encode`, `hmac_sha256`, `skip_regex`), assign shared **Resource Pools** for global concurrency/RPS throttling or **H2 Single-Packet Attack** protocol mode, use increment/decrement numeric steppers, grep response matches/extractions, and sort results by baseline byte length **Delta**.

### Session Engine, Proxy Core & Customization
- **Cross-Tool Cookie Jar & Session Macros**: Automatically captures `Set-Cookie` headers and runs multi-step token refresh macros (`before_send` or `on_status` 401/403 triggers) consistently across Proxy, Repeater, Intruder, and Scanner.
- **Advanced Proxy Engine**: Client/upstream HTTP/2 MITM (ALPN `h2`), Invisible Proxy mode (Host/SNI routing), SSL Pass-Through allowlist, additional listeners on custom interfaces, client mTLS certificates, and upstream `http`/`https`/`socks5` proxy chaining.
- **Decoder, JWT & Comparer**: Encode/decode/hash pipeline + JWT decoder, signature auditor, JWK/JWKS-to-PEM converter, and attack variant generator + `Lines`/`Words`/`Bytes` differential **Comparer**.
- **Appearance & Performance Customization (`Settings → Performance` & `Appearance`)**: Choose hardware-tuned **Performance Profiles** (`Low-End / Low RAM`, `Balanced 16 GB`, `Heavy Automation 250k+`) configuring disk spooling, gzip cold body compression, hot RAM flow cache, per-message capture caps, Scanner/Intruder/WebSocket retention, and **Reduced Effects** (zero blur/animation low-end mode); customize Theme (`System`, `Light`, `Dark`), **Accent Color**, **Interface Font**, **HTTP Message Editor Font**, **UI Scale**, **UI Density**, **Overlay Surface**, and **Corner Style**.
- **MCP Suite (Generated, Contract-Tested Catalog + Full Raw Automation Mode)**: Local HTTP/stdio MCP integration with **Full Raw Unfiltered Mode**, configurable or **Unlimited** session request budgets, optional unrestricted scope, full session/cookie/rule/tamper middleware parity, Bambda & Dedup history search, Organizer, Match & Replace rules, Cookie Jar control, and live WebSocket frame injection alongside Scanner, Crawler, Content Discovery, BChecks, Intruder, Race bursts, and OAST. The catalog is generated from the MCP registry and contract-tested, so the advertised count always matches the callable surface.

---

## Keyboard Shortcuts

Press <kbd>?</kbd> anywhere to view the interactive shortcut reference:

| Shortcut | Action | Where it Works |
| :--- | :--- | :--- |
| <kbd>Ctrl+B</kbd> | **Toggle Navigation Drawer** | Global overlay drawer without resizing layout |
| <kbd>Ctrl+K</kbd> / <kbd>/</kbd> | **Focus Search / Filter** | Focuses table search and filter inputs |
| <kbd>Ctrl+R</kbd> | **Send to Repeater** | Proxy History, Intercept, Site Map, Scanner findings |
| <kbd>Ctrl+I</kbd> | **Send to Intruder** | Proxy History, Intercept, Repeater active tab, Site Map |
| <kbd>Ctrl+Space</kbd> / <kbd>Ctrl+Enter</kbd> | **Send Request / Forward** | Sends in Repeater; Forwards held item in Intercept |
| <kbd>Ctrl+T</kbd> | **Toggle Intercept** | Globally toggles request interception on / off |
| <kbd>Ctrl+Shift+D</kbd> / <kbd>Alt+D</kbd> | **Drop / Batch Duplicate** | Drops held transaction in Intercept; Batch duplicates in Repeater |
| <kbd>Ctrl+D</kbd> / <kbd>Ctrl+W</kbd> | **Duplicate / Close Tab** | Clones or closes the active Repeater tab |
| <kbd>Ctrl+1</kbd> .. <kbd>Ctrl+9</kbd> | **Switch Top Tool** | 1: History, 2: WS, 3: Intercept, 4: Target, 5: Repeater, 6: Intruder, 7: Scanner, 8: OAST, 9: Settings |
| <kbd>Ctrl+F</kbd> | **Find in Message** | In-message search across headers and bodies |
| <kbd>Ctrl+Shift+L</kbd> | **Cycle Theme** | Cycles System, Light, and Dark modes |
| <kbd>Ctrl+0</kbd> / <kbd>+ / -</kbd> | **Scale Interface Font** | Cycles Compact / Standard / Large / Extra Large |

---

## Installation & Downloads

Choose the file for your operating system and how you want to use VEXAR. Published downloads are listed on [GitHub Releases](https://github.com/cypher-21/Vexar-Professional/releases).

| I want to… | File | What to do |
|---|---|---|
| Use the desktop app on Windows x64 | `vexar-windows-amd64.exe` | Double-click the portable EXE. The current build was cross-compiled and still needs a native Windows smoke test. |
| Install the desktop app on Debian, Ubuntu, or Kali x64 | `vexar_2.6.1_amd64.deb` | Run `sudo apt install ./vexar_2.6.1_amd64.deb` in the download directory, then open VEXAR from the app menu. |
| Run the desktop app on Linux x64 without a system package | `vexar-v2.6.1-linux-amd64.tar.gz` | Extract it, then run `./vexar` from the extracted directory. GTK 3 and WebKitGTK 4.1 are required. |
| Run VEXAR without a desktop window on Linux x64 | `vexar-cli-linux-amd64` | Run `chmod +x vexar-cli-linux-amd64`, then use `./vexar-cli-linux-amd64 -help`. |

### Windows first run

1. Save the EXE in a folder where you want to keep it, then double-click it. The local build is in `dist-release`.
2. If prompted, install the [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/), then reopen VEXAR.
3. Start a project and open the managed browser. Check **History** for the first captured request.

The EXE is unsigned, so Windows may show a trust warning. Verify the download source and checksum. See the [Windows setup guide](docs/INSTALLATION.md#windows-desktop) for checksum verification and optional certificate setup for external browsers.

### macOS

There is no prebuilt macOS artifact in this release. The repository has [macOS build instructions](docs/INSTALLATION.md#macos-build-from-source), but a macOS build and native smoke test remain unverified.

I don’t have a Mac handy. The first macOS smoke test is waiting for someone with an Apple on their desk.

---

## Quickstart (Building from Source)

### Prerequisites
- **Go**: 1.26+
- **Node.js**: 20.19+ or 22.12+, with `npm`
- **Wails v2 CLI**: `go install github.com/wailsapp/wails/v2/cmd/wails@latest`
- **Linux System Libraries** (Debian / Ubuntu / Kali):
  ```bash
  sudo apt install -y build-essential libgtk-3-dev libwebkit2gtk-4.1-dev libnss3-tools
  ```
  *(See [docs/INSTALLATION.md](docs/INSTALLATION.md) for Fedora, Arch, macOS, and Windows setup.)*

### Building & Packaging
```bash
# 1. Desktop GUI binary
cd desktop
wails build -tags webkit2_41 -clean
./build/bin/vexar

# 2. Headless CLI binary
cd ..
go build -o vexar-cli ./cmd/vexar
./vexar-cli -addr 127.0.0.1:8080 -scope "target.internal"

# 3. Package and verify v2.6.1 artifacts
./scripts/package-release.sh v2.6.1
cd dist-release && sha256sum -c checksums.txt && cd ..
python3 scripts/smoke-release.py
```
Set `VEXAR_DATA_DIR` to isolate configuration, certificates, and project data during local testing.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│               Frontend Interface (React 18 + TypeScript)        │
│          Minimalist Frosted Slate UI • CSS Grid • Vite          │
└────────────────────────────────┬────────────────────────────────┘
                                 │ IPC Bridge (Wails v2)
┌────────────────────────────────┴────────────────────────────────┐
│               Desktop Shell (Go + Wails Runtime)                │
│       Window Lifecycle • Native Dialogs • System CA Trust       │
└────────────────────────────────┬────────────────────────────────┘
                                 │ Direct Go Package Imports
┌────────────────────────────────┴────────────────────────────────┐
│                   Core Security & Proxy Engine                  │
│   internal/proxy     internal/cert     internal/history         │
│   internal/repeater  internal/intruder internal/scanner         │
│   internal/activescan internal/crawler internal/discovery       │
│   internal/session   internal/pool     internal/tamper          │
│   internal/oast      internal/jwt      internal/sitemap         │
│   internal/rules     internal/scope    internal/organizer       │
│   internal/mcp       internal/trust    internal/har             │
└─────────────────────────────────────────────────────────────────┘
```

---

## CLI Options

```
Usage of vexar:
  -addr string
        proxy listen address (default "127.0.0.1:8080")
  -browser
        open Chrome/Edge/Brave in a dedicated profile already routed through the proxy
  -cadir string
        directory holding the root CA (default "~/.vexar")
  -cookies
        enable shared Cookie Jar capture/injection for outbound tools
  -export-ca string
        write the root CA certificate to this path and exit
  -fail-on string
        with -scan: exit non-zero (2) if finding >= severity (info|low|medium|high|critical)
  -hot-flows int
        in-memory uncompressed flow cache threshold (default 2000)
  -insecure-upstream
        skip verification of upstream TLS certificates (default true)
  -max-flows int
        maximum retained transactions (default 100000)
  -mcp
        let AI assistants use VEXAR over MCP on 127.0.0.1:8765
  -mcp-allow-all-scope
        with -mcp: allow testing any host without pre-listed -scope (authorized labs only)
  -mcp-budget int
        with -mcp: max requests per session (0 = Unlimited when -mcp-full-raw, else 500)
  -mcp-full-raw
        with -mcp: enable Full Raw unfiltered automation mode (unmasked, 4 MiB body limit)
  -mcp-mask
        with -mcp: mask recognized credentials in tool responses
  -mcp-no-mask
        deprecated alias: raw MCP responses are already the default
  -mcp-readonly
        with -mcp: the assistant may read traffic but not send requests
  -mcp-unlimited
        with -mcp: remove per-session request budget cap
  -out string
        with -scan: write report to file instead of stdout
  -project string
        load and auto-save session project (.vexar.gz, .vexar, .json)
  -scan string
        run a one-shot headless scan against URL and exit
  -scan-aggressive
        with -scan: include aggressive active checks
  -scan-plus
        with -scan: include ActiveScan++ probes
  -export string
        with -scan: report format (sarif, html, markdown) (default "sarif")
  -scope string
        comma-separated target hosts; only these are recorded, and the only ones an AI assistant may test
  -spool-dir string
        optional disk spool directory for cold flow payloads
  -tamper string
        path to JavaScript tamper script executed across proxy/tools
  -upstream string
        optional upstream HTTP/HTTPS/SOCKS5 proxy URL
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

Copyright (c) 2026 cypher-21. Released under the [MIT License](LICENSE).
