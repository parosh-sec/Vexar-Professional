# VEXAR Professional — Release Notes

Current version: **2.7.4**. Update this file for each release rather than creating a new version-named notes file. Keep older version sections here when there are verified notes to preserve.

## Version 2.7.4

This is a **desktop-only Linux x64 and Windows x64** release focused on **UI clarity, zero-overhead responsiveness, and theme consistency** across all four themes (Light & Dark).

### Key Changes in `v2.7.4`
- **Zero-Overhead Opaque Performance:** Removed all `backdrop-filter` / `blur(...)` / `saturate(...)`, multi-layer `radial-gradient` ambient layers, CSS `mask-image` passes, and stacked diffused card shadows so WebKitGTK scrolls and repaints cleanly. Added one-frame `data-theme-switching="1"` transition suppression for instant Light ↔ Dark switching, eliminated `SelectMenu` hover layout thrash (`getBoundingClientRect` gated to keyboard nav), and added `contain: layout style` on `.settings-section` and `.tab-panel.active`.
- **Semantic Token & Theme Fixes:** Normalized shared semantic tokens (`--bg-canvas`, `--bg-sidebar`, `--surface-card`, `--surface-control`, `--surface-control-hover`, `--surface-inset-track`, `--surface-elevated`, `--shadow-card`, `--shadow-control`, `--radius-card`, `--radius-control`, `--radius-pill`, `--font-ui`, `--font-heading`, `--font-mono`). Added missing light-mode defaults for `--surface-elevated` and `--surface-inset-track` (fixing dark dropdowns and dark active scale buttons in **Brutalist**, **Catppuccin Latte**, and **Editorial Japandi** Light), softened **Solid Crisp Dark** (`#121418` / `#181b21` / `#14171c` / `#e6e9ef`) for long sessions, and added crisp uniform `1px` button outlines in both Light and Dark modes.
- **Top Bar, Typography & Settings Cleanup:** Removed redundant Settings gear icon and duplicate menu entries from the top bar and `...` menu; compacted right-side status pills (`Tools`, `MCP Active`, `Proxy off`, `Browser`); removed curved inset slivers from rounded sidebar buttons; bundled **Inter Variable** locally via `@fontsource-variable/inter` for consistent offline rendering across OSes; made **Corner Style** presets (`Sharp` / `Balanced` / `Rounded`) clearly distinct; removed the unused `Surface finish` dropdown; replaced boxed toggles with clean borderless `ToggleSwitch` rows; upgraded the interface scale picker to an equal-width 5-column recessed track with solid accent active chip; fixed `.settings-grid-two` clipping at `Large (14px)`; fixed the HTTP editor preview gutter/scrollbar spacing (with long `Accept:` line preserved to demonstrate **Wrap long lines**); and fixed **Resource Pools** to span full width with aligned 4-column stepper grids.

### Release Artifacts (`v2.7.4`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.7.4_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop (includes `/usr/bin/vexar` for `mcp-stdio`) | Install with `sudo apt install ./vexar_2.7.4_amd64.deb`, then launch `vexar`. |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-windows-amd64.exe` | Standalone Windows x64 desktop binary (cross-compiled) | Run `vexar-windows-amd64.exe` on Windows 10/11 with WebView2 Runtime. |
| `vexar-extension-v2.7.4.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |

## Version 2.7.3

This is a **desktop-only Linux x64 and Windows x64** release (`.deb` package, standalone Linux & Windows desktop binaries with built-in `mcp-stdio`, and Chromium companion extension). Standalone CLI binaries and `.tar.gz` archives are no longer packaged.

### Key Changes in `v2.7.3`
- **Unified Persistent CDP Browser Control (7 MCP Tools):** Added `internal/crawler/agent_browser.go` and `internal/mcp/browser_tools.go` exposing `browser_navigate`, `browser_snapshot`, `browser_interact`, `browser_wait`, `browser_eval`, `browser_state`, and `browser_screenshot` (`122` total / `74` focused MCP tools, synced in `docs/MCP_TOOLS.md`). Uses compact Accessibility-tree snapshots with numeric `[ref]` IDs, delta-first output, live `domTaintBootstrapJS` hooks, auto-dismissed dialog capture, multi-tab management, opt-in PNG screenshots, and proxy History `flow_id` correlation.
- **Shared Human → AI Browser Attach & CDP Scope Guard:** Added `launcher.OpenWithCDP` (`127.0.0.1` loopback debug port only) so launching **Browser** attaches `AgentBrowser` to your logged-in visible window for seamless SSO/2FA/CAPTCHA handoff. Added CDP `Fetch.enable` Document-level scope blocking (`BlockedByClient`) for out-of-scope clicks/redirects and a **Stop AI Browser** kill switch in **Settings → Browser**.
- **Browser MCP Fixes:** Fixed `browser_*` `content[].text` over-masking (`[[VEXAR_SECRET_n]]`), made `get_capabilities` report profile-accurate advertised vs. total tool counts, exposed `intercept_control`, `create_repeater_tab`, `list_repeater_tabs`, `list_rules`, and `get_tamper_script` in focused profile, added domain-filtered cookies + `delete_cookie`/`clear_cookies`/`sync_to_jar`, added `Location` redirect headers to `new_requests`, added unnamed input hints to AX snapshots, extended CDP `Fetch.enable` scope blocking to `Document`/`XHR`/`Fetch`, added `upload` (`DOM.setFileInputFiles`), `set_dialog_policy` (`accept`/`promptText`), and `back`/`forward`/`reload` actions, and waited for closed tabs to leave `/json/list` in `close_tab`.
- **Living Attack Tree & UI Polish:** Added `manage_test_plan` (`123` total / `75` focused MCP tools) with `parent_id`, `priority`, `fallback`, `attempts`, and atomic `spawn_items[]` branching, plus upgraded MCP routing `instructions` and `vexar mcp-stdio --check`. Fixed global `SelectMenu` dropdown option overlap (Intruder `Payload List`) and widened Intercept rule name inputs.
- **Streamlined Packaging:** Dropped standalone CLI binaries (`vexar-cli-*`) and `.tar.gz` archives from `scripts/package-release.sh` — `mcp-stdio` is built directly into the desktop binaries.

### Release Artifacts (`v2.7.3`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.7.3_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop (includes `/usr/bin/vexar` for `mcp-stdio`) | Install with `sudo apt install ./vexar_2.7.3_amd64.deb`, then launch `vexar`. |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-windows-amd64.exe` | Standalone Windows x64 desktop binary (cross-compiled) | Run `vexar-windows-amd64.exe` on Windows 10/11 with WebView2 Runtime. |
| `vexar-extension-v2.7.3.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |

## Version 2.7.2

This is a **Linux x64** and **Windows x64** release (Desktop GUI, CLI, `.deb` package, tarballs, Windows `.exe` binaries, and Chromium companion extension).

### Key Changes in `v2.7.2`
- **Active Scanner Anti-CSRF & State-Token Upgrade:** Kept `DiscoverPoints` pure and moved default state-token skipping into `DiscoverPointsForSeed` gated by `IncludeStateTokens` (exposed as **Skip anti-CSRF & session tokens** in `ScannerView` and `include_state_tokens`, `exclude_params`, `include_point_types` on `start_active_scan` MCP). Extended detection beyond static names with keyword + opaque-token shape heuristics (`form_nonce`, `req_sig`, `custom_sid`, etc.) and added `InsertionPoint.SkipReason`.
- **Automatic Single-Use CSRF Token Refresh:** Added `internal/activescan/csrf.go` to detect CSRF-invalid `400`/`403` probe responses, fetch a fresh token from the same-origin `Referer` (or seed URL) within scope, update HTML/meta/JSON/cookie token values with recalculated `Content-Length`, and retry once while emitting `csrf_token_refreshed` events. Added `DisableAutoRefreshCSRF` (`disable_auto_refresh_csrf` in MCP and **Auto-refresh single-use CSRF** toggle in `ScannerView`) plus a once-per-scan `csrf_session_invalid` warning detector (`task.Warnings`).
- **Declarative Custom Check Templates (JSON):** Added `CustomCheckTemplate`, `CompileCustomCheck`, and `LoadCustomChecksDir` (`internal/activescan/custom_checks.go`) supporting status, body/header substring/regex, negative match, delay, location filters, and `require_not_in_baseline` false-positive guards, wired into `Runner.CustomChecks` and `Config.CustomChecks`.
- **Proxy Body Rewind & CDP Startup Reliability:** Populated `req.GetBody` in `internal/proxy/wire.go` for non-truncated requests with bodies to fix `"cannot rewind body"` retry failures. Increased CDP startup/test deadlines in `internal/crawler/cdp_session.go` and `internal/crawler/cdp_taint_test.go` for clean CI `-race` runs.

### Release Artifacts (`v2.7.2`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.7.2_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.7.2_amd64.deb`, then launch `vexar`. |
| `vexar-v2.7.2-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.7.2-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.7.2.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |
| `vexar-windows-amd64.exe` | Standalone Windows x64 desktop binary (cross-compiled) | Run `vexar-windows-amd64.exe` on Windows 10/11 with WebView2 Runtime. |
| `vexar-cli-windows-amd64.exe` | Standalone Windows x64 CLI (cross-compiled) | Run `vexar-cli-windows-amd64.exe -help`. |

## Version 2.7.1

This is a **Linux x64** and **Windows x64** release (Desktop GUI, CLI, `.deb` package, tarballs, Windows `.exe` binaries, and Chromium companion extension).

### Key Changes in `v2.7.1`
- **MCP WebSocket & Scope Fixes:** Aligned `connect_websocket` with MCP `AllowAllScope` (`connectWebSocketInternal`), keeping strict `Target > Scope` enforcement for Desktop UI connections. Added `wait_for_ws_frame` (`115` total MCP tools, `62` focused — included in `focusedPentestTools`) with `after_index`, case-insensitive `pattern`, `direction`, and `timeout_ms` support so agents no longer need to busy-poll `get_websocket_frames`. Stopped `budget_left` from decrementing when `unlimited_budget: true` (`-1`). Regenerated `docs/MCP_TOOLS.md`.
- **MCP Compressed Diff Fix & CI Stability:** Updated `summarizeFlowDiff` (`internal/mcp/tools_actions.go`) to decode gzip/deflate response bodies via `DecodedBody()` before diffing. Updated `.github/workflows/ci.yml` to build `desktop/frontend` before `desktop-go` `go vet`/`go test` (`//go:embed all:frontend/dist`), passed `presets=true` to `search_wordlists` in `TestMCPAllToolkitsEndToEnd`, and increased `waitScanDone` timeout to `90s` in `TestStartActiveScanFromCrawlTask` for clean CI `-race` runners.

### Release Artifacts (`v2.7.1`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.7.1_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.7.1_amd64.deb`, then launch `vexar`. |
| `vexar-v2.7.1-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.7.1-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.7.1.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |
| `vexar-windows-amd64.exe` | Standalone Windows x64 desktop binary (cross-compiled) | Run `vexar-windows-amd64.exe` on Windows 10/11 with WebView2 Runtime. |
| `vexar-cli-windows-amd64.exe` | Standalone Windows x64 CLI (cross-compiled) | Run `vexar-cli-windows-amd64.exe -help`. |

## Version 2.7.0

This is a **Linux x64** and **Windows x64** release (Desktop GUI, CLI, `.deb` package, tarballs, Windows `.exe` binaries, and Chromium companion extension).

### Key Changes in `v2.7.0`
- **Bug-Bounty Engine & Active Scanner Fixes:** Added per-probe OAST correlation, cross-role classification & IDOR harvesting in `authcompare`, false-positive reduction (`verify.go`, dual-baseline masking, repeatable timing verification, per-check WAF `403` circuit breaker), root-cause `;` → `%3B` encoding in `internal/intruder`, redacted Markdown report export (`export_finding_report`, **114** total / **61** focused MCP tools), and priority hotspot ranking. Fixed `"thorough"` preset alias resolution (`deep` / Level 3), added `ScanTaskID` to findings for cross-task isolation, and added flow-scoped manual insertion-point marking (`DiscoverPointsForSeed`).
- **WebSocket Workspace Redesign:** Rebuilt WebSockets into four dedicated sub-tabs (`Live Traffic`, multi-tab `Composer`, `WS Fuzzer`, `Intercept`) with full right-click menus, editable Reconnect/Clone modal, pinned-session disconnect banner, Follow/Paused live feed, `"proxy"`/`"direct"` source metadata, and consistent toolbar control sizing.
- **Rules & Tamper Backend Fixes:** Added LF/CRLF separator support and exported `HostAllowed` with explicit `SkippedReason` in `rules` / `PreviewRules`, fixed all four HTTP Match & Replace presets to use `(?im)^Header:[^\r\n]*`, and made `Replace` escape-safe (`\r`, `\n`, `\t`, `\\`). Added isolated sandboxed dry-runs (`TestRunCode` / `TamperTestRunCode`) and real configurable execution timeouts (`SetTimeoutMs`, `10..5000ms`) in `tamper`.
- **Full 17-View UI Audit & Hardening:** Audited and fixed `History`, `Intercept`, `Target`, `Repeater`, `Intruder`, `Scanner`, `OAST`, `Tamper`, `Rules`, `Decoder`, `Comparer`, `Sequencer`, `Findings`, `JWT`, `Organizer`, `AI / MCP`, and `Settings` — including virtualized History context menus, exact Intercept queue removal, active-scan mutated probe evidence & **Repeater** send in `Findings`, empty-HMAC-secret handling & variant baseline preservation in `JWT`, UTF-8 multi-byte decoding & SHA-512 in `Decoder`, Request/Response loading in `Comparer`, real CSS classes & `lastError` in `Sequencer`, stable `Live Calls` keys in `AI / MCP`, and full multi-step macro & resource-pool editors in `Settings`.
- **Proxy Routing, Hostname Overrides & Intercept Guard:** Added per-host upstream proxy routing rules (`UpstreamRule`, wildcard + direct bypass), hostname resolution overrides (`HostOverride`, preserving HTTP `Host` and TLS SNI), configurable response intercept auto-skip (`ResponseHoldPolicy`, default `2 MiB` + binary MIME prefixes), a top-bar **Proxy Settings** gear button, and a unified top `Apply Network Settings` action bar.
- **HAR & Burp Suite XML Append Import:** Added `ParseBurpXML` (`internal/har/burp.go`, supporting base64/plain payloads, comments, unanswered requests, and bodies missing `Content-Length`), non-destructive append import (`ImportCaptureFile`, resetting `fl.ID = 0` so existing History flows are never overwritten), and a toolbar **Import** button in `History`.
- **Session, AuthCompare & Local OAST Hardening:** Coalesced concurrent `401` macro refreshes per rule (`ruleRefreshState` mutex + target-reuse check) to protect rotating refresh tokens, fixed `regex` extraction on gzip/deflate/chunked decoded bodies, added LF+CRLF request support, merged multiple `Cookie:` header lines, and fixed bracketed IPv6 `hostWithoutPort`. Isolated `AuthCompare` and `AuthWatch` replays from the shared Cookie Jar (`desktop/authcompare.go`) to eliminate cross-role contamination. Added optional self-signed ECDSA **HTTPS (TLS)** and **SMTP** listeners to the local air-gap OAST server (`internal/oast/local.go` + `OASTView`).
- **Active Scanner Benchmark & CI:** Added a 10-class (20-case) local TP/FP benchmark suite (`internal/activescan/benchmark_test.go`, `TP=10 FN=0 FP=0 TN=10`) and a GitHub Actions workflow (`.github/workflows/ci.yml`) running `go vet` / `go test -race` (core & desktop), frontend `tsc` / tests / Vite build, and browser extension tests.

### Release Artifacts (`v2.7.0`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.7.0_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.7.0_amd64.deb`, then launch `vexar`. |
| `vexar-v2.7.0-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.7.0-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.7.0.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |
| `vexar-windows-amd64.exe` | Standalone Windows x64 desktop binary (cross-compiled) | Run `vexar-windows-amd64.exe` on Windows 10/11 with WebView2 Runtime. |
| `vexar-cli-windows-amd64.exe` | Standalone Windows x64 CLI (cross-compiled) | Run `vexar-cli-windows-amd64.exe -help`. |

## Version 2.6.3

This is a **Linux x64** release (Desktop GUI, CLI, `.deb` package, tarballs, and Chromium companion extension).

### Key Changes in `v2.6.3`
- **Multi-Account Live AuthZ Watch & Role Profiles:** Added `ExtractRoleFromFlow` and live background `Watcher` (`authcompare`), persistent `SavedAuthRole` profiles (`auth_roles.json`), **Live Watch: ON/OFF** + `SAME_ACCESS only` filtering in **Target → Auth Compare**, **Save Auth as Role…** in the History context menu, `source_flow_id` support in `run_auth_compare` MCP, and automatic `authcompare.bola` Scanner findings.
- **Focused Pentest MCP Profile & 113-Tool Parity:** Added `configure_auth_watch`, `get_auth_watch_results`, and `get_active_scan_detail` (`113` total verified MCP tools), plus a **Focused Pentest MCP profile** toggle (`60` high-leverage core tools vs `113` full) under **MCP Access → Advanced permissions**. Expanded `TestMCPAllToolkitsEndToEnd` to verify all `113/113` tools against a live `NewApp()` and local HTTP/WS/CDP fixtures.
- **Modern SPA & Browser (CDP) Coverage:** Extended `cdp_session.go` to capture runtime `XHR`/`Fetch`/`EventSource` URLs, `Authorization` / API-key headers, and `localStorage`/`sessionStorage` auth tokens, increased CDP startup timeout to `15s` for reliable `-race` execution, and preserved static API prefixes from JS template literals (e.g. `` `/api/v1/orders/${id}` `` → `/api/v1/orders`).
- **UI Layout, Appearance & Browser Extension Polish:** Enforced `resize: vertical; overflow: auto;` on base `<textarea>` elements, redesigned `AuthComparePanel` with compact role cards and collapsible headers, fixed wrapping `.row` overflow across `AIView` (client setup cards), `ScannerView`, `SequencerView`, `OASTView`, and `WebSocketView`, replaced the custom interface font-size field with a `0.5px`-step `NumberStepper`, preserved `vexar.customFontSize` and `vexar.appearance` across crash recovery, updated the browser extension popup logo and SVG icons (`extension/popup.html`) to the VEXAR V-mark, and refreshed README screenshots in a consistent Light theme.

### Release Artifacts (`v2.6.3`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.6.3_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.6.3_amd64.deb`, then launch `vexar`. |
| `vexar-v2.6.3-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.6.3-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.6.3.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |

## Version 2.6.2

This is a **Linux x64** release (Desktop GUI, CLI, `.deb` package, tarballs, and Chromium companion extension).

### Key Changes in `v2.6.2`
- **Active Scanner Complete Reconstruction:** Added dedicated Scan Launcher (`1. Target`, `2. Config`, `3. Points`, `4. Pool & Start`), 6-tab Task Workspace (`Overview`, `Items`, `Logger`, `Findings`, `Events`, `Audit`), full SQLite scan persistence, accurate network/check/point counters, resource-pool concurrency & `429 Retry-After` backoff, scope enforcement, and unified `All Findings` inside Scanner.
- **WebSockets & Filtering:** Fixed session table column responsiveness, added `SortableTh` sorting, `Time` column, custom upgrade headers & `Sec-WebSocket-Protocol` drawer, `In-Scope` / `Regex` / `Case` / `!Not` / `Annotation` filters, and frame right-click actions (Replay, Composer, Fuzz Template, Note, Highlight, Decoder, Comparer).
- **Intruder, Repeater, Decoder & UI Consistency:** Added `Auto §`, `Undo Sort`, extended body/method conversions (`XML`, `GraphQL`, `Plain`, `PUT`/`PATCH`/`DELETE`/`HEAD`/`OPTIONS`), expanded Decoder `Smart Decode` & codecs (`%XX`, HTML Dec/Hex, `%uXXXX`, `\xXX`, `Base32`, `Octal`), fixed custom font persistence, compacted Repeater/Intruder tab bars and context menus, and smoothed split-resizing.

### Release Artifacts (`v2.6.2`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.6.2_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.6.2_amd64.deb`, then launch `vexar`. |
| `vexar-v2.6.2-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.6.2-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.6.2.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |

## Version 2.6.1

This is a **Linux x64** release (Desktop GUI, CLI, `.deb` package, tarballs, and Chromium companion extension).

### Release Artifacts (`v2.6.1`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.6.1_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.6.1_amd64.deb`, then launch `vexar`. |
| `vexar-v2.6.1-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.6.1-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.6.1.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |

### What's New in v2.6.1

- **Intruder Payload Intelligence**: Added 123 categorized payload lists (13,901+ payloads) with `Category -> Subcategory` taxonomy, placeholder resolution (`{{OAST}}`, `{{CANARY}}`, `{{RANDOM:n}}`), insertion-context encoders, response signal analysis, and OAST correlation.
- **AI-First Desktop MCP (`101` tools)**: Removed dead MCP handlers/stubs, verified every tool end-to-end against live `NewApp()`, and added `get_engagement_summary` (with `session_health` expiry detection), `replay_with_role` (cross-role auth/IDOR diffing), and `fuzz_parameter`.
- **Authenticated Crawl & Scanner Depth**: Added `record_login` + Cookie Jar write access, 403 bypasses, mass assignment, LDAP/XPath/deserialization/takeover/client-side/SVG upload checks, and finding deduplication.
- **WebSocket, JWT & Persistence Improvements**: Added `permessage-deflate` decompression, handshake capture, frame replay/bursting, JWT Workbench layout/variants refinements, atomic persistence for scope & Match/Replace rules, and fixed `Tools` dropdown state persistence.

---

## Version 2.6.0

This is a **Linux x64** release (Desktop GUI, CLI, `.deb` package, tarballs, and Chromium companion extension). Windows and macOS binaries are not included in this release.

### Release Artifacts (`v2.6.0`)

| File | Use it for | How to launch |
|---|---|---|
| `vexar_2.6.0_amd64.deb` | Debian / Ubuntu / Kali Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.6.0_amd64.deb`, then launch `vexar`. |
| `vexar-v2.6.0-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar` (requires GTK 3 and WebKitGTK 4.1). |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | `chmod +x vexar-linux-amd64 && ./vexar-linux-amd64`. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 CLI | `chmod +x vexar-cli-linux-amd64 && ./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.6.0-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract and run `./vexar`. |
| `vexar-extension-v2.6.0.zip` | Companion extension for Chromium browsers | See [browser extension setup](docs/INSTALLATION.md). |

### What's New in v2.6.0

#### 1. Token Entropy & Randomness Analyzer (`Sequencer`)
- Added `internal/sequencer`, Desktop Wails bindings, lazy-loaded `SequencerView`, and the `sequencer_analyze` MCP tool.
- Supports live token capture, Proxy History extraction (`Set-Cookie`, HTTP header, JSON dot-path, regex), manual sample import, Shannon entropy, monobit/runs/chi-squared uniformity checks, duplicate detection, JSON/CSV export, and explicit sample-size confidence & statistical limitations.

#### 2. Expanded OpenAPI / Swagger / GraphQL Schema & Scan Integration
- Added OpenAPI 3 YAML support alongside JSON (`internal/apischema/yaml.go`), JSON-pointer `$ref` resolution, `allOf`/`oneOf`/`anyOf` composition, `header`/`cookie` parameters, and Swagger 2.0 `body`/`formData` synthesis.
- Upgraded GraphQL introspection parsing for nested `INPUT_OBJECT` arguments, `ENUM`/`LIST` args, and nested object selections.
- Connected `PreviewAPISchema`, `SeedSiteMapFromSchema`, and `SiteScanFromSchema` into the Target / APIs & Secrets panel.

#### 3. Client Certificate (mTLS) Management & Race-Condition Improvements
- Added Client Certificate (mTLS) management in Desktop **Settings → Network** with PEM keypair validation (`proxy.ValidateClientCert`).
- Exposed explicit HTTP/1.1 Last-Byte Synchronization (`last_byte_h1`) in `internal/race`, Desktop Repeater, and MCP `send_race_group`, while enforcing `ScopeCheck` before pre-dialing and preserving HTTP/2 Single-Packet Attack.

#### 4. Security Hardening & Pre-release Fixes
- Wired `RunIDORProbe` into Auth Compare UI, fixed OAST DNS interaction detail rendering, implemented asymmetric JWT signing/verification (`RS256`, `ES256`, `PS256`, `EdDSA`) with EC curve validation, and hardened MCP scope/wordlist/delete guards.

#### 5. Repository Cleanup
- Removed unused `@codemirror/{commands,language,search}` npm packages, stale `v2.5.2` / Windows build artifacts, and unused CSS selectors (`.brand`, `.brand-badge`), and tidied `go.mod`/`go.sum`.

#### 6. MCP Registry, Generated Catalog & Settings Persistence
- Replaced the four parallel dispatch switches with a single `internal/mcp` registry. Every advertised tool now has exactly one handler, and `TestRegistryHasNoDrift` fails the build if a schema and its handler diverge.
- The live tool catalog is generated from the registry into `docs/MCP_TOOLS.md` (`go run ./cmd/mcpdoc`), so the documented count always matches the runtime surface.
- Match & Replace rules and Target Scope persist across restarts.
- Match & Replace rules and Target Scope are now persisted in the config directory and restored on startup instead of being lost on every restart.

### Known Limitations
- **Frontend Bundle Gate**: Raw JS+CSS assets total `1060.7 KiB` (`323.3 KiB` gzipped, `max_js_chunk = 257.0 KiB`), exceeding the pre-release `1050.0 KiB` gate in `scripts/bench-regression.sh` by `10.7 KiB` due to the new Sequencer, mTLS, and Schema Preview UIs.
- **JS Sandbox Memory**: Goja Tamper/Bambda scripts enforce execution interrupts/timeouts, but lack a hard per-runtime heap-allocation cap.
- **Linux Only**: Prebuilt v2.6.0 artifacts target Linux x64 only.

---

## Version 2.5.2

This release provides Linux x64 desktop and CLI packages and a portable Windows x64 desktop build. macOS remains a source-build option with no prebuilt macOS artifact.

### Choose a download

| File | Use it for | How to launch |
|---|---|---|
| `vexar-windows-amd64.exe` | Windows 10 or 11 x64 desktop | Double-click the EXE. Install WebView2 if prompted. |
| `vexar_2.5.2_amd64.deb` | Debian-family Linux x64 desktop and CLI | Install with `sudo apt install ./vexar_2.5.2_amd64.deb`, then open VEXAR from the app menu. |
| `vexar-v2.5.2-linux-amd64.tar.gz` | Portable Linux x64 desktop | Extract and run `./vexar`. |
| `vexar-linux-amd64` | Standalone Linux x64 desktop binary | Make the file executable and run it. |
| `vexar-cli-linux-amd64` | Standalone Linux x64 command-line tool | Make the file executable, then run `./vexar-cli-linux-amd64 -help`. |
| `vexar-cli-v2.5.2-linux-amd64.tar.gz` | Linux x64 CLI archive with documentation | Extract into a separate directory. The CLI inside is named `vexar`. |
| `vexar-extension-v2.5.2.zip` | Companion extension for Chromium browsers | See the [browser extension setup](docs/INSTALLATION.md). |

### Windows build status

The Windows EXE was cross-built on Linux and checked as a Windows x64 GUI executable. It is portable and unsigned. Native launch, WebView2 first run, and browser capture remain pending. The workspace disk-space check uses the Windows volume API. See the [Windows setup guide](docs/INSTALLATION.md#windows-desktop) for installation, checksum verification, and external-browser certificate setup.

### What's New in v2.5.2

#### 1. Complete UI/UX Consistency Overhaul & Brutalist Theme
- **Unified Design System & Shared Primitives**: Replaced remaining native `<select>` elements with frosted `SelectMenu`, added portal `Tooltip` overlays, standardized `color-scheme` and thin scrollbars across all engines, centered flex empty-table states, consolidated table styling into `tables.css`, and refined Light/Dark and Brutalist theme styling (`brutalist.css`, `theme.ts`, `editorSettings.ts`).
- **Workspace & Editor Upgrades**: Kept the 9 primary navigation tabs invariant with a dedicated right-header `"Tools"` menu for secondary tools, upgraded WebSocket and JWT raw editors to `LazyCodeEditor`, added toggleable `RequestInspector` drawers to Intercept and History, improved Repeater `+ Tab` visibility and sticky pinning, and fixed `1024px` responsive layouts in Intruder and Settings.

#### 2. Proxy History & Intercept Recording
- **Intercepted Request Recording (`internal/proxy`)**: Fixed an edge case where intercepted out-of-scope `POST` requests were not recorded in Proxy History (`Resolution.Held`), ensuring all held and forwarded traffic is consistently logged.

---

## Version 2.4.0

VEXAR Professional v2.4.0 delivers an enterprise-grade Scanner & Crawler engine overhaul, full **72-tool** MCP Pro parity with hardened security guards, coordinated backend Crawl & Audit workflows with live WAF protection, floating pop-out results windows, SecLists wordlist search integration, and a decluttered History & Scanner workspace.

---

### Release Artifacts (`v2.4.0`)

| Artifact | Type | Target Platform | Description |
|---|---|---|---|
| **`vexar_2.4.0_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer registering `/usr/bin/vexar` and `/usr/bin/vexar-cli` with desktop launcher and vector icon |
| **`vexar-v2.4.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Portable GUI application bundle with desktop entry and assets |
| **`vexar-cli-v2.4.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI proxy and security scanner tool bundle |
| **`vexar-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone desktop GUI executable |
| **`vexar-cli-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone CLI executable |
| **`vexar-extension-v2.4.0.zip`** | Zip Archive | All Chromium Browsers | Companion browser extension (Manifest v3) for 1-click proxy routing |

### What's New in v2.4.0

#### 1. Autonomous Crawler, Coordinated Crawl & Audit, and WAF Protections
- **Autonomous Challenge & SPA Escalation (`internal/crawler`)**: Added `Auto (HTTP+CDP)` engine mode (`AutoBrowser`), Cloudflare/WAF interstitial challenge detection and retry without taint query strings (`isWAFChallengeHTML`), CDP cookie & User-Agent harvesting (`Network.getCookies`), synthetic `200 OK` DOM flow capture (`buildCDPSyntheticFlow`), apex ↔ `www.` redirect equivalence under active `ScopeInclude` rules, `<form>` GET parameter extraction, `/robots.txt` / `/sitemap.xml` redirect following (suppressing `403`/`404` noise from the audit store), and dynamic route template capping (`crawlTemplateKey`).
- **Coordinated `StartCrawlAudit` & Live Audit Queue (`desktop/sitescan.go`, `internal/activescan`)**: Moved Crawl → Audit orchestration into Go (`StartCrawlAudit`, `ProceedCrawlToAudit`, `PauseCrawlAudit`, `StopCrawlAudit`) with `Plus` fallback for REST endpoints, per-endpoint `SiteAuditItem` queue (`SkipSiteScanItem`), `PlanSite` filtering of blocked `401/403/404/429/502/503` responses + path template deduplication (`normalizeSitePath`), baseline WAF fast-skip (`isWAFBlockedBaseline`), and sustained WAF block auto-pause (`sitescan:waf-paused`).

#### 2. Hardened 72-Tool MCP Server & Real-Time UI Sync
- **18 New Pro Automation Tools (72 Total)**: Added full MCP coverage across Crawler (`start_crawl_task`, `control_crawl_task`, `get_crawl_entries`), Content Discovery (`start_discovery_task`, `control_discovery_task`, `get_discovery_entries`), SecLists Wordlists (`search_wordlists`), Scanner (`run_passive_audit`, `start_active_scan`, `start_site_scan`, `control_scan`, `get_scan_traffic`, `manage_bchecks`), Intruder (`control_intruder_run`, `filter_intruder_results`), OAST (`oast_poll`), Tamper (`set_tamper_enabled`), and Target Discovery (`extract_target_discovery`).
- **Security & Parity Fixes**: Hardened redirect SSRF checks (`RedirectAllowed`), `targetMatcher` URL-level matching, JSON/form body credential masking before truncation (`render()`), immutable `session.Engine.Rules()` snapshots, OAST auto-start, Repeater pre-update scope/budget gating, and live UI event sync (`tamper:changed`, `organizer:changed`, `rules:changed`, `intercept:changed`, `session:changed`).

#### 3. Workspace Declutter, SecLists Search & Pop-Out Windows
- **Scanner & History Overhaul**: Added a collapsible `New Scan` launcher drawer in `ScannerView`, live visiting-URL status badges, `Audit Queue` and `Finish Crawl & Start Audit` controls, streamlined `HistoryView` toolbar (`HTTPQL`/`Bambda`/`Dedup` segmented group) with expanded vertical table split, separated Target `Discovery` (`Crawler` + `Content Discovery`) from `APIs & Secrets`, draggable/resizable pop-out results windows (`FloatingToolWindow`), and searchable SecLists wordlist loading.

---

## Version 2.3.0

VEXAR Professional v2.3.0 transforms VEXAR into a dedicated, high-signal AI bug-hunting execution engine with a focused **54-tool MCP suite**, concurrent multi-attack Intruder execution, wire-level request smuggling controls, deterministic surface mining, live headless Chromium XSS/DOM/CSP verification, and full Proxy Intercept / Session Rule mutation parity across Desktop GUI and headless CLI.

---

### Release Artifacts (`v2.3.0`)

| Artifact | Type | Target Platform | Description |
|---|---|---|---|
| **`vexar_2.3.0_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer registering `/usr/bin/vexar` and `/usr/bin/vexar-cli` with desktop launcher and vector icon |
| **`vexar-v2.3.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Portable GUI application bundle with desktop entry and assets |
| **`vexar-cli-v2.3.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI proxy and security scanner tool bundle |
| **`vexar-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone desktop GUI executable |
| **`vexar-cli-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone CLI executable |
| **`vexar-extension-v2.3.0.zip`** | Zip Archive | All Chromium Browsers | Companion browser extension (Manifest v3) for 1-click proxy routing |

### What's New in v2.3.0

#### 1. Focused 54-Tool AI Bug-Hunting MCP Suite (`Desktop + CLI Parity`)
- **Streamlined High-Signal Toolset**: Pruned noisy redundant tools while upgrading MCP to **54 focused tools** across both Desktop GUI and headless CLI (`cmd/vexar`), plus full URL-prefix scope rules and loopback/cloud-metadata SSRF safeguards.
- **Wire-Level Control & Baseline Anomaly Diffing**: Upgraded `send_request`, `send_repeater_tab`, and `send_race_group` with `protocol` (`auto`, `http1`, `http2`, `raw`), `preserve_cl` (exact header/smuggling preservation), `follow_redirects`, `skip_middleware`, `raw_base64`, and inline `compare_to_flow_id` (including decoded `gzip`/`deflate` response body diffs and header masking). `compare_flows` also transparently decodes compressed bodies before diffing.
- **Concurrent Multi-Run Intruder Control**: Upgraded `start_intruder_attack` (with `from_flow_id`, `selections` auto-marking, `specs`, `run_id`, and URL exclude scope checks), `get_intruder_results` (`run_id`, `list_runs`, `only_matched`, `only_changed`, `status` filtering, explicit `not_found` error reporting), `intruder_stop` (`run_id`), and new **`get_intruder_flow`** for full masked hit inspection.
- **Code-Driven Surface Mining (`internal/surface`)**: Added **`grep_flows`** (bounded regex/literal search across headers & text bodies with header secret redaction) and **`extract_attack_surface`** (HTML `<form>` & CSRF detection, query/form/JSON/multipart parameters, JS `fetch`/`axios`/`XHR`/route discovery, and secret indicators).
- **Live Headless Chromium Verification (`internal/crawler/verify.go`)**: Added **`browser_verify`** (`GET` and auto-submitted `POST` form PoCs) with CDP dialog capture (`alert`/`confirm`/`prompt`), CSP violation & console error collection, runtime DOM-XSS source-to-sink instrumentation, and `from_flow_id` authenticated cookie propagation.
- **Intercept, Rules, Session & Transform Parity**: Added **`intercept_control`** (`status`, `list`, `forward` with optional edited bytes, `drop`, `forward_all`, `set_enabled`), upgraded **`add_rule`** (`add`/`enable`/`disable`/`remove`/`clear` with strict phase/part validation), added **`manage_session_rules`** (`list`/`add`/`enable`/`disable`/`remove`/`replace`/`clear`), and added stateless **`transform_data`** encoding/hashing pipelines (`url_*`, `base64_*`, `base64url_*`, `hex_*`, `html_*`, `gzip_*`, `md5`, `sha1`, `sha256`, `hmac_sha256`, `json_escape`, `unicode_escape`).

#### 2. Intruder Multi-Attack Desktop Workspace, Editor & UI Polish
- **Concurrent Simultaneous Intruder Attacks**: Separate Request / Payload Sets / Settings / Attack Configuration workspace, independent pop-out **Attack Results** tabs/windows per concurrent run (`StartIntruderAttack`, `ListIntruderRuns`, `GetIntruderRunResultsPage`, `GetIntruderRunFlow`), thread/delay controls, and full inspector preview per hit.
- **Editor & Layout Fixes**: Fixed marker insertion/removal cursor drift (`computeMinimalDiffAndMapSelection`, `stripIntruderMarkersWithSelection`), disabled monospace ligatures in `CodeEditor`, cleaned Settings Performance labels (`"Balanced / Standard (16 GB RAM)"`), fixed `NumberStepper` CSS sizing, and added **"Flag for AI Review"** quick handoff in History.

---

## Version 2.2.0

VEXAR Professional v2.2.0 delivers a major platform upgrade across storage, proxy protocol handling, frontend editing and virtualization, AI/MCP automation safety, concurrent active/passive vulnerability detection, and persistent CDP browser DOM-taint analysis.

---

### Release Artifacts (`v2.2.0`)

| Artifact | Type | Target Platform | Description |
|---|---|---|---|
| **`vexar_2.2.0_amd64.deb`** | Debian Package | Linux `x86_64` (Ubuntu / Debian / Kali) | System package installer registering `/usr/bin/vexar` and `/usr/bin/vexar-cli` with desktop launcher and vector icon |
| **`vexar-v2.2.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Portable GUI application bundle with desktop entry and assets |
| **`vexar-cli-v2.2.0-linux-amd64.tar.gz`** | Tarball Archive | Linux `x86_64` | Standalone CLI proxy and security scanner tool bundle |
| **`vexar-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone desktop GUI executable |
| **`vexar-cli-linux-amd64`** | Single Binary | Linux `x86_64` | Direct standalone CLI executable |
| **`vexar-extension-v2.2.0.zip`** | Zip Archive | All Chromium Browsers | Companion browser extension (Manifest v3) for 1-click proxy routing |

### What's New in v2.2.0

#### 1. SQLite WAL Workspace, Bounded Memory & Crash Safety (`v2.1.2`)
- **Live SQLite + FTS5 Workspace (`.vexar.db`)**: Embedded `modernc.org/sqlite` workspace engine with WAL mode, `64 MiB` WAL auto-checkpointing (`CheckpointWALIfOver`), `256 MiB` free disk space preflight guard, `PRAGMA quick_check` corruption quarantine (`.corrupt-*`), compressed `flow_payloads`, `flows_fts` full-text body/header search, indexed column sorting, transactional Intruder pagination (`AppendIntruderResults`/`ListIntruderResultsPage`), `VACUUM INTO` snapshot exports, and atomic `.vexar.gz` / `.vexar` -> `.vexar.db` legacy project migration (`MigrateLegacyProjectToSQLite`).
- **Spool & Bounds Fixes**: Rehydrates aged spooled flows cleanly before switching spool modes without payload loss, cleans up orphan spools on launch, compacts spool files, caps Site Map tree depth (`16`), hosts (`250`), nodes per host (`2,500`), WebSocket sessions (`200`), and leaf cert cache (`4,096`).

#### 2. Proxy, mTLS, InvisibleProxy, SSE Streaming & HTTP/2 Single-Packet Attack (`v2.1.3`)
- **Unified Upstream Dialer & Per-Host mTLS**: Shared upstream dialer supporting Direct, HTTP/HTTPS CONNECT, and SOCKS5 alongside per-host client certificates (`certificatesForHost`).
- **True `InvisibleProxy`**: TLS `0x16` byte-peek with SNI routing (`chanListener`) for non-TLS and TLS transparent interception.
- **SSE Live Streaming, WS Fragment Reassembly & H2 Race Fixes**: Real-time `text/event-stream` SSE flushing without buffering hangs, WebSocket `FIN=0` / `WSOpContinuation` message reassembly, cached `http.Transport` wire pools with `PreserveCL` routing, `TCP_NODELAY` + RFC 7540 `CONTINUATION` & `WINDOW_UPDATE` (`>=32768`) H2 Single-Packet Attack fixes.

#### 3. 64-Tool Hardened MCP Server & CLI Parity (`v2.1.4`)
- **64-Tool Inventory**: Added `site_scan`, `jwt_sign`, `jwt_verify`, `ws_intercept`, and `intruder_stop` across both Desktop GUI and headless CLI.
- **Safety & Execution Control**: `HandleMessageCtx` / `callToolCtx` context deadline enforcement (`45s`/`2m`/`3m`), clean budget refunds on aborted/failed sends, `AllowScopeMutation` + loopback/cloud-metadata SSRF guards, `wrapUntrustedBlock` prompt-injection boundary markers across all response/OAST/race/auth outputs, FIFO secret-box cap (`10,000`), and `send_repeater_tab` placeholder unmasking consistency.

#### 4. CodeMirror 6 HTTP/JS/YAML Editors, Virtual 100k+ History & WebSocket Fuzzing (`v2.1.5`)
- **Lazy CodeMirror 6 Editors (`<CodeEditor />` / `<LazyCodeEditor />`)**: Replaces textarea/backdrop overlays with async chunked CM6 across HTTP messages, JavaScript Tamper scripts, and YAML BChecks (`JSON/HTML/XML/JS/YAML` highlighting, line numbers, inline find/replace/regex `Ctrl+F`, word-wrap compartment, `\r\n` CRLF fidelity, Intruder `§` markers, `384 KiB` large-body guard, and non-lossy `Hex + ASCII` binary view).
- **Virtualized 100k+ History (`@tanstack/react-virtual`), Sorting & WS Fuzzing**: Sliding 500-row virtual block window (`Virtual (100k+)` mode with distant-block pruning + `200 / 500 / 2,000 / 10,000` paging), clickable SQL/indexed column header sorting, WebSocket `§...§` template fuzzing (`sendWSBatchFuzz`) + inline binary Hex byte patcher, Go-side `NullCount` & `CharBlocks` generators, and non-blocking async `DialogHost`.

#### 5. Concurrent Scanner Pool, 30-Category Coverage & Persistent CDP Runtime DOM-Taint Engine (`v2.2.0`–`v2.2.2`)
- **Concurrent Scanner & Verified Signals**: `pool.Limiter` concurrent task execution (`8` workers default) with serialized callbacks, dual-baseline normalized dynamic body comparison for `boolean_sql`, negative controls + `control:` YAML support on `checkJWT` / `checkCachePoisoning` (with clean follow-up cache-hit confirmation) / `BChecks`, automatic OAST callback -> `Finding` promotion (`certain` confidence), CWE/fingerprint/`security-severity`-enriched `SARIF v2.1.0` reports (`Critical`–`Info`), and `-scan -spec` / `SiteScanFromSchema` OpenAPI/GraphQL seeding.
- **Expanded Active & Passive Checks**: Context-aware Reflected + Stored XSS canary tracking, NoSQLi, XXE, LFI/RFI & OAST traversal, inline echo + PostgreSQL/SQLite/Oracle/MSSQL time-based CMDi/SQLi, Go/Spring SSTI, JSON numeric/boolean leaves, Path-Confusion Cache Deception, WebSocket CSWSH + handshake injection, passive URL token leak & session entropy checks, Server-Side Prototype Pollution, `authcompare` numeric + UUID IDOR/BOLA promotion, and labeled true/false-positive corpus verification.
- **Persistent CDP & Runtime DOM-Taint / SPA Engine**: Single persistent CDP WebSocket with `Network.enable` idle detection, `launcher.LocalAddr`, `--remote-allow-origins=http://127.0.0.1`, MCP `crawl_target` proxy/CA wiring, `Page.addScriptToEvaluateOnNewDocument` + `Runtime.addBinding` tracking SPA routes (`pushState`/`fetch`/`XHR`), DOM XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `createContextualFragment`, `eval`, `setTimeout`, `setInterval`, `location.assign/replace`) with JS stack traces, `window.postMessage` origin audits, hash/query Prototype Pollution, DOM-state dedup, and destructive action guardrails.

---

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

#### 7. Crawler: Form Submission, JS Bundle Analysis, Browser Escalation
- The crawler now replays HTML forms instead of discarding POST forms: hidden/CSRF fields, selects, checkboxes and textareas are submitted with browser-equivalent values. State-changing forms (delete, logout, payment) are skipped unless `submit_unsafe_forms` is explicitly enabled, and file inputs are opt-in.
- Same-origin JavaScript bundles are fetched and parsed for `fetch`/`axios`/XHR/WebSocket calls, router paths and source maps, so SPA API routes surface during a crawl.
- Headless-browser auto-escalation now works at any crawl depth, bounded to 10 escalations.
- New crawl options are exposed over MCP: `submit_forms`, `submit_unsafe_forms`, `submit_files`, `max_forms`, `form_marker`, `fetch_scripts`, `max_scripts`.

#### 8. Scanner: XML/Raw Insertion Points, Scan Planning
- XML/SOAP bodies get per-element text and attribute insertion points, and unstructured bodies (text/plain, proprietary formats, GraphQL documents) get a raw-body point.
- `skip_body` now also suppresses multipart and XML points.
- New `plan_scan` MCP tool previews insertion points, applicable checks and the estimated request count without sending anything; the estimate shares one implementation with the scan engine.
