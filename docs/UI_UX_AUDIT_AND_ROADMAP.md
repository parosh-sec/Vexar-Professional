# VEXAR Professional — Complete Screenshot-Based UI/UX Audit and Implementation Plan

**Version Audited:** `v2.4.0` (`desktop/frontend`)  
**Audit Date:** `2026-12-04` (updated after inspecting the refreshed `Dec 4 23:20` captures in `docs/screenshots/`)  
**Scope:** Visual inspection of all repository screenshots (`docs/screenshots/*.png`, distinguishing `Dec 4 23:20` refreshed captures from remaining `Nov 25 23:27` captures) and runtime issue captures (`.user_uploaded/*`), mapped directly to the live TypeScript/React/CSS codebase without modifying application source code.

---

## 1. Original Screenshot Inventory & Visual Inspection Log

### 1.1 Repository Reference Screenshots (`docs/screenshots/`, all `1600×900` PNG)

| Filename | Captured | Module / Screen | Key Visual Observations (Verified Against Latest Image) |
|---|---|---|---|
| `02-sitemap.png` | `Dec 4 23:20` | **Target → Site map** | Displays the updated 5-tab Target bar (`Site map`, `Scope (4)`, `Discovery`, `APIs & Secrets`, `Auth Compare`), `2 included, 2 excluded` summary on right, `Sites 1` tree, `Captured Exchanges 4` table, and bottom `Request / Response / Side by Side` viewer with unified `Colored \| Plain \| Wrap` toggles and bottom status footer (`CL: 0 · 90 B · CRLF`). Clean dark alignment; `Captured Exchanges` still lacks an inline text/status filter. |
| `04-intruder.png` | `Dec 4 23:20` | **Intruder → Results (Attack 1)** | Major visual improvement over Nov 25: the white center divider artifact is **gone**. Shows `Attack 1 3/3` tab + `+ New Attack`, `Configure \| Results (3) \| Start attack`, `Re-run Setup`, full search/scope bar (`Search request, response, payload...`, `All (HTTP + Payload)`, `.*`, `Filters`, `Export CSV`, `Clear`, `Pop out ↗`), clean 3-row table (`profile`, `settings`, `help`), and bottom `Response` pane with `Colored \| Plain \| Wrap` + `CL: 384 (≠ 76 B) · 141 B · CRLF`. |
| `05-scanner.png` | `Dec 4 23:20` | **Scanner Workbench** | **New Confirmed Visual Defects in Latest Build:** (1) A **bright white vertical scrollbar track strip** (`~16px` wide) renders down the right edge of the empty `Crawler — Live Requests & Extracted URLs` table container against the `#0d1117` dark theme! (2) The empty-state magnifying-glass icon sits vertically clipped/squished between the table header and horizontal splitter line. (3) With `Hide New Scan` open alongside `Crawl Workflow` + `Request Scans (1)` cards and sub-tabs, very little vertical height remains for the live results table before scrolling. |
| `08-scope.png` | `Dec 4 23:20` | **Target → Scope** | Updated concise toggles (`Drop out-of-scope traffic`, `Regex rules`), `Test URL`, `Include in scope (2 rules)`, and `Exclude from scope (2 rules)`. Clean alignment across both rule tables; `Test URL` input spans nearly the full window width unnecessarily. |
| `09-history.png` | `Dec 4 23:20` | **History** | Displays compact single-row toolbar (`Search host, path, method...`, segmented `HTTPQL \| Bambda \| Dedup`, `Filters`, `4 Flows`, `Virtual (100k+) ▾`, `Top/Bottom`, `Clear History`, `Export`), clean virtualized table, and side-by-side `REQUEST` / `RESPONSE` inspector with unified `Colored \| Plain \| Wrap` and `CL: 384 (≠ 76 B)` mismatch warning indicator. |
| `10-intercept.png` | `Dec 4 23:20` | **Intercept + Conditional Rules** | Toolbar (`Requests: passing through (Ctrl+T)`, `Forward`, `Drop`, `Forward all`, `Rules (1)`, `Intercept responses`), single clean rule row (`Do Not Intercept`, `Request`, `Extension`, `Static assets list`, value input, `Remove`), and centered empty state. Consistent spacing and control heights. |
| `11-repeater.png` | `Dec 4 23:20` | **Repeater** | Major improvement over Nov 25: the thick white center scrollbar artifact is **resolved**. Clean tab groups (`All Tabs (2)`, `Default (1)`, `Race Test (1)`, `+ New Group`), tabs (`Account`, `Profile API`, `+ Tab`), unified `Colored \| Plain \| Wrap` toggles, `Actions ▾`, `Inspector`, `Manual ▾` redirect policy, and crisp bottom footer (`Wire: Auto · CL: 0 · 95 B · CRLF`, `Auto CL`, `Ready`). |
| `01-oast.png` | `Nov 25 23:27` *(older)* | **OAST Engine** | Not yet regenerated in the Dec 4 23:20 run. Shows `Callback Domain` + copy actions, 10 quick payload chips, 2-row callback table, and lower `Interaction Details` inspector. Quick payload chips wrap tightly at narrower widths. |
| `03-tamper.png` | `Nov 25 23:27` *(older)* | **Tamper Script** | Not yet regenerated in the Dec 4 23:20 run. Top bar adds dynamic `<> Tamper Script` tab beside `Settings`; clean CodeMirror script pane + `Execution Console` split. |
| `06-ca-settings.png` | `Nov 25 23:27` *(older)* | **Settings → Certificates** | Not yet regenerated in the Dec 4 23:20 run (note `Performance` tab added later does not yet appear in this Nov 25 capture). Clean 2-column CA details + PEM card. |
| `07-decoder.png` | `Nov 25 23:27` *(older)* | **Decoder / Encoder Workbench** | Not yet regenerated in the Dec 4 23:20 run. Bottom-right toast (`✓ Applied Base64 Encode`) overlaps the `SHA-256` hash card copy button (`right: 20px; bottom: 20px`). |

### 1.2 Recent User Runtime & Issue Captures (`.user_uploaded/`)

| Filename | Dimensions | Module / Screen | Key Visual Observations |
|---|---|---|---|
| `media_1796371008945_793dcacb.png` | `1024×576` | **Intruder Floating Results Modal** | Pop-out `Attack #4` modal sits over the underlying Intruder view with no backdrop dimming, exposing clipped `Response Analysis` inputs behind left/right margins; `STATUS` column truncates `307 ...` and detail pane reads `attack result 0 is no longer retained`. |
| `media_1796371156115_f1d59e26.jpg` | `1024×576` | **Content Discovery Floating Modal** | Pop-out `Content Discovery` modal overlays Target view without scrim; `RESULT` pills clip (`calibration ..`), `CONTENT-TYPE` clips (`text/html; char..`), `Min B...` placeholder clips. |
| `media_1796372291834_d86c0fab.png` | `1024×576` | **Intruder → Settings** | **Confirmed Clipping Defects at `1024px`:** `Attack Type` (`Sniper — one set, one posit...`) truncates, `Resource...` label and `Manua...` select value clip off the right edge of the `Execution` card, and `Payload Marker` (`§`) stretches excessively wide. |
| `media_1796372340183_de63c735.jpg` | `1024×576` | **Target → Discovery + Pop-Out** | Pop-out `Content Discovery` window floats over an identical docked `Content Discovery` table (`Dock` + `Maximize` + `X` vs `Configure` + `Clear` + `Pop out`), duplicating visual noise. |
| `media_1796372617956_e061fa3e.png` | `1024×256` | **Scanner Header Bar** | Narrow exclude path input clips `/logout, /signout, /del`. |
| `media_1796374752434_34d45aad.png` | `1024×352` | **Target → Discovery & APIs (Pre-Separation)** | Showed 6 stacked bars + duplicate `Configure` button (subsequently improved in `02-sitemap.png` by separating `Discovery` and `APIs & Secrets`, though `DiscoveryWorkspace` still retains `Configure \| Results & Inspector` + task toolbar `Configure`). |
| `media_1796389627669_70e25d8d.jpg` | `1024×534` | **Scanner (Light Theme)** | Shows light-theme card contrast flatness on nested scan panels and stacked pre-declutter rows. |
| `media_1796324237988_8cfbda3d.jpg` | `1024×531` | **Repeater (Tooltip Overlap)** | Browser native `title` tooltip on `Auto CL` covers half of the `Response` pane toolbar (`Colored \| Plain \| Wrap`). |
| `media_1796326238185_fd2176bf.png` | `1024×478` | **Repeater (`307` Redirect)** | `Follow Redirect` pill + `History` selector dynamically expand toolbar width on 3xx responses, shifting `Auto CL` / `Proto` horizontally. |
| `media_1795450762367_d7752dbc.jpg` | `1024×534` | **Tamper Script (Menu)** | Legacy dropdown capture with duplicate template items (`Load Security Template...` ×2, `CORS Origin Reflection Probe` ×2). *(Code-verified replaced by `SelectMenu` in `TamperView.tsx:457`.)* |
| `media_1795626675727_1e362fba.png` | `1024×384` | **Repeater Light Theme (Send Menu)** | Frosted-glass dropdown transparency allows underlying `REQUEST` / `Colors` buttons to bleed directly through `"Send current request"` menu labels. |
| `media_1795628990801_1b21bb91.png` | `1024×537` | **History Light Theme (Empty State)** | Large grey empty space renders between empty `No traffic matches filter` top pane and bottom inspector pane in Light Theme. |
| `media_1795598934225_dd0a1083.png` | `1024×300` | **Sidebar + OAST Toast** | Left collapsible drawer navigation (`Ctrl+1..8`, `Ctrl+R`, `Ctrl+I`, `Ctrl+F`) with bottom-right toast overlay. |
| `media_1795781407333_c8079da7.png` | `1024×536` | **Settings → Performance** | `NumberStepper` inputs leave unused horizontal grid whitespace; telemetry mixes `1,00,000` locale formatting with unformatted `100000` inputs. |
| `media_1795626604491_ac93ea2b.png` | `596×827` | **Filter History Popover** | Clean dark popover, though bottom `Minimum Wire Body` row crowds the internal scrollbar just above `Reset Filters / Done`. |

### 1.3 Missing Screenshot Coverage (Do Not Fabricate Observations)
No screenshots exist in `docs/screenshots/` or `.user_uploaded/` for:
1. **WebSocket Inspector & Interceptor** (`WebSocketView.tsx`)
2. **AI Agent / MCP Configuration** (`AIView.tsx`)
3. **Browser Integration / Settings → Browser** (`SettingsView.tsx`)
4. **Match & Replace Rules** (`RulesView.tsx`) and **Organizer** (`OrganizerView.tsx`)
5. **JWT Editor** (`JwtView.tsx`) and **Comparer** (`ComparerView.tsx`)
6. **Target → Discovery**, **APIs & Secrets**, and **Auth Compare** (`DiscoveryWorkspace.tsx`, `ApisAndSecretsPanel.tsx`, `AuthComparePanel.tsx`)
7. **Start / Welcome Screen** (`StartSession.tsx`), **Shortcuts Help** (`ShortcutsHelp.tsx`), **Confirmation Dialogs**, and **Cascading Context Menus**
8. **Current (`Dec 4`) `v2.4.0` refreshes** of `OAST`, `Tamper`, `Settings`, and `Decoder` (their repo PNGs are still from `Nov 25 23:27`).

---

## 2. Module-by-Module Visual & Code-Verified Audit

- **Main Navigation & Global Shell (`App.tsx`, `Sidebar.tsx`, `tokens.css`):** Primary 8-tab bar is clean in `02-sitemap.png`..`11-repeater.png` (`Dec 4 23:20`). However, opening secondary utilities (`Tamper Script` in `03-tamper.png`, `Decoder` in `07-decoder.png`) dynamically injects extra pills into the main top tab strip, causing overflow scroll arrows at `1024px`.
- **History (`09-history.png`, `media_1795628990801_1b21bb91.png`):** Updated dark-mode `09-history.png` is crisp (`HTTPQL | Bambda | Dedup`, virtual table, unified `Colored | Plain | Wrap`, mismatched-CL warning). Remaining gaps: Light-Theme empty table flex gap (`media_1795628990801_1b21bb91.png`) and 2 raw `<select>` tags (`HistoryView.tsx:1613`, `HistoryFilterBar.tsx:495`).
- **Proxy & Intercept (`10-intercept.png`, `InterceptView.tsx`, `RulesView.tsx`):** `10-intercept.png` conditional rules bar is clean and aligned; `InterceptView` still lacks `RequestInspector` side-panel access when editing complex JSON/form requests prior to forwarding, and `RulesView` has no screenshot coverage.
- **WebSocket (`WebSocketView.tsx` — *no screenshot*):** Code inspection shows **3 raw `<select>` controls** (`lines 235, 313, 451`) and plain `<textarea>` payload editors instead of `SelectMenu` and `LazyCodeEditor`.
- **Target, Site Map & Discovery (`02-sitemap.png`, `08-scope.png`, `DiscoveryWorkspace.tsx`):** `02-sitemap.png` & `08-scope.png` show clean `v2.4` separation of `Discovery`, `APIs & Secrets`, and `Auth Compare`. Remaining code-verified issues: `DiscoveryWorkspace.tsx:376` + `TaskResultsViewer` still show dual `Configure` triggers, `Captured Exchanges` in `SiteMapView` lacks quick search/filter, and `FloatingToolWindow` lacks a dim backdrop (`media_1796372340183_de63c735.jpg`).
- **Repeater (`11-repeater.png`, `media_1796324237988_8cfbda3d.jpg`, `media_1796326238185_fd2176bf.png`, `media_1795626675727_1e362fba.png`):** `11-repeater.png` (`Dec 4 23:20`) cleanly fixes the white split scrollbar and unifies `Colored | Plain | Wrap`. Remaining defects: native `title` tooltip covering Response toolbar, 3xx `Follow Redirect` toolbar layout shift, translucent Light-Theme menu bleed, and `2,071`-line monolithic component size.
- **Intruder (`04-intruder.png`, `media_1796372291834_d86c0fab.png`, `media_1796371008945_793dcacb.png`):** `04-intruder.png` (`Dec 4 23:20`) resolves the white split bar and adds full search/regex/payload filtering. Remaining defects: Settings `Execution` card clips `Resource Management` off the right edge at `1024px` (`media_1796372291834_d86c0fab.png`), `SecListsPicker.tsx:321` uses a raw `<select>`, and payload/iterator inputs use plain `<textarea>`.
- **Scanner (`05-scanner.png`, `media_1796372617956_e061fa3e.png`, `media_1796389627669_70e25d8d.jpg`):** `05-scanner.png` (`Dec 4 23:20`) shows the new collapsible `New Scan` launcher, `Auto (HTTP+CDP)` selector, and `Audit Queue` tabs — **however, it exposes a bright white vertical scrollbar track on the empty `Crawler` `.table-scroll-container`, a vertically clipped empty search icon, and stacked upper cards crowding the workbench table (`ScannerView.tsx:1565` also retains a raw `<select>`).**
- **OAST (`01-oast.png`, `Nov 25`):** Clean callback layout; payload chip wrapping at `<1200px` and bottom-right toast overlap need polish.
- **Decoder (`07-decoder.png`, `Nov 25`), JWT (`JwtView.tsx`), Settings (`06-ca-settings.png`, `media_1795781407333_c8079da7.png`), MCP/Browser (`AIView.tsx`):** Decoder toast overlaps `SHA-256` copy button (`07-decoder.png`); `JwtView.tsx` uses raw `<select>` + plain `<textarea>`; `Settings → Performance` wastes horizontal grid width beside `NumberStepper`s.

---

## 3. Comparison with Industry Standards (Burp Suite & Caido)

| Dimension | Industry Standard (Burp / Caido) | VEXAR (`v2.4.0` Verified State) | Recommended Direction |
|---|---|---|---|
| **Navigation** | Fixed primary nav + command palette (`Ctrl+K`) | Top nav mutates dynamically when opening `Tamper`/`Decoder` (`03-tamper.png`, `07-decoder.png`) | Keep 8 primary tabs invariant; surface active secondary tool in Drawer / compact `Tools` pill. |
| **Toolbar Density** | Max 1–2 crisp toolbar strips; zero shifting controls | Repeater shifts when `Follow Redirect` mounts (`media_1796326238185_fd2176bf.png`); Scanner + Discovery stack multiple strips (`05-scanner.png`) | Auto-collapse Scanner launcher smoothly (`05-scanner.png` captured it expanded), fix Repeater banner slot, cap chrome to <=2 bars. |
| **Editors & Viewers** | Identical CodeMirror/message editor across HTTP & WS views | `RawMessage` + `HttpExchangeSplit` now align on `Colored \| Plain \| Wrap` (`02`, `04`, `09`, `11`), but `WebSocketView` & `JwtView` use `<textarea>` | Upgrade `WebSocketView` & `JwtView` to `LazyCodeEditor`; make `RequestInspector` available in `InterceptView` & `HistoryView`. |
| **Scrollbars & Tables** | Dark-themed scrollbars (`color-scheme: dark`), unified dense table styling | Split editors fixed (`04`, `11`), **but `.table-scroll-container` in `05-scanner.png` still draws a white native scrollbar track**; 3 separate table CSS dialects | Set `color-scheme: dark/light` on `:root`, unify `.vexar-table` tokens, fix `.empty` icon centering (`05-scanner.png`). |
| **Dropdowns & Tooltips** | Edge-aware non-blocking tooltips; uniform custom selects | `405+` native `title` tooltips (overlapping toolbars in `media_1796324237988_8cfbda3d.jpg`); `8` raw `<select>`s remain | Introduce shared portal `Tooltip`; migrate all `8` raw `<select>`s to `SelectMenu`. |
| **Light & Dark Themes** | High-contrast cards and opaque menus in both themes | Dark theme strong (`02`, `04`, `09`, `11`); Light theme has translucent popover text bleed & grey empty-table gap | Increase Light-Theme `--surface-popover` alpha (`0.97`), sharpen borders, fill empty table flex height. |

---

## 4. Source Code Mapping

- **CSS Scrollbar & Theme Root Causes:** `tokens.css` (`1,834` lines) omits `color-scheme: dark` / `color-scheme: light` on `:root` / `[data-theme="light"]`, allowing Linux WebKitGTK to draw native white scrollbar tracks on empty scrollable tables (`.table-scroll-container` in `05-scanner.png`) when global `::-webkit-scrollbar` fails to color an unpopulated flex container or iframe/table region. Light-theme popover transparency stems from `.glass-panel` / `backdrop-filter` rules in `workbench.css:2808` and low-opacity surface variables in `tokens.css`.
- **Remaining Raw `<select>` Tags (`8` verified):** `JwtView.tsx:301`, `WebSocketView.tsx:235, 313, 451`, `ScannerView.tsx:1565`, `HistoryView.tsx:1613`, `HistoryFilterBar.tsx:495`, `SecListsPicker.tsx:321`.
- **Plain `<textarea>` Editors:** `WebSocketView.tsx:240, 458`, `JwtView.tsx:287, 395, 403`, `IntruderView.tsx:1130, 1181, 1539`.
- **Oversized Components (`>1,000` lines):** `RepeaterView.tsx` (`2,071`), `ScannerView.tsx` (`1,826`), `IntruderView.tsx` (`1,797`), `HistoryView.tsx` (`1,706`), `SettingsView.tsx` (`1,171`), `DiscoveryWorkspace.tsx` (`1,019`), plus `workbench.css` (`3,250`).
- **Clipping & Overlap Sources:** `.intruder-form-grid` (`workbench.css:2412`) and adjacent flex rows in `IntruderView.tsx` clip at `1024px`; `.toaster` (`workbench.css:1396`) overlaps bottom-right cards (`07-decoder.png`); `405+` native `title` attributes overlap adjacent toolbars (`media_1796324237988_8cfbda3d.jpg`).

---

## 5. Improvement Matrix

| ID | Screenshot Ref | Module / Component | Problem | Why It Matters | Recommended Fix | Source Files | Severity | Complexity | Dependencies | Acceptance Criteria |
|---|---|---|---|---|---|---|---|---|---|---|
| **M-01** | `05-scanner.png` (`Dec 4 23:20`), `media_1795628990801_1b21bb91.png` | Shared (`tokens.css`, `TaskResultsViewer.tsx`, `HistoryView.tsx`) | **Confirmed:** White vertical scrollbar track strip on right edge of `05-scanner.png` empty `Crawler` table + clipped search icon inside `0/0` empty row; grey middle gap in Light-Theme History. | Immediate visual blemish on fresh `v2.4` Scanner dark UI and clipped empty icon. | Add `color-scheme: dark/light` on `:root`; style `.table-scroll-container` scrollbar track & flex fill (`flex: 1; background: var(--editor-bg)`); center empty-state inside full-height `<tbody>` or `EmptyState` block instead of pinched single `<tr>`. | `tokens.css`, `workbench.css`, `TaskResultsViewer.tsx`, `HistoryView.tsx` | **Critical** | **Small** | None | Zero white scrollbar tracks and cleanly centered empty state icon in `05-scanner.png` and Light-Theme History. |
| **M-02** | `media_1796324237988_8cfbda3d.jpg` | Shared (`Tooltip`, `RepeaterView.tsx`) | **Confirmed:** Native `title="..."` tooltip (`Auto CL`) overlaps Response toolbar controls. | Blocks visible controls during pointer hover. | Build portal `Tooltip` (`450ms` delay, edge-flip, `pointer-events: none`) and migrate interactive toolbar `title` props. | New `Tooltip.tsx`, `RepeaterView.tsx`, `IntruderView.tsx`, `ScannerView.tsx` | **High** | **Medium** | Design tokens | Compact themed tooltip never occludes adjacent toolbars. |
| **M-03** | `media_1796372291834_d86c0fab.png` | **Intruder → Settings** (`IntruderView.tsx`, `workbench.css`) | **Confirmed:** `Resource...` / `Manua...` clip off right edge of `Execution` card at `1024px`; `Attack Type` label truncates. | Controls unreachable/unreadable on `1024px` displays. | Reflow `Execution` card into responsive 2-col CSS grid (`minmax(min(200px,100%),1fr)`), fix `Payload Marker` width (`72px`). | `IntruderView.tsx`, `workbench.css` | **High** | **Small** | None | All Intruder Settings inputs & dropdowns fit unclipped at `960px+`. |
| **M-04** | `media_1795626675727_1e362fba.png`, `media_1796389627669_70e25d8d.jpg` | **Light Theme Popovers & Cards** (`tokens.css`, `workbench.css`, `SelectMenu.tsx`) | **Confirmed:** Translucent dropdown bleeds underlying `REQUEST`/`Colors` buttons through menu text in Light Theme; weak nested card borders. | Menu options hard to read in Light Mode. | Raise Light-Theme popover fill opacity to `0.97` and strengthen `--border` / `--bg-elev-2` contrast. | `tokens.css`, `workbench.css` | **High** | **Small** | None | `>= 7:1` legible menu contrast on all Light-Theme popovers and dropdowns. |
| **M-05** | `media_1796372340183_de63c735.jpg`, `media_1796371008945_793dcacb.png`, `media_1796371156115_f1d59e26.jpg` | **Pop-Out Floating Windows** (`FloatingToolWindow.tsx`, `IntruderResultsView.tsx`, `DiscoveryWorkspace.tsx`) | **Confirmed:** Floating window lacks backdrop dimming, overlaps identical docked table underneath, and truncates `STATUS` (`307 ...`) / `RESULT` (`calibration ..`). | Confusing duplicate chrome and unreadable HTTP status codes. | Add backdrop scrim (`rgba(0,0,0,0.45)`), hide duplicate underlying docked table when popped out, widen `Status`/`Result` columns. | `FloatingToolWindow.tsx`, `IntruderResultsView.tsx`, `TaskResultsViewer.tsx` | **High** | **Medium** | None | Clean focus on popped-out table with zero duplicate background rows or truncated status badges. |
| **M-06** | `07-decoder.png` (`Nov 25`), `media_1795598934225_dd0a1083.png` | Shared (`Toaster.tsx`, `workbench.css`) | **Confirmed:** Bottom-right `.toaster` covers Decoder `SHA-256` copy button. | Blocks footer copy actions. | Relocate `.toaster` to `top: 50px; right: 16px` (`max-width: 340px`). | `workbench.css`, `Toaster.tsx` | **Medium** | **Small** | None | Toast notifications never overlap Decoder hash cards or editor status bars. |
| **M-07** | `JwtView.tsx`, `WebSocketView.tsx`, `ScannerView.tsx`, `HistoryView.tsx`, `HistoryFilterBar.tsx`, `SecListsPicker.tsx` | **Dropdown Standardization** | **Confirmed (`8` raw `<select>`s):** Bypass `SelectMenu` styling and keyboard behavior. | Visual & keyboard inconsistency across OS/WebKit. | Replace all 8 raw `<select>` elements with `SelectMenu`. | 6 listed `.tsx` files | **Medium** | **Small** | `M-04` | Zero `<select>` tags in `components/`. |
| **M-08** | `WebSocketView.tsx`, `JwtView.tsx`, `InterceptView.tsx`, `HistoryView.tsx` | **Editors & Inspector Parity** | Plain `<textarea>` in WebSocket & JWT views; `RequestInspector` absent in Intercept & History. | Missing syntax highlighting, line numbers, search, and param editing. | Upgrade WebSocket & JWT editors to `LazyCodeEditor`; expose `RequestInspector` toggle in Intercept & History. | `WebSocketView.tsx`, `JwtView.tsx`, `InterceptView.tsx`, `HistoryView.tsx` | **High** | **Large** | `M-01` | Consistent CodeMirror editor + `RequestInspector` across HTTP and WebSocket views. |
| **M-09** | `media_1796326238185_fd2176bf.png`, `05-scanner.png` (`Dec 4 23:20`) | **Repeater & Scanner Toolbars** | `Follow Redirect` pill shifts Repeater toolbar on 3xx; Scanner `Hide New Scan` + `Request Scans` cards squeeze `05-scanner.png` table height; duplicate `Configure` in `DiscoveryWorkspace`. | Layout jitter and vertical space loss on `<=900px` heights. | Use dedicated `RawMessage` `banner` slot for 3xx redirects; default `ScannerView` launcher collapsed when idle/active jobs exist and compact `Request Scans`; remove duplicate `Configure`. | `RepeaterView.tsx`, `ScannerView.tsx`, `DiscoveryWorkspace.tsx` | **Medium** | **Medium** | Phase 1 | Zero horizontal toolbar shift on 3xx; `>=50%` height available for Scanner Workbench table. |
| **M-10** | `03-tamper.png`, `07-decoder.png`, `media_1795447429844_4e0f44d7.png` | **Top Bar Navigation** (`App.tsx`, `Sidebar.tsx`) | Dynamic utility tab injection alters top nav item count and triggers overflow at `1024px`. | Unstable global navigation muscle memory. | Keep 8 core top tabs invariant; surface active secondary tool in Drawer / compact `Tools` badge. | `App.tsx`, `tokens.css` | **Medium** | **Medium** | None | Static top bar across all 15 views at `1024px–1920px`. |
| **M-11** | `media_1795781407333_c8079da7.png`, `01`–`07` (`Nov 25`) | **Settings Performance & Screenshot Pipeline** | Performance grid leaves dead space beside `NumberStepper`; `refresh-readme-screenshots.py` failed/stopped before regenerating `03-tamper`, `07-decoder`, `06-ca-settings`, `01-oast`. | Unbalanced Settings spacing and stale docs images. | Constrain stepper containers (`148px`), align locale formatting, and update `refresh-readme-screenshots.py` to cover all 11+ views including WebSocket/AI. | `SettingsView.tsx`, `scripts/refresh-readme-screenshots.py` | **Low** | **Small** | None | Balanced Settings grid and 100% up-to-date screenshot suite. |
| **M-12** | *Codebase Architecture* | **Mega-Components & Table CSS** | 6 views `1,019–2,071` lines; `workbench.css` `3,250` lines; 3 separate table CSS systems. | Reintroduces UI drift over time. | Unify `.vexar-table`, split `workbench.css` per domain, decompose mega-components. | `RepeaterView.tsx`, `ScannerView.tsx`, `IntruderView.tsx`, `HistoryView.tsx`, `workbench.css` | **Medium** | **Very Large** | Phases 1–4 | No view >800 lines; single shared table stylesheet. |

---

## 6. Unified Design and Interaction System

1. **Navigation (`App.tsx`, `Sidebar.tsx`):** Keep the 8 primary horizontal tabs fixed; route secondary tools (`Tamper`, `Rules`, `Decoder`, `JWT`, `Comparer`, `Organizer`, `MCP`) through the drawer / `Tools` indicator pill without mutating top-bar tab count.
2. **Toolbars & Action Groups:** Standard `36px` toolbar height (`--ctrl-h: 27px`), fixed `font-weight: 550` (active states use background/border/color only — zero size shifts), max 2 header rows above content.
3. **Inputs & Dropdowns (`SelectMenu.tsx`):** Zero raw `<select>` tags across all views; opaque light popovers (`0.97` alpha); `min-width: 0` inside all CSS grids.
4. **Tabs & Tab Groups (`WorkspaceTabStrip.tsx`):** Standardize `WorkspaceTabStrip` (using crisp `duplicate` and `x` SVG icons) across Repeater, Intruder setups, and Discovery tasks.
5. **Context Menus & Tooltips (`ContextMenu.tsx`, `flowMenu.ts`, new `Tooltip.tsx`):** Unified `buildHttpFlowMenu` extended via `extraItems`; replace raw `title` attributes on toolbar controls with a single edge-aware `Tooltip` portal (`450ms` delay).
6. **Dialogs, Floating Windows & Notifications (`FloatingToolWindow.tsx`, `Toaster.tsx`):** Scrim behind floating windows, single-source table visibility (don't render duplicate docked table behind pop-out), top-right `.toaster` (`top: 50px; right: 16px`).
7. **Tables & Editors (`.vexar-table`, `RawMessage.tsx`, `CodeEditor.tsx`):** Merge `.hist-table` / `.results-table` / `.race-table`; set `:root { color-scheme: dark }` + `[data-theme="light"] { color-scheme: light }` to prevent native white WebKit scrollbars; enforce `LazyCodeEditor` in WebSocket & JWT views; make `RequestInspector` reusable in Intercept & History.

---

## 7. Phased Implementation Roadmap

### Phase 0: Scrollbars, `color-scheme`, Empty States & Light-Theme Contrast
- **Objective:** Fix the white vertical scrollbar strip seen in `05-scanner.png` (`Dec 4 23:20`), pinched empty-state search icon, Light-Theme menu text bleed, and Light-Theme empty History gap.
- **Files:** `tokens.css`, `editors.css`, `workbench.css`, `TaskResultsViewer.tsx`, `HistoryView.tsx`, `ResizableSplit.tsx`.
- **Tasks:** Add `color-scheme: dark/light` on `:root`; style `.table-scroll-container` scrollbars & flex fill; center empty-state inside full container instead of pinched `<tr>`; raise Light-Theme popover fill to `0.97`.
- **Risk / Complexity:** **Small / Low Risk.**
- **Criteria:** Zero white scroll tracks in `05-scanner.png` or `History`; crisp Light-Theme dropdowns.

### Phase 1: Shared UI Primitives (`Tooltip`, `SelectMenu`, `Toaster`, `FloatingToolWindow`)
- **Objective:** Remove overlapping native `title` boxes, migrate all 8 raw `<select>`s, move `.toaster`, and refine pop-out window contrast/columns.
- **Files:** New `Tooltip.tsx`, `Toaster.tsx`, `FloatingToolWindow.tsx`, `SelectMenu.tsx`, `JwtView.tsx`, `WebSocketView.tsx`, `ScannerView.tsx`, `HistoryView.tsx`, `HistoryFilterBar.tsx`, `SecListsPicker.tsx`, `IntruderResultsView.tsx`, `TaskResultsViewer.tsx`.
- **Complexity / Risk:** **Medium / Low Risk.**
- **Criteria:** Zero `<select>` tags remaining; no overlapping tooltips or footer-blocking toasts.

### Phase 2: Global Navigation & Chrome Declutter (`App.tsx`, `ScannerView`, `DiscoveryWorkspace`)
- **Objective:** Stabilize primary top bar and eliminate stacked vertical chrome in Scanner (`05-scanner.png`) and Discovery (`DiscoveryWorkspace.tsx`).
- **Files:** `App.tsx`, `Sidebar.tsx`, `ScannerView.tsx`, `DiscoveryWorkspace.tsx`, `SiteMapView.tsx`.
- **Complexity / Risk:** **Medium / Medium Risk.**
- **Criteria:** Invariant top bar across all 15 views; max 2 chrome rows above Discovery/Scanner tables; single `Configure` toggle.

### Phase 3: Editor & Inspector Unification + Repeater Toolbar Stability
- **Objective:** Bring `LazyCodeEditor` to WebSocket & JWT, add `RequestInspector` to Intercept & History, and fix Repeater's 3xx redirect toolbar shift.
- **Files:** `WebSocketView.tsx`, `JwtView.tsx`, `InterceptView.tsx`, `HistoryView.tsx`, `RepeaterView.tsx`, `RawMessage.tsx`, `RequestInspector.tsx`.
- **Complexity / Risk:** **Large / Medium Risk.**
- **Criteria:** Zero plain `<textarea>` payload editors in HTTP/WS/JWT views; zero toolbar shift on 3xx redirects.

### Phase 4: Responsive `1024px` Fixes & Settings Polish
- **Objective:** Fix Intruder Settings right-edge clipping (`media_1796372291834_d86c0fab.png`), Scanner exclude input clipping, and Settings Performance grid spacing.
- **Files:** `IntruderView.tsx`, `ScannerView.tsx`, `SettingsView.tsx`, `workbench.css`.
- **Complexity / Risk:** **Small / Low Risk.**
- **Criteria:** All forms pass `1024×576` visual check with zero clipped labels or controls.

### Phase 5: Table CSS Unification, Component Decomposition & Complete Screenshot Refresh
- **Objective:** Consolidate `.vexar-table`, split `workbench.css` & mega-components (`>1,000` lines), and extend `scripts/refresh-readme-screenshots.py` to generate fresh `v2.4` captures for every module (`01`–`11` + `WebSocket`, `AI/MCP`, `Rules`, `Organizer`, `JWT`, `Comparer`).
- **Complexity / Risk:** **Very Large / Medium Risk.**
- **Criteria:** Full `npx tsc --noEmit`, `npm test`, `wails build -tags webkit2_41`, and complete refreshed screenshot suite.
