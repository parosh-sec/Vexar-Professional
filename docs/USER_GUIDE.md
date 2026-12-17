# VEXAR Professional — User Guide

**VEXAR Professional** is an extensible, high-performance web application security testing desktop application and intercepting HTTP/HTTPS proxy. This guide provides an in-depth walkthrough of each module, testing workflow, and operational capability.

---

## Table of Contents
1. [Proxy & Live Interception](#1-proxy--live-interception)
2. [Target Scope & Filtering](#2-target-scope--filtering)
3. [Repeater & Race Condition Testing](#3-repeater--race-condition-testing)
4. [Intruder](#4-intruder)
5. [Findings](#5-findings)
6. [Site Map & Discovery Tree](#6-site-map--discovery-tree)
7. [Comparer & Differential Analysis](#7-comparer--differential-analysis)
8. [Decoder & Transformer](#8-decoder--transformer)
9. [JWT Workbench](#9-jwt-workbench)
10. [Match & Replace Rules](#10-match--replace-rules)
11. [WebSocket Frame Inspector & Injection](#11-websocket-frame-inspector--injection)
12. [Projects, Performance & Exports](#12-projects-performance--exports)
13. [Keyboard Shortcuts](#13-keyboard-shortcuts)

---

## 1. Proxy & Live Interception

The core engine sits between clients (browsers, mobile applications, API testing tools) and destination servers.

### Starting and Stopping the Proxy
- In the top header bar, click **Start proxy** (default: `127.0.0.1:8080`).
- The listener binds to the configured host and port and begins logging traffic in real time.
- Click **Open browser** to launch a sandboxed Chromium session pre-configured to route through VEXAR and trust its dynamic leaf certificates.

### Traffic Interception (Intercept Tab)
- Toggle **Requests: passing through / Requests: intercepting** (<kbd>Ctrl+T</kbd>) to pause requests or responses before transmission.
- **Actions on Held Flows**:
  - **Forward** (<kbd>Ctrl+Space</kbd>): Sends the current transaction with any edits applied in the raw editor.
  - **Drop** (<kbd>Ctrl+Shift+D</kbd> or <kbd>Alt+D</kbd>): Terminates the connection without forwarding to the remote host.
  - **Forward All**: Releases all currently queued transactions in sequence.
  - **Send to Repeater** (<kbd>Ctrl+R</kbd>): Clones the in-flight transaction directly to a new Repeater tab for offline replay.
  - **Send to Intruder** (<kbd>Ctrl+I</kbd>): Seeds the in-flight transaction directly into Intruder.
- **Selective Response Interception**: Check **Hold this response** on any forwarded request to hold only that server's response before delivering it to the client.
- **Armed Requests**: Target-specific interception without pausing all browser traffic. Right-click any URL in Site Map or History and select **Intercept next matching request**. The next live browser hit to that endpoint pauses automatically.

---

## 2. Target Scope & Filtering

Target Scope ensures testing remains focused exclusively on authorized assets and prevents unintentional testing of third-party domains.

### Setting In-Scope Targets
1. Navigate to **CA / Settings → Scope & Targets**.
2. Enter target domains or wildcard patterns:
   - `target.internal` — Matches exact domain and direct subdomains.
   - `*.target.internal` — Matches wildcard subdomains.
   - `192.168.1.0/24` — IP CIDR ranges.
3. Toggle **Limit Proxy Recording to In-Scope Targets** to discard out-of-scope traffic from history and disk persistence.

### Proxy History Filters
In the **Proxy History** view, filter traffic via:
- Free-text search matching URL, host, or path.
- Method toggles (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `HEAD`).
- Status code exclusion filters (e.g., hide 404s, 304s, 200s).
- **In-Scope Only** toggle.
- Search within request and response body contents.
- Preset management to save and load named filter configurations.

---

## 3. Repeater & Race Condition Testing

Repeater lets you modify HTTP requests and analyze server responses iteratively.

### Core Capabilities
- **Multi-Tab Workspaces**: Organize testing sessions across named tabs and colored category groups (*Auth Flow*, *Exploit*, *Bypass*, *Race Test*) with CodeMirror 6 HTTP/JSON/HTML/XML/JS syntax highlighting, inline Find/Replace/Regex (`Ctrl+F`), `\r\n` CRLF fidelity, and a Hex + ASCII binary guard.
- **Keyboard Shortcuts**: Press <kbd>Ctrl</kbd> + <kbd>Enter</kbd> (<kbd>Cmd</kbd> + <kbd>Enter</kbd> on macOS) to instantly send requests.
- **Response Format Views**:
  - **Raw**: Exact byte stream including HTTP headers and payload.
  - **Headers**: Structured header table.
  - **Hex**: Offset hex dump with ASCII sidebar from exact captured wire bytes (`rawBase64`).
  - **Preview**: Rendered visual preview for HTML responses inside a sandboxed frame.

### Parallel & Single-Packet Race Condition Testing
- Group related requests into a tab group (e.g., `Race Test`).
- Open the send dropdown and select **Send Group (In Parallel)** or **H2 Single-Packet Attack** (`single_packet`), synchronizing final HTTP/2 frames over a single TCP connection with `TCP_NODELAY`.

---

## 4. Intruder

The Intruder workspace keeps setup and Results visible together. The single layout button at the far right switches between **Top / Bottom** and **Side by Side**. Drag the divider or focus it and use the arrow keys to resize the panes. The app remembers each layout's divider position. Windows under 900 pixels use Top / Bottom.

- **Request** is the syntax-colored raw editor. Edit the `Host` header to set the destination, including an explicit port if needed. Right-click or press <kbd>Shift+F10</kbd> in the editor to switch HTTP/HTTPS, use clipboard commands, or manage markers. **Mark selection** wraps the selected text with the current marker, which defaults to `§`.
- **Payload Sets** opens in the same setup pane. The existing sources are **Text List** and **Number Range**. When a configuration uses multiple sets, use the set selector to edit each one independently.
- **Settings** holds the marker, run type, threads, delay, and response matching and extraction expressions.
- **Results** shows the captured exchanges for the current run. Sort the table by status, size, or time, or narrow the list with search and filters. Select a row to open its Request and Response inspector. **Raw** keeps the original layout and **Formatted** separates headers and body and can pretty-print JSON. Both views keep syntax colors.

Switching setup tabs leaves Results and the selected exchange visible. The workspace shows a position count beside the marker controls.

---

## 5. Findings

Open **Findings** with **Ctrl+7**. VEXAR inspects captured traffic for observations such as missing security headers and cookie flags. **Run Passive Audit** rechecks retained exchanges without sending requests and shows observations in the list.

Filter by severity or triage status. Open a finding to review its details and any linked HTTP exchange. Update its status as you investigate, then use **Export CSV** to save the filtered list.

---

## 6. Site Map & Discovery Tree

The **Site Map** organizes retained proxy captures by origin and URL path. Filter the site tree by host or scheme. Use the chevron to expand a branch, or select a site or path to update the exchange table. A branch shows exchanges for that path and its descendants.

The table shows each exchange's method, path, status, response size, and duration. Select a row to inspect **Request**, **Response**, or **Side by Side**. The message viewer supports search, copy, and download. Use the row menu to send the request to Repeater or Intruder, copy its URL, or arm the next matching live request in Intercept.

---

## 7. Comparer & Differential Analysis

Compare responses, requests, or arbitrary text payloads:
- Side-by-side visual diffing with color-coded additions, deletions, and modifications.
- Line-by-line and byte-level diff modes.
- Diff statistics summarizing changed lines and character ratios.

---

## 8. Decoder & Transformer

Multi-layered encoding and decoding workbench with instant format auto-detection:
- **Formats**: URL Encoding, Base64, Base64URL, Hex Dump, HTML Entities, Unicode escapes.
- **Hashes**: MD5, SHA-1, SHA-256, SHA-512.
- **Pipeline Transformations**: Chain multiple operations sequentially (e.g., Base64 Decode → URL Decode).

---

## 9. JWT Workbench

Inspect, manipulate, and forge JSON Web Tokens:
- **Three-Pane Inspector**: Header, Payload, and Signature breakdown.
- **Signature Algorithms**: HS256, HS384, HS512, and `none` (unsigned token attack).
- **Tampering & Re-signing**: Edit claims (e.g., `role: admin`, `user_id: 1`) and recalculate HMAC signatures with a provided key.

---

## 10. Match & Replace Rules

Define automatic modification rules applied to requests and responses passing through the proxy:
- Emulate user agents (e.g., Mobile Safari, Android).
- Strip security headers (`Content-Security-Policy`, `X-Frame-Options`) during testing.
- Inject custom authentication tokens or debug headers.
- Regex pattern matching with dynamic capture group replacements.
- **Rule Previews**: Simulate rule sequences step-by-step against sample payloads in memory before activating on live traffic.

---

## 11. WebSocket Frame Inspector & Injection

Intercept, inspect, and tamper with RFC 6455 WebSocket traffic:
- Live session history and connection lifecycle tracking.
- Bidirectional frame capture (Client-to-Server and Server-to-Client).
- Opcode breakdown (Text, Binary, Ping, Pong, Close).
- UTF-8 text formatting and hex views for binary WebSocket payloads.
- **Live Frame Injection**: Inject custom client text or binary frames directly into open WebSocket sessions via `SendWebSocketFrame`.

---

## 12. Projects, Performance & Exports

### Saving and switching projects

In the development version, **Save project** writes a SQLite workspace by default. You can also choose a compressed archive or JSON. Treat all three as private. They can include messages, cookies, notes and project settings. Compression does not encrypt the data.

When you close, open another project, replace from HAR or recover session history, VEXAR checks for unsaved changes. Choose **Save project** to keep them, **Don’t save** to continue without saving, or **Cancel** to stay. Canceling the file chooser leaves the current workspace open. If a project exceeds the history limit, increase the limit before trying again. A fresh launch keeps appearance preferences separately.

### Recovering history

After an unexpected shutdown, close other instances. In the project menu choose **Recover session history…**. The picker starts in the workspaces directory under the application data folder. Select **session.vexar.db** in the previous **working-…** directory. Use the modification time to identify the session. Recovery copies the history that reached disk. It excludes project settings and unsaved editor text. Save the recovered copy as a new project. The original stays in place. A normal exit removes the temporary session.

### Capacity and exports

- **Performance & Hardware Profiles (`Settings → Performance`)**: Switch between `Low-End / Low RAM (4–8 GB)`, `Balanced (16 GB / i5 12th Gen)`, and `Heavy Automation (250k+)` presets, toggle disk spooling (`~/.vexar/spool`) for cold compressed flow payloads, tune Intruder and WebSocket retention limits, or enable **Reduced Effects** under **Settings → Appearance** to reduce rendering overhead.
- **Replace workspace from HAR…** opens the imported history in a fresh workspace. Save first if you need your current notes, settings or history. **Export HAR** in the project menu includes all history.
- **History → Export** lets you choose all matching rows, the first N matches in table order or a checked selection. **Redacted CSV** includes only ID, status, byte count and duration. **CSV summary** includes free text such as hosts and notes. Full CSV, JSON, HTTP text and HAR can contain private message data.
- Choose a destination in the native save dialog. For batched History exports, **Cancel export** discards the temporary output. HAR can be canceled at the chooser. Once writing begins, wait for completion.

---

For workspace tabs, use **Tabs (N)** to find hidden tabs. In Repeater, the picker supports search and batch moves to groups. Ctrl-click toggles individual tabs, and Shift-click selects a range. Use **Settings → Appearance → Custom** to set interface text from 10 to 24 px. HTTP editor text has its own size setting.

## 13. Keyboard Shortcuts

VEXAR provides efficient keyboard shortcuts for rapid, high-throughput security testing:

| Shortcut | Action | Scope / Context |
| :--- | :--- | :--- |
| <kbd>Ctrl+R</kbd> | **Send to Repeater** | Proxy History, Intercept, Site Map, Findings |
| <kbd>Ctrl+I</kbd> | **Send to Intruder** | Proxy History, Intercept, Repeater active tab, Site Map |
| <kbd>Ctrl+Space</kbd> / <kbd>Ctrl+Enter</kbd> | **Send Request / Forward** | Sends in Repeater; Forwards in Intercept |
| <kbd>Ctrl+T</kbd> | **Toggle Intercept** | Globally toggles request interception on / off |
| <kbd>Ctrl+Shift+D</kbd> / <kbd>Alt+D</kbd> | **Drop / Batch Duplicate** | Drops held transaction in Intercept; Batch duplicates in Repeater |
| <kbd>Ctrl+D</kbd> | **Duplicate Tab** | Clones active Repeater tab |
| <kbd>Ctrl+W</kbd> | **Close Tab** | Closes active Repeater tab |
| <kbd>Ctrl+1</kbd> .. <kbd>Ctrl+9</kbd> | **Switch Top Tool** | 1: History, 2: Intercept, 3: WebSocket, 4: Target, 5: Repeater, 6: Intruder, 7: Findings, 8: OAST, 9: Settings |
| <kbd>Ctrl+K</kbd> | **Focus Search / Filter** | Focuses table search and filter drawers |
| <kbd>Ctrl+F</kbd> | **Find in Message** | In-message search across headers and bodies |
| <kbd>?</kbd> | **Shortcuts Cheat Sheet** | Opens keyboard shortcuts modal dialog |
