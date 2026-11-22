# VEXAR improvement plan

This plan records what the current implementation does, what this iteration changed, and the next work that needs separate validation. A scanner result is a lead until a tester confirms the behavior.

## Completed in 1.0.5

- **Navigation Overhaul**: Repositioned the primary tool tabs to mirror natural pentesting workflows: Proxy History (1), WebSocket (2), Intercept (3), Site Map (4), Repeater (5), Intruder (6), Scanner (7), Decoder (8), JWT (9), Comparer (10), Match/Replace (11), MCP (12), Settings (13).
- **Burp Suite–Style Shortcuts**: Added standard keyboard shortcuts across all views: <kbd>Ctrl+R</kbd> (Send to Repeater), <kbd>Ctrl+I</kbd> (Send to Intruder), <kbd>Ctrl+Space</kbd> / <kbd>Ctrl+Enter</kbd> (Send request in Repeater, Forward in Intercept), <kbd>Ctrl+T</kbd> (Toggle Intercept), <kbd>Ctrl+Shift+D</kbd> / <kbd>Alt+D</kbd> (Drop in Intercept, Batch duplicate in Repeater), <kbd>Ctrl+D</kbd> (Duplicate tab), <kbd>Ctrl+W</kbd> (Close tab), and <kbd>Ctrl+1..9</kbd> (Tool tab switching).
- **Response Interception & Armed Requests**: Added `ResolveWithResponseIntercept` and `ArmNextRequest` for targeted endpoint pausing without holding all live browser traffic.
- **Active Scan Traffic Inspector & Profiles**: Added live probe request/response tracking (`GetScanTraffic`, `GetScanTrafficEntry`), rate-limiting `scanGate`, and up to 30 named `ScanProfile` presets.
- **WebSocket Live Injection**: Enabled `SendWebSocketFrame` for injecting client text and binary frames directly into open proxy connections.
- **Match/Replace Simulation**: Added `PreviewRules` to test rule chains on sample requests/responses in memory before applying them to live traffic.
- **Project Scan State Persistence**: Integrated compressed `.vexar` project snapshots preserving all active scan jobs, activity logs, probe traffic, and intruder configurations.

## Completed in 1.0.3

- Added a session start screen for a temporary session or saved project, with listener configuration and optional proxy start. Project file actions live in the workspace menu.
- Kept every module tab reachable in a narrow window. Navigation now retains both icon and name and wraps when space is limited.
- Put Repeater response modes and text actions on one toolbar. Compact HTTP/HTTPS controls, target, group, send, and Compare share one command bar. Editing the request's `Host` header updates the destination until the operator has explicitly overridden it.
- Fixed the editable message layer so syntax colors and search marks are visible.
- Consolidated passive observations by host, counted occurrences, parsed cookie attributes correctly, and separated passive observations from the default findings view.
- Reduced two active scan false positives: a JSON reflection no longer becomes an XSS lead, and a redirect target must match the parsed `Location` host.
- Added paginated MCP findings with structured output and byte-exact, paginated flow reads when masking is off.
- Fixed Repeater request editing and selection alignment, including the unwanted horizontal scroll in wrapped mode.
- Added a compact Proxy History toolbar with quick search and an anchored Filters pop-up on the left, and layout, Clear History, and Export on the right. The pop-up covers method, status, body search, scope, and presets. Increased Repeater group control sizes.
- Connected Appearance font size choices to fixed-size UI text, so the selected scale applies across the interface. Editor font settings remain separate.

## Next: scanner reliability

1. Add rule identifiers, confidence, evidence request/response pairs, and a separate verification state. Display a precise reason for every result.
2. Build a local benchmark with true and false cases for every rule, including response context, encoding, cookies, redirects, auth state, and duplicate pages. Track false-positive rates before adding more checks.
3. Replace string and length heuristics with context-aware checks and confirmation requests. Add per-rule enablement, per-host rate limits, scan pause/resume, and persistent suppressions.
4. Separate hardening advice from exploitable issues in exports and MCP, and keep the original occurrence URLs available after host-level consolidation.

## Current execution sequence

1. **Response metrics and result triage — implemented.** History's selected exchange shows status, elapsed milliseconds, response body bytes, MIME type, and encoding. The History filter pop-up supports status, body length, duration, and MIME ranges in addition to existing controls. Intruder supports payload, status, length, and time filters, plus ordering by time or size. Its visible result table is paged at 200 rows. Verify with recorded responses of known sizes and delays; ensure CSV export reflects the filtered result set.
2. **Large History performance — first pass implemented.** Normal browsing now receives at most 200 filtered entries plus a total count. The monotonic capture path scans newest-first without sorting or projecting all entries; imported out-of-order histories retain a sort fallback. Selection across pages and on-demand filtered export remain available. A benchmark covers 10k and 100k flows. **Still needed:** indexed filtering, cancellation of expensive body searches, and measured UI memory/latency on a real large project.
3. **Scanner precision — first pass implemented.** Passive checks have stable rule IDs and observation/tentative confidence, while active scanner findings are marked tentative. Error-based SQLi now needs a benign control and repeated positive probe; positive and generic-error negative fixtures cover this. Empty 204/304 responses no longer create missing-header observations. **Still needed:** per-rule positive/negative corpus, probe request/response evidence, rule-level false-positive metrics, and confirmation for the other behavior-based checks.
4. **Repeater workflow — first pass implemented.** Saved send history is available as a selectable list; each selection shows the matching historical request and response, and Compare uses the preceding send. Backend tests cover restored history. **Still needed:** timeline paging for unusually long sessions and broader project round-trip UI verification.
5. **Intruder analysis — first pass implemented.** Results can be grouped by status and exact wire body length, with a rare-result filter alongside the existing numeric filters and sorting. **Still needed:** persisted attack results/settings, multiple extraction rules, and backend result paging for very large attacks.

MCP remains unchanged during these increments at the operator's request.

## Scanner workflow increment (November 2026)

- Proxy History's Active Scan menu now renders in a top-level overlay, so the annotation row and message pane cannot cover its options. It includes a configurable launch path.
- A request scan registers a job before it starts sending probes. Scanner shows its target, mode, current check, check count, request count, findings, final state, and Stop action. A bounded activity log records both request and site audits.
- Single-request settings now include insertion-point classes, parameter and request budgets, aggressive mode, extended checks, and the time-delay threshold. The complete VEXAR wordmark uses the accent color.
- Remaining scanner risks: job history and activity log are session-local; the request-scan budget is a cap, not a request scheduler; and findings still need reproducible evidence and rule-level confirmation. Validate the History menu placement and scan controls manually in a narrow window and with a real target before publishing.

## Intercept and Site Map increment

1. **Live interception:** Remove the misleading History action that merely enabled global response interception. A held request now offers **Hold this response** in its toolbar and right-click menu. Forwarding it marks only that transaction's response for interception. The Intercept view reloads pending items when opened, so switching tabs does not lose a held request.
2. **Site Map exchanges:** The tree remains an endpoint index. Selecting a node pages through retained captured exchanges, and selecting a row shows its exact request and response. A path with children includes descendant traffic; a leaf shows only its own path. Row and node actions send a captured request to Repeater or arm the next matching live request for Intercept. The Intercept tab lists armed URLs and allows cancellation. An armed URL waits for new browser traffic; it does not retroactively intercept a completed response or replay a request.
3. **Next validation:** Manually verify the right-click menu, forward/hold response sequence, and Site Map exchange selection at normal and narrow widths. Follow with a production browser test through HTTPS and a saved-project round trip. The Site Map reflects retained proxy history (currently capped at 100,000 flows); it does not discover pages the browser never requested.

## Empty-list crash follow-up

- The Intercept view crashed when `GetPendingHeld` returned a nil Go slice, which Wails serialized as `null`, and the view spread it as an array. Empty pending holds, armed targets, and scan activity now return empty slices. Frontend API wrappers normalize list and history-page responses before any component renders them.
- Add a UI integration harness with Wails bridge fixtures that deliberately return `null`, empty arrays, rejected promises, delayed replies, and out-of-order events. Exercise every tab's empty state and a project reload. This is the next reliability gate; passing TypeScript and Go tests alone did not catch the bridge serialization mismatch.
- Add structured, opt-in error reporting with component name, build hash, active tab, and sanitized stack. Keep raw HTTP messages out of crash reports. A recoverable tab-level boundary would preserve the rest of the workspace when one component fails.

## History highlighting and scan traffic increment

- History now has one Highlight context-menu entry with six colors and Clear. The selected color shades the entire row, with a colored edge and a separate selected-row outline.
- Request scans and site audits record every baseline/probe exchange. Scanner shows a searchable, sortable traffic list with source flow, check, URL, status, wire response size, duration, and errors. Selecting a probe reveals the retained raw request and response. Findings link to a related probe when one is available. The text event log remains for check and job state changes.
- Traffic retention is the latest 500 exchanges in memory; raw previews are capped at 128 KiB per side with explicit original byte counts and a truncation notice. The CSV export covers the current filtered summary. This is a live inspection aid, not a persistent audit artifact yet.
- Next scanner precision step: persist exact probe evidence with each finding, add control/confirmation pairs for each rule, and benchmark positive and negative fixtures. Move rule enablement and request budgets to project settings only after the evidence model is stable.

## Prioritized cross-tool recommendations

1. **Scanner and findings:** Store probe/response evidence, baseline and confirmation attempts, rule version, insertion point, confidence reason, and exact occurrence URLs. Build a fixture corpus for false-positive measurement before expanding vulnerability signatures. Add per-rule toggles, host rate limits, pause/resume, and saved scan jobs.
2. **Proxy History and Site Map:** Index and page filters for large projects. Add filters for parameters, extension, listener, annotation, and edited state; show effective filter counts. Track source request, response timing phases, and duplicate endpoints. Support Site Map endpoint grouping and search without loading all messages.
3. **Intercept and Repeater:** Add an intercept queue with explicit per-request status and searchable rules. Keep exact byte representation for binary and malformed messages. Add a paged Repeater timeline, per-send labels, side-by-side request/response diff, and reproducible send metadata.
4. **Intruder and Comparer:** Persist attack configurations and result sets; page results in the backend, support multiple extractors, response similarity clusters, and a pinned baseline. Add semantic JSON and header comparison alongside byte/text diff.
5. **JWT, Decoder, Match/Replace:** Add explicit JWT algorithm-confusion and key-reference test workflows with generated requests and observable results; avoid declaring a token vulnerable from its header alone. Add decoder operation history and round-trip previews. Add rule dry-run, scope, ordering, and conflict previews for Match/Replace.
6. **WebSockets and MCP:** Preserve raw binary frames and add scoped replay and export. Keep MCP actions discoverable with job status/cancel and exact flow IDs, request budgets, structured search, and an audit trail. Verify tool behavior against the local fixture on each release.
7. **Settings and product quality:** Make scan defaults and retention limits project-visible; provide import/export of preferences. Audit keyboard focus, contrast, native select menus, scaling, and narrow-window layouts. Add automation for UI journeys and package installation checks.

## Next: daily testing workflow

1. History: indexed, server-side paging and additional filters for status range, MIME, extension, headers, notes, source, and regex; keep request and response search navigation reliable on large messages.
2. Repeater: complete response timeline, request/response pairs for each send, binary-safe hex, request diff, and clear protocol support boundaries.
3. Intruder: saved attack configurations, richer payload transforms, multiple extraction rules, response clustering, baseline comparison, and persistent result paging.
4. WebSocket: retain binary payload bytes, frame search/export, and an explicitly scoped frame editor and sender.
5. Settings: move scan rules, retention, request limits, and per-project preferences into visible settings sections. Review remaining inline font sizes and native controls for consistent scaling.

## Next: MCP agent workflow

1. Add structured `search_flows` with status, MIME, header/body, and scope filters. Keep all responses bounded and page by cursor.
2. Expose Intruder preview/start/status/pause/results, Repeater send history/diff, and scanner job status/cancel as separate tools. Record flow IDs and evidence for every agent action.
3. Keep read-only tools discoverable in read-only mode and expose network/edit tools only when enabled. Verify every tool against the same local fixture used by the release smoke test.
4. Add exportable agent activity and request budgets by client/session. Preserve the current default of raw credentials with optional masking; exact byte reads must remain unavailable while masking is enabled.

## Later, after reliability work

- Sequencer: token capture, import, extraction, and statistical analysis with minimum sample guidance.
- Optional self-hosted out-of-band interaction service for blind issue verification. This is deferred until the scanner has evidence and false-positive controls.
- An extension API and reproducible protocol conformance tests for HTTP/2 and advanced message editing.

## Release gate for each increment

Run Go race tests, frontend tests/build, desktop tests, checksum verification, and the packaged local fixture smoke test. For UI changes, the operator should check the start screen, Repeater controls, editor colors/search, and tab navigation at normal and narrow sizes before publication.
