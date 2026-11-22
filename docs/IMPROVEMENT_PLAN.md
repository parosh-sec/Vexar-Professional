# VEXAR improvement plan

This plan records what the current implementation does, what this iteration changed, and the next work that needs separate validation. A scanner result is a lead until a tester confirms the behavior.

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
2. **Large History performance — next.** Add a server-side page query returning total matches and at most 200 entries. Apply numeric, MIME, method, status, text, and scope filters before paging. Preserve exact newest-first order, selection across pages, and filtered export. Benchmark 10k and 100k retained flows; measure search latency and UI memory before and after. Body search should stay opt-in and cancellable.
3. **Scanner precision.** Give every rule a stable identifier, evidence flow IDs, confidence, and a verification state. Build positive and negative fixtures per rule. Keep missing hardening headers as grouped observations. Require confirmation requests for behavior-based vulnerability claims, and report false-positive/false-negative counts for every rule change.
4. **Repeater workflow.** Preserve each send's request/response pair with time and length metrics. Add a selectable timeline and diff against a chosen previous send. Verify that changing tabs and reopening projects preserves the pairs.
5. **Intruder analysis.** Persist attack results and filter settings, add response clustering and multiple extraction rules, and move result paging to the backend for very large attacks. Keep export and selected exchange inspection consistent with the active filters.

MCP remains unchanged during these increments at the operator's request.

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
