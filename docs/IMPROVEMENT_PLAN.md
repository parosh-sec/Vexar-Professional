# VEXAR improvement plan

Use the [User Guide](USER_GUIDE.md) for current workflows and the [release notes](../RELEASE_NOTES_v1.0.5.md) for the 1.0.5 changes. This page tracks remaining work and the checks needed to verify it.

## Current implementation

| Area | Current behavior |
| --- | --- |
| Intruder | Resizable setup and Results panes. Request, Payload Sets, and Settings share the setup pane. Results support filters, paging, and a request/response inspector. Projects retain run settings and result summaries, plus up to 100 recent exchange inspection copies. |
| Site Map | Filterable origin tree and paged captured exchanges. The inspector can show Request, Response, or both. Branch expansion and selection are independent. |
| Proxy History | Paged captured traffic with filters and annotations. Exchanges show status, duration, response size, and MIME type. Marked rows keep their highlight and a separate selection indicator. |
| Repeater and Intercept | Editable syntax coloring, shared message search, and paged Repeater send history. Intercept can hold the next matching live request or one forwarded request's response. |
| Scanner | Passive observations are separate from findings. Request and site jobs have progress, job controls, and retained traffic. Projects can save job state, activity, retained evidence, and profiles. An interrupted job is restored as stopped. |
| Comparer and Match/Replace | Comparer handles text, headers, and JSON. Match/Replace can show and review the effect of an ordered rule chain in a preview. |
| WebSocket and MCP | WebSocket inspection includes frame bytes and export. MCP provides bounded traffic, findings, and job inspection. See [MCP integration](MCP_INTEGRATION.md) for the tool list and data settings. |

## Next validation and improvements

1. **Desktop workflow tests.** Cover the native startup screen, keyboard focus, narrow layouts, context menus, and saved-project restoration. Include bridge fixtures for empty lists, failed calls, and delayed replies.
2. **Large-project performance.** Measure History and Site Map with 10,000 and 100,000 retained flows. Check filter latency, request cancellation, table redraws, and memory. Verify Intruder filtering and selection across pages.
3. **Scanner evidence.** Measure false positives against a labeled, local fixture corpus. Verify evidence associations, retention, and how truncation and confidence are reported in the UI and exports.
4. **Message inspection.** Check selection and scroll alignment at different fonts and window sizes. Verify raw display, formatting, search, and export against binary and multiline fixtures.
5. **Release verification.** Build and test the root and desktop Go modules, build and test the frontend, and test the extension. For a binary release, build both executables from the intended source, verify the package checksums, and run the local release smoke test. Record the workflows and platforms covered before publication.

See the [feature roadmap](FEATURE_ROADMAP.md) for workflow-specific acceptance checks.
