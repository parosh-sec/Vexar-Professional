# Feature improvement sequence

Improve one workflow at a time. For each item, inspect the current VEXAR behavior, compare the corresponding Burp Suite workflow, define a small acceptance check, implement it, and verify it in the desktop build. Keep the comparison grounded in [PortSwigger's message editor documentation](https://portswigger.net/burp/documentation/desktop/tools/message-editor) and the relevant tool page.

| Order | Workflow | Small deliverable | Acceptance check |
| --- | --- | --- | --- |
| 1 | Find inside a message | Shared find bar in request and response viewers, with case and regex options, count, next/previous, and keyboard controls. | History, Repeater, Intruder, and Intercept viewers can navigate matches in their displayed message. |
| 2 | Search across traffic | Audit History's existing filter, then add a dedicated search over retained requests and responses with request/response and header/body scope. | A result opens the matching flow and highlights the term in the correct pane. |
| 3 | Inspect a message | Audit current header, cookie, and parameter views; add the highest-value missing inspector action. | The action edits or selects the exact message field without changing unrelated bytes. |
| 4 | Repeater workflow | Audit target editing, send history, response comparisons, and per-tab state; improve one friction point at a time. | An operator can reproduce the workflow with a saved project and no lost edits. |
| 5 | Proxy History workflow | Audit table filtering, sorting, selection, and context actions; improve one gap at a time. | The operation works on large histories and preserves selected flow context. |
| 6 | Settings and visual consistency | Consolidate scattered editor and network preferences, then refine spacing, labels, and states. | Settings persist across restart and each control has an observable effect. |

The shared `RawMessage` viewer implements in-message search. Current Intruder and Site Map workflow details are in the [User Guide](USER_GUIDE.md). The remaining items are candidates for review. See the [improvement plan](IMPROVEMENT_PLAN.md) for the current implementation and validation priorities.
