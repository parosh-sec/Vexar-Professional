# Desktop workspace quality plan

These changes are in development. The checks below cover local project files, history exports, shared interface controls and version labels. They do not certify a distributable build.

## Priorities and acceptance criteria

| Priority | Work completed in source | Remaining verification |
|---|---|---|
| 1 · Prevent data loss | Check file identity, history limits, IDs and metadata before switching. Read SQLite sources through a separate copy. Share the unsaved-work prompt across workspace transitions. | Try a locked file, a canceled chooser and a failed save in each native desktop. The current workspace must stay usable. |
| 2 · Isolate workspace state | Reset the view tree and queued selections when a new workspace loads. Stop outstanding file exports at a switch. Offer explicit recovery of persisted history. | Switch between files with the same row IDs during a delayed UI refresh. No old selection or detail should appear in the second file. |
| 3 · Limit export cost and exposure | Offer a four-column numeric export, warn before full History exports, and replace completed files from the destination directory. Write HAR one exchange at a time and enforce the portable project size limit during encoding. | Simulate a full disk and interrupted save. Check the old destination byte for byte. Measure peak memory with large individual records. |
| 4 · Make controls predictable | Share heights and corner sizes, expose keyboard focus, use native modal behavior for common prompts, and show tab arrows on overflow. Surface stale lists with a retry action. | Check native fonts, focus restoration, keyboard-only use and long labels. Test actual windows with OS display scaling and narrow split panes. |
| 5 · Check release identity | Align source version labels. Record the Git revision, local changes and dependency file hashes with `python3 scripts/check-versions.py`. | Compare the packaged components against the same reviewed snapshot. Verify embedded versions and checksums independently. Existing archives were not rebuilt. |

## Reference layout

Keep Solid Crisp with the orange accent as the reference. Use the same action order in every style. Glass changes the finish. Brutalist can tighten corner radii. Catppuccin and Editorial Japandi use their own colors.

| Density | General control | Inline control |
|---|---:|---:|
| Compact | 26 px | 24 px |
| Standard | 30 px | 26 px |
| Comfortable | 34 px | 30 px |

These are reference sizes at 12.5 px interface text. Controls can grow with text. Balanced Solid Crisp uses 6 px general corners and 4 px inline corners. Preserve a visible focus indicator when using the keyboard. Keep disabled, selected and focused states distinct.

## Local verification

- The Go race detector passed for history, storage, project, organizer, HAR and diff, plus selected desktop project and display tests. Go vet passed for those six shared packages.
- The desktop regression fixtures cover unrelated SQLite databases, malformed inputs, read-only sources, concurrent edits, canceled writes, stale exports, duplicate IDs, and recovery into a separate workspace.
- TypeScript checking and 22 selected frontend tests passed. The tests include density, keyboard assignments, redaction and CSV batch boundaries.
- Isolated Chromium samples at 960 × 600 and 1280 × 800 measured 16 elements across 334 configurations per size. No sampled element had internal overflow at 10, 12.5, 15.5 or 24 px. This measures individual controls. A complete toolbar may still need to wrap.
- On the local Linux test machine, the unchanged-workspace fingerprint took about 1.7–1.9 microseconds for 10,000 and 100,000 synthetic rows with little other project data. The earlier 100,000-row measurement was about 100 ms. The new check reads a history revision and still serializes other project metadata. This benchmark excludes opening, saving and rendering.

## Boundaries

A recovered workspace contains persisted history only. Recovery leaves the source in place and never automatically loads or deletes other sessions. Full backups remain sensitive. The export selection and the portable project model can still occupy memory even when output is written incrementally. A batch bounds the number of records, not the size of an individual message. HAR has no mid-write cancel action.

Native Windows, macOS and Linux dialogs, assistive technology, end-to-end application behavior and existing release binaries require separate verification. A matching source version alone cannot establish the origin of a binary.

## Window and memory follow-up

Source review covered the shared floating window, keyboard help, scope dialog, History filters, tab picker, prompt host and close prompt. The geometry test covers 160 initial or restored rectangles at five viewport sizes from 320 × 240 to 1920 × 1080. Geometry tests do not render the contents of each tool.

The 200-row first page took 12.66 µs from 10,000 rows and 8.41 µs from 100,000 rows in one local benchmark. Both allocated 40,960 bytes per call. The timing difference may be noise. Five in-memory cycles each loaded 100,000 synthetic metadata-only records. Live Go heap after forced collection was 77.98 MiB loaded and 0.76 MiB cleared in each cycle, starting at 0.71 MiB. This excludes bodies, native widgets, the webview and OS caches.

### Manual desktop checklist

Use disposable projects and local sample data. Record OS, scale, window dimensions, theme, text size and the first step that fails.

- [ ] At 100% and 150% display scaling, visit each workspace and Tools menu window. Repeat with 24 px interface text. Check the last action, footer, tab overflow and keyboard focus at narrow and full widths.
- [ ] Drag a floating window to each corner. Resize from each edge, maximize, restore and move to a smaller display. Switch applications mid-drag. The window should stop following the pointer.
- [ ] Open shortcuts and a settings dialog. Cycle Tab and Shift+Tab. Escape should close the foremost popup first and focus should return to its trigger.
- [ ] Resize a short window with History filters open. Verify the bottom controls are reachable. Open a crowded tab picker and verify its footer remains usable.
- [ ] Check Save, Discard and Cancel with two disposable projects. Cancel a file chooser and verify your current work remains. Check exports in a temporary folder and verify the redacted CSV contains only four numeric columns.
- [ ] Repeat open, browse and close five times with a representative local project. Track process and webview memory after idle. Record any continued growth, stalls or crashes.
