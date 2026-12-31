import { useCallback, useEffect, useRef, useState } from "react";
import { api, copyText, on, Rule, RulePart, RulePhase, RulePreview } from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { notify } from "../lib/toast";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";

interface DraftRule {
  clientId: string;
  rule: Rule;
  replaceText: string;
}

let draftSeq = 1;
const nextClientId = () => `rule-draft-${draftSeq++}`;

function escapeReplace(raw: string): string {
  return raw
    .replace(/\\/g, "\\\\")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\t/g, "\\t");
}

function unescapeReplace(display: string): string {
  return display.replace(/\\([rnt\\])/g, (_, ch: string) =>
    ch === "r" ? "\r" : ch === "n" ? "\n" : ch === "t" ? "\t" : "\\"
  );
}

function toDraft(rule: Rule): DraftRule {
  return {
    clientId: nextClientId(),
    rule,
    replaceText: escapeReplace(rule.replace ?? ""),
  };
}

function toPayload(d: DraftRule): Rule {
  return { ...d.rule, replace: unescapeReplace(d.replaceText) };
}

function emptyDraft(): DraftRule {
  return toDraft({
    id: 0,
    name: "New rule",
    enabled: true,
    phase: "request",
    part: "headers",
    match: "",
    replace: "",
    host: "",
  });
}

function isWsPhase(phase: RulePhase): boolean {
  return phase === "ws_client" || phase === "ws_server";
}

function stepLabel(step: RulePreview["steps"][number]): string {
  if (step.skippedReason === "host") return "skipped (host mismatch)";
  if (step.skippedReason === "phase") return "skipped (phase)";
  if (step.skippedReason === "disabled" || !step.enabled) return "disabled";
  return step.changed ? "changed" : "no match";
}

const RULE_PRESETS: { label: string; rule: Omit<Rule, "id"> }[] = [
  {
    label: "Strip Accept-Encoding (force uncompressed)",
    rule: {
      name: "Strip Accept-Encoding",
      enabled: true,
      phase: "request",
      part: "headers",
      match: "(?im)^Accept-Encoding:[^\\r\\n]*(?:\\r?\\n)?",
      replace: "",
    },
  },
  {
    label: "Bypass Cache Headers (Pragma / Cache-Control)",
    rule: {
      name: "No-Cache Request",
      enabled: true,
      phase: "request",
      part: "headers",
      match: "(?im)^Cache-Control:[^\\r\\n]*",
      replace: "Cache-Control: no-cache, no-store",
    },
  },
  {
    label: "Spoof X-Forwarded-For Localhost",
    rule: {
      name: "XFF 127.0.0.1",
      enabled: true,
      phase: "request",
      part: "headers",
      match: "(?im)^User-Agent:[^\\r\\n]*",
      replace: "$0\r\nX-Forwarded-For: 127.0.0.1",
    },
  },
  {
    label: "Strip Content-Security-Policy on Responses",
    rule: {
      name: "Strip CSP Header",
      enabled: true,
      phase: "response",
      part: "headers",
      match: "(?im)^Content-Security-Policy:[^\\r\\n]*(?:\\r?\\n)?",
      replace: "",
    },
  },
  {
    label: "WebSocket JSON Role Escalation (ws_client)",
    rule: {
      name: "WS Client Role Admin",
      enabled: true,
      phase: "ws_client",
      part: "body",
      match: `"role"\\s*:\\s*"user"`,
      replace: `"role":"admin"`,
    },
  },
];

function ArrowIcon({ dir }: { dir: "up" | "down" }) {
  return (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {dir === "up" ? <path d="M12 19V5M5 12l7-7 7 7" /> : <path d="M12 5v14M19 12l-7 7-7-7" />}
    </svg>
  );
}

export default function RulesView() {
  const [drafts, setDrafts] = useState<DraftRule[]>([]);
  const [dirty, setDirty] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [previewPhase, setPreviewPhase] = useState<RulePhase>("request");
  const [previewHost, setPreviewHost] = useState("");
  const [sample, setSample] = useState(
    "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
  );
  const [preview, setPreview] = useState<RulePreview | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; idx: number } | null>(null);
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
  const savedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (savedTimerRef.current) window.clearTimeout(savedTimerRef.current);
    };
  }, []);

  const loadRules = useCallback(async (force = false) => {
    try {
      const fresh = await api.getRules();
      setLoadError("");
      if (force || !dirtyRef.current) {
        setDrafts((fresh || []).map(toDraft));
        setDirty(false);
      }
    } catch (e: unknown) {
      setLoadError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void loadRules(true);
    return on("rules:changed", () => void loadRules(false));
  }, [loadRules]);

  const patch = (i: number, p: Partial<Rule>) => {
    setDirty(true);
    setDrafts((prev) =>
      prev.map((d, j) => (j === i ? { ...d, rule: { ...d.rule, ...p } } : d))
    );
  };

  const patchReplace = (i: number, replaceText: string) => {
    setDirty(true);
    setDrafts((prev) => prev.map((d, j) => (j === i ? { ...d, replaceText } : d)));
  };

  const duplicate = (i: number) => {
    setDirty(true);
    setDrafts((prev) => {
      const src = prev[i];
      if (!src) return prev;
      const copy: DraftRule = {
        clientId: nextClientId(),
        rule: { ...src.rule, id: 0, name: `${src.rule.name} (copy)` },
        replaceText: src.replaceText,
      };
      const next = [...prev];
      next.splice(i + 1, 0, copy);
      return next;
    });
  };

  const remove = async (i: number) => {
    const target = drafts[i];
    if (!target) return;
    const ok = await confirmDialog(`Delete rule "${target.rule.name || "Untitled"}"?`, {
      confirmLabel: "Delete Rule",
      danger: true,
    });
    if (!ok) return;
    setDirty(true);
    setDrafts((prev) => prev.filter((_, j) => j !== i));
  };

  const move = (i: number, direction: -1 | 1) => {
    setDirty(true);
    setDrafts((prev) => {
      const next = [...prev];
      const j = i + direction;
      if (j < 0 || j >= next.length) return prev;
      [next[i], next[j]] = [next[j], next[i]];
      return next;
    });
  };

  const save = async () => {
    setError("");
    const emptyIdx = drafts.findIndex((d) => !d.rule.match.trim());
    if (emptyIdx >= 0) {
      setError(`Rule #${emptyIdx + 1} ("${drafts[emptyIdx].rule.name || "Untitled"}") has an empty Match regex.`);
      return;
    }
    try {
      const payload = drafts.map(toPayload);
      await api.setRules(payload);
      const fresh = await api.getRules();
      setDrafts((fresh || []).map(toDraft));
      setDirty(false);
      setSaved(true);
      if (savedTimerRef.current) window.clearTimeout(savedTimerRef.current);
      savedTimerRef.current = window.setTimeout(() => {
        setSaved(false);
        savedTimerRef.current = null;
      }, 1500);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const runPreview = () => {
    const payload = drafts.map(toPayload);
    api
      .previewRules(previewPhase, previewHost.trim(), sample, payload)
      .then((result) => {
        setPreview(result);
        setError("");
      })
      .catch((e: unknown) => {
        setPreview(null);
        setError(e instanceof Error ? e.message : String(e));
      });
  };

  const menuItems: ContextMenuItem[] = (() => {
    if (!ctxMenu) return [];
    const target = drafts[ctxMenu.idx];
    if (!target) return [];
    return [
      {
        label: target.rule.enabled ? "Disable Rule" : "Enable Rule",
        onClick: () => patch(ctxMenu.idx, { enabled: !target.rule.enabled }),
      },
      {
        label: "Duplicate Rule",
        icon: "duplicate",
        onClick: () => duplicate(ctxMenu.idx),
      },
      {
        label: "Copy Match Regex",
        icon: "copy",
        disabled: !target.rule.match,
        onClick: async () => {
          const ok = await copyText(target.rule.match);
          notify(ok ? "Copied match regex." : "Clipboard unavailable.", ok ? "ok" : "error");
        },
      },
      { separator: true },
      {
        label: "Delete Rule",
        icon: "trash",
        danger: true,
        onClick: () => void remove(ctxMenu.idx),
      },
    ];
  })();

  return (
    <div className="split-v">
      <div className="toolbar">
        <b>Match &amp; replace</b>
        <span className="dim">Rewrite outgoing requests, responses, and WebSocket frames</span>
        {dirty && <span className="pill sc-warn">Unsaved</span>}
        <span className="grow" />
        <SelectMenu
          ariaLabel="Add built-in rule preset"
          value=""
          placeholder="Add preset"
          options={RULE_PRESETS.map((p) => ({ value: p.label, label: p.label }))}
          onChange={(val) => {
            const p = RULE_PRESETS.find((x) => x.label === val);
            if (!p) return;
            setDirty(true);
            setDrafts((prev) => [...prev, toDraft({ id: 0, ...p.rule })]);
          }}
        />
        <button
          type="button"
          className="row g4"
          onClick={() => {
            setDirty(true);
            setDrafts((p) => [...p, emptyDraft()]);
          }}
        >
          <Icon name="plus" size={12} />
          <span>Rule</span>
        </button>
        <button type="button" className="primary" onClick={() => void save()}>
          {saved ? "Saved!" : "Save rules"}
        </button>
      </div>

      {loadError && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>Failed to load rules: {loadError}</span>
          <button type="button" onClick={() => void loadRules(true)}>
            Retry
          </button>
        </div>
      )}
      {error && (
        <div className="pad">
          <div className="callout" role="alert" style={{ borderColor: "var(--err)", color: "var(--err)" }}>
            {error}
          </div>
        </div>
      )}

      <div className="pane">
        <table className="results-table">
          <thead>
            <tr>
              {(
                [
                  [40, "On", undefined],
                  [140, "Name", undefined],
                  [105, "Phase", undefined],
                  [105, "Part", undefined],
                  [0, "Match (regex)", "Go RE2 regex — use (?im)^Header:[^\\r\\n]* for multiline headers"],
                  [0, "Replace (\\r \\n \\t $1)", "Escape sequences \\r, \\n, \\t, \\\\ are decoded to raw bytes on save & preview"],
                  [140, "Host (optional)", undefined],
                  [118, "Order", undefined],
                ] as const
              ).map(([w, t, title]) => (
                <th key={t} style={w ? { width: w } : undefined} title={title}>
                  {t}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {drafts.map((d, i) => {
              const r = d.rule;
              const ws = isWsPhase(r.phase);
              const missingMatch = !r.match.trim();
              return (
                <tr
                  key={d.clientId}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setCtxMenu({ x: e.clientX, y: e.clientY, idx: i });
                  }}
                >
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Enable rule ${i + 1}`}
                      checked={r.enabled}
                      onChange={(e) => patch(i, { enabled: e.target.checked })}
                    />
                  </td>
                  <td>
                    <input
                      className="w100"
                      value={r.name}
                      onChange={(e) => patch(i, { name: e.target.value })}
                    />
                  </td>
                  <td>
                    <SelectMenu
                      ariaLabel="Rule phase"
                      value={r.phase}
                      options={["request", "response", "ws_client", "ws_server"].map((v) => ({
                        value: v,
                        label: v.replace("_", " "),
                      }))}
                      onChange={(v) => patch(i, { phase: v as RulePhase })}
                    />
                  </td>
                  <td>
                    <SelectMenu
                      ariaLabel="Rule part"
                      disabled={ws}
                      title={ws ? "WebSocket rules always rewrite the full frame payload" : undefined}
                      value={ws ? "body" : r.part}
                      options={
                        ws
                          ? [{ value: "body", label: "frame" }]
                          : ["first_line", "headers", "body"].map((v) => ({
                              value: v,
                              label: v.replace("_", " "),
                            }))
                      }
                      onChange={(v) => patch(i, { part: v as RulePart })}
                    />
                  </td>
                  <td>
                    <input
                      className="mono w100"
                      value={r.match}
                      placeholder="regex required"
                      style={missingMatch ? { borderColor: "var(--err)" } : undefined}
                      onChange={(e) => patch(i, { match: e.target.value })}
                    />
                  </td>
                  <td>
                    <input
                      className="mono w100"
                      value={d.replaceText}
                      placeholder="e.g. $0\r\nX-Test: 1"
                      onChange={(e) => patchReplace(i, e.target.value)}
                    />
                  </td>
                  <td>
                    <input
                      className="w100"
                      placeholder="any"
                      value={r.host ?? ""}
                      onChange={(e) => patch(i, { host: e.target.value })}
                    />
                  </td>
                  <td>
                    <div className="row" role="group" aria-label={`Actions for rule ${i + 1}`}>
                      <button
                        type="button"
                        disabled={i === 0}
                        title="Move rule earlier"
                        aria-label="Move rule up"
                        onClick={() => move(i, -1)}
                      >
                        <ArrowIcon dir="up" />
                      </button>
                      <button
                        type="button"
                        disabled={i === drafts.length - 1}
                        title="Move rule later"
                        aria-label="Move rule down"
                        onClick={() => move(i, 1)}
                      >
                        <ArrowIcon dir="down" />
                      </button>
                      <button
                        type="button"
                        className="danger"
                        title="Delete rule"
                        aria-label="Delete rule"
                        onClick={() => void remove(i)}
                      >
                        <Icon name="trash" size={12} />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {drafts.length === 0 && (
          <div className="table-empty-fill">
            <EmptyState icon="replace" title="No rules">
              Add match and replace rules to automatically rewrite requests, responses, or WebSocket frames.
              <div className="mt12">
                <button
                  type="button"
                  className="primary row g4"
                  onClick={() => {
                    setDirty(true);
                    setDrafts((p) => [...p, emptyDraft()]);
                  }}
                >
                  <Icon name="plus" size={12} />
                  <span>Add rule</span>
                </button>
              </div>
            </EmptyState>
          </div>
        )}
      </div>

      <section className="scan-work-panel">
        <div className="row wrap">
          <b>Dry Run</b>
          <span className="dim">Apply the unsaved rule order to a sample message.</span>
          <span className="grow" />
          <div className="seg-control" role="group" aria-label="Preview phase">
            {(
              [
                ["request", "Request"],
                ["response", "Response"],
                ["ws_client", "WS Client"],
                ["ws_server", "WS Server"],
              ] as const
            ).map(([p, label]) => (
              <button
                key={p}
                type="button"
                className={previewPhase === p ? "active" : ""}
                onClick={() => setPreviewPhase(p)}
              >
                {label}
              </button>
            ))}
          </div>
          <input
            aria-label="Preview host"
            placeholder="Host"
            value={previewHost}
            onChange={(e) => setPreviewHost(e.target.value)}
          />
          <button type="button" onClick={runPreview}>
            Preview
          </button>
        </div>
        <div className="row wrap">
          <textarea
            className="mono grow"
            rows={7}
            aria-label="Sample HTTP message"
            value={sample}
            onChange={(e) => setSample(e.target.value)}
          />
          <textarea
            className="mono grow"
            rows={7}
            aria-label="Rule preview output"
            readOnly
            value={preview?.output ?? ""}
            placeholder="Preview output appears here"
          />
        </div>
        {preview && (
          <div className="row wrap dim">
            {preview.steps.map((step, i) => (
              <span key={i} className="pill">
                {i + 1}. {step.name}: {stepLabel(step)}
              </span>
            ))}
          </div>
        )}
      </section>

      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          items={menuItems}
          onClose={() => setCtxMenu(null)}
        />
      )}
    </div>
  );
}
