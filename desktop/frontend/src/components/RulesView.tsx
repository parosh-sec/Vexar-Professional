import { useEffect, useState } from "react";
import { api, on, Rule, RulePart, RulePhase, RulePreview } from "../lib/api";
import EmptyState from "./EmptyState";
import SelectMenu from "./SelectMenu";

const emptyRule = (): Rule => ({
  id: 0,
  name: "New rule",
  enabled: true,
  phase: "request",
  part: "headers",
  match: "",
  replace: "",
  host: "",
});

const RULE_PRESETS: { label: string; rule: Omit<Rule, "id"> }[] = [
  {
    label: "Strip Accept-Encoding (force uncompressed)",
    rule: { name: "Strip Accept-Encoding", enabled: true, phase: "request", part: "headers", match: "^Accept-Encoding:.*(?:\\r\\n|\\n)?", replace: "" },
  },
  {
    label: "Bypass Cache Headers (Pragma / Cache-Control)",
    rule: { name: "No-Cache Request", enabled: true, phase: "request", part: "headers", match: "^Cache-Control:.*$", replace: "Cache-Control: no-cache, no-store" },
  },
  {
    label: "Spoof X-Forwarded-For Localhost",
    rule: { name: "XFF 127.0.0.1", enabled: true, phase: "request", part: "headers", match: "^User-Agent:.*$", replace: "$0\r\nX-Forwarded-For: 127.0.0.1" },
  },
  {
    label: "Strip Content-Security-Policy on Responses",
    rule: { name: "Strip CSP Header", enabled: true, phase: "response", part: "headers", match: "^Content-Security-Policy:.*(?:\\r\\n|\\n)?", replace: "" },
  },
  {
    label: "WebSocket JSON Role Escalation (ws_client)",
    rule: { name: "WS Client Role Admin", enabled: true, phase: "ws_client", part: "body", match: `"role"\\s*:\\s*"user"`, replace: `"role":"admin"` },
  },
];

export default function RulesView() {
  const [rules, setRules] = useState<Rule[]>([]);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [previewPhase, setPreviewPhase] = useState<RulePhase>("request");
  const [previewHost, setPreviewHost] = useState("");
  const [sample, setSample] = useState("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
  const [preview, setPreview] = useState<RulePreview | null>(null);

  useEffect(() => {
    const refresh = () => api.getRules().then(setRules).catch(() => setRules([]));
    refresh();
    return on("rules:changed", refresh);
  }, []);

  const patch = (i: number, p: Partial<Rule>) =>
    setRules((prev) => prev.map((r, j) => (j === i ? { ...r, ...p } : r)));
  const remove = (i: number) =>
    setRules((prev) => prev.filter((_, j) => j !== i));
  const move = (i: number, direction: -1 | 1) => setRules((prev) => {
    const next = [...prev]; const j = i + direction;
    if (j < 0 || j >= next.length) return prev;
    [next[i], next[j]] = [next[j], next[i]];
    return next;
  });

  const save = async () => {
    setError("");
    try {
      await api.setRules(rules);
      const fresh = await api.getRules();
      setRules(fresh);
      setSaved(true);
      setTimeout(() => setSaved(false), 1500);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  return (
    <div className="split-v">
      <div className="toolbar">
        <b>Match &amp; replace</b>
        <span className="dim">
          Rewrite outgoing requests and incoming responses
        </span>
        <span className="grow" />
        <SelectMenu
          ariaLabel="Add built-in rule preset"
          value=""
          placeholder="Add preset"
          options={RULE_PRESETS.map((p) => ({ value: p.label, label: p.label }))}
          onChange={(val) => {
            const p = RULE_PRESETS.find((x) => x.label === val);
            if (p) setRules((prev) => [...prev, { id: 0, ...p.rule }]);
          }}
        />
        <button onClick={() => setRules((p) => [...p, emptyRule()])}>+ Rule</button>
        <button className="primary" onClick={save}>
          {saved ? "Saved!" : "Save rules"}
        </button>
      </div>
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
              {([[40, "On"], [140, "Name"], [90, "Phase"], [100, "Part"], [0, "Match (regex)"], [0, "Replace"], [140, "Host (optional)"], [130, "Order"]] as const).map(([w, t]) => (
                <th key={t} style={w ? { width: w } : undefined}>{t}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rules.map((r, i) => (
              <tr key={i}>
                <td>
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) => patch(i, { enabled: e.target.checked })}
                  />
                </td>
                <td>
                  <input className="w100" value={r.name} onChange={(e) => patch(i, { name: e.target.value })} />
                </td>
                {([
                  ["Rule phase", r.phase, ["request", "response", "ws_client", "ws_server"], (v: string) => patch(i, { phase: v as RulePhase })],
                  ["Rule part", r.part, ["first_line", "headers", "body"], (v: string) => patch(i, { part: v as RulePart })],
                ] as [string, string, string[], (v: string) => void][]).map(([aria, val, opts, fn]) => (
                  <td key={aria}>
                    <SelectMenu ariaLabel={aria} value={val} options={opts.map((v) => ({ value: v, label: v.replace("_", " ") }))} onChange={fn} />
                  </td>
                ))}
                {(["match", "replace"] as const).map((k) => (
                  <td key={k}><input className="mono w100" value={r[k]} onChange={(e) => patch(i, { [k]: e.target.value })} /></td>
                ))}
                <td>
                  <input className="w100" placeholder="any" value={r.host ?? ""} onChange={(e) => patch(i, { host: e.target.value })} />
                </td>
                <td>
                  <div className="row wrap" role="group" aria-label={`Actions for rule ${i + 1}`}>
                  <button disabled={i === 0} title="Move rule earlier" onClick={() => move(i, -1)}>↑</button>
                  <button disabled={i === rules.length - 1} title="Move rule later" onClick={() => move(i, 1)}>↓</button>
                  <button className="danger" title="Delete rule" onClick={() => remove(i)}>✕</button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {rules.length === 0 && (
          <div className="table-empty-fill">
            <EmptyState icon="replace" title="No rules">
              Add match and replace rules to automatically rewrite requests or responses as they pass through the proxy.
              <div className="mt12">
                <button className="primary" onClick={() => setRules((p) => [...p, emptyRule()])}>
                  Add rule
                </button>
              </div>
            </EmptyState>
          </div>
        )}
      </div>
      <section className="scan-work-panel">
        <div className="row wrap"><b>Dry Run</b><span className="dim">Apply the unsaved rule order to a sample message.</span><span className="grow" />
          <div className="seg-control" role="group" aria-label="Preview phase">
            {([
              ["request", "Request"],
              ["response", "Response"],
              ["ws_client", "WS Client"],
              ["ws_server", "WS Server"],
            ] as const).map(([p, label]) => (
              <button key={p} type="button" className={previewPhase === p ? "active" : ""} onClick={() => setPreviewPhase(p)}>
                {label}
              </button>
            ))}
          </div>
          <input aria-label="Preview host" placeholder="Host" value={previewHost} onChange={(e) => setPreviewHost(e.target.value)} />
          <button onClick={() => api.previewRules(previewPhase, previewHost, sample, rules).then((result) => { setPreview(result); setError(""); }).catch((e) => { setPreview(null); setError(String(e?.message ?? e)); })}>Preview</button>
        </div>
        <div className="row wrap"><textarea className="mono grow" rows={7} aria-label="Sample HTTP message" value={sample} onChange={(e) => setSample(e.target.value)} />
          <textarea className="mono grow" rows={7} aria-label="Rule preview output" readOnly value={preview?.output ?? ""} placeholder="Preview output appears here" /></div>
        {preview && <div className="row wrap dim">{preview.steps.map((step, i) => <span key={i} className="pill">{i + 1}. {step.name}: {step.enabled ? step.changed ? "changed" : "no match" : "skipped"}</span>)}</div>}
      </section>
    </div>
  );
}
