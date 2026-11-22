import { useEffect, useState } from "react";
import { api, Rule, RulePart, RulePhase, RulePreview } from "../lib/api";
import EmptyState from "./EmptyState";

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

export default function RulesView() {
  const [rules, setRules] = useState<Rule[]>([]);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [previewPhase, setPreviewPhase] = useState<RulePhase>("request");
  const [previewHost, setPreviewHost] = useState("");
  const [sample, setSample] = useState("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
  const [preview, setPreview] = useState<RulePreview | null>(null);

  useEffect(() => {
    api.getRules().then(setRules).catch(() => setRules([]));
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
          regex substitutions applied on the wire (request out, response in)
        </span>
        <span className="grow" />
        <button onClick={() => setRules((p) => [...p, emptyRule()])}>+ Rule</button>
        <button className="primary" onClick={save}>
          {saved ? "Saved!" : "Save rules"}
        </button>
      </div>
      {error && (
        <div className="pad">
          <div className="callout" style={{ borderColor: "var(--err)", color: "var(--err)" }}>
            {error}
          </div>
        </div>
      )}
      <div className="pane">
        <table className="results-table">
          <thead>
            <tr>
              <th style={{ width: 40 }}>On</th>
              <th style={{ width: 140 }}>Name</th>
              <th style={{ width: 90 }}>Phase</th>
              <th style={{ width: 100 }}>Part</th>
              <th>Match (regex)</th>
              <th>Replace</th>
              <th style={{ width: 140 }}>Host (optional)</th>
              <th style={{ width: 130 }}>Order</th>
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
                  <input
                    style={{ width: "100%" }}
                    value={r.name}
                    onChange={(e) => patch(i, { name: e.target.value })}
                  />
                </td>
                <td>
                  <select
                    value={r.phase}
                    onChange={(e) =>
                      patch(i, { phase: e.target.value as RulePhase })
                    }
                  >
                    <option value="request">request</option>
                    <option value="response">response</option>
                  </select>
                </td>
                <td>
                  <select
                    value={r.part}
                    onChange={(e) =>
                      patch(i, { part: e.target.value as RulePart })
                    }
                  >
                    <option value="first_line">first line</option>
                    <option value="headers">headers</option>
                    <option value="body">body</option>
                  </select>
                </td>
                <td>
                  <input
                    className="mono"
                    style={{ width: "100%" }}
                    value={r.match}
                    onChange={(e) => patch(i, { match: e.target.value })}
                  />
                </td>
                <td>
                  <input
                    className="mono"
                    style={{ width: "100%" }}
                    value={r.replace}
                    onChange={(e) => patch(i, { replace: e.target.value })}
                  />
                </td>
                <td>
                  <input
                    style={{ width: "100%" }}
                    placeholder="any"
                    value={r.host ?? ""}
                    onChange={(e) => patch(i, { host: e.target.value })}
                  />
                </td>
                <td>
                  <button disabled={i === 0} title="Move rule earlier" onClick={() => move(i, -1)}>↑</button>
                  <button disabled={i === rules.length - 1} title="Move rule later" onClick={() => move(i, 1)}>↓</button>
                  <button className="danger" title="Delete rule" onClick={() => remove(i)}>✕</button>
                </td>
              </tr>
            ))}
            {rules.length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
                  <EmptyState icon="replace" title="No Rules Defined">
                    Add match and replace rules to automatically rewrite requests or responses as they pass through the proxy.
                    <div style={{ marginTop: 12 }}>
                      <button className="primary" onClick={() => setRules((p) => [...p, emptyRule()])}>
                        + Add First Rule
                      </button>
                    </div>
                  </EmptyState>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <section className="scan-work-panel">
        <div className="row wrap"><b>Dry Run</b><span className="dim">Apply the unsaved rule order to a sample message.</span><span className="grow" />
          <select aria-label="Preview phase" value={previewPhase} onChange={(e) => setPreviewPhase(e.target.value as RulePhase)}><option value="request">Request</option><option value="response">Response</option></select>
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
