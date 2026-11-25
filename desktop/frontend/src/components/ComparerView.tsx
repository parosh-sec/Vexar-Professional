import { useState } from "react";
import { api, DiffResult } from "../lib/api";
import DiffLines from "./DiffLines";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import SelectMenu from "./SelectMenu";
import { ComparisonMode, prepareComparison } from "../lib/comparison";

/** Load a side of the comparison from a history flow's raw response. */
async function loadFlowResponse(id: string): Promise<string> {
  const n = Number(id);
  if (!id.trim() || !Number.isFinite(n)) throw new Error(`not a flow id: ${id}`);
  const f = await api.getFlow(n);
  return f.error ? f.error : f.responseRaw;
}

/** Global Comparer: word on any two texts — two responses, two requests,
 *  pasted payloads — using the same line diff as the Repeater. */
export default function ComparerView() {
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [flowA, setFlowA] = useState("");
  const [flowB, setFlowB] = useState("");
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<ComparisonMode>("text");
  const [granularity, setGranularity] = useState<"lines" | "words" | "bytes">("lines");

  const loadA = async () => {
    try {
      setA(await loadFlowResponse(flowA));
      setErr("");
    } catch (e: any) {
      setErr(e?.message ?? String(e));
    }
  };

  const loadB = async () => {
    try {
      setB(await loadFlowResponse(flowB));
      setErr("");
    } catch (e: any) {
      setErr(e?.message ?? String(e));
    }
  };

  const runDiff = async () => {
    setBusy(true);
    try {
      const prepA = prepareComparison(a, mode);
      const prepB = prepareComparison(b, mode);
      setDiff(await api.diffTextMode(prepA, prepB, granularity));
      setErr("");
    } catch (e: any) {
      setErr(e?.message ?? String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="split-v">
      <div className="toolbar">
        <b>Comparer</b>
        <span className="dim">compare any two texts: responses, requests, payloads</span>
        <span className="grow" />
        <SelectMenu
          ariaLabel="Comparison mode"
          value={mode}
          options={[
            { value: "text", label: "Text" },
            { value: "headers", label: "HTTP headers" },
            { value: "json", label: "JSON structure" },
          ]}
          onChange={(val) => { setMode(val as ComparisonMode); setDiff(null); }}
        />
        <div className="seg-control" role="group" aria-label="Diff granularity">
          {(["lines", "words", "bytes"] as const).map((g) => (
            <button key={g} type="button" className={granularity === g ? "active" : ""} onClick={() => { setGranularity(g); setDiff(null); }}>
              {g[0].toUpperCase() + g.slice(1)}
            </button>
          ))}
        </div>
        <button onClick={runDiff} disabled={busy || (!a && !b)} className="primary">
          {busy ? "Diffing…" : "Compare A and B"}
        </button>
        <button
          onClick={() => {
            const t = a;
            setA(b);
            setB(t);
            setDiff(null);
          }}
        >
          Swap
        </button>
      </div>
      {err && <div className="err-text" style={{ padding: "0 12px" }}>{err}</div>}
      <ResizableSplit
        direction="vertical"
        storageKey="comparer.vertical"
        initialSize={45}
        first={
          <ResizableSplit
            direction="horizontal"
            storageKey="comparer.inputs"
            initialSize={50}
            first={
              <div className="split-v" style={{ height: "100%" }}>
                <div className="toolbar">
                  <b>A</b>
                  <label className="dim" title="History flow id whose response fills A">
                    flow #
                    <input
                      style={{ width: 80, marginLeft: 4 }}
                      placeholder="flow #"
                      value={flowA}
                      onChange={(e) => setFlowA(e.target.value)}
                      onKeyDown={(e) => e.key === "Enter" && loadA()}
                    />
                  </label>
                  <button onClick={loadA} title="Load this history flow's response into A">
                    Load
                  </button>
                  <span className="grow" />
                  <span className="dim">{a.length} chars</span>
                  <button onClick={() => setA("")} title="Clear A" disabled={!a}>
                    Clear
                  </button>
                </div>
                <textarea
                  className="pane msg"
                  style={{ flex: 1, resize: "none", padding: 10 }}
                  spellCheck={false}
                  placeholder="Paste or load first text (A)…"
                  value={a}
                  onChange={(e) => setA(e.target.value)}
                />
              </div>
            }
            second={
              <div className="split-v" style={{ height: "100%" }}>
                <div className="toolbar">
                  <b>B</b>
                  <label className="dim" title="History flow id whose response fills B">
                    flow #
                    <input
                      style={{ width: 80, marginLeft: 4 }}
                      placeholder="flow #"
                      value={flowB}
                      onChange={(e) => setFlowB(e.target.value)}
                      onKeyDown={(e) => e.key === "Enter" && loadB()}
                    />
                  </label>
                  <button onClick={loadB} title="Load this history flow's response into B">
                    Load
                  </button>
                  <span className="grow" />
                  <span className="dim">{b.length} chars</span>
                  <button onClick={() => setB("")} title="Clear B" disabled={!b}>
                    Clear
                  </button>
                </div>
                <textarea
                  className="pane msg"
                  style={{ flex: 1, resize: "none", padding: 10 }}
                  spellCheck={false}
                  placeholder="Paste or load second text (B)…"
                  value={b}
                  onChange={(e) => setB(e.target.value)}
                />
              </div>
            }
          />
        }
        second={
          diff ? (
            <div className="split-v" style={{ height: "100%" }}>
              <DiffLines diff={diff} caption={`${mode === "text" ? "Text" : mode === "headers" ? "HTTP Headers" : "JSON Structure"}: A vs B`} onClose={() => setDiff(null)} />
            </div>
          ) : (
            <EmptyState icon="compare" title="Differences will appear here">
              Paste or load texts into pane A and B above, then click “Compare A and B” to inspect added, deleted and changed lines.
            </EmptyState>
          )
        }
      />
    </div>
  );
}
