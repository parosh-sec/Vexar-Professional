import { useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, DiffResult } from "../lib/api";
import { ComparisonMode, prepareComparison } from "../lib/comparison";
import { notify } from "../lib/toast";
import DiffLines from "./DiffLines";
import EditorPaneHeader from "./EditorPaneHeader";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

type FlowPart = "response" | "request";
type EditorLang = "http" | "json" | "html" | "xml" | "plain";

const UTF8_ENCODER = new TextEncoder();

async function loadFlowPart(id: string, part: FlowPart): Promise<string> {
  const trimmed = id.trim();
  const n = Number(trimmed);
  if (!trimmed || !Number.isInteger(n) || n <= 0) {
    throw new Error(`Enter a positive integer history flow ID (got "${trimmed || "empty"}").`);
  }
  const f = await api.getFlow(n);
  if (part === "request") return f.requestRaw || "";
  return f.error ? f.error : f.responseRaw || "";
}

function editorLanguage(text: string, mode: ComparisonMode): EditorLang {
  if (mode === "headers") return "http";
  if (mode === "json") return "json";
  const t = text.trim();
  if (!t) return "plain";
  if (
    /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP\/[12]/i.test(t) ||
    /^HTTP\/[12](?:\.\d)?\s+\d{3}\b/i.test(t)
  ) {
    return "http";
  }
  if ((t.startsWith("{") && t.endsWith("}")) || (t.startsWith("[") && t.endsWith("]"))) {
    return "json";
  }
  if (/^<!doctype\s+html/i.test(t) || /^<(?:html|body|head|div|span|script|svg)\b/i.test(t)) {
    return "html";
  }
  if (/^<\?xml\b/i.test(t) || /^<[A-Za-z_][\w:.-]*[\s>]/.test(t)) {
    return "xml";
  }
  return "plain";
}

interface Props {
  seed?: { seq: number; text: string; slot?: "a" | "b" } | null;
  clearSeed?: () => void;
}

/** Global Comparer: compare any two texts, requests, responses, or JSON payloads. */
export default function ComparerView({ seed, clearSeed }: Props) {
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [flowA, setFlowA] = useState("");
  const [flowB, setFlowB] = useState("");
  const [partA, setPartA] = useState<FlowPart>("response");
  const [partB, setPartB] = useState<FlowPart>("response");
  const [loadingA, setLoadingA] = useState(false);
  const [loadingB, setLoadingB] = useState(false);
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<ComparisonMode>("text");
  const [granularity, setGranularity] = useState<"lines" | "words" | "bytes">("lines");

  const aRef = useRef(a);
  const bRef = useRef(b);
  const lastSeedSeqRef = useRef<number | null>(null);
  aRef.current = a;
  bRef.current = b;

  useEffect(() => {
    if (!seed || lastSeedSeqRef.current === seed.seq) return;
    lastSeedSeqRef.current = seed.seq;
    if (seed.slot === "b" || (seed.slot !== "a" && aRef.current && !bRef.current)) {
      setB(seed.text);
    } else {
      setA(seed.text);
    }
    setDiff(null);
    clearSeed?.();
  }, [seed, clearSeed]);

  const updateA = (val: string) => {
    setA(val);
    setDiff(null);
  };

  const updateB = (val: string) => {
    setB(val);
    setDiff(null);
  };

  const loadA = async () => {
    setLoadingA(true);
    try {
      updateA(await loadFlowPart(flowA, partA));
      setErr("");
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingA(false);
    }
  };

  const loadB = async () => {
    setLoadingB(true);
    try {
      updateB(await loadFlowPart(flowB, partB));
      setErr("");
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingB(false);
    }
  };

  const runDiff = async () => {
    setBusy(true);
    try {
      const prepA = prepareComparison(a, mode);
      const prepB = prepareComparison(b, mode);
      setDiff(await api.diffTextMode(prepA, prepB, granularity));
      setErr("");
    } catch (e: unknown) {
      setDiff(null);
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyText(text);
    notify(ok ? `Copied ${label}.` : "Clipboard unavailable.", ok ? "ok" : "error");
  };

  const bytesA = useMemo(() => UTF8_ENCODER.encode(a).length, [a]);
  const bytesB = useMemo(() => UTF8_ENCODER.encode(b).length, [b]);
  const byteDelta = bytesB - bytesA;
  const isIdentical = Boolean((a || b) && a === b);
  const langA = useMemo(() => editorLanguage(a, mode), [a, mode]);
  const langB = useMemo(() => editorLanguage(b, mode), [b, mode]);

  const flowPartOptions = [
    { value: "response", label: "Resp" },
    { value: "request", label: "Req" },
  ];

  return (
    <div className="split-v">
      <div className="toolbar wrap">
        <b>Comparer</b>
        <span className="dim">compare any two texts: responses, requests, payloads</span>
        {isIdentical && <span className="pill sc-ok">Identical</span>}
        {(a || b) && !isIdentical && (
          <span className="pill mono">
            Δ {byteDelta >= 0 ? "+" : ""}
            {byteDelta} B
          </span>
        )}
        <span className="grow" />
        <SelectMenu
          ariaLabel="Comparison mode"
          value={mode}
          options={[
            { value: "text", label: "Text" },
            { value: "headers", label: "HTTP headers" },
            { value: "json", label: "JSON structure" },
          ]}
          onChange={(val) => {
            setMode(val as ComparisonMode);
            setDiff(null);
          }}
        />
        <div className="seg-control" role="group" aria-label="Diff granularity">
          {(["lines", "words", "bytes"] as const).map((g) => (
            <button
              key={g}
              type="button"
              className={granularity === g ? "active" : ""}
              onClick={() => {
                setGranularity(g);
                setDiff(null);
              }}
            >
              {g[0].toUpperCase() + g.slice(1)}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => void runDiff()}
          disabled={busy || (!a && !b)}
          className="primary"
        >
          {busy ? "Diffing…" : "Compare A and B"}
        </button>
        <button
          type="button"
          disabled={!a && !b}
          onClick={() => {
            setA(b);
            setB(a);
            setDiff(null);
          }}
        >
          Swap
        </button>
        <button
          type="button"
          disabled={!a && !b}
          onClick={() => {
            setA("");
            setB("");
            setDiff(null);
            setErr("");
          }}
        >
          Clear Both
        </button>
      </div>

      {err && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>{err}</span>
        </div>
      )}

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
              <div className="split-v h100">
                <EditorPaneHeader
                  title="Input A"
                  meta={`${bytesA} B · ${langA}`}
                  controls={
                    <div className="row wrap pane-header-controls g4">
                      <SelectMenu
                        ariaLabel="Flow A message part"
                        value={partA}
                        options={flowPartOptions}
                        onChange={(v) => setPartA(v as FlowPart)}
                      />
                      <input
                        aria-label="History flow ID for A"
                        title="History flow ID to load into A"
                        placeholder="Flow ID"
                        className="w80"
                        value={flowA}
                        onChange={(e) => setFlowA(e.target.value)}
                        onKeyDown={(e) => e.key === "Enter" && void loadA()}
                      />
                      <button
                        type="button"
                        disabled={loadingA}
                        onClick={() => void loadA()}
                        title={`Load this history flow's ${partA} into A`}
                      >
                        {loadingA ? "…" : "Load"}
                      </button>
                    </div>
                  }
                >
                  <button
                    type="button"
                    disabled={!a}
                    title="Copy A"
                    onClick={() => void handleCopy(a, "Input A")}
                  >
                    <Icon name="copy" size={12} />
                  </button>
                  <button
                    type="button"
                    onClick={() => updateA("")}
                    title="Clear A"
                    disabled={!a}
                  >
                    Clear
                  </button>
                </EditorPaneHeader>
                <LazyCodeEditor
                  value={a}
                  language={langA}
                  editable
                  editLineEndings="lf"
                  wordWrap
                  placeholder="Paste or load first text (A)…"
                  ariaLabel="Comparison text A"
                  onChange={updateA}
                />
              </div>
            }
            second={
              <div className="split-v h100">
                <EditorPaneHeader
                  title="Input B"
                  meta={`${bytesB} B · ${langB}`}
                  controls={
                    <div className="row wrap pane-header-controls g4">
                      <SelectMenu
                        ariaLabel="Flow B message part"
                        value={partB}
                        options={flowPartOptions}
                        onChange={(v) => setPartB(v as FlowPart)}
                      />
                      <input
                        aria-label="History flow ID for B"
                        title="History flow ID to load into B"
                        placeholder="Flow ID"
                        className="w80"
                        value={flowB}
                        onChange={(e) => setFlowB(e.target.value)}
                        onKeyDown={(e) => e.key === "Enter" && void loadB()}
                      />
                      <button
                        type="button"
                        disabled={loadingB}
                        onClick={() => void loadB()}
                        title={`Load this history flow's ${partB} into B`}
                      >
                        {loadingB ? "…" : "Load"}
                      </button>
                    </div>
                  }
                >
                  <button
                    type="button"
                    disabled={!b}
                    title="Copy B"
                    onClick={() => void handleCopy(b, "Input B")}
                  >
                    <Icon name="copy" size={12} />
                  </button>
                  <button
                    type="button"
                    onClick={() => updateB("")}
                    title="Clear B"
                    disabled={!b}
                  >
                    Clear
                  </button>
                </EditorPaneHeader>
                <LazyCodeEditor
                  value={b}
                  language={langB}
                  editable
                  editLineEndings="lf"
                  wordWrap
                  placeholder="Paste or load second text (B)…"
                  ariaLabel="Comparison text B"
                  onChange={updateB}
                />
              </div>
            }
          />
        }
        second={
          diff ? (
            <div className="split-v h100">
              <DiffLines
                diff={diff}
                caption={`${
                  mode === "text"
                    ? "Text"
                    : mode === "headers"
                      ? "HTTP Headers"
                      : "JSON Structure"
                }: A vs B`}
                onClose={() => setDiff(null)}
              />
            </div>
          ) : (
            <EmptyState icon="compare" title="Differences will appear here">
              Paste or load texts into pane A and B above, then click “Compare A and B” to inspect
              added, deleted and changed lines.
            </EmptyState>
          )
        }
      />
    </div>
  );
}
