import { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit from "./ResizableSplit";
import RawMessage from "./RawMessage";
import {
  api,
  on,
  AttackType,
  FlowView,
  IntruderConfig,
  IntruderPreview,
  IntruderResult,
  PayloadSpec,
  Processor,
  downloadFile,
} from "../lib/api";

interface Props {
  // A flow sent from History to seed the template/target.
  seed: FlowView | null;
  clearSeed: () => void;
}

// PSet is the editor state for one payload set: either a literal list or a
// generated numeric range, plus optional processors applied to each value.
interface PSet {
  mode: "list" | "numbers";
  list: string;
  from: number;
  to: number;
  step: number;
  pad: number;
  processors: Processor[];
}

const newPSet = (list = ""): PSet => ({
  mode: "list",
  list,
  from: 1,
  to: 100,
  step: 1,
  pad: 0,
  processors: [],
});

const ALL_PROCESSORS: Processor[] = [
  "url",
  "base64",
  "lower",
  "upper",
  "md5",
  "sha1",
  "sha256",
];

function toSpec(p: PSet): PayloadSpec {
  const processors = p.processors.length ? p.processors : undefined;
  if (p.mode === "numbers") {
    return { list: [], numbers: { from: p.from, to: p.to, step: p.step, pad: p.pad }, processors };
  }
  return {
    list: p.list.split("\n").filter((x) => x.length > 0),
    processors,
  };
}

const ATTACKS: { value: AttackType; label: string; hint: string }[] = [
  { value: "sniper", label: "Sniper", hint: "one set, one position at a time" },
  { value: "battering_ram", label: "Battering ram", hint: "same payload in all positions" },
  { value: "pitchfork", label: "Pitchfork", hint: "sets advance in lockstep" },
  { value: "cluster_bomb", label: "Cluster bomb", hint: "every combination" },
];

export default function IntruderView({ seed, clearSeed }: Props) {
  const [scheme, setScheme] = useState("https");
  const [host, setHost] = useState("example.com");
  const [template, setTemplate] = useState(
    "GET /?q=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n"
  );
  const [marker, setMarker] = useState("§");
  const [type, setType] = useState<AttackType>("sniper");
  const [threads, setThreads] = useState(10);
  const [delayMs, setDelayMs] = useState(0);
  const [grep, setGrep] = useState("");
  const [extract, setExtract] = useState("");
  const [payloadSets, setPayloadSets] = useState<PSet[]>([
    newPSet("admin\nroot\ntest\nguest"),
  ]);
  const [preview, setPreview] = useState<IntruderPreview | null>(null);
  const [running, setRunning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [results, setResults] = useState<IntruderResult[]>([]);
  const [error, setError] = useState("");
  const [resultFilter, setResultFilter] = useState<"all" | "matched" | "errors" | "changed">("all");
  const [resultFiltersOpen, setResultFiltersOpen] = useState(false);
  const [payloadQuery, setPayloadQuery] = useState("");
  const [statusMin, setStatusMin] = useState("");
  const [statusMax, setStatusMax] = useState("");
  const [lengthMin, setLengthMin] = useState("");
  const [lengthMax, setLengthMax] = useState("");
  const [timeMin, setTimeMin] = useState("");
  const [timeMax, setTimeMax] = useState("");
  const [resultSort, setResultSort] = useState<"index" | "slowest" | "fastest" | "largest" | "smallest">("index");
  const [clusterFilter, setClusterFilter] = useState("all");
  const [resultPage, setResultPage] = useState(0);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<FlowView | null>(null);
  const [selectedError, setSelectedError] = useState("");
  const bufRef = useRef<IntruderResult[]>([]);
  const templateRef = useRef<HTMLTextAreaElement | null>(null);

  // Live position count: a position is the text between two § markers. Old
  // templates saved with the FUZZ keyword keep the keyword semantics (one
  // occurrence per position, no base value) when no § appears at all.
  const legacy =
    marker === "FUZZ" ||
    (marker === "§" && !template.includes("§") && template.includes("FUZZ"));
  const activeMarker = legacy ? "FUZZ" : marker;
  const markerHits = activeMarker
    ? template.split(activeMarker).length - 1
    : 0;
  const markerCount = legacy ? markerHits : Math.floor(markerHits / 2);
  const markerUnbalanced = !legacy && markerHits % 2 === 1;

  /** Wrap the textarea's current selection in a marker pair. */
  const markSelection = () => {
    const el = templateRef.current;
    if (!el || !marker) return;
    const { selectionStart: s, selectionEnd: e, value } = el;
    if (s == null || e == null || s === e) return;
    const next =
      value.slice(0, s) + marker + value.slice(s, e) + marker + value.slice(e);
    setTemplate(next);
    // Leave the caret after the closing marker.
    const caret = e + 2 * marker.length;
    requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(caret, caret);
    });
  };

  /** Strip every marker from the template. */
  const clearMarkers = () => {
    if (!activeMarker) return;
    setTemplate((t) => t.split(activeMarker).join(""));
  };

  useEffect(() => {
    if (seed) {
      setScheme(seed.scheme);
      setHost(seed.host);
      setTemplate(seed.requestRaw);
      clearSeed();
    }
  }, [seed, clearSeed]);

  useEffect(() => {
    let live = true;
    let hydration = 0;
    const hydrate = async (restoreConfig: boolean, replaceResults = false) => {
      const request = ++hydration;
      try {
        const session = await api.getIntruderSession();
        if (!live || request !== hydration) return;
        const saved = session.config;
        if (restoreConfig && saved?.template) {
          setScheme(saved.scheme); setHost(saved.host); setTemplate(saved.template); setMarker(saved.marker || "§");
          setType(saved.type); setThreads(saved.threads); setDelayMs(saved.delayMs); setGrep(saved.grepMatch);
          setExtract((saved.extractGreps || []).join("\n") || saved.extractGrep || "");
          if (saved.specs?.length) setPayloadSets(saved.specs.map((spec) => ({ mode: spec.numbers ? "numbers" : "list", list: (spec.list || []).join("\n"), from: spec.numbers?.from ?? 1, to: spec.numbers?.to ?? 100, step: spec.numbers?.step ?? 1, pad: spec.numbers?.pad ?? 0, processors: spec.processors || [] })));
        }
        setRunning(session.status === "running" || session.status === "paused");
        setPaused(session.status === "paused");
        const loaded: IntruderResult[] = [];
        for (let offset = 0; offset < session.total && live && request === hydration; offset += 500) {
          const page = await api.getIntruderResultsPage(offset, 500);
          loaded.push(...page.results);
        }
        if (live && request === hydration) setResults((current) => {
          const byIndex = new Map([...loaded, ...(replaceResults ? [] : current)].map((item) => [item.index, item]));
          return [...byIndex.values()].sort((a, b) => a.index - b.index);
        });
      } catch (e) { if (live && request === hydration) setError(String((e as any)?.message ?? e)); }
    };
    hydrate(!seed);
    const off = on("project:loaded", () => { bufRef.current = []; setResults([]); setSelectedFlow(null); setSelectedIndex(null); hydrate(true, true); });
    return () => { live = false; off(); };
  }, []);

  useEffect(() => {
    const offR = on("intruder:result", (r: IntruderResult) => {
      bufRef.current.push(r);
    });
    const offD = on("intruder:done", () => {
      // Take the batch now: the updater runs later, after the reset below.
      const batch = bufRef.current;
      bufRef.current = [];
      setResults((prev) =>
        [...prev, ...batch].sort((a, b) => a.index - b.index)
      );
      setRunning(false);
    });
    // Flush the buffer periodically so a large attack stays responsive.
    const timer = setInterval(() => {
      if (bufRef.current.length) {
        const batch = bufRef.current;
        bufRef.current = [];
        setResults((prev) =>
          [...prev, ...batch].sort((a, b) => a.index - b.index)
        );
      }
    }, 250);
    return () => {
      offR();
      offD();
      clearInterval(timer);
    };
  }, []);

  const cfg = (): IntruderConfig => {
    const sets = multiSet ? payloadSets : payloadSets.slice(0, 1);
    return {
      type,
      scheme,
      host,
      template,
      marker,
      grepMatch: grep,
      extractGrep: extract,
      extractGreps: extract.split("\n").map((line) => line.trim()).filter(Boolean),
      threads,
      delayMs,
      payloads: [],
      specs: sets.map(toSpec),
    };
  };

  const doPreview = async () => {
    setError("");
    try {
      setPreview(await api.previewIntruder(cfg()));
    } catch (e: any) {
      setPreview(null);
      setError(String(e?.message ?? e));
    }
  };

  const start = async () => {
    setError("");
    setResults([]);
    setSelectedIndex(null);
    setSelectedFlow(null);
    bufRef.current = [];
    // Set before awaiting: a short attack can emit "intruder:done" before the call returns.
    setRunning(true);
    setPaused(false);
    try {
      await api.startIntruder(cfg());
    } catch (e: any) {
      setRunning(false);
      setError(String(e?.message ?? e));
    }
  };

  const stop = async () => {
    try {
      await api.stopIntruder();
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
    setRunning(false);
    setPaused(false);
  };

  const pause = async () => {
    try {
      await api.pauseIntruder(true);
      setPaused(true);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const resume = async () => {
    try {
      await api.pauseIntruder(false);
      setPaused(false);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const multiSet = type === "pitchfork" || type === "cluster_bomb";
  const responseGroups = useMemo(() => {
    const groups = new Map<string, number>();
    for (const result of results) {
      const key = `${result.error ? "ERR" : result.statusCode}:${result.length}`;
      groups.set(key, (groups.get(key) || 0) + 1);
    }
    return groups;
  }, [results]);
  const commonGroups = useMemo(() => [...responseGroups.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12), [responseGroups]);
  const displayedGroups = useMemo(() => {
    const selectedKey = clusterFilter.startsWith("group:") ? clusterFilter.slice(6) : "";
    return selectedKey && responseGroups.has(selectedKey) && !commonGroups.some(([key]) => key === selectedKey)
      ? [...commonGroups, [selectedKey, responseGroups.get(selectedKey)!] as [string, number]]
      : commonGroups;
  }, [commonGroups, responseGroups, clusterFilter]);
  const rareResults = useMemo(() => results.filter((r) => (responseGroups.get(`${r.error ? "ERR" : r.statusCode}:${r.length}`) || 0) <= 2).length, [results, responseGroups]);
  const shownResults = useMemo(() => {
    const within = (value: number, min: string, max: string) =>
      (min === "" || !Number.isFinite(Number(min)) || value >= Number(min)) &&
      (max === "" || !Number.isFinite(Number(max)) || value <= Number(max));
    const filtered = results.filter((r) => {
      if (resultFilter === "matched" && !r.matched) return false;
      if (resultFilter === "errors" && !r.error && r.statusCode < 400) return false;
      if (resultFilter === "changed" && r.statusCode === results[0]?.statusCode && r.length === results[0]?.length) return false;
      const group = `${r.error ? "ERR" : r.statusCode}:${r.length}`;
      if (clusterFilter === "rare" && (responseGroups.get(group) || 0) > 2) return false;
      if (clusterFilter.startsWith("group:") && group !== clusterFilter.slice(6)) return false;
      return r.payloads.join(" ").toLowerCase().includes(payloadQuery.trim().toLowerCase()) &&
        within(r.statusCode, statusMin, statusMax) &&
        within(r.length, lengthMin, lengthMax) &&
        within(r.durationMs, timeMin, timeMax);
    });
    const compare = {
      index: (a: IntruderResult, b: IntruderResult) => a.index - b.index,
      slowest: (a: IntruderResult, b: IntruderResult) => b.durationMs - a.durationMs || a.index - b.index,
      fastest: (a: IntruderResult, b: IntruderResult) => a.durationMs - b.durationMs || a.index - b.index,
      largest: (a: IntruderResult, b: IntruderResult) => b.length - a.length || a.index - b.index,
      smallest: (a: IntruderResult, b: IntruderResult) => a.length - b.length || a.index - b.index,
    }[resultSort];
    return filtered.sort(compare);
  }, [results, resultFilter, clusterFilter, responseGroups, payloadQuery, statusMin, statusMax, lengthMin, lengthMax, timeMin, timeMax, resultSort]);
  const resultPageCount = Math.max(1, Math.ceil(shownResults.length / 200));
  const currentResultPage = Math.min(resultPage, resultPageCount - 1);
  const pageResults = useMemo(() => shownResults.slice(currentResultPage * 200, (currentResultPage + 1) * 200), [shownResults, currentResultPage]);
  useEffect(() => setResultPage(0), [resultFilter, clusterFilter, payloadQuery, statusMin, statusMax, lengthMin, lengthMax, timeMin, timeMax, resultSort]);

  const inspectResult = async (index: number) => {
    setSelectedIndex(index);
    setSelectedFlow(null);
    setSelectedError("");
    try {
      setSelectedFlow(await api.getIntruderFlow(index));
    } catch (e: any) {
      setSelectedError(String(e?.message ?? e));
    }
  };

  const exportResults = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const columns = ["index", "payloads", "status", "length", "durationMs", "matched", "extracted", "error"];
    const lines = shownResults.map((r) => [r.index, r.payloads.join(" | "), r.statusCode, r.length,
      r.durationMs, r.matched, r.extracted ?? "", r.error ?? ""].map(quote).join(","));
    downloadFile(`vexar-intruder-${Date.now()}.csv`, [columns.join(","), ...lines].join("\n"), "text/csv");
  };
  const patchSet = (i: number, p: Partial<PSet>) =>
    setPayloadSets((prev) => prev.map((s, j) => (j === i ? { ...s, ...p } : s)));
  const toggleProc = (i: number, proc: Processor) =>
    setPayloadSets((prev) =>
      prev.map((s, j) => {
        if (j !== i) return s;
        const has = s.processors.includes(proc);
        return {
          ...s,
          processors: has
            ? s.processors.filter((p) => p !== proc)
            : [...s.processors, proc],
        };
      })
    );

  return (
    <ResizableSplit
      direction="horizontal"
      storageKey="intruder.main"
      initialSize={45}
      first={
        <div className="pane pad col" style={{ width: "100%", height: "100%" }}>
        <div className="callout">
          Wrap the value to fuzz in <b>{marker || "§"}</b> pairs, e.g.{" "}
          <span className="mono">
            id={marker || "§"}1{marker || "§"}
          </span>{" "}
          — or select a value and hit <b>Mark selection</b>. Every pair is one
          payload position and the text inside it is the base value; old
          templates that still use the <span className="mono">FUZZ</span>{" "}
          keyword keep working. Run only against systems you are authorised to
          test.
        </div>
        <div className="row">
          <label className="field">
            Scheme
            <select value={scheme} onChange={(e) => setScheme(e.target.value)}>
              <option value="https">https</option>
              <option value="http">http</option>
            </select>
          </label>
          <label className="field grow">
            Host
            <input value={host} onChange={(e) => setHost(e.target.value)} />
          </label>
          <label className="field" style={{ width: 76 }}>
            Marker
            <input value={marker} onChange={(e) => setMarker(e.target.value)} />
          </label>
        </div>
        <label className="field grow">
          Request template
          <textarea
            ref={templateRef}
            className="payloads"
            style={{ minHeight: 160 }}
            spellCheck={false}
            value={template}
            onChange={(e) => setTemplate(e.target.value)}
          />
        </label>
        <div className="row">
          <button
            onClick={markSelection}
            title="Wrap the selected text in a marker pair"
            disabled={!marker}
          >
            Mark selection
          </button>
          <button
            onClick={clearMarkers}
            title="Remove every marker from the template"
            disabled={!marker || markerHits === 0}
          >
            Clear markers
          </button>
          <span
            className="pill"
            title={
              !marker
                ? "Set a marker first"
                : markerUnbalanced
                  ? "Unbalanced markers: every position needs a closing marker"
                  : legacy
                    ? `${markerCount} legacy FUZZ positions (no base values)`
                    : `${markerCount} payload positions`
            }
          >
            {!marker
              ? "no marker"
              : markerUnbalanced
                ? "unbalanced markers"
                : legacy
                  ? `${markerCount} legacy FUZZ position${markerCount === 1 ? "" : "s"}`
                  : `${markerCount} position${markerCount === 1 ? "" : "s"}`}
          </span>
        </div>
        <div className="row">
          <label className="field grow">
            Attack type
            <select
              value={type}
              onChange={(e) => setType(e.target.value as AttackType)}
            >
              {ATTACKS.map((a) => (
                <option key={a.value} value={a.value}>
                  {a.label} — {a.hint}
                </option>
              ))}
            </select>
          </label>
          <label className="field" style={{ width: 80 }}>
            Threads
            <input
              type="number"
              min={1}
              value={threads}
              onChange={(e) => setThreads(Number(e.target.value) || 1)}
            />
          </label>
          <label className="field" style={{ width: 90 }} title="Milliseconds to wait between dispatches (WAF/rate-limit courtesy)">
            Delay ms
            <input
              type="number"
              min={0}
              value={delayMs}
              onChange={(e) => setDelayMs(Math.max(0, Number(e.target.value) || 0))}
            />
          </label>
        </div>
        <label className="field">
          Grep-match (regexp, flags matching responses)
          <input value={grep} onChange={(e) => setGrep(e.target.value)} />
        </label>
        <label className="field" title="First match (or capture group) is copied into the Extract column">
          Grep-extract (one regexp per line, up to 10)
          <textarea rows={3}
            value={extract}
            onChange={(e) => setExtract(e.target.value)}
            placeholder="e.g. csrf=([A-Za-z0-9]+)"
          />
        </label>

        <div className="col">
          <div className="row">
            <b>Payload sets</b>
            {multiSet && (
              <button
                onClick={() => setPayloadSets((p) => [...p, newPSet()])}
                style={{ marginLeft: "auto" }}
              >
                + Set
              </button>
            )}
          </div>
          {(multiSet ? payloadSets : payloadSets.slice(0, 1)).map((s, i) => (
            <div className="col" key={i} style={{ borderTop: "1px solid var(--border)", paddingTop: 8 }}>
              <div className="row">
                <span className="dim">
                  {multiSet ? `Set ${i + 1} (position ${i + 1})` : "Payloads"}
                </span>
                <select
                  value={s.mode}
                  onChange={(e) => patchSet(i, { mode: e.target.value as PSet["mode"] })}
                >
                  <option value="list">List</option>
                  <option value="numbers">Numbers</option>
                </select>
                {multiSet && payloadSets.length > 1 && (
                  <button
                    className="danger"
                    style={{ marginLeft: "auto" }}
                    onClick={() =>
                      setPayloadSets((prev) => prev.filter((_, j) => j !== i))
                    }
                  >
                    ✕
                  </button>
                )}
              </div>
              {s.mode === "list" ? (
                <textarea
                  className="payloads"
                  spellCheck={false}
                  placeholder="one payload per line"
                  value={s.list}
                  onChange={(e) => patchSet(i, { list: e.target.value })}
                />
              ) : (
                <div className="row">
                  <label className="field" style={{ width: 70 }}>
                    From
                    <input type="number" value={s.from} onChange={(e) => patchSet(i, { from: Number(e.target.value) })} />
                  </label>
                  <label className="field" style={{ width: 70 }}>
                    To
                    <input type="number" value={s.to} onChange={(e) => patchSet(i, { to: Number(e.target.value) })} />
                  </label>
                  <label className="field" style={{ width: 60 }}>
                    Step
                    <input type="number" value={s.step} onChange={(e) => patchSet(i, { step: Number(e.target.value) })} />
                  </label>
                  <label className="field" style={{ width: 60 }}>
                    Pad
                    <input type="number" value={s.pad} onChange={(e) => patchSet(i, { pad: Number(e.target.value) })} />
                  </label>
                </div>
              )}
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <span className="dim">Process:</span>
                {ALL_PROCESSORS.map((proc) => (
                  <label key={proc} className="row" style={{ gap: 3 }} title={`apply ${proc} to each payload`}>
                    <input
                      type="checkbox"
                      checked={s.processors.includes(proc)}
                      onChange={() => toggleProc(i, proc)}
                    />
                    <span className="dim">{proc}</span>
                  </label>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="row">
          <button onClick={doPreview}>Preview</button>
          {!running ? (
            <button className="primary" onClick={start}>
              Start attack
            </button>
          ) : (
            <>
              {!paused ? (
                <button onClick={pause} title="Freeze dispatching; in-flight requests finish">
                  Pause
                </button>
              ) : (
                <button className="primary" onClick={resume}>
                  Resume
                </button>
              )}
              <button className="danger" onClick={stop}>
                Stop
              </button>
            </>
          )}
          {preview && (
            <span className="pill">
              {preview.positions} positions · {preview.requests} requests
              {preview.capped && " · capped"}
            </span>
          )}
          {preview?.capped && (
            <span className="dim" title="The combination space exceeded the safety cap; narrow a payload set or range to cover the rest.">
              capped at the safety limit — tail combinations dropped
            </span>
          )}
        </div>
        {error && <div className="callout" style={{ borderColor: "var(--err)", color: "var(--err)" }}>{error}</div>}
      </div>
      }
      second={
        <div className="split-v" style={{ width: "100%", height: "100%" }}>
          <div className="toolbar">
            <b>Results</b>
            <span className="pill">{shownResults.length} / {results.length}</span>
            {results.length > 0 && <span className="dim" title="Groups use exact response status and wire body length">{responseGroups.size} response groups</span>}
            {running && <span className="dim">{paused ? "paused" : "running…"}</span>}
            {resultPageCount > 1 && <div className="row" style={{ gap: 4 }}>
              <button aria-label="Previous result page" disabled={currentResultPage === 0} onClick={() => setResultPage(currentResultPage - 1)}>‹</button>
              <span className="dim mono">{currentResultPage + 1} / {resultPageCount}</span>
              <button aria-label="Next result page" disabled={currentResultPage >= resultPageCount - 1} onClick={() => setResultPage(currentResultPage + 1)}>›</button>
            </div>}
            <span className="grow" />
            <button aria-expanded={resultFiltersOpen} onClick={() => setResultFiltersOpen((open) => !open)}>
              Filters {resultFiltersOpen ? "▴" : "▾"}
            </button>
            <select aria-label="Sort attack results" value={resultSort} onChange={(e) => setResultSort(e.target.value as typeof resultSort)}>
              <option value="index">Request Order</option>
              <option value="slowest">Slowest First</option>
              <option value="fastest">Fastest First</option>
              <option value="largest">Largest First</option>
              <option value="smallest">Smallest First</option>
            </select>
            <button onClick={exportResults} disabled={shownResults.length === 0}>Export CSV</button>
            <button onClick={() => setResults([])} disabled={running}>
              Clear
            </button>
          </div>
          {resultFiltersOpen && <div className="intruder-result-filter-panel">
            <label>Show
              <select value={resultFilter} onChange={(e) => setResultFilter(e.target.value as typeof resultFilter)}>
                <option value="all">All Results</option>
                <option value="matched">Grep Matches</option>
                <option value="errors">Errors and 4xx/5xx</option>
                <option value="changed">Different from First Result</option>
              </select>
            </label>
            <label>Payload Contains
              <input placeholder="Search payloads…" value={payloadQuery} onChange={(e) => setPayloadQuery(e.target.value)} />
            </label>
            <label>Response Group
              <select value={clusterFilter} onChange={(e) => setClusterFilter(e.target.value)}>
                <option value="all">All Groups</option>
                <option value="rare">Rare Results ({rareResults})</option>
                {displayedGroups.map(([key, count]) => <option key={key} value={`group:${key}`}>{key.replace(":", " · ")} bytes ({count})</option>)}
              </select>
            </label>
            <label>Minimum Status
              <input type="number" min="100" max="599" placeholder="Any" value={statusMin} onChange={(e) => setStatusMin(e.target.value)} />
            </label>
            <label>Maximum Status
              <input type="number" min="100" max="599" placeholder="Any" value={statusMax} onChange={(e) => setStatusMax(e.target.value)} />
            </label>
            <label>Minimum Wire Body (bytes)
              <input type="number" min="0" placeholder="Any" value={lengthMin} onChange={(e) => setLengthMin(e.target.value)} />
            </label>
            <label>Maximum Wire Body (bytes)
              <input type="number" min="0" placeholder="Any" value={lengthMax} onChange={(e) => setLengthMax(e.target.value)} />
            </label>
            <label>Minimum Time (ms)
              <input type="number" min="0" placeholder="Any" value={timeMin} onChange={(e) => setTimeMin(e.target.value)} />
            </label>
            <label>Maximum Time (ms)
              <input type="number" min="0" placeholder="Any" value={timeMax} onChange={(e) => setTimeMax(e.target.value)} />
            </label>
            <button onClick={() => { setResultFilter("all"); setClusterFilter("all"); setPayloadQuery(""); setStatusMin(""); setStatusMax(""); setLengthMin(""); setLengthMax(""); setTimeMin(""); setTimeMax(""); }}>Reset Filters</button>
          </div>}
          <div className="table-scroll-container">
            <table className="results-table">
              <thead>
                <tr>
                  <th style={{ width: 50 }}>#</th>
                  <th>Payload</th>
                  <th style={{ width: 70 }}>Status</th>
                  <th style={{ width: 80 }}>Length</th>
                  <th style={{ width: 70 }}>Time</th>
                  <th style={{ width: 70 }}>Match</th>
                  {extract && <th style={{ width: 160 }}>Extract</th>}
                </tr>
              </thead>
              <tbody>
                {pageResults.map((r) => (
                  <tr key={r.index} className={selectedIndex === r.index ? "sel" : ""}
                    onClick={() => inspectResult(r.index)} tabIndex={0}
                    onKeyDown={(e) => { if (e.key === "Enter") inspectResult(r.index); }}
                    style={{ cursor: "pointer" }}>
                    <td className="dim">{r.index}</td>
                    <td className="mono">{r.payloads.join(" · ")}</td>
                    <td>{r.error ? "ERR" : r.statusCode}</td>
                    <td className="dim">{r.length}</td>
                    <td className="dim">{r.durationMs}ms</td>
                    <td className={r.matched ? "matched" : "dim"}>
                      {r.matched ? "✓" : ""}
                    </td>
                    {extract && (
                      <td className="mono dim" title={(r.extractedValues || []).join(" | ") || r.extracted || ""}>
                        {(r.extractedValues || []).filter(Boolean).join(" | ") || r.extracted || "—"}
                      </td>
                    )}
                  </tr>
                ))}
                {shownResults.length === 0 && (
                  <tr>
                    <td colSpan={extract ? 7 : 6} className="empty">
                      {results.length === 0 ? "Configure an attack and press Start." : "No results match the current filters."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {selectedIndex !== null && (
            <div className="split-v" style={{ height: "45%", minHeight: 200, borderTop: "1px solid var(--border)" }}>
              <div className="toolbar">
                <b>Result #{selectedIndex}</b>
                {(() => {
                  const result = results.find((r) => r.index === selectedIndex);
                  return result ? <span className="dim">Status {result.error ? "Error" : result.statusCode} · {result.length.toLocaleString()} bytes · {result.durationMs.toLocaleString()} ms</span> : null;
                })()}
                <span className="dim">Last 100 exchanges retained; messages capped at 64 KiB.</span>
                <span className="grow" />
                <button onClick={() => { setSelectedIndex(null); setSelectedFlow(null); }}>Close</button>
              </div>
              {selectedError ? <div className="pad err-text">{selectedError}</div> : selectedFlow ? (
                <ResizableSplit direction="horizontal" storageKey="intruder.result" initialSize={50}
                  first={<RawMessage title="Request" value={selectedFlow.requestRaw} />}
                  second={<RawMessage title={`Response ${selectedFlow.statusCode}`} value={selectedFlow.error || selectedFlow.responseRaw} />} />
              ) : <div className="pad dim">Loading exchange…</div>}
            </div>
          )}
        </div>
      }
    />
  );
}
