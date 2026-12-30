import { useEffect, useState } from "react";
import { api, on, SequencerExtractConfig, SequencerStatusView } from "../lib/api";

const DEFAULT_REQ = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: VEXAR-Pro\r\n\r\n";

export default function SequencerView() {
  const [status, setStatus] = useState<SequencerStatusView | null>(null);
  const [rawReq, setRawReq] = useState(DEFAULT_REQ);
  const [protocol, setProtocol] = useState<"https" | "http">("https");
  const [mode, setMode] = useState<SequencerExtractConfig["mode"]>("cookie");
  const [param, setParam] = useState("session");
  const [target, setTarget] = useState<NonNullable<SequencerExtractConfig["target"]>>("response");
  const [count, setCount] = useState(100);
  const [concurrency, setConcurrency] = useState(5);
  const [importText, setImportText] = useState("");
  const [flowIDsText, setFlowIDsText] = useState("");
  const [exported, setExported] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.sequencerStatus().then(setStatus).catch(() => {});
    return on("sequencer:progress", setStatus);
  }, []);

  const run = async (fn: () => Promise<SequencerStatusView>) => {
    setErr("");
    try {
      setStatus(await fn());
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const startLive = async () => {
    setErr("");
    setBusy(true);
    try {
      await api.sequencerStartLive(rawReq, protocol, { mode, param, target }, count, concurrency);
      setStatus(await api.sequencerStatus());
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const extractFromHistory = () => {
    const ids = flowIDsText.split(/[\s,]+/).map(Number).filter((n) => Number.isFinite(n) && n > 0);
    return run(() => api.sequencerExtractFromHistory(ids, { mode, param, target }, false));
  };

  const rep = status?.report;
  const pct = status && status.target > 0 ? Math.min(100, Math.round((status.collected / status.target) * 100)) : 0;

  return (
    <div className="split-pane p12 g12 h100" style={{ overflow: "auto" }}>
      <div className="panel col g8 p12" style={{ flex: "1 1 360px" }}>
        <div className="row wrap between">
          <strong>Sequencer — Token Entropy</strong>
          <button className="btn xs" onClick={() => run(api.sequencerClear)}>Clear</button>
        </div>
        <div className="row g6" style={{ flexWrap: "wrap" }}>
          <select value={protocol} onChange={(e) => setProtocol(e.target.value as "https" | "http")}>
            <option value="https">HTTPS</option>
            <option value="http">HTTP</option>
          </select>
          <select value={mode} onChange={(e) => setMode(e.target.value as SequencerExtractConfig["mode"])}>
            <option value="cookie">Set-Cookie</option>
            <option value="header">Header</option>
            <option value="json">JSON Path</option>
            <option value="regex">Regex</option>
          </select>
          <input className="f1" value={param} onChange={(e) => setParam(e.target.value)} placeholder="Cookie / header / JSON path / regex" />
          {mode === "regex" && (
            <select value={target} onChange={(e) => setTarget(e.target.value as NonNullable<SequencerExtractConfig["target"]>)}>
              <option value="response">Response</option>
              <option value="headers">Headers</option>
              <option value="body">Body</option>
            </select>
          )}
        </div>
        <textarea className="mono" rows={6} value={rawReq} onChange={(e) => setRawReq(e.target.value)} />
        <div className="row g6" style={{ flexWrap: "wrap", alignItems: "center" }}>
          <span className="dim fs11">Samples</span>
          <input type="number" min={10} max={5000} value={count} onChange={(e) => setCount(Number(e.target.value) || 100)} style={{ width: 72 }} />
          <span className="dim fs11">Threads</span>
          <input type="number" min={1} max={25} value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value) || 5)} style={{ width: 56 }} />
          {status?.running ? (
            <button className="btn danger sm" onClick={() => api.sequencerStop().then(() => run(api.sequencerStatus))}>
              Stop ({status.collected}/{status.target})
            </button>
          ) : (
            <button className="btn primary sm" disabled={busy} onClick={startLive}>Start Live</button>
          )}
          <span className="dim fs11">{pct}%{status?.errors ? ` · ${status.errors} err` : ""}</span>
        </div>
        <div className="row wrap g6">
          <input className="f1" value={flowIDsText} onChange={(e) => setFlowIDsText(e.target.value)} placeholder="History flow IDs (e.g. 12,13,14)" />
          <button className="btn sm" onClick={extractFromHistory}>Extract History</button>
        </div>
        <textarea className="mono" rows={4} value={importText} onChange={(e) => setImportText(e.target.value)} placeholder="Paste newline-delimited token samples..." />
        <div className="row wrap g6">
          <button className="btn sm" onClick={() => run(() => api.sequencerImportSamples(importText, false))}>Load Samples</button>
          <button className="btn sm" onClick={() => run(() => api.sequencerImportSamples(importText, true))}>Append</button>
        </div>
        {err && <div className="badge danger">{err}</div>}
      </div>

      <div className="panel col g8 p12" style={{ flex: "1.2 1 420px" }}>
        <div className="row wrap between">
          <strong>Statistical Report</strong>
          <div className="row wrap g6">
            <span className={`badge ${rep?.confidence === "High" ? "ok" : rep?.confidence === "Insufficient" ? "warn" : ""}`}>
              Confidence: {rep?.confidence ?? "Insufficient"}
            </span>
            <button className="btn xs" onClick={() => api.sequencerExport("json").then(setExported).catch((e) => setErr(String(e)))}>JSON</button>
            <button className="btn xs" onClick={() => api.sequencerExport("csv").then(setExported).catch((e) => setErr(String(e)))}>CSV</button>
          </div>
        </div>
        {rep && (
          <>
            <div className="fs12">{rep.summary}</div>
            <div className="dim fs11 panel p8"><strong>Limitation:</strong> {rep.limitations}</div>
            <div className="fs11" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(145px, 1fr))", gap: 6 }}>
              <div className="panel p8">Samples: <b>{rep.sampleCount}</b> (uniq {rep.uniqueCount}, dup {rep.duplicateCount})</div>
              <div className="panel p8">Length: <b>{rep.minLength}–{rep.maxLength}</b> (avg {rep.avgLength})</div>
              <div className="panel p8">Charset: <b>{rep.charset || "—"}</b> ({rep.uniqueChars})</div>
              <div className="panel p8">Shannon: <b>{rep.shannonBitsPerChar}</b> b/ch (~{rep.estimatedTotalEntropyBits}b)</div>
              <div className="panel p8">Monobit: <b>{rep.monobitRatio}</b> (Z={rep.monobitZScore}, {rep.monobitPass ? "pass" : "skew"})</div>
              <div className="panel p8">Runs/Chi²: <b>{rep.runsRatio}</b> / {rep.byteChiSquared}</div>
            </div>
            {!!rep.topDuplicates?.length && (
              <div className="fs11"><b>Duplicates:</b> {rep.topDuplicates.map((d) => `${d.token} (×${d.count})`).join(", ")}</div>
            )}
          </>
        )}
        {!!status?.samples.length && (
          <pre className="mono fs11" style={{ maxHeight: 110, overflow: "auto" }}>{status.samples.slice(0, 20).join("\n")}</pre>
        )}
        {exported && <textarea className="mono fs11" rows={6} readOnly value={exported} />}
      </div>
    </div>
  );
}
