import { useCallback, useEffect, useState } from "react";
import { api, copyText, on, SequencerExtractConfig, SequencerStatusView } from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { notify } from "../lib/toast";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import NumberStepper from "./NumberStepper";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

const DEFAULT_REQ = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: VEXAR-Pro\r\n\r\n";

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err || "Unknown error");
}

function confidenceClass(confidence?: string): string {
  if (confidence === "High") return "sc-ok";
  if (confidence === "Insufficient") return "sc-warn";
  return "";
}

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
  const [exportFormat, setExportFormat] = useState<"json" | "csv" | "">("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await api.sequencerStatus());
      setErr("");
    } catch (e) {
      setErr(`Failed to load sequencer status: ${errorMessage(e)}`);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
    return on("sequencer:progress", setStatus);
  }, [loadStatus]);

  const runAction = async (fn: () => Promise<SequencerStatusView>) => {
    setErr("");
    try {
      setStatus(await fn());
    } catch (e) {
      setErr(errorMessage(e));
    }
  };

  const startLive = async () => {
    setErr("");
    if (!param.trim()) {
      setErr("Specify a cookie name, header name, JSON path, or regex before starting live collection.");
      return;
    }
    setBusy(true);
    try {
      await api.sequencerStartLive(
        rawReq,
        protocol,
        { mode, param: param.trim(), target },
        Math.max(10, Math.min(5000, count)),
        Math.max(1, Math.min(25, concurrency))
      );
      setStatus(await api.sequencerStatus());
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const stopLive = async () => {
    setErr("");
    try {
      await api.sequencerStop();
      setStatus(await api.sequencerStatus());
    } catch (e) {
      setErr(errorMessage(e));
    }
  };

  const handleClear = async () => {
    if ((status?.collected ?? 0) > 0 || (status?.samples?.length ?? 0) > 0) {
      const ok = await confirmDialog("Clear all collected Sequencer samples and report?", {
        confirmLabel: "Clear",
        danger: true,
      });
      if (!ok) return;
    }
    setExported("");
    setExportFormat("");
    await runAction(api.sequencerClear);
  };

  const extractFromHistory = (appendExisting: boolean) => {
    const ids = flowIDsText
      .split(/[\s,]+/)
      .filter(Boolean)
      .map(Number)
      .filter((n) => Number.isInteger(n) && n > 0);
    if (!ids.length) {
      setErr("Enter one or more positive integer history flow IDs (e.g. 12, 13, 14).");
      return;
    }
    if (!param.trim()) {
      setErr("Specify a cookie name, header name, JSON path, or regex to extract.");
      return;
    }
    return void runAction(() =>
      api.sequencerExtractFromHistory(ids, { mode, param: param.trim(), target }, appendExisting)
    );
  };

  const handleExport = async (format: "json" | "csv") => {
    setErr("");
    try {
      const data = await api.sequencerExport(format);
      setExported(data);
      setExportFormat(format);
    } catch (e) {
      setErr(errorMessage(e));
    }
  };

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyText(text);
    notify(ok ? `Copied ${label}.` : "Clipboard unavailable.", ok ? "ok" : "error");
  };

  const rep = status?.report;
  const samples = status?.samples || [];
  const pct =
    status && status.target > 0
      ? Math.min(100, Math.round((status.collected / status.target) * 100))
      : 0;

  return (
    <div className="split-v h100">
      <div className="toolbar">
        <Icon name="fingerprint" size={14} />
        <b>Sequencer</b>
        <span className="dim">Token entropy and randomness analysis</span>
        <span className="grow" />
        <button
          type="button"
          onClick={() => void runAction(api.sequencerAnalyze)}
          disabled={!samples.length}
          title="Recompute statistical report over collected samples"
        >
          <Icon name="replay" size={12} /> Re-analyze
        </button>
        <button type="button" onClick={() => void handleClear()}>
          <Icon name="trash" size={12} /> Clear
        </button>
      </div>

      {err && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>{err}</span>
          <button type="button" onClick={() => setErr("")}>
            Dismiss
          </button>
        </div>
      )}

      <ResizableSplit
        direction="horizontal"
        storageKey="sequencer.split"
        initialSize={46}
        minSize={28}
        maxSize={72}
        className="f1"
        first={
          <div className="col h100 p10 g8 ovy">
            <div className="bdr p10 col g8">
              <div className="row row-bet">
                <strong>Live Collection</strong>
                <span className="pill mono">
                  {pct}%{status?.errors ? ` · ${status.errors} err` : ""}
                </span>
              </div>

              <div className="row wrap g6">
                <SelectMenu
                  ariaLabel="Protocol"
                  value={protocol}
                  options={[
                    { value: "https", label: "HTTPS" },
                    { value: "http", label: "HTTP" },
                  ]}
                  onChange={(v) => setProtocol(v as "https" | "http")}
                />
                <SelectMenu
                  ariaLabel="Extraction mode"
                  value={mode}
                  options={[
                    { value: "cookie", label: "Set-Cookie" },
                    { value: "header", label: "Header" },
                    { value: "json", label: "JSON Path" },
                    { value: "regex", label: "Regex" },
                  ]}
                  onChange={(v) => setMode(v as SequencerExtractConfig["mode"])}
                />
                {mode === "regex" && (
                  <SelectMenu
                    ariaLabel="Regex target"
                    value={target}
                    options={[
                      { value: "response", label: "Response" },
                      { value: "headers", label: "Headers" },
                      { value: "body", label: "Body" },
                    ]}
                    onChange={(v) =>
                      setTarget(v as NonNullable<SequencerExtractConfig["target"]>)
                    }
                  />
                )}
                <input
                  className="grow"
                  aria-label="Extraction parameter"
                  value={param}
                  onChange={(e) => setParam(e.target.value)}
                  placeholder="Cookie / header / JSON path / regex"
                />
              </div>

              <div className="bdr oh" style={{ height: 185 }}>
                <LazyCodeEditor
                  value={rawReq}
                  language="http"
                  editable
                  editLineEndings="crlf"
                  wordWrap
                  ariaLabel="Sequencer request template"
                  onChange={setRawReq}
                />
              </div>

              <div className="row wrap g8 ae">
                <label className="field">
                  <span>Samples</span>
                  <NumberStepper
                    ariaLabel="Samples"
                    min={10}
                    max={5000}
                    step={10}
                    value={count}
                    onChange={setCount}
                  />
                </label>
                <label className="field">
                  <span>Threads</span>
                  <NumberStepper
                    ariaLabel="Threads"
                    min={1}
                    max={25}
                    value={concurrency}
                    onChange={setConcurrency}
                  />
                </label>
                <div className="grow" />
                {status?.running ? (
                  <button type="button" className="danger" onClick={() => void stopLive()}>
                    <Icon name="stop" size={12} /> Stop ({status.collected}/{status.target})
                  </button>
                ) : (
                  <button
                    type="button"
                    className="primary"
                    disabled={busy}
                    onClick={() => void startLive()}
                  >
                    <Icon name="play" size={12} /> {busy ? "Starting…" : "Start Live"}
                  </button>
                )}
              </div>

              {status?.lastError && (
                <div className="sc-alert fs115" role="alert">
                  <Icon name="alert" size={13} />
                  <span>Last collection error: {status.lastError}</span>
                </div>
              )}
            </div>

            <div className="bdr p10 col g6">
              <strong>Extract from History</strong>
              <div className="row wrap g6">
                <input
                  className="grow"
                  aria-label="History flow IDs"
                  value={flowIDsText}
                  onChange={(e) => setFlowIDsText(e.target.value)}
                  placeholder="History flow IDs (e.g. 12, 13, 14)"
                />
                <button type="button" onClick={() => extractFromHistory(false)}>
                  Replace
                </button>
                <button type="button" onClick={() => extractFromHistory(true)}>
                  Append
                </button>
              </div>
            </div>

            <div className="bdr p10 col g6">
              <strong>Manual Sample Import</strong>
              <textarea
                className="sc-mono-box"
                rows={4}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder="Paste newline-delimited token samples…"
              />
              <div className="row wrap g6">
                <button
                  type="button"
                  disabled={!importText.trim()}
                  onClick={() => void runAction(() => api.sequencerImportSamples(importText, false))}
                >
                  Load Samples
                </button>
                <button
                  type="button"
                  disabled={!importText.trim()}
                  onClick={() => void runAction(() => api.sequencerImportSamples(importText, true))}
                >
                  Append
                </button>
              </div>
            </div>
          </div>
        }
        second={
          <div className="col h100 p10 g8 ovy">
            <div className="bdr p10 col g8">
              <div className="row wrap row-bet g6">
                <strong>Statistical Report</strong>
                <div className="row wrap g6">
                  <span className={`pill ${confidenceClass(rep?.confidence)}`}>
                    Confidence: {rep?.confidence ?? "Insufficient"}
                  </span>
                  <button
                    type="button"
                    disabled={!samples.length}
                    onClick={() => void handleExport("json")}
                  >
                    JSON
                  </button>
                  <button
                    type="button"
                    disabled={!samples.length}
                    onClick={() => void handleExport("csv")}
                  >
                    CSV
                  </button>
                </div>
              </div>

              {rep && samples.length > 0 ? (
                <>
                  <div className="fs12">{rep.summary}</div>
                  <div className="dim fs11 bdr p8">
                    <strong>Limitation:</strong> {rep.limitations}
                  </div>
                  <div className="sc-grid fs115">
                    <div className="bdr p8">
                      Samples: <b>{rep.sampleCount}</b> (uniq {rep.uniqueCount}, dup {rep.duplicateCount})
                    </div>
                    <div className="bdr p8">
                      Length: <b>{rep.minLength}–{rep.maxLength}</b> (avg {rep.avgLength})
                    </div>
                    <div className="bdr p8">
                      Charset: <b>{rep.charset || "—"}</b> ({rep.uniqueChars})
                    </div>
                    <div className="bdr p8">
                      Shannon: <b>{rep.shannonBitsPerChar}</b> b/ch (~{rep.estimatedTotalEntropyBits}b)
                    </div>
                    <div className="bdr p8">
                      Monobit: <b>{rep.monobitRatio}</b> (Z={rep.monobitZScore},{" "}
                      {rep.monobitPass ? "pass" : "skew"})
                    </div>
                    <div className="bdr p8">
                      Runs/Chi²: <b>{rep.runsRatio}</b> / {rep.byteChiSquared}
                    </div>
                  </div>
                  {!!rep.topDuplicates?.length && (
                    <div className="fs115">
                      <b>Duplicates:</b>{" "}
                      {rep.topDuplicates.map((d) => `${d.token} (×${d.count})`).join(", ")}
                    </div>
                  )}
                </>
              ) : (
                <EmptyState icon="fingerprint" title="No samples analyzed yet">
                  Run Live Collection, extract from History IDs, or paste newline-delimited tokens on
                  the left.
                </EmptyState>
              )}
            </div>

            {samples.length > 0 && (
              <div className="bdr p10 col g6">
                <div className="row row-bet">
                  <strong>
                    Collected Samples ({samples.length > 20 ? `showing 20 of ${samples.length}` : samples.length})
                  </strong>
                  <button
                    type="button"
                    onClick={() => void handleCopy(samples.join("\n"), `${samples.length} sample(s)`)}
                  >
                    <Icon name="copy" size={12} /> Copy All
                  </button>
                </div>
                <pre className="sc-mono-box" style={{ maxHeight: 160, overflow: "auto" }}>
                  {samples.slice(0, 20).join("\n")}
                </pre>
              </div>
            )}

            {exported && (
              <div className="bdr p10 col g6">
                <div className="row row-bet">
                  <strong>Export ({exportFormat.toUpperCase()})</strong>
                  <div className="row g6">
                    <button
                      type="button"
                      onClick={() => void handleCopy(exported, `${exportFormat.toUpperCase()} export`)}
                    >
                      <Icon name="copy" size={12} /> Copy
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setExported("");
                        setExportFormat("");
                      }}
                    >
                      Clear
                    </button>
                  </div>
                </div>
                <textarea className="sc-mono-box" rows={8} readOnly value={exported} />
              </div>
            )}
          </div>
        }
      />
    </div>
  );
}
