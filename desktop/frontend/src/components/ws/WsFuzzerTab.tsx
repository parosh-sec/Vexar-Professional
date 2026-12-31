import { useState } from "react";
import { api, WSSession } from "../../lib/api";
import { notify, runToast } from "../../lib/toast";
import EmptyState from "../EmptyState";
import Icon from "../Icon";
import ResizableSplit from "../ResizableSplit";
import SelectMenu from "../SelectMenu";
import { wsSessionOptionLabel, wsTime } from "./wsHelpers";

interface Props {
  sessions: WSSession[];
  sessionId: number | null;
  onChangeSessionId: (id: number | null) => void;
  templateMode: boolean;
  onChangeTemplateMode: (v: boolean) => void;
  template: string;
  onChangeTemplate: (v: string) => void;
  payloadList: string;
  onChangePayloadList: (v: string) => void;
  onReconnectSession: (session: WSSession, onConnected: (newSessionId: number) => void) => void;
  onInspectFrame: (sessionId: number, frameId: number) => void;
}

/**
 * Dedicated full-height WebSocket batch fuzzer tab with template support,
 * target-session binding, closed-session reconnect banner, and live feed.
 */
export default function WsFuzzerTab({
  sessions,
  sessionId,
  onChangeSessionId,
  templateMode,
  onChangeTemplateMode,
  template,
  onChangeTemplate,
  payloadList,
  onChangePayloadList,
  onReconnectSession,
  onInspectFrame,
}: Props) {
  const [opcode, setOpcode] = useState<"text" | "binary">("text");
  const [delayMs, setDelayMs] = useState(50);
  const [busy, setBusy] = useState(false);
  const [lastRunStartId, setLastRunStartId] = useState<number>(0);
  const [lastSentCount, setLastSentCount] = useState<number | null>(null);
  const [resultFilter, setResultFilter] = useState("");

  const targetSession = sessions.find((s) => s.id === sessionId) ?? null;
  const payloads = payloadList.split(/\r?\n/).filter(Boolean);

  const runBatch = async () => {
    if (!targetSession || !targetSession.open || busy || payloads.length === 0) return;
    const maxExistingId = (targetSession.frames ?? []).reduce((m, f) => Math.max(m, f.id), 0);
    setLastRunStartId(maxExistingId);
    setLastSentCount(null);
    setBusy(true);
    await runToast(async () => {
      const count = templateMode
        ? await api.sendWSBatchFuzz(targetSession.id, opcode, template, payloads, delayMs)
        : await api.sendWSBatch(targetSession.id, opcode, payloads, delayMs);
      setLastSentCount(count);
      notify(`WS Fuzzer sent ${count} frame(s) to session #${targetSession.id}.`, "ok");
    });
    setBusy(false);
  };

  const resultFrames = (targetSession?.frames ?? []).filter((f) => {
    if (lastRunStartId > 0 && f.id <= lastRunStartId) return false;
    if (resultFilter.trim()) {
      const q = resultFilter.trim().toLowerCase();
      return `${f.text || ""} ${f.opcode}`.toLowerCase().includes(q);
    }
    return true;
  });

  const sessionOptions = [
    { value: "", label: "Select target session…" },
    ...sessions.map((s) => ({ value: String(s.id), label: wsSessionOptionLabel(s) })),
  ];

  return (
    <div className="split-v wh100">
      <div className="ws-filter-bar">
        <span className="dim fs12">Target:</span>
        <SelectMenu
          ariaLabel="Fuzzer target session"
          className="ws-session-select"
          value={sessionId ? String(sessionId) : ""}
          onChange={(val) => onChangeSessionId(val ? Number(val) : null)}
          options={sessionOptions}
        />
        <SelectMenu
          ariaLabel="Fuzzer opcode"
          value={opcode}
          onChange={(val) => setOpcode(val as "text" | "binary")}
          options={[
            { value: "text", label: "Text" },
            { value: "binary", label: "Binary (base64)" },
          ]}
        />
        <label className="row g5 fs115">
          <span className="dim">Delay (ms):</span>
          <input
            type="number"
            min={0}
            value={delayMs}
            onChange={(e) => setDelayMs(Math.max(0, Number(e.target.value) || 0))}
            style={{ width: 68 }}
          />
        </label>
        <label className="row g5 fs115">
          <input
            type="checkbox"
            checked={templateMode}
            onChange={(e) => onChangeTemplateMode(e.target.checked)}
          />
          <span>Template mode</span>
        </label>
        <span className="grow" />
        <span className="dim fs115">
          {payloads.length} payload(s)
          {lastSentCount !== null ? ` · last sent ${lastSentCount}` : ""}
        </span>
        <button
          type="button"
          className="primary"
          disabled={!targetSession?.open || busy || payloads.length === 0}
          onClick={() => void runBatch()}
        >
          {busy ? "Running…" : "Run WS Batch"}
        </button>
      </div>

      {targetSession && !targetSession.open && (
        <div className="ws-warning-bar" role="status">
          <Icon name="alert" size={14} />
          <span>
            Target session <b>#{targetSession.id}</b> is closed. Reconnect before launching the batch.
          </span>
          <button
            type="button"
            className="primary"
            onClick={() => onReconnectSession(targetSession, (id) => onChangeSessionId(id))}
          >
            Reconnect &amp; Rebind
          </button>
        </div>
      )}

      <ResizableSplit
        direction="horizontal"
        storageKey="ws.fuzzerSplit"
        initialSize={46}
        first={
          <div className="split-v wh100">
            <div className="ws-pane-head">
              <b className="fs12">Fuzz Configuration</b>
              <span className="grow" />
              {templateMode && (
                <button
                  type="button"
                  onClick={() => onChangeTemplate(`${template}{{PAYLOAD}}`)}
                >
                  Insert {"{{PAYLOAD}}"}
                </button>
              )}
              <button
                type="button"
                onClick={() => onChangePayloadList("")}
                disabled={!payloadList}
              >
                Clear List
              </button>
            </div>
            <div className="col g8 p10 f1" style={{ minHeight: 0 }}>
              {templateMode && (
                <div className="col g4">
                  <div className="row g8">
                    <span className="dim fs115">Message Template (use {"{{PAYLOAD}}"} or §...§ placeholder)</span>
                  </div>
                  <textarea
                    className="mono"
                    rows={4}
                    value={template}
                    onChange={(e) => onChangeTemplate(e.target.value)}
                    placeholder='{"message":"{{PAYLOAD}}"}'
                  />
                </div>
              )}
              <div className="col g4 f1" style={{ minHeight: 0 }}>
                <span className="dim fs115">Payloads (one per line)</span>
                <textarea
                  className="mono f1"
                  style={{ minHeight: 160 }}
                  value={payloadList}
                  onChange={(e) => onChangePayloadList(e.target.value)}
                  placeholder="One payload per line…"
                />
              </div>
            </div>
          </div>
        }
        second={
          <div className="split-v wh100">
            <div className="ws-pane-head">
              <b className="fs12">Run Traffic</b>
              <span className="dim fs115">
                {lastRunStartId > 0
                  ? `Frames after #${lastRunStartId} (${resultFrames.length})`
                  : `${resultFrames.length} frame(s)`}
              </span>
              <span className="grow" />
              <input
                type="search"
                placeholder="Filter responses…"
                value={resultFilter}
                onChange={(e) => setResultFilter(e.target.value)}
                style={{ width: 170, height: "var(--ui-control-h)" }}
              />
              {lastRunStartId > 0 && (
                <button type="button" onClick={() => setLastRunStartId(0)}>
                  Show All
                </button>
              )}
            </div>
            {targetSession ? (
              <div className="table-scroll-container">
                <table className="results-table w100" style={{ tableLayout: "fixed" }}>
                  <thead>
                    <tr>
                      <th style={{ width: 46 }}>#</th>
                      <th style={{ width: 82 }}>Time</th>
                      <th style={{ width: 64 }}>Dir</th>
                      <th style={{ width: 64 }} className="tar">Bytes</th>
                      <th>Payload</th>
                    </tr>
                  </thead>
                  <tbody>
                    {resultFrames.map((f) => (
                      <tr key={f.id} className="cp" onClick={() => onInspectFrame(targetSession.id, f.id)}>
                        <td className="dim mono nw">{f.id}</td>
                        <td className="dim mono nw">{wsTime(f.at)}</td>
                        <td
                          className="fw6 nw"
                          style={{ color: f.direction === "client->server" ? "var(--accent)" : "var(--ok)" }}
                        >
                          {f.direction === "client->server" ? "OUT" : "IN"}
                        </td>
                        <td className="dim mono tar nw">{f.length}</td>
                        <td className="mono trunc">{f.isText ? f.text : `(binary)`}</td>
                      </tr>
                    ))}
                    {resultFrames.length === 0 && (
                      <tr>
                        <td colSpan={5} className="empty">No matching frames yet.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon="crosshair" title="Select a Target Session">
                Choose an open WebSocket session above to fuzz and observe responses here.
              </EmptyState>
            )}
          </div>
        }
      />
    </div>
  );
}
