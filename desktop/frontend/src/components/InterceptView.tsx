import { useEffect, useState } from "react";
import { api, on, HeldView } from "../lib/api";
import RawMessage from "./RawMessage";
import EmptyState from "./EmptyState";
import Icon from "./Icon";

interface Props {
  intercepting: boolean;
  setIntercepting: (v: boolean) => void;
  onQueueChange: (n: number) => void;
}

export default function InterceptView({
  intercepting,
  setIntercepting,
  onQueueChange,
}: Props) {
  const [queue, setQueue] = useState<HeldView[]>([]);
  const [interceptResponses, setInterceptResponses] = useState(false);
  const [draft, setDraft] = useState("");

  useEffect(() => {
    const off = on("intercept:hold", (h: HeldView) => {
      setQueue((q) => {
        const next = [...q, h];
        onQueueChange(next.length);
        return next;
      });
    });
    return off;
  }, [onQueueChange]);

  const current = queue[0];
  useEffect(() => {
    setDraft(current ? current.raw : "");
  }, [current?.id]);

  const pop = () => {
    setQueue((q) => {
      const next = q.slice(1);
      onQueueChange(next.length);
      return next;
    });
  };

  const forward = () => {
    if (!current) return;
    api.forwardHeld(current.id, draft !== current.raw ? draft : "");
    pop();
  };

  const drop = () => {
    if (!current) return;
    api.dropHeld(current.id);
    pop();
  };

  const forwardAll = () => {
    api.forwardAll();
    setQueue([]);
    onQueueChange(0);
  };

  const toggle = (v: boolean) => {
    setIntercepting(v);
    api.setIntercept(v);
  };

  return (
    <div className="split-v">
      <div className="toolbar" style={{ gap: 8, padding: "8px 12px" }}>
        <button
          className={intercepting ? "primary" : ""}
          style={{
            fontWeight: 700,
            padding: "6px 14px",
            backgroundColor: intercepting ? "var(--ok)" : undefined,
            color: intercepting ? "#ffffff" : undefined,
            borderColor: intercepting ? "var(--ok)" : undefined,
          }}
          onClick={() => toggle(!intercepting)}
        >
          <Icon name={intercepting ? "play" : "pause"} size={13} />
          {intercepting ? "Intercept is ON" : "Intercept is OFF"}
        </button>

        <button
          className="primary"
          onClick={forward}
          disabled={!current}
          title="Forward this request to the server"
        >
          <Icon name="check" size={13} />
          Forward
        </button>

        <button
          className="danger"
          onClick={drop}
          disabled={!current}
          title="Drop this request without sending"
        >
          <Icon name="trash" size={13} />
          Drop
        </button>

        <button onClick={forwardAll} disabled={queue.length === 0} title="Forward all held requests">
          Forward all ({queue.length})
        </button>

        {queue.length > 1 && (
          <span className="pill" style={{ background: "var(--accent-subtle)", color: "var(--accent)" }}>
            {queue.length - 1} more queued
          </span>
        )}

        <span className="spacer grow" />

        <label className="row" style={{ cursor: "pointer", fontSize: 12 }}>
          <input
            type="checkbox"
            checked={interceptResponses}
            onChange={(e) => {
              setInterceptResponses(e.target.checked);
              api.setInterceptResponses(e.target.checked);
            }}
          />
          <span className="dim">Intercept responses</span>
        </label>
      </div>

      {current ? (
        <div className="split-v" style={{ flex: 1 }}>
          <div className="toolbar" style={{ background: "var(--bg-elev-2)", borderBottom: "1px solid var(--border)" }}>
            <span className="pill" style={{ fontWeight: 700, background: "var(--accent-subtle)", color: "var(--accent)" }}>
              {current.direction === "request" ? "REQUEST" : "RESPONSE"}
            </span>
            <span className="method">{current.method}</span>
            <span className="mono grow" title={current.url} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {current.url}
            </span>
            <span className="dim">{draft.length} bytes</span>
          </div>

          <RawMessage
            title="Raw Message (Editable)"
            value={draft}
            editable
            onChange={setDraft}
          />
        </div>
      ) : (
        <EmptyState icon="pause" title={intercepting ? "Intercepting traffic…" : "Interception is OFF"}>
          {intercepting
            ? "Waiting for browser requests… traffic will pause here for real-time inspection and editing before forwarding."
            : "Traffic passes straight through without stopping. Toggle Intercept ON above to hold requests for modification."}
        </EmptyState>
      )}
    </div>
  );
}
