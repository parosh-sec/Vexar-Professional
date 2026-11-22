import { useEffect, useState } from "react";
import { api, on, HeldView, ArmedIntercept, ProxyStatus } from "../lib/api";
import RawMessage from "./RawMessage";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import ContextMenu from "./ContextMenu";
import { notify } from "../lib/toast";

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
  const [holdThisResponse, setHoldThisResponse] = useState(false);
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null);
  const [armed, setArmed] = useState<ArmedIntercept[]>([]);

  useEffect(() => {
    const refreshArmed = () => api.getArmedIntercepts().then(setArmed).catch(() => {});
    refreshArmed();
    const off = on("intercept:hold", (h: HeldView) => {
      refreshArmed();
      setQueue((q) => {
        const next = q.some((item) => item.id === h.id && item.direction === h.direction) ? q : [...q, h];
        onQueueChange(next.length);
        return next;
      });
    });
    api.getPendingHeld().then((pending) => setQueue((q) => {
      const next = [...pending, ...q.filter((item) => !pending.some((h) => h.id === item.id && h.direction === item.direction))];
      onQueueChange(next.length);
      return next;
    })).catch(() => {});
    api.getInterceptResponses().then(setInterceptResponses).catch(() => {});
    const offArmed = on("intercept:armed", refreshArmed);
    const offProxy = on("proxy:status", (status: ProxyStatus) => {
      if (!status.running) { setArmed([]); setQueue([]); onQueueChange(0); }
      else refreshArmed();
    });
    return () => { off(); offArmed(); offProxy(); };
  }, [onQueueChange]);

  const current = queue[0];
  useEffect(() => {
    setDraft(current ? current.raw : "");
    setHoldThisResponse(false);
    setMenu(null);
  }, [current?.id, current?.direction]);

  const pop = () => {
    setQueue((q) => {
      const next = q.slice(1);
      onQueueChange(next.length);
      return next;
    });
  };

  const forward = async () => {
    if (!current) return;
    try {
      if (current.direction === "request" && holdThisResponse) {
        await api.forwardHeldWithResponseIntercept(current.id, draft !== current.raw ? draft : "");
      } else {
        await api.forwardHeld(current.id, draft !== current.raw ? draft : "");
      }
      pop();
    } catch (e: any) {
      notify(`Could not forward: ${e?.message ?? e}`, "error");
    }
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
          {intercepting ? "Requests: intercepting" : "Requests: passing through"}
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

        {current?.direction === "request" && <label className="row" title="Pause only this request's response after forwarding">
          <input type="checkbox" checked={holdThisResponse} onChange={(e) => setHoldThisResponse(e.target.checked)} />
          <span>Hold this response</span>
        </label>}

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

      {armed.length > 0 && <div className="intercept-armed"><b>Waiting for next request</b>{armed.map((item) => <div className="row" key={`${item.host} ${item.path}`}><span className="mono grow" title={`${item.host}${item.path}`}>{item.host}{item.path}</span>{item.count > 1 && <span className="dim">×{item.count}</span>}<button onClick={() => api.cancelArmedIntercept(item.host, item.path).then(() => api.getArmedIntercepts().then(setArmed))}>Cancel</button></div>)}</div>}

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

          <div className="grow" style={{ minHeight: 0 }} onContextMenu={(e) => {
            if (current.direction !== "request") return;
            e.preventDefault();
            setMenu({ x: e.clientX, y: e.clientY });
          }}>
            <RawMessage title="Raw Message (Editable)" value={draft} editable onChange={setDraft} />
          </div>
          {menu && <ContextMenu x={menu.x} y={menu.y} onClose={() => setMenu(null)} items={[
            { label: holdThisResponse ? "Do intercept: response selected" : "Do intercept: response to this request", icon: "pause", onClick: () => setHoldThisResponse(true) },
          ]} />}
        </div>
      ) : (
        <EmptyState icon="pause" title={intercepting || armed.length ? "Waiting for traffic…" : "Request interception is OFF"}>
          {armed.length ? "The next request matching an armed URL will pause here. You can then choose to hold its response before forwarding." : intercepting
            ? "Waiting for browser requests… traffic will pause here for real-time inspection and editing before forwarding."
            : "Traffic passes straight through without stopping. Toggle Intercept ON above to hold requests for modification."}
        </EmptyState>
      )}
    </div>
  );
}
