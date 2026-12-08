import { useEffect, useState } from "react";
import { api, on, HeldView, ArmedIntercept, InterceptRule, ProxyStatus, FlowView, RepeaterTab } from "../lib/api";
import RawMessage from "./RawMessage";
import RequestInspector from "./RequestInspector";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import { notify } from "../lib/toast";

interface Props {
  intercepting: boolean;
  setIntercepting: (v: boolean) => void;
  onQueueChange: (n: number) => void;
  onSendToRepeater?: (flowId: number) => void;
  onOpenRepeaterTab?: (tab: RepeaterTab) => void;
  onSendToIntruder?: (flow: FlowView) => void;
}

export default function InterceptView({
  intercepting,
  setIntercepting,
  onQueueChange,
  onSendToRepeater,
  onOpenRepeaterTab,
  onSendToIntruder,
}: Props) {
  const [queue, setQueue] = useState<HeldView[]>([]);
  const [interceptResponses, setInterceptResponses] = useState(false);
  const [draft, setDraft] = useState("");
  const [holdThisResponse, setHoldThisResponse] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [armed, setArmed] = useState<ArmedIntercept[]>([]);
  const [rulesOpen, setRulesOpen] = useState(false);
  const [rules, setRules] = useState<InterceptRule[]>([]);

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
    api.getInterceptRules().then(setRules).catch(() => {});
    const offArmed = on("intercept:armed", refreshArmed);
    const offChanged = on("intercept:changed", () => {
      refreshArmed();
      api.getInterceptRules().then(setRules).catch(() => {});
    });
    const offProxy = on("proxy:status", (status: ProxyStatus) => {
      if (!status.running) { setArmed([]); setQueue([]); onQueueChange(0); }
      else refreshArmed();
    });
    return () => { off(); offArmed(); offChanged(); offProxy(); };
  }, [onQueueChange]);

  const current = queue[0];
  useEffect(() => {
    setDraft(current ? current.raw : "");
    setHoldThisResponse(false);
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

  const sendHeldToRepeater = async () => {
    if (!current) return;
    try {
      const scheme = current.url.startsWith("http://") ? "http" : "https";
      const created = await api.repeaterNewTab(scheme, current.host, draft || current.raw);
      if (onOpenRepeaterTab) {
        onOpenRepeaterTab(created);
      } else if (onSendToRepeater) {
        onSendToRepeater(-1);
      }
      notify(`Intercepted request to ${current.host} sent to Repeater.`, "ok");
    } catch (e: any) {
      notify(`Could not send to Repeater: ${e?.message ?? e}`, "error");
    }
  };

  const sendHeldToIntruder = () => {
    if (!current || !onSendToIntruder) return;
    const scheme = current.url.startsWith("http://") ? "http" : "https";
    const path = current.url.replace(/^https?:\/\/[^/]+/, "") || "/";
    const flow: FlowView = {
      id: -Date.now(),
      scheme,
      method: current.method,
      host: current.host,
      path,
      url: current.url,
      statusCode: 0,
      durationMs: 0,
      reqHeaders: {},
      respHeaders: {},
      requestRaw: draft || current.raw,
      responseRaw: "",
      respLength: 0,
      mime: "",
    };
    onSendToIntruder(flow);
    notify(`Intercepted request to ${current.host} sent to Intruder.`, "ok");
  };

  // Global keyboard shortcuts in Intercept
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const key = e.key.toLowerCase();

      // Ctrl+Space: Forward held request
      if (e.code === "Space" || e.key === " ") {
        if (current) {
          e.preventDefault();
          void forward();
          return;
        }
      }

      // Ctrl+Shift+D or Alt+D: Drop held request
      if ((key === "d" && e.shiftKey) || (e.altKey && key === "d")) {
        if (current) {
          e.preventDefault();
          drop();
          return;
        }
      }

      // Ctrl+R: Send to Repeater
      if (key === "r" && !e.shiftKey) {
        if (current) {
          e.preventDefault();
          void sendHeldToRepeater();
          return;
        }
      }

      // Ctrl+I: Send to Intruder
      if (key === "i" && !e.shiftKey) {
        if (current) {
          e.preventDefault();
          sendHeldToIntruder();
          return;
        }
      }

      // Ctrl+T: Toggle intercept
      if (key === "t" && !e.shiftKey) {
        e.preventDefault();
        toggle(!intercepting);
        return;
      }
    };

    const handleInterceptForward = () => {
      if (current) void forward();
    };

    window.addEventListener("keydown", handleKey);
    window.addEventListener("vexar:intercept-forward", handleInterceptForward);
    return () => {
      window.removeEventListener("keydown", handleKey);
      window.removeEventListener("vexar:intercept-forward", handleInterceptForward);
    };
  }, [current, draft, holdThisResponse, intercepting, onSendToRepeater, onSendToIntruder]);

  return (
    <div className="split-v">
      <div className="toolbar">
        <button
          className={intercepting ? "primary" : ""}
          style={{
            fontWeight: 700,
            backgroundColor: intercepting ? "var(--ok)" : undefined,
            color: intercepting ? "var(--on-success, #ffffff)" : undefined,
            borderColor: intercepting ? "var(--ok)" : undefined,
          }}
          onClick={() => toggle(!intercepting)}
          title="Toggle request interception (Ctrl+T)"
          aria-pressed={intercepting}
        >
          <Icon name={intercepting ? "play" : "pause"} size={13} />
          {intercepting ? "Stop intercepting" : "Intercept requests"}
        </button>

        <span className="dim" role="status">{intercepting ? "Interception on" : "Interception off"}</span>
        <div className="toolbar-action-group" role="group" aria-label="Held request actions">
        <button
          className="primary"
          onClick={forward}
          disabled={!current}
          title="Forward this request to the server (Ctrl+Space)"
        >
          <Icon name="check" size={13} />
          Forward
        </button>

        <button
          className="danger"
          onClick={drop}
          disabled={!current}
          title="Drop this request without sending (Ctrl+Shift+D)"
        >
          <Icon name="trash" size={13} />
          Drop
        </button>

        <button onClick={forwardAll} disabled={queue.length === 0} title="Forward all held requests">
          Forward all ({queue.length})
        </button>

        </div>

        <button
          className={rulesOpen ? "primary" : ""}
          onClick={() => setRulesOpen((v) => !v)}
          title="Configure conditional match / bypass rules for interception"
        >
          <Icon name="filter" size={13} /> Rules ({rules.filter((r) => r.enabled).length})
        </button>

        {current?.direction === "request" && (
          <label className={`check-pill ${holdThisResponse ? "checked" : ""}`} title="Pause only this request's response after forwarding">
            <input type="checkbox" checked={holdThisResponse} onChange={(e) => setHoldThisResponse(e.target.checked)} />
            <span>Hold this response</span>
          </label>
        )}

        {queue.length > 1 && (
          <span className="pill" style={{ background: "var(--accent-subtle)", color: "var(--accent)" }}>
            {queue.length - 1} more queued
          </span>
        )}

        <span className="spacer grow" />

        <label className={`check-pill ${interceptResponses ? "checked" : ""}`} title="Pause responses globally matching rules">
          <input
            type="checkbox"
            checked={interceptResponses}
            onChange={(e) => {
              setInterceptResponses(e.target.checked);
              api.setInterceptResponses(e.target.checked);
            }}
          />
          <span>Intercept responses</span>
        </label>
      </div>

      {rulesOpen && (
        <div className="rule-drawer">
          <div className="rule-drawer-header">
            <div className="rule-drawer-title">
              <strong style={{ fontSize: 12.5 }}>Conditional Interception Rules</strong>
              <span className="pill" style={{ fontSize: 11, color: "var(--text-dim)" }}>Bypass rules take priority</span>
            </div>
            <div className="row wrap" style={{ gap: 6 }}>
              <button
                onClick={async () => {
                  const next: InterceptRule[] = [
                    ...rules,
                    {
                      id: `rule-${Date.now()}`,
                      enabled: true,
                      direction: "request",
                      field: "ext",
                      operator: "static_assets",
                      value: "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map",
                      action: "pass",
                    },
                  ];
                  try {
                    await api.setInterceptRules(next);
                    setRules(next);
                  } catch (e: any) {
                    notify(`Failed to save rules: ${e?.message ?? e}`, "error");
                  }
                }}
              >
                + Bypass Static Assets
              </button>
              <button
                className="primary"
                onClick={async () => {
                  const next: InterceptRule[] = [
                    ...rules,
                    {
                      id: `rule-${Date.now()}`,
                      enabled: true,
                      direction: "request",
                      field: "path",
                      operator: "contains",
                      value: "/api/",
                      action: "intercept",
                    },
                  ];
                  try {
                    await api.setInterceptRules(next);
                    setRules(next);
                  } catch (e: any) {
                    notify(`Failed to save rules: ${e?.message ?? e}`, "error");
                  }
                }}
              >
                + Add Rule
              </button>
              <button onClick={() => setRulesOpen(false)}>Close</button>
            </div>
          </div>
          <div className="rule-list">
            {rules.map((r, idx) => (
              <div key={r.id} className={`rule-card ${!r.enabled ? "disabled-rule" : ""}`}>
                <input
                  type="checkbox"
                  checked={r.enabled}
                  aria-label="Enable rule"
                  onChange={async (e) => {
                    const next = rules.map((x, i) => (i === idx ? { ...x, enabled: e.target.checked } : x));
                    await api.setInterceptRules(next);
                    setRules(next);
                  }}
                />
                <div className="seg-control" role="group" aria-label="Rule action">
                  <button
                    type="button"
                    className={r.action === "intercept" ? "active" : ""}
                    onClick={async () => {
                      const next = rules.map((x, i) => (i === idx ? { ...x, action: "intercept" as const } : x));
                      await api.setInterceptRules(next);
                      setRules(next);
                    }}
                  >
                    Intercept
                  </button>
                  <button
                    type="button"
                    className={r.action === "pass" ? "active seg-ok" : ""}
                    onClick={async () => {
                      const next = rules.map((x, i) => (i === idx ? { ...x, action: "pass" as const } : x));
                      await api.setInterceptRules(next);
                      setRules(next);
                    }}
                  >
                    Do Not Intercept
                  </button>
                </div>
                <div className="seg-control" role="group" aria-label="Message direction">
                  {([
                    ["request", "Request"],
                    ["response", "Response"],
                    ["both", "Both"],
                  ] as const).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={r.direction === val ? "active" : ""}
                      onClick={async () => {
                        const next = rules.map((x, i) => (i === idx ? { ...x, direction: val } : x));
                        await api.setInterceptRules(next);
                        setRules(next);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <SelectMenu
                  ariaLabel="Rule field"
                  value={r.field}
                  options={[
                    { value: "host", label: "Host" },
                    { value: "path", label: "Path" },
                    { value: "method", label: "Method" },
                    { value: "url", label: "Full URL" },
                    { value: "ext", label: "Extension" },
                    { value: "header", label: "Headers" },
                    { value: "body", label: "Body" },
                    { value: "status", label: "Response Status" },
                    { value: "mime", label: "Content-Type" },
                  ]}
                  onChange={async (val) => {
                    const next = rules.map((x, i) => (i === idx ? { ...x, field: val as InterceptRule["field"] } : x));
                    await api.setInterceptRules(next);
                    setRules(next);
                  }}
                />
                <SelectMenu
                  ariaLabel="Rule operator"
                  value={r.operator}
                  options={[
                    { value: "contains", label: "Contains" },
                    { value: "not_contains", label: "Does not contain" },
                    { value: "equals", label: "Equals" },
                    { value: "regex", label: "Regex" },
                    { value: "static_assets", label: "Static assets list" },
                  ]}
                  onChange={async (val) => {
                    const next = rules.map((x, i) => (i === idx ? { ...x, operator: val as InterceptRule["operator"] } : x));
                    await api.setInterceptRules(next);
                    setRules(next);
                  }}
                />
                <input
                  className="mono grow"
                  style={{ minWidth: 180 }}
                  value={r.value}
                  onChange={(e) => setRules(rules.map((x, i) => (i === idx ? { ...x, value: e.target.value } : x)))}
                  onBlur={() => void api.setInterceptRules(rules).catch((e: any) => notify(String(e?.message ?? e), "error"))}
                  placeholder="Match pattern or comma-separated extensions…"
                />
                <button
                  className="danger"
                  onClick={async () => {
                    const next = rules.filter((_, i) => i !== idx);
                    await api.setInterceptRules(next);
                    setRules(next);
                  }}
                >
                  <Icon name="trash" size={12} /> Remove
                </button>
              </div>
            ))}
            {rules.length === 0 && (
              <div className="dim" style={{ fontSize: 12, padding: "4px 2px" }}>
                No interception rules configured. Add a rule or click + Bypass Static Assets above.
              </div>
            )}
          </div>
        </div>
      )}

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
            {current.direction === "request" && (
              <button
                type="button"
                className={inspectorOpen ? "primary" : ""}
                aria-pressed={inspectorOpen}
                onClick={() => setInspectorOpen((v) => !v)}
              >
                Inspector
              </button>
            )}
          </div>

          <div className="grow" style={{ minHeight: 0, display: "flex", flexDirection: "column" }}>
            {(() => {
              const editorPane = (
                <RawMessage
                  title="Raw Message (Editable)"
                  messageKind={current.direction === "request" ? "request" : "response"}
                  allowHeadersMode
                  allowPreviewMode={current.direction === "response"}
                  urlHint={current.url}
                  hostHint={current.host}
                  value={draft}
                  editable
                  onChange={setDraft}
                  extraContextItems={
                    current.direction === "request"
                      ? [
                          { label: "Forward Request", icon: "play", hint: "Ctrl+Space", onClick: forward },
                          { label: "Drop Request", icon: "trash", hint: "Ctrl+Shift+D", danger: true, onClick: drop },
                          { label: "Send Held Request to Repeater", icon: "repeat", hint: "Ctrl+R", onClick: sendHeldToRepeater },
                          { label: "Send Held Request to Intruder", icon: "crosshair", hint: "Ctrl+I", onClick: sendHeldToIntruder },
                          {
                            label: holdThisResponse ? "Do intercept: response selected" : "Do intercept: response to this request",
                            icon: "pause",
                            onClick: () => setHoldThisResponse(true),
                          },
                        ]
                      : [
                          { label: "Forward Response", icon: "play", hint: "Ctrl+Space", onClick: forward },
                          { label: "Drop Response", icon: "trash", hint: "Ctrl+Shift+D", danger: true, onClick: drop },
                        ]
                  }
                />
              );
              if (inspectorOpen && current.direction === "request") {
                return (
                  <ResizableSplit
                    direction="horizontal"
                    storageKey="intercept.inspector"
                    initialSize={68}
                    minSize={42}
                    maxSize={82}
                    separatorLabel="Resize held message editor and inspector"
                    first={editorPane}
                    second={<RequestInspector raw={draft} onChange={setDraft} urlHint={current.url} />}
                  />
                );
              }
              return editorPane;
            })()}
          </div>
        </div>
      ) : (
        <EmptyState icon="pause" title={intercepting || armed.length ? "Waiting for traffic…" : "Request interception is OFF"}>
          {armed.length ? "The next request matching an armed URL will pause here. You can then choose to hold its response before forwarding." : intercepting
            ? "Waiting for browser requests… traffic pauses here for inspection and editing before forwarding."
            : "Traffic passes straight through without stopping. Toggle Intercept ON above to hold requests for modification."}
        </EmptyState>
      )}
    </div>
  );
}
