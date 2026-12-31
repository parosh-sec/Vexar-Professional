import { useState } from "react";
import { api, copyText, WSSession } from "../../lib/api";
import { base64Encode } from "../../lib/codec";
import { notify, runToast } from "../../lib/toast";
import EmptyState from "../EmptyState";
import Icon from "../Icon";
import LazyCodeEditor from "../LazyCodeEditor";
import ResizableSplit from "../ResizableSplit";
import SelectMenu from "../SelectMenu";
import { tryPrettifyJSON, wsSessionOptionLabel, wsTime } from "./wsHelpers";

export interface WsComposerDraft {
  id: string;
  name: string;
  sessionId: number | null;
  opcode: "text" | "binary";
  payload: string;
  burstCount: number;
}

interface Props {
  sessions: WSSession[];
  drafts: WsComposerDraft[];
  activeDraftId: string;
  onSelectDraft: (id: string) => void;
  onUpdateDraft: (id: string, patch: Partial<WsComposerDraft>) => void;
  onAddDraft: (seed?: Partial<WsComposerDraft>) => void;
  onCloseDraft: (id: string) => void;
  onOpenNewConnection: (onConnected: (newSessionId: number) => void) => void;
  onReconnectSession: (session: WSSession, onConnected: (newSessionId: number) => void) => void;
  onInspectFrame: (sessionId: number, frameId: number) => void;
  keepaliveSessions: Record<number, boolean>;
  onToggleKeepalive: (sessionId: number) => void;
}

/**
 * Repeater-style multi-tab WebSocket Composer with explicit target-session
 * binding, closed-session reconnect banner, race burst, and live session feed.
 */
export default function WsComposerTab({
  sessions,
  drafts,
  activeDraftId,
  onSelectDraft,
  onUpdateDraft,
  onAddDraft,
  onCloseDraft,
  onOpenNewConnection,
  onReconnectSession,
  onInspectFrame,
  keepaliveSessions,
  onToggleKeepalive,
}: Props) {
  const [busy, setBusy] = useState(false);
  const [feedDir, setFeedDir] = useState<"all" | "client" | "server">("all");
  const draft = drafts.find((d) => d.id === activeDraftId) ?? drafts[0];
  if (!draft) return null;

  const targetSession = sessions.find((s) => s.id === draft.sessionId) ?? null;
  const recentFrames = (targetSession?.frames ?? [])
    .filter((f) => {
      if (feedDir === "client") return f.direction === "client->server";
      if (feedDir === "server") return f.direction === "server->client";
      return true;
    })
    .slice(-80)
    .reverse();

  const encodePayload = () => {
    if (draft.opcode === "text") {
      if (new TextEncoder().encode(draft.payload).length > 65536) {
        throw new Error("Payload exceeds 64 KiB");
      }
      return base64Encode(draft.payload);
    }
    const encoded = draft.payload.replace(/\s/g, "");
    if (encoded.length > 90000) throw new Error("Payload exceeds 64 KiB");
    atob(encoded);
    return encoded;
  };

  const dispatch = async (burst: boolean) => {
    if (!targetSession || !targetSession.open || busy) return;
    setBusy(true);
    await runToast(async () => {
      const encoded = encodePayload();
      if (burst) {
        const sent = await api.sendWSBurst(targetSession.id, draft.opcode, encoded, draft.burstCount);
        notify(`Race burst sent ${sent}/${draft.burstCount} concurrent frames.`, "ok");
      } else {
        await api.sendWSFrame(targetSession.id, draft.opcode, encoded);
        notify(`Frame sent to session #${targetSession.id}.`, "ok");
      }
    });
    setBusy(false);
  };

  const rebindAfterConnect = (newId: number) => {
    onUpdateDraft(draft.id, { sessionId: newId });
  };

  const sessionOptions = [
    { value: "", label: "Select target session…" },
    ...sessions.map((s) => ({ value: String(s.id), label: wsSessionOptionLabel(s) })),
  ];

  const isKeepalive = targetSession ? Boolean(keepaliveSessions[targetSession.id]) : false;

  return (
    <div className="split-v wh100">
      <div className="ws-composer-tabs" role="tablist" aria-label="WebSocket Composer tabs">
        {drafts.map((d) => {
          const active = d.id === draft.id;
          return (
            <div key={d.id} className={`ws-composer-chip${active ? " active" : ""}`}>
              <button
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onSelectDraft(d.id)}
              >
                {d.name}
                {d.sessionId ? ` (#${d.sessionId})` : ""}
              </button>
              {drafts.length > 1 && (
                <button
                  type="button"
                  className="ws-chip-close"
                  aria-label={`Close ${d.name}`}
                  onClick={() => onCloseDraft(d.id)}
                >
                  <Icon name="x" size={11} />
                </button>
              )}
            </div>
          );
        })}
        <button type="button" onClick={() => onAddDraft({ sessionId: draft.sessionId })}>
          <Icon name="plus" size={12} />
          New Tab
        </button>
      </div>

      <div className="ws-filter-bar">
        <span className="dim fs12">Target:</span>
        <SelectMenu
          ariaLabel="Composer target session"
          className="ws-session-select"
          value={draft.sessionId ? String(draft.sessionId) : ""}
          onChange={(val) => onUpdateDraft(draft.id, { sessionId: val ? Number(val) : null })}
          options={sessionOptions}
        />
        <button
          type="button"
          onClick={() => onOpenNewConnection(rebindAfterConnect)}
          title="Open a new direct WebSocket connection and bind this tab to it"
        >
          New Connection
        </button>
        {targetSession && (
          <button
            type="button"
            onClick={() => onReconnectSession(targetSession, rebindAfterConnect)}
            title="Clone/reconnect this session with editable handshake headers"
          >
            Reconnect…
          </button>
        )}
        <span className="grow" />
        <SelectMenu
          ariaLabel="Composer opcode"
          value={draft.opcode}
          onChange={(val) => onUpdateDraft(draft.id, { opcode: val as "text" | "binary" })}
          options={[
            { value: "text", label: "Text" },
            { value: "binary", label: "Binary (base64)" },
          ]}
        />
        {draft.opcode === "text" && (
          <button
            type="button"
            onClick={() => {
              const res = tryPrettifyJSON(draft.payload);
              if (res.ok) onUpdateDraft(draft.id, { payload: res.text });
              else notify("Payload is not valid JSON.", "warn");
            }}
          >
            Prettify JSON
          </button>
        )}
        <button
          type="button"
          className={isKeepalive ? "primary" : ""}
          disabled={!targetSession?.open}
          onClick={() => targetSession && onToggleKeepalive(targetSession.id)}
          title="Send automatic Ping every 20s to this session"
        >
          {isKeepalive ? "Keepalive ON" : "Keepalive"}
        </button>
        <button
          type="button"
          disabled={!targetSession?.open}
          onClick={() =>
            targetSession &&
            void runToast(() => api.sendWSFrame(targetSession.id, "ping", ""), "Ping sent.")
          }
        >
          Ping
        </button>
      </div>

      {targetSession && !targetSession.open && (
        <div className="ws-warning-bar" role="status">
          <Icon name="alert" size={14} />
          <span>
            Pinned session <b>#{targetSession.id}</b> ({targetSession.host}) is <b>closed</b>. Reconnect to keep sending from this draft.
          </span>
          <button type="button" className="primary" onClick={() => onReconnectSession(targetSession, rebindAfterConnect)}>
            Reconnect &amp; Rebind
          </button>
        </div>
      )}

      <ResizableSplit
        direction="horizontal"
        storageKey="ws.composerSplit"
        initialSize={56}
        first={
          <div className="split-v wh100">
            <div className="ws-pane-head">
              <b className="fs12">Message Editor</b>
              <span className="dim fs115">
                {new TextEncoder().encode(draft.payload).length} bytes
              </span>
              <span className="grow" />
              <input
                type="number"
                min={2}
                max={50}
                value={draft.burstCount}
                onChange={(e) =>
                  onUpdateDraft(draft.id, {
                    burstCount: Math.max(2, Math.min(50, Number(e.target.value) || 10)),
                  })
                }
                style={{ width: 54, height: "var(--ui-control-h)" }}
                aria-label="Race burst count"
                title="Concurrent barrier-synced frame count (2-50)"
              />
              <button
                type="button"
                disabled={!targetSession?.open || busy}
                onClick={() => void dispatch(true)}
                title="Send N concurrent frames behind a barrier for race-condition testing"
              >
                Burst ({draft.burstCount}×)
              </button>
              <button
                type="button"
                className="primary"
                disabled={!targetSession?.open || busy}
                onClick={() => void dispatch(false)}
              >
                {busy ? "Sending…" : "Send Frame"}
              </button>
            </div>
            <div className="f1" style={{ minHeight: 0 }}>
              <LazyCodeEditor
                value={draft.payload}
                editable
                language={draft.opcode === "text" ? "json" : "plain"}
                wordWrap
                editLineEndings="lf"
                ariaLabel="WebSocket composer payload"
                placeholder={draft.opcode === "text" ? '{"message":"hello"}' : "Base64 frame bytes"}
                onChange={(val) => onUpdateDraft(draft.id, { payload: val })}
              />
            </div>
          </div>
        }
        second={
          <div className="split-v wh100">
            <div className="ws-pane-head">
              <b className="fs12">Session Feed</b>
              <span className="dim fs115">
                {targetSession ? `#${targetSession.id} (${recentFrames.length} recent)` : "no target"}
              </span>
              <span className="grow" />
              <SelectMenu
                ariaLabel="Composer feed direction"
                value={feedDir}
                onChange={(v) => setFeedDir(v as "all" | "client" | "server")}
                options={[
                  { value: "all", label: "All Directions" },
                  { value: "client", label: "To Server" },
                  { value: "server", label: "From Server" },
                ]}
              />
            </div>
            {targetSession ? (
              <div className="table-scroll-container">
                <table className="results-table w100" style={{ tableLayout: "fixed" }}>
                  <thead>
                    <tr>
                      <th style={{ width: 46 }}>#</th>
                      <th style={{ width: 82 }}>Time</th>
                      <th style={{ width: 54 }}>Dir</th>
                      <th>Payload</th>
                      <th style={{ width: 64 }}></th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentFrames.map((f) => (
                      <tr
                        key={f.id}
                        className="cp"
                        onClick={() => onInspectFrame(targetSession.id, f.id)}
                        title="Click to inspect in Live Traffic"
                      >
                        <td className="dim mono nw">{f.id}</td>
                        <td className="dim mono nw">{wsTime(f.at)}</td>
                        <td
                          className="fw6 nw"
                          style={{ color: f.direction === "client->server" ? "var(--accent)" : "var(--ok)" }}
                        >
                          {f.direction === "client->server" ? "OUT" : "IN"}
                        </td>
                        <td className="mono trunc">{f.isText ? f.text : `(binary ${f.length} B)`}</td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            title="Copy payload"
                            onClick={() => void copyText(f.isText ? f.text : f.dataBase64 || "").then((ok) => ok && notify("Copied.", "ok"))}
                          >
                            Copy
                          </button>
                        </td>
                      </tr>
                    ))}
                    {recentFrames.length === 0 && (
                      <tr>
                        <td colSpan={5} className="empty">No frames on this session yet.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon="radio" title="Bind a Target Session">
                Pick an active session above (or click New Conn…) to send frames and watch live server replies here.
              </EmptyState>
            )}
          </div>
        }
      />
    </div>
  );
}
