import { useEffect, useState } from "react";
import { api, HeldWSView } from "../../lib/api";
import { base64Encode } from "../../lib/codec";
import { runToast } from "../../lib/toast";
import EmptyState from "../EmptyState";
import LazyCodeEditor from "../LazyCodeEditor";
import ResizableSplit from "../ResizableSplit";
import SelectMenu from "../SelectMenu";

interface Props {
  wsIntercept: boolean;
  onToggleIntercept: (enabled: boolean) => void;
  heldFrames: HeldWSView[];
  onHeldChange: (updater: (prev: HeldWSView[]) => HeldWSView[]) => void;
}

/**
 * Dedicated WebSocket Intercept tab showing the full held-frame queue and a
 * full-height editor for modifying live frames before forwarding or dropping.
 */
export default function WsInterceptTab({
  wsIntercept,
  onToggleIntercept,
  heldFrames,
  onHeldChange,
}: Props) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [draft, setDraft] = useState("");
  const [opcode, setOpcode] = useState<"text" | "binary">("text");

  const current =
    heldFrames.find((h) => h.id === selectedId) ?? heldFrames[0] ?? null;

  useEffect(() => {
    if (current) {
      setSelectedId(current.id);
      setOpcode(current.opcode === "binary" ? "binary" : "text");
      setDraft(current.opcode === "binary" ? current.dataBase64 : current.text);
    } else {
      setDraft("");
    }
  }, [current?.id]);

  const forwardCurrent = () => {
    if (!current) return Promise.resolve();
    const b64 = opcode === "text" ? base64Encode(draft) : draft.replace(/\s/g, "");
    return runToast(async () => {
      await api.forwardHeldWSFrame(current.id, opcode, b64);
      onHeldChange((prev) => prev.filter((x) => x.id !== current.id));
    });
  };

  const dropCurrent = () =>
    !current
      ? Promise.resolve()
      : runToast(async () => {
          await api.dropHeldWSFrame(current.id);
          onHeldChange((prev) => prev.filter((x) => x.id !== current.id));
        });

  const dropAll = () =>
    runToast(async () => {
      for (const h of heldFrames) {
        await api.dropHeldWSFrame(h.id);
      }
      onHeldChange(() => []);
    }, `Dropped ${heldFrames.length} held frame(s).`);

  return (
    <div className="split-v wh100">
      <div className="ws-filter-bar">
        <button
          type="button"
          className={wsIntercept ? "primary" : ""}
          onClick={() => onToggleIntercept(!wsIntercept)}
        >
          {wsIntercept ? "Intercept is ON" : "Intercept is OFF"}
        </button>
        <span className="dim fs115">{heldFrames.length} held frame(s)</span>
        <span className="grow" />
        <button
          type="button"
          className="danger"
          disabled={heldFrames.length === 0}
          onClick={() => void dropAll()}
        >
          Drop All
        </button>
      </div>

      {heldFrames.length === 0 ? (
        <EmptyState icon="intercept" title="No Held WebSocket Frames">
          {wsIntercept
            ? "WebSocket intercept is active. Incoming and outgoing frames will pause here for editing."
            : "Enable Intercept ON above to hold, modify, forward, or drop live WebSocket frames."}
        </EmptyState>
      ) : (
        <ResizableSplit
          direction="horizontal"
          storageKey="ws.interceptSplit"
          initialSize={36}
          first={
            <div className="table-scroll-container wh100">
              <table className="results-table w100" style={{ tableLayout: "fixed" }}>
                <thead>
                  <tr>
                    <th style={{ width: 46 }}>#</th>
                    <th style={{ width: 64 }}>Sess</th>
                    <th style={{ width: 66 }}>Dir</th>
                    <th style={{ width: 68 }}>Opcode</th>
                    <th>Preview</th>
                  </tr>
                </thead>
                <tbody>
                  {heldFrames.map((h) => (
                    <tr
                      key={h.id}
                      className={`cp${current?.id === h.id ? " sel" : ""}`}
                      onClick={() => setSelectedId(h.id)}
                    >
                      <td className="dim mono nw">{h.id}</td>
                      <td className="dim mono nw">#{h.sessionId}</td>
                      <td
                        className="fw6 nw"
                        style={{ color: h.direction === "client->server" ? "var(--accent)" : "var(--ok)" }}
                      >
                        {h.direction === "client->server" ? "OUT" : "IN"}
                      </td>
                      <td className="mono nw">{h.opcode}</td>
                      <td className="mono trunc">{h.text || h.dataBase64}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          }
          second={
            current ? (
              <div className="split-v wh100">
                <div className="ws-pane-head">
                  <b className="fs12">
                    Held Frame #{current.id} (Session #{current.sessionId})
                  </b>
                  <span className="pill">{current.direction === "client->server" ? "To Server" : "From Server"}</span>
                  <span className="grow" />
                  <SelectMenu
                    ariaLabel="Held frame opcode"
                    value={opcode}
                    onChange={(val) => setOpcode(val as "text" | "binary")}
                    options={[
                      { value: "text", label: "Text" },
                      { value: "binary", label: "Binary (base64)" },
                    ]}
                  />
                  <button type="button" className="danger" onClick={() => void dropCurrent()}>
                    Drop
                  </button>
                  <button type="button" className="primary" onClick={() => void forwardCurrent()}>
                    Forward
                  </button>
                </div>
                <div className="f1" style={{ minHeight: 0 }}>
                  <LazyCodeEditor
                    value={draft}
                    editable
                    language={opcode === "text" ? "json" : "plain"}
                    wordWrap
                    editLineEndings="lf"
                    ariaLabel="Held WebSocket frame payload"
                    onChange={setDraft}
                  />
                </div>
              </div>
            ) : null
          }
        />
      )}
    </div>
  );
}
