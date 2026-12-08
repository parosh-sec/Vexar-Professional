import { useEffect, useState } from "react";
import { api, copyText, downloadFile, HeldWSView, on, WSFrameView, WSSession } from "../lib/api";
import { decodeProtobufWire, toHexDump } from "../lib/codec";
import { notify } from "../lib/toast";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import Tooltip from "./Tooltip";

export default function WebSocketView() {
  const [sessions, setSessions] = useState<WSSession[]>([]);
  const [selId, setSelId] = useState<number | null>(null);
  const [selFrame, setSelFrame] = useState<WSFrameView | null>(null);
  const [filter, setFilter] = useState("");
  const [dirFilter, setDirFilter] = useState<"all" | "client" | "server">("all");
  const [formatView, setFormatView] = useState<"text" | "json" | "hex" | "protobuf">("text");
  const [replayOpcode, setReplayOpcode] = useState<"text" | "binary">("text");
  const [replayPayload, setReplayPayload] = useState("");
  const [replayBusy, setReplayBusy] = useState(false);
  const [wsIntercept, setWsIntercept] = useState(false);
  const [heldFrames, setHeldFrames] = useState<HeldWSView[]>([]);
  const [heldDraft, setHeldDraft] = useState("");
  const [heldOpcode, setHeldOpcode] = useState<"text" | "binary">("text");
  const [fuzzerOpen, setFuzzerOpen] = useState(false);
  const [fuzzTemplateMode, setFuzzTemplateMode] = useState(false);
  const [fuzzTemplate, setFuzzTemplate] = useState('{"action":"§fuzz§"}');
  const [fuzzList, setFuzzList] = useState("{\"ping\":1}\n{\"admin\":true}\n{\"id\":-1}");
  const [fuzzDelay, setFuzzDelay] = useState(50);
  const [fuzzBusy, setFuzzBusy] = useState(false);
  const [hexPatchDraft, setHexPatchDraft] = useState("");

  const refresh = async () => {
    const list = await api.getWSSessions();
    setSessions(list);
  };

  useEffect(() => {
    refresh();
    api.getWSIntercept().then(setWsIntercept).catch(() => {});
    api.getPendingWSFrames().then(setHeldFrames).catch(() => {});
    const offs = ["ws:open", "ws:frame", "ws:close"].map((ev) =>
      on(ev, () => refresh())
    );
    const offHold = on("ws:hold", (h: HeldWSView) => {
      setHeldFrames((prev) => (prev.some((x) => x.id === h.id) ? prev : [...prev, h]));
    });
    const offProj = on("project:loaded", () => refresh());
    return () => {
      offs.forEach((off) => off());
      offHold();
      offProj();
    };
  }, []);

  const currentHeld = heldFrames[0] ?? null;
  useEffect(() => {
    if (currentHeld) {
      setHeldOpcode(currentHeld.opcode === "binary" ? "binary" : "text");
      setHeldDraft(currentHeld.opcode === "binary" ? currentHeld.dataBase64 : currentHeld.text);
    } else {
      setHeldDraft("");
    }
  }, [currentHeld?.id]);

  const sel = sessions.find((s) => s.id === selId) ?? null;

  // Filter frames
  const frames = (sel?.frames ?? []).filter((f) => {
    if (dirFilter === "client" && f.direction !== "client->server") return false;
    if (dirFilter === "server" && f.direction !== "server->client") return false;
    if (!filter) return true;
    const q = filter.toLowerCase();
    return (f.text || "").toLowerCase().includes(q) || f.opcode.toLowerCase().includes(q);
  });

  const copyPayload = async (text: string) => {
    if (!text) return;
    if (await copyText(text)) {
      notify("Frame payload copied.", "ok");
    } else {
      notify("Copy failed.", "error");
    }
  };

  const frameBytes = (frame: WSFrameView): Uint8Array => {
    if (frame.dataBase64) return Uint8Array.from(atob(frame.dataBase64), (char) => char.charCodeAt(0));
    return new TextEncoder().encode(frame.text || "");
  };

  const exportSession = (session: WSSession) => {
    downloadFile(`vexar-websocket-${session.id}.json`, JSON.stringify({ id: session.id, url: session.url, host: session.host, frames: session.frames }, null, 2), "application/json");
  };

  const useFrameForReplay = (frame: WSFrameView) => {
    if (frame.truncated) { notify("Captured frame is truncated and cannot be replayed.", "error"); return; }
    setReplayOpcode(frame.isText ? "text" : "binary");
    setReplayPayload(frame.isText ? frame.text : frame.dataBase64 || "");
  };

  const sendReplay = async () => {
    if (!sel || !sel.open || replayBusy) return;
    let encoded: string;
    try {
      if (replayOpcode === "text") {
        const bytes = new TextEncoder().encode(replayPayload);
        if (bytes.length > 65536) throw new Error("Payload exceeds 64 KiB");
        encoded = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
      } else {
        encoded = replayPayload.replace(/\s/g, "");
        if (encoded.length > 90000) throw new Error("Payload exceeds 64 KiB");
        atob(encoded);
      }
      setReplayBusy(true);
      await api.sendWSFrame(sel.id, replayOpcode, encoded);
      notify("Frame sent to server.", "ok");
    } catch (error) { notify(String(error), "error"); }
    finally { setReplayBusy(false); }
  };

  const renderFormattedPayload = (frame: WSFrameView) => {
    const text = frame.text || "";
    if (formatView === "json") {
      try {
        const parsed = JSON.parse(text);
        return JSON.stringify(parsed, null, 2);
      } catch {
        return text;
      }
    }
    if (formatView === "hex") {
      if (frame.isText) return toHexDump(text, 8192);
      const bytes = frameBytes(frame);
      return toHexDump(Array.from(bytes, (b) => String.fromCharCode(b)).join(""), 8192);
    }
    if (formatView === "protobuf") {
      try {
        const b64 = frame.dataBase64 || btoa(text);
        return decodeProtobufWire(b64);
      } catch (e: any) {
        return `Protobuf decode unavailable: ${e?.message ?? e}`;
      }
    }
    return frame.isText ? text : `[Binary frame: ${frame.length} bytes${frame.truncated ? ", first 64 KiB captured" : ""}. Select Hex or export the session for base64 data.]`;
  };

  const forwardHeldWS = async () => {
    if (!currentHeld) return;
    let b64: string;
    if (heldOpcode === "text") {
      const bytes = new TextEncoder().encode(heldDraft);
      b64 = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
    } else {
      b64 = heldDraft.replace(/\s/g, "");
    }
    try {
      await api.forwardHeldWSFrame(currentHeld.id, heldOpcode, b64);
      setHeldFrames((prev) => prev.slice(1));
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
  };

  const dropHeldWS = async () => {
    if (!currentHeld) return;
    await api.dropHeldWSFrame(currentHeld.id);
    setHeldFrames((prev) => prev.slice(1));
  };

  const sendWSFuzzBatch = async () => {
    if (!sel || !sel.open || fuzzBusy) return;
    const list = fuzzList.split(/\r?\n/).filter((x) => x.length > 0);
    if (list.length === 0) return;
    setFuzzBusy(true);
    try {
      const count = fuzzTemplateMode
        ? await api.sendWSBatchFuzz(sel.id, replayOpcode, fuzzTemplate, list, fuzzDelay)
        : await api.sendWSBatch(sel.id, replayOpcode, list, fuzzDelay);
      notify(`Sent ${count} WebSocket frames.`, "ok");
    } catch (e: any) {
      notify(`WS fuzz failed: ${e?.message ?? e}`, "error");
    } finally {
      setFuzzBusy(false);
    }
  };

  const applyHexPatchToComposer = () => {
    const clean = hexPatchDraft.replace(/[^0-9a-fA-F]/g, "");
    if (!clean || clean.length % 2 !== 0) {
      notify("Enter even-length hex bytes (e.g. 08 96 01 12 04 74 65 73 74).", "warn");
      return;
    }
    const bytes = new Uint8Array(clean.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    const b64 = btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
    setReplayOpcode("binary");
    setReplayPayload(b64);
    notify(`Loaded ${bytes.length} patched binary bytes into Composer.`, "ok");
  };

  return (
    <ResizableSplit
      direction="horizontal"
      storageKey="ws.main"
      initialSize={32}
      first={
        <div className="split-v" style={{ width: "100%", height: "100%" }}>
          <div className="toolbar">
            <Icon name="radio" size={14} />
            <b>WebSocket sessions</b>
            <span className="grow" />
            <div className="toolbar-action-group" role="group" aria-label="Session controls">
            <button
              className={wsIntercept ? "primary" : ""}
              onClick={() => {
                const next = !wsIntercept;
                setWsIntercept(next);
                void api.setWSIntercept(next);
              }}
              title="Hold and edit live WebSocket frames before forwarding"
            >
              {wsIntercept ? `Intercept ON (${heldFrames.length})` : "Intercept OFF"}
            </button>
            <button onClick={() => api.clearWSSessions().then(refresh)} title="Clear captured WebSocket traffic">
              <Icon name="trash" size={13} />
              Clear
            </button>
            </div>
          </div>
          {currentHeld && (
            <div className="pane pad" style={{ borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)", gap: 6, display: "flex", flexDirection: "column" }}>
              <div className="row wrap" style={{ gap: 6, justifyContent: "space-between" }}>
                <strong style={{ fontSize: 11.5 }}>
                  Held WS Frame ({currentHeld.direction}) [{heldFrames.length}]
                </strong>
                <SelectMenu
                  ariaLabel="Held frame opcode"
                  value={heldOpcode}
                  onChange={(val) => setHeldOpcode(val as "text" | "binary")}
                  options={[
                    { value: "text", label: "Text" },
                    { value: "binary", label: "Binary (base64)" },
                  ]}
                />
              </div>
              <div style={{ height: 96, display: "flex", border: "1px solid var(--border)", borderRadius: "var(--radius-sm)", overflow: "hidden" }}>
                <LazyCodeEditor
                  value={heldDraft}
                  editable
                  language={heldOpcode === "text" ? "json" : "plain"}
                  wordWrap
                  editLineEndings="lf"
                  ariaLabel="Held WebSocket frame payload"
                  onChange={setHeldDraft}
                />
              </div>
              <div className="row" style={{ gap: 6 }}>
                <button className="primary" onClick={forwardHeldWS}>Forward</button>
                <button className="danger" onClick={dropHeldWS}>Drop</button>
              </div>
            </div>
          )}
          <div className="table-scroll-container">
            <table className="hist-table" style={{ width: "100%", tableLayout: "fixed" }}>
              <thead>
                <tr>
                  <th style={{ overflow: "hidden", textOverflow: "ellipsis" }}>Host</th>
                  <th style={{ width: 68, textAlign: "center" }}>State</th>
                  <th style={{ width: 65, textAlign: "right" }}>Frames</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr
                    key={s.id}
                    className={selId === s.id ? "sel" : ""}
                    onClick={() => {
                      setSelId(s.id);
                      setSelFrame(s.frames?.[0] ?? null);
                    }}
                  >
                    <td title={s.url} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {s.host}
                    </td>
                    <td className={s.open ? "status-2" : "dim"} style={{ textAlign: "center" }}>
                      {s.open ? "open" : "closed"}
                    </td>
                    <td className="dim mono" style={{ textAlign: "right" }}>
                      {s.frames?.length ?? 0}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {sessions.length === 0 && (
              <div className="table-empty-fill">
                <EmptyState icon="radio" title="No WebSocket Traffic">
                  Connect to a WebSocket endpoint through the proxy to inspect frames live.
                </EmptyState>
              </div>
            )}
          </div>
        </div>
      }
      second={
        sel ? (
          <ResizableSplit
            direction="vertical"
            storageKey="ws.framesplit"
            initialSize={55}
            first={
              <div className="split-v" style={{ width: "100%", height: "100%" }}>
                <div className="toolbar" style={{ gap: 8 }}>
                  <span className="mono grow" title={sel.url} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {sel.url}
                  </span>
                  <span className={sel.open ? "pill status-2" : "pill dim"}>
                    {sel.open ? "OPEN" : "CLOSED"}
                  </span>
                  <button onClick={() => exportSession(sel)}>Export Frames</button>
                  <Tooltip content="Filter direction">
                    <SelectMenu
                      ariaLabel="Filter direction"
                      value={dirFilter}
                      onChange={(val) => setDirFilter(val as "all" | "client" | "server")}
                      options={[
                        { value: "all", label: "All frames" },
                        { value: "client", label: "Client to Server" },
                        { value: "server", label: "Server to Client" },
                      ]}
                    />
                  </Tooltip>
                  <input
                    placeholder="Search frames…"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    style={{ width: 140 }}
                  />
                </div>
                <div className="table-scroll-container">
                  <table className="results-table" style={{ width: "100%", tableLayout: "fixed" }}>
                    <thead>
                      <tr>
                        <th style={{ width: 110 }}>Direction</th>
                        <th style={{ width: 75 }}>Opcode</th>
                        <th style={{ width: 65, textAlign: "right" }}>Bytes</th>
                        <th style={{ overflow: "hidden", textOverflow: "ellipsis" }}>Payload</th>
                      </tr>
                    </thead>
                    <tbody>
                      {frames.map((f, i) => (
                        <tr
                          key={i}
                          className={selFrame === f ? "sel" : ""}
                          onClick={() => setSelFrame(f)}
                          style={{ cursor: "pointer" }}
                        >
                          <td style={{ fontWeight: 600, color: f.direction === "client->server" ? "var(--accent)" : "var(--ok)", whiteSpace: "nowrap" }}>
                            {f.direction === "client->server" ? "To Server" : "From Server"}
                          </td>
                          <td className="mono" style={{ whiteSpace: "nowrap" }}>{f.opcode}</td>
                          <td className="dim mono" style={{ textAlign: "right", whiteSpace: "nowrap" }}>{f.length}</td>
                          <td className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {f.isText ? f.text : <span className="dim">(binary)</span>}
                          </td>
                        </tr>
                      ))}
                      {frames.length === 0 && (
                        <tr>
                          <td colSpan={4} className="empty">
                            No frames matched the filter.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            }
            second={
              selFrame ? (
                <div className="split-v msg" style={{ width: "100%", height: "100%" }}>
                  <div className="msg-head row" style={{ gap: 8 }}>
                    <span>
                      Frame Inspector ({selFrame.direction === "client->server" ? "Client to Server" : "Server to Client"}) — {selFrame.opcode}
                    </span>
                    <span className="grow" />
                    <div className="row" style={{ gap: 4 }}>
                      <button
                        className={formatView === "text" ? "primary" : ""}
                        style={{ padding: "2px 8px", fontSize: 11 }}
                        onClick={() => setFormatView("text")}
                      >
                        Text
                      </button>
                      <button
                        className={formatView === "json" ? "primary" : ""}
                        style={{ padding: "2px 8px", fontSize: 11 }}
                        onClick={() => setFormatView("json")}
                      >
                        JSON
                      </button>
                      <button
                        className={formatView === "hex" ? "primary" : ""}
                        style={{ padding: "2px 8px", fontSize: 11 }}
                        onClick={() => setFormatView("hex")}
                      >
                        Hex
                      </button>
                      <button
                        className={formatView === "protobuf" ? "primary" : ""}
                        style={{ padding: "2px 8px", fontSize: 11 }}
                        onClick={() => setFormatView("protobuf")}
                      >
                        Protobuf
                      </button>
                    </div>
                    <span className="dim" style={{ marginLeft: 6 }}>{selFrame.length} bytes</span>
                    {selFrame.truncated && <span className="dim">Captured first 64 KiB</span>}
                    <button disabled={selFrame.truncated} onClick={() => useFrameForReplay(selFrame)}>Use in Composer</button>
                    <button
                      className="icon-btn"
                      onClick={() => copyPayload(selFrame.isText ? selFrame.text : selFrame.dataBase64 || "")}
                      disabled={!selFrame.text && !selFrame.dataBase64}
                      title={selFrame.isText ? "Copy payload" : "Copy base64 payload"}
                    >
                      <Icon name="copy" size={13} />
                    </button>
                  </div>
                  <LazyCodeEditor
                    value={renderFormattedPayload(selFrame)}
                    language={formatView === "json" ? "json" : "plain"}
                    wordWrap={formatView === "hex" ? false : undefined}
                    ariaLabel="Frame payload"
                  />
                  {formatView === "hex" && (
                    <div className="toolbar" style={{ gap: 6, borderTop: "1px solid var(--border)" }}>
                      <span className="dim" style={{ fontSize: 11 }}>Binary Hex Patch:</span>
                      <input
                        className="mono grow"
                        value={hexPatchDraft}
                        onChange={(e) => setHexPatchDraft(e.target.value)}
                        placeholder={Array.from(frameBytes(selFrame).slice(0, 24), (b) => b.toString(16).padStart(2, "0")).join(" ")}
                        style={{ fontSize: 11 }}
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const hex = Array.from(frameBytes(selFrame), (b) => b.toString(16).padStart(2, "0")).join(" ");
                          setHexPatchDraft(hex);
                        }}
                      >
                        Load Frame Hex
                      </button>
                      <button type="button" className="primary" onClick={applyHexPatchToComposer}>
                        Patch → Binary Composer
                      </button>
                    </div>
                  )}
                  <div className="toolbar" style={{ gap: 8 }}>
                    <b>Send frame</b>
                    <SelectMenu
                      ariaLabel="Replay frame opcode"
                      value={replayOpcode}
                      onChange={(val) => setReplayOpcode(val as "text" | "binary")}
                      options={[
                        { value: "text", label: "Text" },
                        { value: "binary", label: "Binary (base64)" },
                      ]}
                    />
                    <Tooltip content="Toggle batch WebSocket payload fuzzer">
                      <button
                        className={fuzzerOpen ? "primary" : ""}
                        onClick={() => setFuzzerOpen((v) => !v)}
                      >
                        WS Fuzzer
                      </button>
                    </Tooltip>
                    <span className="grow" />
                    {fuzzerOpen ? (
                      <button className="primary" disabled={!sel.open || fuzzBusy} onClick={sendWSFuzzBatch}>
                        {fuzzBusy ? "Fuzzing..." : "Run WS Batch"}
                      </button>
                    ) : (
                      <button className="primary" disabled={!sel.open || replayBusy} onClick={sendReplay}>Send to Server</button>
                    )}
                  </div>
                  {fuzzerOpen ? (
                    <div className="split-v" style={{ gap: 6, padding: 8 }}>
                      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                        <label className="row" style={{ gap: 6, fontSize: 11.5 }}>
                          <span className="dim">Delay (ms):</span>
                          <input
                            type="number"
                            min={0}
                            value={fuzzDelay}
                            onChange={(e) => setFuzzDelay(Math.max(0, Number(e.target.value) || 0))}
                            style={{ width: 70 }}
                          />
                        </label>
                        <label className="row" style={{ gap: 5, fontSize: 11.5 }}>
                          <input
                            type="checkbox"
                            checked={fuzzTemplateMode}
                            onChange={(e) => setFuzzTemplateMode(e.target.checked)}
                          />
                          <span>§Template§ mode</span>
                        </label>
                        <span className="dim" style={{ fontSize: 11 }}>
                          {fuzzTemplateMode ? "Replaces §...§ markers in template with each line" : "One frame payload per line"}
                        </span>
                      </div>
                      {fuzzTemplateMode && (
                        <input
                          className="mono"
                          value={fuzzTemplate}
                          onChange={(e) => setFuzzTemplate(e.target.value)}
                          placeholder='{"action":"§fuzz§"}'
                          style={{ fontSize: 11.5 }}
                        />
                      )}
                      <textarea
                        className="mono pane"
                        rows={4}
                        value={fuzzList}
                        onChange={(e) => setFuzzList(e.target.value)}
                        style={{ padding: 6 }}
                      />
                    </div>
                  ) : (
                    <div style={{ height: 110, margin: 8, display: "flex", border: "1px solid var(--border)", borderRadius: "var(--radius-sm)", overflow: "hidden" }}>
                      <LazyCodeEditor
                        value={replayPayload}
                        editable
                        language={replayOpcode === "text" ? "json" : "plain"}
                        wordWrap
                        editLineEndings="lf"
                        ariaLabel="WebSocket frame payload"
                        placeholder={replayOpcode === "text" ? "Frame text" : "Base64 frame bytes"}
                        onChange={setReplayPayload}
                      />
                    </div>
                  )}
                </div>
              ) : (
                <EmptyState icon="radio" title="Select a Frame">
                  Click any frame row above to inspect its formatted payload in Raw, JSON, or Hex format.
                </EmptyState>
              )
            }
          />
        ) : (
          <EmptyState icon="radio" title="Select a Connection">
            Choose an active or historical WebSocket connection on the left to review captured message frames.
          </EmptyState>
        )
      }
    />
  );
}
