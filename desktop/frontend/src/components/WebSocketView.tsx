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
  const [selFrameId, setSelFrameId] = useState<number | null>(null);
  const [filter, setFilter] = useState("");
  const [dirFilter, setDirFilter] = useState<"all" | "client" | "server">("all");
  const [opcodeFilter, setOpcodeFilter] = useState<"all" | "text" | "binary" | "control">("all");
  const [formatView, setFormatView] = useState<"text" | "json" | "protocol" | "hex" | "protobuf">("text");
  const [keepalive, setKeepalive] = useState(false);
  const [burstCount, setBurstCount] = useState(10);
  const [replayOpcode, setReplayOpcode] = useState<"text" | "binary">("text");
  const [replayPayload, setReplayPayload] = useState("");
  const [replayBusy, setReplayBusy] = useState(false);
  const [wsIntercept, setWsIntercept] = useState(false);
  const [heldFrames, setHeldFrames] = useState<HeldWSView[]>([]);
  const [heldDraft, setHeldDraft] = useState("");
  const [heldOpcode, setHeldOpcode] = useState<"text" | "binary">("text");
  const [fuzzerOpen, setFuzzerOpen] = useState(false);
  const [fuzzTemplateMode, setFuzzTemplateMode] = useState(false);
  const [fuzzTemplate, setFuzzTemplate] = useState('{"message":"{{PAYLOAD}}"}');
  const [fuzzList, setFuzzList] = useState("{\"ping\":1}\n{\"admin\":true}\n{\"id\":-1}");
  const [fuzzDelay, setFuzzDelay] = useState(50);
  const [fuzzBusy, setFuzzBusy] = useState(false);
  const [hexPatchDraft, setHexPatchDraft] = useState("");
  const [showHandshake, setShowHandshake] = useState(false);
  const [connectURL, setConnectURL] = useState("");
  const [connecting, setConnecting] = useState(false);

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
  const selFrame: WSFrameView | null = sel && selFrameId !== null ? (sel.frames?.find((f) => f.id === selFrameId) ?? null) : null;

  useEffect(() => {
    if (!keepalive || !sel?.open) return;
    const t = setInterval(() => {
      void api.sendWSFrame(sel.id, "ping", "").catch(() => {});
    }, 20000);
    return () => clearInterval(t);
  }, [keepalive, sel?.id, sel?.open]);

  // Filter frames
  const frames = (sel?.frames ?? []).filter((f) => {
    if (dirFilter === "client" && f.direction !== "client->server") return false;
    if (dirFilter === "server" && f.direction !== "server->client") return false;
    if (opcodeFilter === "text" && f.opcode !== "text") return false;
    if (opcodeFilter === "binary" && f.opcode !== "binary") return false;
    if (opcodeFilter === "control" && f.opcode !== "ping" && f.opcode !== "pong" && f.opcode !== "close") return false;
    if (!filter) return true;
    const q = filter.toLowerCase();
    return (f.text || "").toLowerCase().includes(q) || f.opcode.toLowerCase().includes(q) || (f.note || "").toLowerCase().includes(q);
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

  const encodeComposerPayload = () => {
    if (replayOpcode === "text") {
      const bytes = new TextEncoder().encode(replayPayload);
      if (bytes.length > 65536) throw new Error("Payload exceeds 64 KiB");
      return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
    }
    const encoded = replayPayload.replace(/\s/g, "");
    if (encoded.length > 90000) throw new Error("Payload exceeds 64 KiB");
    atob(encoded);
    return encoded;
  };

  const sendReplay = async () => {
    if (!sel || !sel.open || replayBusy) return;
    try {
      const encoded = encodeComposerPayload();
      setReplayBusy(true);
      await api.sendWSFrame(sel.id, replayOpcode, encoded);
      notify("Frame sent to server.", "ok");
    } catch (error) { notify(String(error), "error"); }
    finally { setReplayBusy(false); }
  };

  const sendBurst = async () => {
    if (!sel || !sel.open || replayBusy) return;
    try {
      const encoded = encodeComposerPayload();
      setReplayBusy(true);
      const sent = await api.sendWSBurst(sel.id, replayOpcode, encoded, burstCount);
      notify(`Race burst sent ${sent}/${burstCount} concurrent frames.`, "ok");
    } catch (error) { notify(String(error), "error"); }
    finally { setReplayBusy(false); }
  };

  const renderFormattedPayload = (frame: WSFrameView) => {
    const text = frame.text || "";
    if (formatView === "protocol") {
      const trimmed = text.replace(/\x1e$/, "");
      // Socket.IO / Engine.IO framing: e.g. 42["event",{...}] or 42/ns,["event",{...}]
      const sio = trimmed.match(/^(\d+)([^[\{]*)(.*)$/s);
      if (sio && (sio[3].startsWith("[") || sio[3].startsWith("{"))) {
        try {
          const parsed = JSON.parse(sio[3]);
          return `Protocol: Socket.IO / Engine.IO (code ${sio[1]}${sio[2] ? `, ns ${sio[2]}` : ""})\n\n${JSON.stringify(parsed, null, 2)}`;
        } catch {}
      }
      // GraphQL-WS or SignalR JSON
      try {
        const obj = JSON.parse(trimmed);
        if (obj && typeof obj === "object") {
          if (typeof obj.type === "string" && (obj.payload !== undefined || obj.id !== undefined)) {
            return `Protocol: GraphQL-WS (type: ${obj.type}${obj.id ? `, id: ${obj.id}` : ""})\n\n${JSON.stringify(obj, null, 2)}`;
          }
          if (typeof obj.target === "string" && Array.isArray(obj.arguments)) {
            return `Protocol: SignalR (target: ${obj.target})\n\n${JSON.stringify(obj, null, 2)}`;
          }
        }
        return JSON.stringify(obj, null, 2);
      } catch {
        return text;
      }
    }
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
    try {
      await api.dropHeldWSFrame(currentHeld.id);
      setHeldFrames((prev) => prev.slice(1));
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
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
        <div className="split-v wh100">
          <div className="toolbar">
            <Icon name="radio" size={14} />
            <b>WebSocket sessions</b>
            <span className="grow" />
            <input
              value={connectURL}
              onChange={(e) => setConnectURL(e.target.value)}
              placeholder="ws:// or wss:// endpoint"
              style={{ width: 220, maxWidth: "100%", minWidth: 0 }}
              aria-label="WebSocket endpoint to connect"
            />
            <button
              disabled={!connectURL.trim() || connecting}
              onClick={async () => {
                setConnecting(true);
                try {
                  const id = await api.connectWebSocket(connectURL.trim(), {});
                  notify(`Connected: WebSocket session #${id}`, "ok");
                  setConnectURL("");
                  await refresh();
                } catch (e: any) {
                  notify(String(e?.message ?? e), "error");
                } finally {
                  setConnecting(false);
                }
              }}
              title="Open a VEXAR-initiated WebSocket connection to this endpoint"
            >
              {connecting ? "Connecting…" : "Connect"}
            </button>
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
          {heldFrames.length > 1 && (
            <div className="pane pad col g4 bb bg-e2" style={{ maxHeight: 150, overflow: "auto" }}>
              <b className="fs11">Held queue ({heldFrames.length})</b>
              {heldFrames.map((h) => (
                <div key={h.id} className="row g6 fs11">
                  <span className="mono grow trunc" title={h.text || h.dataBase64}>
                    #{h.id} {h.direction} · {h.opcode} · {h.sessionId}
                  </span>
                  <button className="fs11" onClick={() => { setHeldFrames((prev) => [h, ...prev.filter((x) => x.id !== h.id)]); }}>Edit</button>
                  <button className="fs11" onClick={async () => { try { await api.dropHeldWSFrame(h.id); setHeldFrames((prev) => prev.filter((x) => x.id !== h.id)); } catch (e: any) { notify(String(e?.message ?? e), "error"); } }}>Drop</button>
                </div>
              ))}
            </div>
          )}
          {currentHeld && (
            <div className="pane pad col g6 bb bg-e2">
              <div className="row wrap row-bet g6">
                <strong className="fs115">Held WS Frame ({currentHeld.direction}) [{heldFrames.length}]</strong>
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
              <div className="editor-box br4" style={{ height: 96 }}>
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
              <div className="row g6">
                <button className="primary" onClick={forwardHeldWS}>Forward</button>
                <button className="danger" onClick={dropHeldWS}>Drop</button>
              </div>
            </div>
          )}
          <div className="table-scroll-container">
            <table className="hist-table ws-sessions-table w100 mw0" style={{ tableLayout: "fixed" }}>
              <thead>
                <tr>
                  <th className="oh" style={{ textOverflow: "ellipsis" }}>Host</th>
                  <th style={{ width: 120 }}>Path</th>
                  <th className="tac" style={{ width: 62 }}>State</th>
                  <th className="tar" style={{ width: 56 }}>Frames</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr
                    key={s.id}
                    className={selId === s.id ? "sel" : ""}
                    onClick={() => {
                      setSelId(s.id);
                      setSelFrameId(s.frames?.[0]?.id ?? null);
                    }}
                  >
                    <td className="trunc" title={s.url}>#{s.id} {s.host}</td>
                    <td className="mono trunc dim" title={s.url}>{(() => { try { return new URL(s.url).pathname; } catch { return s.url; } })()}</td>
                    <td className={`${s.open ? "status-2" : "dim"} tac`}>{s.open ? "open" : "closed"}</td>
                    <td className="dim mono tar">{s.frames?.length ?? 0}</td>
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
            initialSize={62}
            first={
              <div className="split-v wh100">
                <div className="toolbar g8">
                  <span className="mono grow trunc" title={sel.url}>{sel.url}</span>
                  <span className={sel.open ? "pill status-2" : "pill dim"}>
                    {sel.open ? "OPEN" : "CLOSED"}
                  </span>
                  <button onClick={() => exportSession(sel)}>Export Frames</button>
                  <button
                    onClick={async () => {
                      try {
                        await api.disconnectWebSocket(sel.id);
                        notify(`Disconnected WebSocket session #${sel.id}`, "ok");
                        await refresh();
                      } catch (e: any) {
                        notify(String(e?.message ?? e), "error");
                      }
                    }}
                    title="Close this connection if VEXAR opened it"
                  >
                    Disconnect
                  </button>
                  <button
                    className={showHandshake ? "primary" : ""}
                    onClick={() => setShowHandshake((v) => !v)}
                    title="Show the upgrade request as sent upstream and the server response"
                  >
                    Handshake
                  </button>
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
                  <Tooltip content="Filter opcode">
                    <SelectMenu
                      ariaLabel="Filter opcode"
                      value={opcodeFilter}
                      onChange={(val) => setOpcodeFilter(val as "all" | "text" | "binary" | "control")}
                      options={[
                        { value: "all", label: "All opcodes" },
                        { value: "text", label: "Text" },
                        { value: "binary", label: "Binary" },
                        { value: "control", label: "Ping / Pong / Close" },
                      ]}
                    />
                  </Tooltip>
                  <button
                    className={keepalive ? "primary" : ""}
                    disabled={!sel.open}
                    onClick={() => setKeepalive((v) => !v)}
                    title="Send automatic WebSocket Ping every 20s to keep authenticated sessions alive"
                  >
                    {keepalive ? "Keepalive: ON" : "Keepalive"}
                  </button>
                  <button
                    disabled={!sel.open}
                    onClick={() => void api.sendWSFrame(sel.id, "ping", "").then(() => notify("Ping sent.", "ok")).catch((e: any) => notify(String(e?.message ?? e), "error"))}
                    title="Send a single WebSocket Ping frame"
                  >
                    Ping
                  </button>
                  <input
                    placeholder="Search frames…"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    style={{ width: 140, maxWidth: "100%", minWidth: 0 }}
                  />
                </div>
                <div className="table-scroll-container">
                  <table className="results-table w100" style={{ tableLayout: "fixed" }}>
                    <thead>
                      <tr>
                        <th style={{ width: 40 }}>#</th>
                        <th style={{ width: 100 }}>Direction</th>
                        <th style={{ width: 130 }}>Opcode</th>
                        <th className="tar" style={{ width: 60 }}>Bytes</th>
                        <th className="oh" style={{ textOverflow: "ellipsis" }}>Payload</th>
                      </tr>
                    </thead>
                    <tbody>
                      {frames.map((f, i) => (
                        <tr
                          key={f.id || i}
                          className={`cp${selFrame?.id === f.id ? " sel" : ""}`}
                          onClick={() => setSelFrameId(f.id)}
                        >
                          <td className="dim mono nw">{f.id || i}</td>
                          <td className="fw6 nw" style={{ color: f.direction === "client->server" ? "var(--accent)" : "var(--ok)" }}>
                            {f.direction === "client->server" ? "To Server" : "From Server"}
                          </td>
                          <td className="mono nw">
                            {f.opcode}
                            {f.compressed && <span className="pill fs10 ml6" title="Per-message deflate (decompressed for display)">deflate</span>}
                          </td>
                          <td className="dim mono tar nw">{f.length}</td>
                          <td className="mono trunc">
                            {f.isText ? f.text : <span className="dim">(binary)</span>}
                          </td>
                        </tr>
                      ))}
                      {frames.length === 0 && (
                        <tr>
                          <td colSpan={5} className="empty">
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
              showHandshake && sel ? (
                <div className="split-v msg wh100">
                  <div className="msg-head row g8">
                    <span>WebSocket Handshake (#{sel.id})</span>
                    <span className="grow" />
                    <button
                      className="btn-xs"
                      disabled={!sel.handshakeRequest}
                      title="Open a new connection reusing this handshake's URL and headers"
                      onClick={() => {
                        const lines = (sel.handshakeRequest || "").split(/\r?\n/);
                        const target = (lines[0] || "").match(/^[A-Z]+ (\S+) /);
                        const hostLine = lines.find((l) => /^host:/i.test(l)) || "";
                        const hostColon = hostLine.indexOf(":");
                        const hostHeader = hostColon >= 0 ? hostLine.slice(hostColon + 1).trim() : "";
                        const headers: Record<string, string> = {};
                        for (const line of lines.slice(1)) {
                          const i = line.indexOf(":");
                          if (i <= 0) continue;
                          const k = line.slice(0, i).trim();
                          const v = line.slice(i + 1).trim();
                          if (/^(host|upgrade|connection|sec-websocket-(key|version|extensions|protocol))$/i.test(k)) continue;
                          if (k && v) headers[k] = v;
                        }
                        if (!target || !hostHeader) {
                          notify("Handshake request is incomplete.", "error");
                          return;
                        }
                        const scheme = sel.url.startsWith("wss") ? "wss" : "ws";
                        api
                          .connectWebSocket(`${scheme}://${hostHeader}${target[1]}`, headers)
                          .then(async (id) => {
                            notify(`Connected: WebSocket session #${id}`, "ok");
                            await refresh();
                          })
                          .catch((e: any) => notify(String(e?.message ?? e), "error"));
                      }}
                    >
                      Reconnect with this request
                    </button>
                    <button className="btn-xs" onClick={() => setShowHandshake(false)}>Close</button>
                  </div>
                  <div className="toolbar bg-e2"><b>Request - as sent upstream (after Match &amp; Replace)</b></div>
                  <pre className="m0 p8 fs11 pre-wrap wb-all" style={{ maxHeight: "35%", overflow: "auto" }}>{sel.handshakeRequest || "(not captured for this session - it predates handshake logging)"}</pre>
                  <div className="toolbar bg-e2 bt"><b>Server response</b></div>
                  <pre className="m0 p8 fs11 pre-wrap wb-all" style={{ maxHeight: "35%", overflow: "auto" }}>{sel.handshakeResponse || "(not captured)"}</pre>
                </div>
              ) : selFrame ? (
                <div className="split-v msg wh100">
                  <div className="msg-head row g8">
                    <span>
                      Frame Inspector ({selFrame.direction === "client->server" ? "Client to Server" : "Server to Client"}) — {selFrame.opcode}
                    </span>
                    <span className="grow" />
                    <div className="row g4">
                      {([
                        ["text", "Text"],
                        ["json", "JSON"],
                        ["protocol", "Protocol"],
                        ["hex", "Hex"],
                        ["protobuf", "Protobuf"],
                      ] as const).map(([m, label]) => (
                        <button key={m} className={`btn-xs${formatView === m ? " primary" : ""}`} onClick={() => setFormatView(m)}>
                          {label}
                        </button>
                      ))}
                    </div>
                    <span className="dim ml6">{selFrame.length} bytes</span>
                    {selFrame.compressed && <span className="pill fs10" title="Per-message deflate; shown decompressed">compressed</span>}
                    {selFrame.truncated && <span className="dim">Captured first 64 KiB</span>}
                    <button disabled={selFrame.truncated} onClick={() => useFrameForReplay(selFrame)}>Use in Composer</button>
                    <button
                      disabled={selFrame.truncated || !sel?.open}
                      title={sel?.open ? "Send this frame exactly as captured" : "Session is closed"}
                      onClick={async () => {
                        try {
                          let b64 = selFrame.dataBase64 || "";
                          if (selFrame.compressed && selFrame.isText && selFrame.text) {
                            const bytes = new TextEncoder().encode(selFrame.text);
                            b64 = btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
                          } else if (!b64 && selFrame.text) {
                            const bytes = new TextEncoder().encode(selFrame.text);
                            b64 = btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
                          }
                          const op = selFrame.opcode === "ping" || selFrame.opcode === "pong" ? selFrame.opcode : selFrame.isText ? "text" : "binary";
                          await api.sendWSFrame(sel!.id, op, b64);
                          notify("Captured frame replayed.", "ok");
                        } catch (e: any) { notify(String(e?.message ?? e), "error"); }
                      }}
                    >
                      Replay Frame
                    </button>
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
                    <div className="toolbar g6 bt">
                      <span className="dim fs11">Binary Hex Patch:</span>
                      <input
                        className="mono grow fs11"
                        value={hexPatchDraft}
                        onChange={(e) => setHexPatchDraft(e.target.value)}
                        placeholder={Array.from(frameBytes(selFrame).slice(0, 24), (b) => b.toString(16).padStart(2, "0")).join(" ")}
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
                  <div className="toolbar g8">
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
                      <div className="row g6">
                        <input
                          type="number"
                          min={2}
                          max={50}
                          value={burstCount}
                          onChange={(e) => setBurstCount(Math.max(2, Math.min(50, Number(e.target.value) || 10)))}
                          style={{ width: 54 }}
                          title="Concurrent race burst frame count (2-50)"
                        />
                        <button disabled={!sel.open || replayBusy} onClick={sendBurst} title="Send N concurrent barrier-synced frames for WebSocket race testing">
                          Burst ({burstCount}×)
                        </button>
                        <button className="primary" disabled={!sel.open || replayBusy} onClick={sendReplay}>Send to Server</button>
                      </div>
                    )}
                  </div>
                  {fuzzerOpen ? (
                    <div className="split-v g6 p8">
                      <div className="row wrap g8">
                        <label className="row g6 fs115">
                          <span className="dim">Delay (ms):</span>
                          <input
                            type="number"
                            min={0}
                            value={fuzzDelay}
                            onChange={(e) => setFuzzDelay(Math.max(0, Number(e.target.value) || 0))}
                            style={{ width: 70 }}
                          />
                        </label>
                        <label className="row g5 fs115">
                          <input
                            type="checkbox"
                            checked={fuzzTemplateMode}
                            onChange={(e) => setFuzzTemplateMode(e.target.checked)}
                          />
                          <span>Templated fuzz</span>
                        </label>
                        <span className="dim fs11">
                          {fuzzTemplateMode ? "Replaces {{PAYLOAD}} or §...§ in the template with each line" : "One frame payload per line"}
                        </span>
                      </div>
                      {fuzzTemplateMode && (
                        <input
                          className="mono fs115"
                          value={fuzzTemplate}
                          onChange={(e) => setFuzzTemplate(e.target.value)}
                          placeholder='{"message":"{{PAYLOAD}}"}'
                        />
                      )}
                      <textarea
                        className="mono pane p6"
                        rows={4}
                        value={fuzzList}
                        onChange={(e) => setFuzzList(e.target.value)}
                      />
                    </div>
                  ) : (
                    <div className="editor-box m8" style={{ height: 110 }}>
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
