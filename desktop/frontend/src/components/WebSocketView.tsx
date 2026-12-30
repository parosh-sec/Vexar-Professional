import { useEffect, useMemo, useState } from "react";
import { api, copyText, downloadFile, HeldWSView, hostOf, matchesTarget, on, WSFrameView, WSSession } from "../lib/api";
import { base64Encode, decodeProtobufWire, toHexDump } from "../lib/codec";
import { promptDialog } from "../lib/dialogs";
import { notify, runToast } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import SortableTh from "./SortableTh";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import Tooltip from "./Tooltip";

const wsPathOf = (rawUrl: string) => {
  try { return new URL(rawUrl).pathname; } catch { return rawUrl; }
};
const wsTime = (at?: string) => {
  if (!at) return "—";
  const d = new Date(at);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString();
};

export default function WebSocketView() {
  const actions = useWorkbenchActions();
  const [sessions, setSessions] = useState<WSSession[]>([]);
  const [selId, setSelId] = useState<number | null>(null);
  const [selFrameId, setSelFrameId] = useState<number | null>(null);
  const [sessionFilter, setSessionFilter] = useState("");
  const [sessionSort, setSessionSort] = useState<{ key: string; dir: "asc" | "desc" }>({ key: "id", dir: "desc" });
  const [frameCtx, setFrameCtx] = useState<{ x: number; y: number; frame: WSFrameView } | null>(null);
  const [filter, setFilter] = useState("");
  const [filterRegex, setFilterRegex] = useState(false);
  const [filterNeg, setFilterNeg] = useState(false);
  const [filterCase, setFilterCase] = useState(false);
  const [annotationFilter, setAnnotationFilter] = useState<"all" | "highlighted" | "noted">("all");
  const [inScopeOnly, setInScopeOnly] = useState(false);
  const [scopeHosts, setScopeHosts] = useState<string[]>([]);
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
  const [connectOptsOpen, setConnectOptsOpen] = useState(false);
  const [connectSubprotocol, setConnectSubprotocol] = useState("");
  const [connectHeadersText, setConnectHeadersText] = useState("");
  const [connecting, setConnecting] = useState(false);

  const refresh = async () => {
    const list = await api.getWSSessions();
    setSessions(list);
  };

  useEffect(() => {
    refresh();
    api.getWSIntercept().then(setWsIntercept).catch(() => {});
    api.getPendingWSFrames().then(setHeldFrames).catch(() => {});
    api.getScope().then((sc) => setScopeHosts(sc.hosts || [])).catch(() => {});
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

  const visibleSessions = useMemo(() => {
    const q = sessionFilter.trim().toLowerCase();
    const list = sessions.filter((s) => {
      if (inScopeOnly && scopeHosts.length > 0 && !matchesTarget(hostOf(s.host), scopeHosts)) return false;
      if (q && !`${s.id} ${s.host} ${s.url}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const dir = sessionSort.dir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      switch (sessionSort.key) {
        case "host": return a.host.localeCompare(b.host) * dir;
        case "path": return wsPathOf(a.url).localeCompare(wsPathOf(b.url)) * dir;
        case "state": return (Number(a.open) - Number(b.open)) * dir;
        case "frames": return ((a.frames?.length ?? 0) - (b.frames?.length ?? 0)) * dir;
        default: return (a.id - b.id) * dir;
      }
    });
    return list;
  }, [sessions, sessionFilter, sessionSort, inScopeOnly, scopeHosts]);

  const toggleSessionSort = (key: string) =>
    setSessionSort((p) => (p.key === key ? { key, dir: p.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));

  useEffect(() => {
    if (!keepalive || !sel?.open) return;
    const t = setInterval(() => {
      void api.sendWSFrame(sel.id, "ping", "").catch(() => {});
    }, 20000);
    return () => clearInterval(t);
  }, [keepalive, sel?.id, sel?.open]);

  // Filter frames
  const compiledRegex = useMemo(() => {
    if (!filter || !filterRegex) return null;
    try { return new RegExp(filter, filterCase ? "" : "i"); } catch { return null; }
  }, [filter, filterRegex, filterCase]);

  const frames = (sel?.frames ?? []).filter((f) => {
    if (dirFilter === "client" && f.direction !== "client->server") return false;
    if (dirFilter === "server" && f.direction !== "server->client") return false;
    if (opcodeFilter === "text" && f.opcode !== "text") return false;
    if (opcodeFilter === "binary" && f.opcode !== "binary") return false;
    if (opcodeFilter === "control" && f.opcode !== "ping" && f.opcode !== "pong" && f.opcode !== "close") return false;
    if (annotationFilter === "highlighted" && !f.highlight) return false;
    if (annotationFilter === "noted" && !f.note) return false;
    if (!filter) return true;
    const hay = `${f.text || ""}\n${f.opcode}\n${f.note || ""}`;
    let hit = false;
    if (filterRegex) {
      hit = compiledRegex ? compiledRegex.test(hay) : false;
    } else if (filterCase) {
      hit = hay.includes(filter);
    } else {
      hit = hay.toLowerCase().includes(filter.toLowerCase());
    }
    return filterNeg ? !hit : hit;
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
      if (new TextEncoder().encode(replayPayload).length > 65536) throw new Error("Payload exceeds 64 KiB");
      return base64Encode(replayPayload);
    }
    const encoded = replayPayload.replace(/\s/g, "");
    if (encoded.length > 90000) throw new Error("Payload exceeds 64 KiB");
    atob(encoded);
    return encoded;
  };

  const dispatchReplay = async (burst: boolean) => {
    if (!sel || !sel.open || replayBusy) return;
    setReplayBusy(true);
    await runToast(async () => {
      const encoded = encodeComposerPayload();
      if (burst) {
        const sent = await api.sendWSBurst(sel.id, replayOpcode, encoded, burstCount);
        notify(`Race burst sent ${sent}/${burstCount} concurrent frames.`, "ok");
      } else {
        await api.sendWSFrame(sel.id, replayOpcode, encoded);
        notify("Frame sent to server.", "ok");
      }
    });
    setReplayBusy(false);
  };
  const sendReplay = () => dispatchReplay(false);
  const sendBurst = () => dispatchReplay(true);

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

  const forwardHeldWS = () => {
    if (!currentHeld) return Promise.resolve();
    const b64 = heldOpcode === "text" ? base64Encode(heldDraft) : heldDraft.replace(/\s/g, "");
    return runToast(async () => {
      await api.forwardHeldWSFrame(currentHeld.id, heldOpcode, b64);
      setHeldFrames((prev) => prev.slice(1));
    });
  };

  const dropHeldWS = () => !currentHeld ? Promise.resolve() : runToast(async () => {
    await api.dropHeldWSFrame(currentHeld.id);
    setHeldFrames((prev) => prev.slice(1));
  });

  const sendWSFuzzBatch = async () => {
    if (!sel || !sel.open || fuzzBusy) return;
    const list = fuzzList.split(/\r?\n/).filter(Boolean);
    if (!list.length) return;
    setFuzzBusy(true);
    await runToast(async () => {
      const count = fuzzTemplateMode
        ? await api.sendWSBatchFuzz(sel.id, replayOpcode, fuzzTemplate, list, fuzzDelay)
        : await api.sendWSBatch(sel.id, replayOpcode, list, fuzzDelay);
      notify(`Sent ${count} WebSocket frames.`, "ok");
    });
    setFuzzBusy(false);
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
    const b64 = base64Encode(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
    setReplayOpcode("binary");
    setReplayPayload(b64);
    notify(`Loaded ${bytes.length} patched binary bytes into Composer.`, "ok");
  };

  return (
    <>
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
              className={connectOptsOpen ? "primary" : ""}
              onClick={() => setConnectOptsOpen((v) => !v)}
              title="Custom upgrade headers and Sec-WebSocket-Protocol"
            >
              Headers
            </button>
            <button
              disabled={!connectURL.trim() || connecting}
              onClick={async () => {
                setConnecting(true);
                await runToast(async () => {
                  const hdrs: Record<string, string> = {};
                  for (const line of connectHeadersText.split(/\r?\n/)) {
                    const i = line.indexOf(":");
                    if (i > 0) {
                      const k = line.slice(0, i).trim();
                      const v = line.slice(i + 1).trim();
                      if (k && v) hdrs[k] = v;
                    }
                  }
                  if (connectSubprotocol.trim()) {
                    hdrs["Sec-WebSocket-Protocol"] = connectSubprotocol.trim();
                  }
                  const id = await api.connectWebSocket(connectURL.trim(), hdrs);
                  setConnectURL("");
                  setConnectOptsOpen(false);
                  await refresh();
                  notify(`Connected: WebSocket session #${id}`, "ok");
                });
                setConnecting(false);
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
            <button
              className={inScopeOnly ? "primary" : ""}
              onClick={() => setInScopeOnly((v) => !v)}
              title="Show only WebSocket sessions matching active Target Scope"
            >
              In-Scope
            </button>
            <input
              type="search"
              placeholder="Filter sessions…"
              value={sessionFilter}
              onChange={(e) => setSessionFilter(e.target.value)}
              style={{ width: 150, maxWidth: "100%", minWidth: 90 }}
              aria-label="Filter WebSocket sessions"
            />
          </div>
          {connectOptsOpen && (
            <div className="pad col g6 bb bg-e2" style={{ flexShrink: 0 }}>
              <div className="row wrap g8">
                <label className="field grow">
                  Sec-WebSocket-Protocol
                  <input
                    className="mono"
                    value={connectSubprotocol}
                    onChange={(e) => setConnectSubprotocol(e.target.value)}
                    placeholder="e.g. graphql-ws, json"
                  />
                </label>
              </div>
              <label className="field">
                Custom Upgrade Headers (Name: Value per line)
                <textarea
                  rows={3}
                  className="mono"
                  value={connectHeadersText}
                  onChange={(e) => setConnectHeadersText(e.target.value)}
                  placeholder={"Authorization: Bearer ...\nCookie: session=...\nOrigin: https://target.example"}
                />
              </label>
            </div>
          )}
          {heldFrames.length > 1 && (
            <div className="pad col g4 bb bg-e2" style={{ maxHeight: 150, overflow: "auto", flexShrink: 0 }}>
              <b className="fs11">Held queue ({heldFrames.length})</b>
              {heldFrames.map((h) => (
                <div key={h.id} className="row g6 fs11">
                  <span className="mono grow trunc" title={h.text || h.dataBase64}>
                    #{h.id} {h.direction} · {h.opcode} · {h.sessionId}
                  </span>
                  <button className="fs11" onClick={() => { setHeldFrames((prev) => [h, ...prev.filter((x) => x.id !== h.id)]); }}>Edit</button>
                  <button className="fs11" onClick={() => void runToast(async () => { await api.dropHeldWSFrame(h.id); setHeldFrames((prev) => prev.filter((x) => x.id !== h.id)); })}>Drop</button>
                </div>
              ))}
            </div>
          )}
          {currentHeld && (
            <div className="pad col g6 bb bg-e2" style={{ flexShrink: 0 }}>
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
              <div className="row wrap g6">
                <button className="primary" onClick={forwardHeldWS}>Forward</button>
                <button className="danger" onClick={dropHeldWS}>Drop</button>
              </div>
            </div>
          )}
          <div className="table-scroll-container">
            <table className="hist-table ws-sessions-table w100 mw0" style={{ tableLayout: "fixed" }}>
              <colgroup>
                <col style={{ width: "36%" }} />
                <col />
                <col style={{ width: 72 }} />
                <col style={{ width: 78 }} />
              </colgroup>
              <thead>
                <tr>
                  <SortableTh label="Host" active={sessionSort.key === "host"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("host")} />
                  <SortableTh label="Path" active={sessionSort.key === "path"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("path")} />
                  <SortableTh label="State" active={sessionSort.key === "state"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("state")} />
                  <SortableTh label="Frames" active={sessionSort.key === "frames"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("frames")} alignRight />
                </tr>
              </thead>
              <tbody>
                {visibleSessions.map((s) => (
                  <tr
                    key={s.id}
                    className={selId === s.id ? "sel" : ""}
                    onClick={() => {
                      setSelId(s.id);
                      setSelFrameId(s.frames?.[0]?.id ?? null);
                    }}
                  >
                    <td className="trunc" title={s.url}>#{s.id} {s.host}</td>
                    <td className="mono trunc dim" title={s.url}>{wsPathOf(s.url)}</td>
                    <td className={`${s.open ? "status-2" : "dim"} tac nw`}>{s.open ? "open" : "closed"}</td>
                    <td className="dim mono tar nw">{s.frames?.length ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {visibleSessions.length === 0 && (
              <div className="table-empty-fill">
                <EmptyState icon="radio" title="No WebSocket Traffic">
                  {sessions.length === 0
                    ? "Connect to a WebSocket endpoint through the proxy to inspect frames live."
                    : "No WebSocket sessions match the current filter."}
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
                    onClick={() => void runToast(async () => {
                      await api.disconnectWebSocket(sel.id);
                      await refresh();
                    }, `Disconnected WebSocket session #${sel.id}`)}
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
                    onClick={() => void runToast(() => api.sendWSFrame(sel.id, "ping", ""), "Ping sent.")}
                    title="Send a single WebSocket Ping frame"
                  >
                    Ping
                  </button>
                  <Tooltip content="Filter annotations">
                    <SelectMenu
                      ariaLabel="Filter annotations"
                      value={annotationFilter}
                      onChange={(val) => setAnnotationFilter(val as "all" | "highlighted" | "noted")}
                      options={[
                        { value: "all", label: "All frames" },
                        { value: "highlighted", label: "Highlighted" },
                        { value: "noted", label: "Has Note" },
                      ]}
                    />
                  </Tooltip>
                  <input
                    placeholder={filterRegex ? "Regex pattern…" : "Search frames…"}
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    style={{ width: 140, maxWidth: "100%", minWidth: 0 }}
                  />
                  <div className="seg-control" role="group" aria-label="Frame search mode">
                    <button type="button" className={filterRegex ? "active" : ""} onClick={() => setFilterRegex((v) => !v)} title="Regular expression search">.*</button>
                    <button type="button" className={filterCase ? "active" : ""} onClick={() => setFilterCase((v) => !v)} title="Case sensitive">Aa</button>
                    <button type="button" className={filterNeg ? "active" : ""} onClick={() => setFilterNeg((v) => !v)} title="Negative search (exclude matches)">!Not</button>
                  </div>
                </div>
                <div className="table-scroll-container">
                  <table className="results-table w100" style={{ tableLayout: "fixed" }}>
                    <thead>
                      <tr>
                        <th style={{ width: 42 }}>#</th>
                        <th style={{ width: 88 }}>Time</th>
                        <th style={{ width: 100 }}>Direction</th>
                        <th style={{ width: 120 }}>Opcode</th>
                        <th className="tar" style={{ width: 64 }}>Bytes</th>
                        <th className="oh" style={{ textOverflow: "ellipsis" }}>Payload</th>
                      </tr>
                    </thead>
                    <tbody>
                      {frames.map((f, i) => (
                        <tr
                          key={f.id || i}
                          className={`cp${selFrame?.id === f.id ? " sel" : ""}${f.highlight ? ` history-highlight-${f.highlight}` : ""}`}
                          onClick={() => setSelFrameId(f.id)}
                          onContextMenu={(e) => {
                            e.preventDefault();
                            setSelFrameId(f.id);
                            setFrameCtx({ x: e.clientX, y: e.clientY, frame: f });
                          }}
                        >
                          <td className="dim mono nw">{f.id || i}</td>
                          <td className="dim mono nw">{wsTime(f.at)}</td>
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
                          <td colSpan={6} className="empty">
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
                    {actions.sendToRepeater && (
                      <button
                        className="btn-xs"
                        disabled={!sel.handshakeRequest}
                        onClick={() => actions.sendToRepeater?.({
                          raw: sel.handshakeRequest || "",
                          scheme: sel.url.startsWith("wss") ? "https" : "http",
                          host: sel.host,
                        })}
                      >
                        Send to Repeater
                      </button>
                    )}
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
                        void runToast(async () => {
                          const id = await api.connectWebSocket(`${scheme}://${hostHeader}${target[1]}`, headers);
                          await refresh();
                          notify(`Connected: WebSocket session #${id}`, "ok");
                        });
                      }}
                    >
                      Reconnect with this request
                    </button>
                    <button className="btn-xs" onClick={() => setShowHandshake(false)}>Close</button>
                  </div>
                  <div className="toolbar bg-e2"><b>Request - as sent upstream (after Match &amp; Replace)</b></div>
                  <pre className="m0 p8 fs11 pre-wrap wb-all ova" style={{ maxHeight: "35%" }}>{sel.handshakeRequest || "(not captured for this session - it predates handshake logging)"}</pre>
                  <div className="toolbar bg-e2 bt"><b>Server response</b></div>
                  <pre className="m0 p8 fs11 pre-wrap wb-all ova" style={{ maxHeight: "35%" }}>{sel.handshakeResponse || "(not captured)"}</pre>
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
                      onClick={() => void runToast(async () => {
                        const b64 = (selFrame.compressed || !selFrame.dataBase64) && selFrame.text ? base64Encode(selFrame.text) : (selFrame.dataBase64 || "");
                        const op = selFrame.opcode === "ping" || selFrame.opcode === "pong" ? selFrame.opcode : selFrame.isText ? "text" : "binary";
                        await api.sendWSFrame(sel!.id, op, b64);
                      }, "Captured frame replayed.")}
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
    {frameCtx && sel && (
      <ContextMenu
        x={frameCtx.x}
        y={frameCtx.y}
        onClose={() => setFrameCtx(null)}
        items={(() => {
          const f = frameCtx.frame;
          const payloadText = f.isText ? f.text : (f.dataBase64 || "");
          const items: ContextMenuItem[] = [
            {
              label: "Replay Frame Now",
              icon: "replay",
              disabled: !sel.open,
              onClick: () => void runToast(
                () => api.sendWSFrame(sel.id, f.opcode === "binary" ? "binary" : "text", f.isText ? base64Encode(f.text) : (f.dataBase64 || "")).then(refresh),
                `Replayed frame #${f.id}`
              ),
            },
            {
              label: "Edit & Resend in Composer",
              icon: "code",
              onClick: () => {
                setFuzzerOpen(false);
                setReplayOpcode(f.opcode === "binary" ? "binary" : "text");
                setReplayPayload(payloadText);
              },
            },
            {
              label: "Fuzz with Payload Template",
              icon: "crosshair",
              onClick: () => {
                setFuzzerOpen(true);
                setFuzzTemplateMode(true);
                setFuzzTemplate(f.isText ? f.text : "{{PAYLOAD}}");
              },
            },
            { separator: true },
            ...(actions.sendToDecoder
              ? [{ label: "Send to Decoder", icon: "decoder" as const, onClick: () => actions.sendToDecoder?.(payloadText) }]
              : []),
            ...(actions.sendToComparer
              ? [
                  {
                    label: "Send to Comparer",
                    icon: "compare" as const,
                    submenu: [
                      { label: "Set as Item A", onClick: () => actions.sendToComparer?.(payloadText, "a") },
                      { label: "Set as Item B", onClick: () => actions.sendToComparer?.(payloadText, "b") },
                    ],
                  },
                ]
              : []),
            { separator: true },
            {
              label: "Add / Edit Note…",
              icon: "info",
              onClick: () => {
                void promptDialog(`Note for WS frame #${f.id}:`, f.note || "", { title: "Frame Note" }).then((note) => {
                  if (note !== null) {
                    void runToast(() => api.annotateWSFrame(sel.id, f.id, note.trim(), f.highlight || "").then(refresh), "Frame note updated.");
                  }
                });
              },
            },
            {
              label: "Highlight",
              submenu: [
                { label: "Clear Highlight", onClick: () => void runToast(() => api.annotateWSFrame(sel.id, f.id, f.note || "", "").then(refresh), "Highlight cleared.") },
                { separator: true },
                ...(["red", "orange", "yellow", "green", "blue", "purple"] as const).map((c) => ({
                  label: c[0].toUpperCase() + c.slice(1),
                  checked: f.highlight === c,
                  onClick: () => void runToast(() => api.annotateWSFrame(sel.id, f.id, f.note || "", c).then(refresh), `Highlighted ${c}.`),
                })),
              ],
            },
            { separator: true },
            {
              label: "Copy Payload",
              icon: "copy",
              onClick: () => void copyText(payloadText).then((ok) => ok && notify("Copied payload.", "ok")),
            },
            ...(f.dataBase64
              ? [{ label: "Copy Base64", icon: "copy" as const, onClick: () => void copyText(f.dataBase64!).then((ok) => ok && notify("Copied base64.", "ok")) }]
              : []),
          ];
          return items;
        })()}
      />
    )}
    </>
  );
}
