import { useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, HeldWSView, hostOf, matchesTarget, on, WSFrameView, WSSession } from "../lib/api";
import { base64Encode } from "../lib/codec";
import { promptDialog } from "../lib/dialogs";
import { notify, runToast } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";
import SortableTh from "./SortableTh";
import WsComposerTab, { WsComposerDraft } from "./ws/WsComposerTab";
import WsFuzzerTab from "./ws/WsFuzzerTab";
import {
  exportSessionJSON,
  frameBytes,
  frameReplayBase64,
  parseHandshakeForReconnect,
  renderFormattedPayload,
  safeReplayOpcode,
  wsPathOf,
  wsSourceOf,
  wsTime,
  WsFormatView,
  WsMainTab,
} from "./ws/wsHelpers";
import WsInterceptTab from "./ws/WsInterceptTab";
import WsReconnectModal, { WsReconnectSeed } from "./ws/WsReconnectModal";

type InspectorTab = "formatted" | "raw" | "hexpatch" | "handshake" | "metadata";

const newDraft = (seq: number, seed?: Partial<WsComposerDraft>): WsComposerDraft => ({
  id: `ws-draft-${seq}`,
  name: seed?.name || `Message ${seq}`,
  sessionId: seed?.sessionId ?? null,
  opcode: seed?.opcode ?? "text",
  payload: seed?.payload ?? "",
  burstCount: seed?.burstCount ?? 10,
});

export default function WebSocketView() {
  const actions = useWorkbenchActions();
  const [activeTab, setActiveTab] = useState<WsMainTab>("traffic");
  const [sessions, setSessions] = useState<WSSession[]>([]);
  const [selId, setSelId] = useState<number | null>(null);
  const [selFrameId, setSelFrameId] = useState<number | null>(null);

  // Session sidebar filters/sort
  const [sessionFilter, setSessionFilter] = useState("");
  const [openOnly, setOpenOnly] = useState(false);
  const [inScopeOnly, setInScopeOnly] = useState(false);
  const [scopeHosts, setScopeHosts] = useState<string[]>([]);
  const [sessionSort, setSessionSort] = useState<{ key: string; dir: "asc" | "desc" }>({ key: "id", dir: "desc" });

  // Frame filters
  const [dirFilter, setDirFilter] = useState<"all" | "client" | "server">("all");
  const [opcodeFilter, setOpcodeFilter] = useState<"all" | "text" | "binary" | "control">("all");
  const [annotationFilter, setAnnotationFilter] = useState<"all" | "highlighted" | "noted">("all");
  const [filter, setFilter] = useState("");
  const [filterRegex, setFilterRegex] = useState(false);
  const [filterNeg, setFilterNeg] = useState(false);
  const [filterCase, setFilterCase] = useState(false);

  // Follow latest + unread counter
  const [followLatest, setFollowLatest] = useState(true);
  const [lastSeenFrameId, setLastSeenFrameId] = useState<number>(0);
  const frameScrollRef = useRef<HTMLDivElement>(null);

  // Inspector
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("formatted");
  const [formatView, setFormatView] = useState<WsFormatView>("json");
  const [hexPatchDraft, setHexPatchDraft] = useState("");
  const [noteDraft, setNoteDraft] = useState("");

  // Multi-tab Composer
  const draftSeqRef = useRef(1);
  const [drafts, setDrafts] = useState<WsComposerDraft[]>([newDraft(1)]);
  const [activeDraftId, setActiveDraftId] = useState<string>("ws-draft-1");

  // Fuzzer
  const [fuzzerSessionId, setFuzzerSessionId] = useState<number | null>(null);
  const [fuzzTemplateMode, setFuzzTemplateMode] = useState(true);
  const [fuzzTemplate, setFuzzTemplate] = useState('{"message":"{{PAYLOAD}}"}');
  const [fuzzList, setFuzzList] = useState('{"ping":1}\n{"admin":true}\n{"id":-1}');

  // Intercept
  const [wsIntercept, setWsIntercept] = useState(false);
  const [heldFrames, setHeldFrames] = useState<HeldWSView[]>([]);

  // Per-session keepalive pings (20s)
  const [keepaliveSessions, setKeepaliveSessions] = useState<Record<number, boolean>>({});

  // Context menus + reconnect modal
  const [sessionCtx, setSessionCtx] = useState<{ x: number; y: number; session: WSSession } | null>(null);
  const [frameCtx, setFrameCtx] = useState<{ x: number; y: number; frame: WSFrameView } | null>(null);
  const [reconnectSeed, setReconnectSeed] = useState<WsReconnectSeed | null>(null);

  const refresh = async () => {
    const list = await api.getWSSessions();
    setSessions(list);
  };

  useEffect(() => {
    void refresh();
    api.getWSIntercept().then(setWsIntercept).catch(() => {});
    api.getPendingWSFrames().then(setHeldFrames).catch(() => {});
    api.getScope().then((sc) => setScopeHosts(sc.hosts || [])).catch(() => {});
    const offs = ["ws:open", "ws:frame", "ws:close"].map((ev) => on(ev, () => void refresh()));
    const offHold = on("ws:hold", (h: HeldWSView) => {
      setHeldFrames((prev) => (prev.some((x) => x.id === h.id) ? prev : [...prev, h]));
    });
    const offProj = on("project:loaded", () => void refresh());
    const offScope = on("scope:changed", (sc: { hosts?: string[] }) => setScopeHosts(sc.hosts || []));
    return () => {
      offs.forEach((off) => off());
      offHold();
      offProj();
      offScope();
    };
  }, []);

  // Per-session keepalive timers.
  useEffect(() => {
    const activeIds = Object.entries(keepaliveSessions)
      .filter(([, onFlag]) => onFlag)
      .map(([id]) => Number(id))
      .filter((id) => sessions.some((s) => s.id === id && s.open));
    if (activeIds.length === 0) return;
    const t = setInterval(() => {
      for (const id of activeIds) {
        void api.sendWSFrame(id, "ping", "").catch(() => {});
      }
    }, 20000);
    return () => clearInterval(t);
  }, [keepaliveSessions, sessions]);

  const toggleKeepalive = (sessionId: number) => {
    setKeepaliveSessions((prev) => {
      const next = !prev[sessionId];
      notify(next ? `Keepalive ON for session #${sessionId} (20s ping).` : `Keepalive OFF for session #${sessionId}.`, "ok");
      return { ...prev, [sessionId]: next };
    });
  };

  const sel = sessions.find((s) => s.id === selId) ?? null;
  const selFrame: WSFrameView | null =
    sel && selFrameId !== null ? (sel.frames?.find((f) => f.id === selFrameId) ?? null) : null;

  useEffect(() => {
    setNoteDraft(selFrame?.note || "");
  }, [selFrame?.id, selFrame?.note]);

  const visibleSessions = useMemo(() => {
    const q = sessionFilter.trim().toLowerCase();
    const list = sessions.filter((s) => {
      if (openOnly && !s.open) return false;
      if (inScopeOnly && scopeHosts.length > 0 && !matchesTarget(hostOf(s.host), scopeHosts)) return false;
      if (q && !`${s.id} ${s.host} ${s.url} ${wsSourceOf(s)}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const dir = sessionSort.dir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      switch (sessionSort.key) {
        case "host":
          return a.host.localeCompare(b.host) * dir;
        case "path":
          return wsPathOf(a.url).localeCompare(wsPathOf(b.url)) * dir;
        case "state":
          return (Number(a.open) - Number(b.open)) * dir;
        case "frames":
          return ((a.frames?.length ?? 0) - (b.frames?.length ?? 0)) * dir;
        default:
          return (a.id - b.id) * dir;
      }
    });
    return list;
  }, [sessions, sessionFilter, openOnly, sessionSort, inScopeOnly, scopeHosts]);

  const toggleSessionSort = (key: string) =>
    setSessionSort((p) => (p.key === key ? { key, dir: p.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));

  const compiledRegex = useMemo(() => {
    if (!filter || !filterRegex) return null;
    try {
      return new RegExp(filter, filterCase ? "" : "i");
    } catch {
      return null;
    }
  }, [filter, filterRegex, filterCase]);

  const allSelFrames = sel?.frames ?? [];
  const frames = useMemo(() => {
    return allSelFrames.filter((f) => {
      if (dirFilter === "client" && f.direction !== "client->server") return false;
      if (dirFilter === "server" && f.direction !== "server->client") return false;
      if (opcodeFilter === "text" && f.opcode !== "text") return false;
      if (opcodeFilter === "binary" && f.opcode !== "binary") return false;
      if (opcodeFilter === "control" && f.opcode !== "ping" && f.opcode !== "pong" && f.opcode !== "close") return false;
      if (annotationFilter === "highlighted" && !f.highlight) return false;
      if (annotationFilter === "noted" && !f.note) return false;
      if (!filter) return true;
      const hay = `${f.text || ""}\n${f.opcode}\n${f.note || ""}`;
      const hit = filterRegex
        ? (compiledRegex ? compiledRegex.test(hay) : false)
        : filterCase
          ? hay.includes(filter)
          : hay.toLowerCase().includes(filter.toLowerCase());
      return filterNeg ? !hit : hit;
    });
  }, [allSelFrames, dirFilter, opcodeFilter, annotationFilter, filter, filterRegex, filterCase, filterNeg, compiledRegex]);

  const maxFrameId = allSelFrames.length > 0 ? allSelFrames[allSelFrames.length - 1].id : 0;
  const unreadCount = followLatest
    ? 0
    : allSelFrames.filter((f) => f.id > lastSeenFrameId).length;

  useEffect(() => {
    if (followLatest && frameScrollRef.current) {
      frameScrollRef.current.scrollTop = frameScrollRef.current.scrollHeight;
      if (maxFrameId > lastSeenFrameId) setLastSeenFrameId(maxFrameId);
    }
  }, [followLatest, maxFrameId, sel?.id]);

  const selectSession = (s: WSSession) => {
    setSelId(s.id);
    const list = s.frames ?? [];
    const latest = list.length > 0 ? list[list.length - 1] : null;
    setSelFrameId(latest ? latest.id : null);
    setLastSeenFrameId(latest ? latest.id : 0);
  };

  const resetFrameFilters = () => {
    setDirFilter("all");
    setOpcodeFilter("all");
    setAnnotationFilter("all");
    setFilter("");
    setFilterRegex(false);
    setFilterCase(false);
    setFilterNeg(false);
  };
  const hasActiveFilter =
    dirFilter !== "all" || opcodeFilter !== "all" || annotationFilter !== "all" || filter.trim() !== "";

  // Composer draft helpers
  const updateDraft = (id: string, patch: Partial<WsComposerDraft>) => {
    setDrafts((prev) => prev.map((d) => (d.id === id ? { ...d, ...patch } : d)));
  };
  const addDraft = (seed?: Partial<WsComposerDraft>, switchToComposer = false) => {
    const seq = ++draftSeqRef.current;
    const d = newDraft(seq, seed);
    setDrafts((prev) => [...prev, d]);
    setActiveDraftId(d.id);
    if (switchToComposer) setActiveTab("composer");
  };
  const closeDraft = (id: string) => {
    setDrafts((prev) => {
      if (prev.length <= 1) return prev;
      const next = prev.filter((d) => d.id !== id);
      if (activeDraftId === id) setActiveDraftId(next[next.length - 1].id);
      return next;
    });
  };
  const loadIntoActiveComposer = (frame: WSFrameView, sessionId: number) => {
    if (frame.truncated) {
      notify("Captured frame is truncated and cannot be replayed.", "error");
      return;
    }
    const op = frame.isText ? "text" : "binary";
    const payload = frame.isText ? frame.text : frame.dataBase64 || "";
    updateDraft(activeDraftId, { sessionId, opcode: op, payload });
    setActiveTab("composer");
  };
  const openInNewComposer = (frame: WSFrameView, sessionId: number) => {
    if (frame.truncated) {
      notify("Captured frame is truncated and cannot be replayed.", "error");
      return;
    }
    const op = frame.isText ? "text" : "binary";
    const payload = frame.isText ? frame.text : frame.dataBase64 || "";
    addDraft({ sessionId, opcode: op, payload, name: `Frame #${frame.id}` }, true);
  };
  const sendToFuzzer = (frame: WSFrameView, sessionId: number) => {
    setFuzzerSessionId(sessionId);
    setFuzzTemplateMode(true);
    setFuzzTemplate(frame.isText ? frame.text : "{{PAYLOAD}}");
    setActiveTab("fuzzer");
  };

  const openReconnectModal = (session: WSSession, onConnected?: (newSessionId: number) => void) => {
    const parsed = parseHandshakeForReconnect(session);
    setReconnectSeed({
      title: `Reconnect / Clone Session #${session.id}`,
      url: parsed.url,
      subprotocol: parsed.subprotocol,
      headersText: parsed.headersText,
      onConnected,
    });
  };
  const openNewConnectionModal = (onConnected?: (newSessionId: number) => void) => {
    setReconnectSeed({
      title: "New Direct WebSocket Connection",
      url: "",
      subprotocol: "",
      headersText: "",
      onConnected,
    });
  };

  const handleConnected = async (newSessionId: number) => {
    await refresh();
    setSelId(newSessionId);
    notify(`Connected: WebSocket session #${newSessionId}`, "ok");
  };

  const replayFrame = (session: WSSession, frame: WSFrameView) => {
    if (frame.truncated) {
      notify("Captured frame is truncated and cannot be replayed.", "error");
      return;
    }
    if (!session.open) {
      notify(`Session #${session.id} is closed.`, "warn");
      return;
    }
    void runToast(
      () => api.sendWSFrame(session.id, safeReplayOpcode(frame), frameReplayBase64(frame)).then(refresh),
      `Replayed frame #${frame.id} (${safeReplayOpcode(frame)}).`
    );
  };

  const applyHexPatchToComposer = () => {
    if (!sel) return;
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
    updateDraft(activeDraftId, { sessionId: sel.id, opcode: "binary", payload: b64 });
    setActiveTab("composer");
    notify(`Loaded ${bytes.length} patched binary bytes into Composer.`, "ok");
  };

  const toggleIntercept = (enabled: boolean) => {
    setWsIntercept(enabled);
    void api.setWSIntercept(enabled);
  };

  const inspectFrameFromTab = (sessionId: number, frameId: number) => {
    setSelId(sessionId);
    setSelFrameId(frameId);
    setActiveTab("traffic");
    setInspectorTab("formatted");
  };

  return (
    <div className="ws-workspace">
      <div className="ws-subtabs" role="tablist" aria-label="WebSocket workspace tabs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "traffic"}
          className={`ws-subtab${activeTab === "traffic" ? " active" : ""}`}
          onClick={() => setActiveTab("traffic")}
        >
          <Icon name="radio" size={13} />
          Live Traffic
          <span className="ws-subtab-badge">{sessions.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "composer"}
          className={`ws-subtab${activeTab === "composer" ? " active" : ""}`}
          onClick={() => setActiveTab("composer")}
        >
          <Icon name="code" size={13} />
          Composer
          <span className="ws-subtab-badge">{drafts.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "fuzzer"}
          className={`ws-subtab${activeTab === "fuzzer" ? " active" : ""}`}
          onClick={() => setActiveTab("fuzzer")}
        >
          <Icon name="crosshair" size={13} />
          WS Fuzzer
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "intercept"}
          className={`ws-subtab${activeTab === "intercept" ? " active" : ""}`}
          onClick={() => setActiveTab("intercept")}
        >
          <Icon name="intercept" size={13} />
          Intercept
          <span className={`ws-subtab-badge${heldFrames.length > 0 ? " alert" : ""}`}>
            {heldFrames.length > 0 ? heldFrames.length : wsIntercept ? "ON" : "OFF"}
          </span>
        </button>
        <span className="grow" />
        <button
          type="button"
          onClick={() => openNewConnectionModal()}
          title="Open a new direct WebSocket connection (with custom Origin, Cookie, or subprotocol)"
        >
          <Icon name="plus" size={13} />
          Connect
        </button>
      </div>

      <div className="f1" style={{ minHeight: 0, position: "relative" }}>
        {activeTab === "traffic" && (
          <ResizableSplit
            direction="horizontal"
            storageKey="ws.main"
            initialSize={28}
            minSize={18}
            maxSize={50}
            first={
              <div className="split-v wh100">
                <div className="ws-pane-head">
                  <Icon name="radio" size={13} />
                  <b className="fs12">Sessions</b>
                  <span className="grow" />
                  <button
                    type="button"
                    className={openOnly ? "primary" : ""}
                    onClick={() => setOpenOnly((v) => !v)}
                    title="Show only open sessions"
                  >
                    Open
                  </button>
                  <button
                    type="button"
                    className={inScopeOnly ? "primary" : ""}
                    onClick={() => setInScopeOnly((v) => !v)}
                    title="Show only sessions matching Target Scope"
                  >
                    Scope
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    onClick={() => void api.clearWSSessions().then(refresh)}
                    title="Clear captured WebSocket traffic"
                  >
                    <Icon name="trash" size={13} />
                  </button>
                </div>
                <div className="ws-filter-bar" style={{ paddingBlock: 4 }}>
                  <input
                    type="search"
                    className="w100"
                    placeholder="Filter sessions…"
                    value={sessionFilter}
                    onChange={(e) => setSessionFilter(e.target.value)}
                    aria-label="Filter WebSocket sessions"
                  />
                </div>
                <div className="table-scroll-container">
                  <table className="hist-table ws-sessions-table w100 mw0" style={{ tableLayout: "fixed" }}>
                    <colgroup>
                      <col style={{ width: "42%" }} />
                      <col />
                      <col style={{ width: 54 }} />
                    </colgroup>
                    <thead>
                      <tr>
                        <SortableTh label="Host" active={sessionSort.key === "host"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("host")} />
                        <SortableTh label="Path" active={sessionSort.key === "path"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("path")} />
                        <SortableTh label="Cnt" active={sessionSort.key === "frames"} sortDir={sessionSort.dir} onClick={() => toggleSessionSort("frames")} alignRight />
                      </tr>
                    </thead>
                    <tbody>
                      {visibleSessions.map((s) => {
                        const src = wsSourceOf(s);
                        return (
                          <tr
                            key={s.id}
                            className={`cp${selId === s.id ? " sel" : ""}`}
                            onClick={() => selectSession(s)}
                            onContextMenu={(e) => {
                              e.preventDefault();
                              selectSession(s);
                              setSessionCtx({ x: e.clientX, y: e.clientY, session: s });
                            }}
                          >
                            <td className="trunc" title={`${s.url} (${src}, ${s.open ? "open" : "closed"})`}>
                              <span className="row g5" style={{ flexWrap: "nowrap", minWidth: 0 }}>
                                <span className={`ws-status-dot${s.open ? " open" : ""}`} />
                                <span className="dim mono fs105">#{s.id}</span>
                                <span className={`ws-source-pill${src === "direct" ? " direct" : ""}`} title={src === "direct" ? "VEXAR direct connection" : "Browser-proxied session"}>
                                  {src === "direct" ? "D" : "P"}
                                </span>
                                <span className="trunc">{s.host}</span>
                              </span>
                            </td>
                            <td className="mono trunc dim" title={s.url}>{wsPathOf(s.url)}</td>
                            <td className="dim mono tar nw">{s.frames?.length ?? 0}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                  {visibleSessions.length === 0 && (
                    <div className="table-empty-fill">
                      <EmptyState icon="radio" title="No WebSocket Traffic">
                        {sessions.length === 0
                          ? "Browse a WebSocket target through the proxy or click + Connect above."
                          : "No sessions match the current filter."}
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
                  initialSize={56}
                  minSize={25}
                  maxSize={82}
                  first={
                    <div className="split-v wh100" style={{ position: "relative" }}>
                      {/* Row 1: Session identity & actions */}
                      <div className="ws-session-head">
                        <span className={`ws-status-dot${sel.open ? " open" : ""}`} />
                        <span className="dim mono fs115">#{sel.id}</span>
                        <span className="mono grow trunc" title={sel.url}>{sel.url}</span>
                        <span className={`pill${sel.open ? " status-2" : " dim"}`}>
                          {sel.open ? "OPEN" : "CLOSED"}
                        </span>
                        <span className={`ws-source-pill${wsSourceOf(sel) === "direct" ? " direct" : ""}`}>
                          {wsSourceOf(sel) === "direct" ? "DIRECT" : "PROXY"}
                        </span>
                        <button
                          type="button"
                          onClick={() => addDraft({ sessionId: sel.id }, true)}
                          title="Open a Composer tab bound to this session"
                        >
                          Composer
                        </button>
                        <button
                          type="button"
                          onClick={() => openReconnectModal(sel)}
                          title="Clone or reconnect with editable upgrade headers"
                        >
                          Reconnect…
                        </button>
                        <button
                          type="button"
                          disabled={!sel.open}
                          onClick={() =>
                            void runToast(async () => {
                              await api.disconnectWebSocket(sel.id);
                              await refresh();
                            }, `Disconnected WebSocket session #${sel.id}`)
                          }
                          title={sel.open ? "Close this connection if VEXAR initiated it" : "Session is already closed"}
                        >
                          Disconnect
                        </button>
                        <button type="button" onClick={() => exportSessionJSON(sel)}>
                          Export
                        </button>
                      </div>

                      {/* Row 2: Compact inline filter bar */}
                      <div className="ws-filter-bar">
                        <SelectMenu
                          ariaLabel="Filter direction"
                          value={dirFilter}
                          onChange={(val) => setDirFilter(val as "all" | "client" | "server")}
                          options={[
                            { value: "all", label: "Dir: All" },
                            { value: "client", label: "To Server" },
                            { value: "server", label: "From Server" },
                          ]}
                        />
                        <SelectMenu
                          ariaLabel="Filter opcode"
                          value={opcodeFilter}
                          onChange={(val) => setOpcodeFilter(val as "all" | "text" | "binary" | "control")}
                          options={[
                            { value: "all", label: "Type: All" },
                            { value: "text", label: "Text" },
                            { value: "binary", label: "Binary" },
                            { value: "control", label: "Control" },
                          ]}
                        />
                        <SelectMenu
                          ariaLabel="Filter annotations"
                          value={annotationFilter}
                          onChange={(val) => setAnnotationFilter(val as "all" | "highlighted" | "noted")}
                          options={[
                            { value: "all", label: "Mark: All" },
                            { value: "highlighted", label: "Highlighted" },
                            { value: "noted", label: "Has Note" },
                          ]}
                        />
                        <input
                          className="ws-filter-search"
                          placeholder={filterRegex ? "Regex…" : "Search frames…"}
                          value={filter}
                          onChange={(e) => setFilter(e.target.value)}
                          aria-label="Search WebSocket frames"
                        />
                        <div className="seg-control" role="group" aria-label="Frame search mode">
                          <button type="button" className={filterRegex ? "active" : ""} onClick={() => setFilterRegex((v) => !v)} title="Regular expression">.*</button>
                          <button type="button" className={filterCase ? "active" : ""} onClick={() => setFilterCase((v) => !v)} title="Case sensitive">Aa</button>
                          <button type="button" className={filterNeg ? "active" : ""} onClick={() => setFilterNeg((v) => !v)} title="Invert match">!Not</button>
                        </div>
                        {hasActiveFilter && (
                          <button type="button" onClick={resetFrameFilters}>
                            Reset
                          </button>
                        )}
                        <span className="grow" />
                        <button
                          type="button"
                          className={followLatest ? "primary" : ""}
                          onClick={() => {
                            const next = !followLatest;
                            setFollowLatest(next);
                            if (next) setLastSeenFrameId(maxFrameId);
                          }}
                          title="Auto-scroll and follow newest captured frames"
                        >
                          {followLatest ? "Following" : "Paused"}
                        </button>
                        <span className="dim mono fs11 nw">
                          {frames.length}/{allSelFrames.length}
                        </span>
                      </div>

                      <div className="table-scroll-container" ref={frameScrollRef}>
                        <table className="results-table w100" style={{ tableLayout: "fixed" }}>
                          <thead>
                            <tr>
                              <th style={{ width: 46 }}>#</th>
                              <th style={{ width: 86 }}>Time</th>
                              <th style={{ width: 98 }}>Direction</th>
                              <th style={{ width: 112 }}>Opcode</th>
                              <th className="tar" style={{ width: 62 }}>Bytes</th>
                              <th>Payload</th>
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
                                  {f.compressed && <span className="pill fs10 ml6" title="Per-message deflate (decompressed)">deflate</span>}
                                </td>
                                <td className="dim mono tar nw">{f.length}</td>
                                <td className="mono trunc" title={f.note ? `Note: ${f.note}` : undefined}>
                                  {f.note && <span className="ai-tag" style={{ marginRight: 6 }}>note</span>}
                                  {f.isText ? f.text : <span className="dim">(binary)</span>}
                                </td>
                              </tr>
                            ))}
                            {frames.length === 0 && (
                              <tr>
                                <td colSpan={6} className="empty">
                                  {allSelFrames.length === 0 ? "No frames captured on this session yet." : "No frames match the current filter."}
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>

                      {!followLatest && unreadCount > 0 && (
                        <button
                          type="button"
                          className="primary ws-unread-pill"
                          onClick={() => {
                            setFollowLatest(true);
                            setLastSeenFrameId(maxFrameId);
                            if (frameScrollRef.current) {
                              frameScrollRef.current.scrollTop = frameScrollRef.current.scrollHeight;
                            }
                          }}
                        >
                          +{unreadCount} new
                        </button>
                      )}
                    </div>
                  }
                  second={
                    <div className="split-v msg wh100">
                      <div className="ws-inspector-tabs">
                        {([
                          ["formatted", "Formatted"],
                          ["raw", "Raw"],
                          ["hexpatch", "Hex Patch"],
                          ["handshake", "Handshake"],
                          ["metadata", "Metadata"],
                        ] as const).map(([id, label]) => (
                          <button
                            key={id}
                            type="button"
                            className={inspectorTab === id ? "primary" : ""}
                            onClick={() => setInspectorTab(id)}
                          >
                            {label}
                          </button>
                        ))}
                        <span className="grow" />
                        {selFrame && inspectorTab === "formatted" && (
                          <div className="row g4">
                            {([
                              ["text", "Text"],
                              ["json", "JSON"],
                              ["protocol", "Protocol"],
                              ["hex", "Hex"],
                              ["protobuf", "Protobuf"],
                            ] as const).map(([m, label]) => (
                              <button
                                key={m}
                                type="button"
                                className={formatView === m ? "primary" : ""}
                                onClick={() => setFormatView(m)}
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        )}
                        {selFrame && (
                          <>
                            <span className="dim fs11 ml6">{selFrame.length} B</span>
                            <button
                              type="button"
                              disabled={selFrame.truncated}
                              onClick={() => loadIntoActiveComposer(selFrame, sel.id)}
                            >
                              Composer
                            </button>
                            <button
                              type="button"
                              disabled={selFrame.truncated}
                              onClick={() => sendToFuzzer(selFrame, sel.id)}
                            >
                              Fuzzer
                            </button>
                            <button
                              type="button"
                              disabled={selFrame.truncated || !sel.open}
                              onClick={() => replayFrame(sel, selFrame)}
                            >
                              Replay
                            </button>
                            <button
                              type="button"
                              className="icon-btn"
                              title="Copy payload"
                              onClick={() =>
                                void copyText(selFrame.isText ? selFrame.text : selFrame.dataBase64 || "").then(
                                  (ok) => ok && notify("Frame payload copied.", "ok")
                                )
                              }
                            >
                              <Icon name="copy" size={13} />
                            </button>
                          </>
                        )}
                      </div>

                      {inspectorTab === "handshake" ? (
                        <div className="split-v f1" style={{ minHeight: 0 }}>
                          <div className="ws-filter-bar">
                            <b className="fs12">Upgrade Handshake (#{sel.id})</b>
                            <span className="grow" />
                            {actions.sendToRepeater && (
                              <button
                                type="button"
                                disabled={!sel.handshakeRequest}
                                onClick={() =>
                                  actions.sendToRepeater?.({
                                    raw: sel.handshakeRequest || "",
                                    scheme: sel.url.startsWith("wss") ? "https" : "http",
                                    host: sel.host,
                                  })
                                }
                              >
                                Send to HTTP Repeater
                              </button>
                            )}
                            <button
                              type="button"
                              className="primary"
                              onClick={() => openReconnectModal(sel)}
                            >
                              Edit &amp; Reconnect…
                            </button>
                          </div>
                          <ResizableSplit
                            direction="horizontal"
                            storageKey="ws.handshakeSplit"
                            initialSize={50}
                            first={
                              <div className="split-v wh100">
                                <div className="ws-pane-head"><b className="fs12">Request (sent upstream)</b></div>
                                <pre className="m0 p8 fs11 pre-wrap wb-all ova f1">
                                  {sel.handshakeRequest || "(not captured for this session)"}
                                </pre>
                              </div>
                            }
                            second={
                              <div className="split-v wh100">
                                <div className="ws-pane-head"><b className="fs12">Server Response</b></div>
                                <pre className="m0 p8 fs11 pre-wrap wb-all ova f1">
                                  {sel.handshakeResponse || "(not captured)"}
                                </pre>
                              </div>
                            }
                          />
                        </div>
                      ) : !selFrame ? (
                        <EmptyState icon="radio" title="Select a Frame">
                          Click any frame above to inspect its formatted payload, raw bytes, hex patch, or metadata.
                        </EmptyState>
                      ) : inspectorTab === "formatted" ? (
                        <div className="f1" style={{ minHeight: 0 }}>
                          <LazyCodeEditor
                            value={renderFormattedPayload(selFrame, formatView)}
                            language={formatView === "json" ? "json" : "plain"}
                            wordWrap={formatView === "hex" ? false : undefined}
                            ariaLabel="Formatted WebSocket frame payload"
                          />
                        </div>
                      ) : inspectorTab === "raw" ? (
                        <div className="f1" style={{ minHeight: 0 }}>
                          <LazyCodeEditor
                            value={selFrame.isText ? selFrame.text : selFrame.dataBase64 || ""}
                            language="plain"
                            wordWrap
                            ariaLabel="Raw WebSocket frame payload"
                          />
                        </div>
                      ) : inspectorTab === "hexpatch" ? (
                        <div className="col g8 p10 f1 ova">
                          <div className="dim fs115">
                            Inspect or edit raw hex bytes, then load them into the Composer as a binary frame.
                          </div>
                          <div className="row g6">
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
                          <textarea
                            className="mono f1"
                            style={{ minHeight: 110 }}
                            value={hexPatchDraft}
                            onChange={(e) => setHexPatchDraft(e.target.value)}
                            placeholder={Array.from(frameBytes(selFrame).slice(0, 32), (b) => b.toString(16).padStart(2, "0")).join(" ")}
                          />
                        </div>
                      ) : (
                        <div className="col g10 p10 f1 ova fs12">
                          <div className="row wrap g16">
                            <div><span className="dim">Frame ID:</span> <b className="mono">#{selFrame.id}</b></div>
                            <div><span className="dim">Time:</span> <span className="mono">{wsTime(selFrame.at)}</span></div>
                            <div><span className="dim">Direction:</span> <b>{selFrame.direction}</b></div>
                            <div><span className="dim">Opcode:</span> <span className="mono">{selFrame.opcode}</span></div>
                            <div><span className="dim">Bytes:</span> <span className="mono">{selFrame.length}</span></div>
                            <div><span className="dim">Masked:</span> <span>{selFrame.masked ? "yes" : "no"}</span></div>
                            <div><span className="dim">Deflate (RSV1):</span> <span>{selFrame.compressed ? "yes" : "no"}</span></div>
                            <div><span className="dim">Final:</span> <span>{selFrame.final ? "yes" : "no"}</span></div>
                          </div>
                          <label className="field">
                            Operator Note
                            <textarea
                              rows={3}
                              value={noteDraft}
                              onChange={(e) => setNoteDraft(e.target.value)}
                              placeholder="Annotate interesting payloads, IDOR fields, or CSRF tokens…"
                            />
                          </label>
                          <div className="row wrap g6">
                            <button
                              type="button"
                              className="primary"
                              onClick={() =>
                                void runToast(
                                  () => api.annotateWSFrame(sel.id, selFrame.id, noteDraft.trim(), selFrame.highlight || "").then(refresh),
                                  "Frame note saved."
                                )
                              }
                            >
                              Save Note
                            </button>
                            <span className="dim fs115 ml6">Highlight:</span>
                            {(["", "red", "orange", "yellow", "green", "blue", "purple"] as const).map((c) => (
                              <button
                                key={c || "none"}
                                type="button"
                                className={(selFrame.highlight || "") === c ? "primary" : ""}
                                onClick={() =>
                                  void runToast(
                                    () => api.annotateWSFrame(sel.id, selFrame.id, selFrame.note || "", c).then(refresh),
                                    c ? `Highlighted ${c}.` : "Highlight cleared."
                                  )
                                }
                              >
                                {c ? c[0].toUpperCase() + c.slice(1) : "None"}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  }
                />
              ) : (
                <EmptyState icon="radio" title="Select a Connection">
                  Choose an active or historical WebSocket session on the left to inspect its frames, or click + Connect to open a direct socket.
                </EmptyState>
              )
            }
          />
        )}

        {activeTab === "composer" && (
          <WsComposerTab
            sessions={sessions}
            drafts={drafts}
            activeDraftId={activeDraftId}
            onSelectDraft={setActiveDraftId}
            onUpdateDraft={updateDraft}
            onAddDraft={(seed) => addDraft(seed)}
            onCloseDraft={closeDraft}
            onOpenNewConnection={(cb) => openNewConnectionModal(cb)}
            onReconnectSession={(s, cb) => openReconnectModal(s, cb)}
            onInspectFrame={inspectFrameFromTab}
            keepaliveSessions={keepaliveSessions}
            onToggleKeepalive={toggleKeepalive}
          />
        )}

        {activeTab === "fuzzer" && (
          <WsFuzzerTab
            sessions={sessions}
            sessionId={fuzzerSessionId ?? sel?.id ?? null}
            onChangeSessionId={setFuzzerSessionId}
            templateMode={fuzzTemplateMode}
            onChangeTemplateMode={setFuzzTemplateMode}
            template={fuzzTemplate}
            onChangeTemplate={setFuzzTemplate}
            payloadList={fuzzList}
            onChangePayloadList={setFuzzList}
            onReconnectSession={(s, cb) => openReconnectModal(s, cb)}
            onInspectFrame={inspectFrameFromTab}
          />
        )}

        {activeTab === "intercept" && (
          <WsInterceptTab
            wsIntercept={wsIntercept}
            onToggleIntercept={toggleIntercept}
            heldFrames={heldFrames}
            onHeldChange={setHeldFrames}
          />
        )}
      </div>

      {/* Sessions List Context Menu */}
      {sessionCtx && (
        <ContextMenu
          x={sessionCtx.x}
          y={sessionCtx.y}
          onClose={() => setSessionCtx(null)}
          items={(() => {
            const s = sessionCtx.session;
            const isKeep = Boolean(keepaliveSessions[s.id]);
            return [
              {
                label: "Open in Composer (Bind Session)",
                icon: "code",
                onClick: () => addDraft({ sessionId: s.id, name: `Session #${s.id}` }, true),
              },
              {
                label: "Reconnect / Clone with Handshake Headers…",
                icon: "replay",
                onClick: () => openReconnectModal(s),
              },
              ...(actions.sendToRepeater && s.handshakeRequest
                ? [
                    {
                      label: "Send Handshake to HTTP Repeater",
                      icon: "repeater" as const,
                      onClick: () =>
                        actions.sendToRepeater?.({
                          raw: s.handshakeRequest || "",
                          scheme: s.url.startsWith("wss") ? "https" : "http",
                          host: s.host,
                        }),
                    },
                  ]
                : []),
              { separator: true },
              {
                label: "Send Ping Now",
                disabled: !s.open,
                onClick: () => void runToast(() => api.sendWSFrame(s.id, "ping", ""), `Ping sent to #${s.id}.`),
              },
              {
                label: isKeep ? "Disable Keepalive (20s)" : "Enable Keepalive (20s)",
                disabled: !s.open,
                checked: isKeep,
                onClick: () => toggleKeepalive(s.id),
              },
              {
                label: "Disconnect Session",
                disabled: !s.open,
                onClick: () =>
                  void runToast(async () => {
                    await api.disconnectWebSocket(s.id);
                    await refresh();
                  }, `Disconnected session #${s.id}.`),
              },
              { separator: true },
              {
                label: "Export Session Frames (JSON)",
                icon: "download",
                onClick: () => exportSessionJSON(s),
              },
              {
                label: "Copy WebSocket URL",
                icon: "copy",
                onClick: () => void copyText(s.url).then((ok) => ok && notify("Copied WebSocket URL.", "ok")),
              },
              {
                label: "Copy Host",
                icon: "copy",
                onClick: () => void copyText(s.host).then((ok) => ok && notify("Copied host.", "ok")),
              },
            ] as ContextMenuItem[];
          })()}
        />
      )}

      {/* Frames Table Context Menu */}
      {frameCtx && sel && (
        <ContextMenu
          x={frameCtx.x}
          y={frameCtx.y}
          onClose={() => setFrameCtx(null)}
          items={(() => {
            const f = frameCtx.frame;
            const payloadText = f.isText ? f.text : f.dataBase64 || "";
            return [
              {
                label: `Replay Frame Now (${safeReplayOpcode(f)})`,
                icon: "replay",
                disabled: !sel.open || f.truncated,
                onClick: () => replayFrame(sel, f),
              },
              {
                label: "Race Burst (10×)",
                disabled: !sel.open || f.truncated,
                onClick: () =>
                  void runToast(async () => {
                    const sent = await api.sendWSBurst(sel.id, safeReplayOpcode(f) === "binary" ? "binary" : "text", frameReplayBase64(f), 10);
                    notify(`Race burst sent ${sent}/10 concurrent frames.`, "ok");
                  }),
              },
              { separator: true },
              {
                label: "Load in Active Composer",
                icon: "code",
                disabled: f.truncated,
                onClick: () => loadIntoActiveComposer(f, sel.id),
              },
              {
                label: "Open in New Composer Tab",
                icon: "code",
                disabled: f.truncated,
                onClick: () => openInNewComposer(f, sel.id),
              },
              {
                label: "Send to WS Fuzzer (Template)",
                icon: "crosshair",
                onClick: () => sendToFuzzer(f, sel.id),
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
                label: "Filter",
                submenu: [
                  { label: "Only To Server", onClick: () => setDirFilter("client") },
                  { label: "Only From Server", onClick: () => setDirFilter("server") },
                  { label: "Reset All Filters", onClick: resetFrameFilters },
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
              {
                label: "Copy Session URL",
                icon: "copy",
                onClick: () => void copyText(sel.url).then((ok) => ok && notify("Copied WebSocket URL.", "ok")),
              },
            ] as ContextMenuItem[];
          })()}
        />
      )}

      <WsReconnectModal
        seed={reconnectSeed}
        onClose={() => setReconnectSeed(null)}
        onConnected={(id) => void handleConnected(id)}
      />
    </div>
  );
}
