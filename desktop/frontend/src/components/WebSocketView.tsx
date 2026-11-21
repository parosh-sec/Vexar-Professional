import { useEffect, useState } from "react";
import { api, copyText, on, WSFrameView, WSSession } from "../lib/api";
import { notify } from "../lib/toast";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";

export default function WebSocketView() {
  const [sessions, setSessions] = useState<WSSession[]>([]);
  const [selId, setSelId] = useState<number | null>(null);
  const [selFrame, setSelFrame] = useState<WSFrameView | null>(null);
  const [filter, setFilter] = useState("");
  const [dirFilter, setDirFilter] = useState<"all" | "client" | "server">("all");
  const [formatView, setFormatView] = useState<"text" | "json" | "hex">("text");

  const refresh = async () => {
    const list = await api.getWSSessions();
    setSessions(list);
  };

  useEffect(() => {
    refresh();
    const offs = ["ws:open", "ws:frame", "ws:close"].map((ev) =>
      on(ev, () => refresh())
    );
    const offProj = on("project:loaded", () => refresh());
    return () => {
      offs.forEach((off) => off());
      offProj();
    };
  }, []);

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

  const renderFormattedPayload = (text: string) => {
    if (formatView === "json") {
      try {
        const parsed = JSON.parse(text);
        return JSON.stringify(parsed, null, 2);
      } catch {
        return text;
      }
    }
    if (formatView === "hex") {
      const bytes = new TextEncoder().encode(text);
      let dump = "";
      for (let i = 0; i < bytes.length; i += 16) {
        const chunk = bytes.slice(i, i + 16);
        const addr = i.toString(16).padStart(6, "0");
        const hex = Array.from(chunk)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(" ")
          .padEnd(48, " ");
        const ascii = Array.from(chunk)
          .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "."))
          .join("");
        dump += `${addr}  ${hex} |${ascii}|\n`;
      }
      return dump;
    }
    return text;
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
            <b>WebSocket Sessions</b>
            <span className="grow" />
            <button onClick={() => api.clearWSSessions().then(refresh)} title="Clear captured WebSocket traffic">
              <Icon name="trash" size={13} />
              Clear
            </button>
          </div>
          <div className="table-scroll-container">
            <table className="hist-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th style={{ width: 68 }}>State</th>
                  <th style={{ width: 65 }}>Frames</th>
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
                    <td title={s.url}>{s.host}</td>
                    <td className={s.open ? "status-2" : "dim"}>
                      {s.open ? "open" : "closed"}
                    </td>
                    <td className="dim">{s.frames?.length ?? 0}</td>
                  </tr>
                ))}
                {sessions.length === 0 && (
                  <tr>
                    <td colSpan={3}>
                      <EmptyState icon="radio" title="No WebSocket Traffic">
                        Connect to a WebSocket endpoint through the proxy to observe frames in real time.
                      </EmptyState>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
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
                  <select
                    value={dirFilter}
                    onChange={(e) => setDirFilter(e.target.value as any)}
                    title="Filter direction"
                  >
                    <option value="all">All frames</option>
                    <option value="client">Client → Server</option>
                    <option value="server">Server → Client</option>
                  </select>
                  <input
                    placeholder="Search frames…"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    style={{ width: 140 }}
                  />
                </div>
                <div className="table-scroll-container">
                  <table className="results-table">
                    <thead>
                      <tr>
                        <th style={{ width: 110 }}>Direction</th>
                        <th style={{ width: 85 }}>Opcode</th>
                        <th style={{ width: 75 }}>Bytes</th>
                        <th>Payload</th>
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
                          <td style={{ fontWeight: 600, color: f.direction === "client->server" ? "var(--accent)" : "var(--ok)" }}>
                            {f.direction === "client->server" ? "→ To Server" : "← From Server"}
                          </td>
                          <td>{f.opcode}</td>
                          <td className="dim">{f.length}</td>
                          <td className="mono" style={{ maxWidth: 380, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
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
                      Frame Inspector ({selFrame.direction === "client->server" ? "Client → Server" : "Server → Client"}) — {selFrame.opcode}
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
                    </div>
                    <span className="dim" style={{ marginLeft: 6 }}>{selFrame.length} bytes</span>
                    <button
                      className="icon-btn"
                      onClick={() => copyPayload(selFrame.text || "")}
                      disabled={!selFrame.text}
                      title="Copy payload"
                    >
                      <Icon name="copy" size={13} />
                    </button>
                  </div>
                  <textarea
                    className="pane mono"
                    readOnly
                    spellCheck={false}
                    value={renderFormattedPayload(selFrame.text || "")}
                    style={{ resize: "none", padding: 12 }}
                  />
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
