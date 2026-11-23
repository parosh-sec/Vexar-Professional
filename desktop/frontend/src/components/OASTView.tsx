import { useState, useEffect, useCallback, useMemo } from "react";
import { api, on, OASTInteraction, OASTStatusView, copyText } from "../lib/api";
import { notify } from "../lib/toast";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";

function parseHttpRequest(raw: string) {
  if (!raw) return { method: "GET", path: "/", proto: "HTTP/1.1", headers: [] as [string, string][], body: "" };
  const parts = raw.split("\r\n\r\n");
  const headerBlock = parts[0] || "";
  const body = parts.slice(1).join("\r\n\r\n");
  const lines = headerBlock.split("\r\n");
  const firstLine = lines[0] || "";
  const tokens = firstLine.split(" ");
  const method = tokens[0] || "GET";
  const path = tokens[1] || "/";
  const proto = tokens[2] || "HTTP/1.1";

  const headers: [string, string][] = [];
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(":");
    if (colon !== -1) {
      headers.push([lines[i].slice(0, colon).trim(), lines[i].slice(colon + 1).trim()]);
    }
  }
  return { method, path, proto, headers, body };
}

export default function OASTView() {
  const [interactions, setInteractions] = useState<OASTInteraction[]>([]);
  const [currentPayload, setCurrentPayload] = useState<string>("");
  const [generating, setGenerating] = useState(false);
  const [polling, setPolling] = useState(false);
  const [copiedFormat, setCopiedFormat] = useState<string | null>(null);
  const [selected, setSelected] = useState<OASTInteraction | null>(null);
  const [detailTab, setDetailTab] = useState<"request" | "headers" | "response" | "meta">("request");
  const [status, setStatus] = useState<OASTStatusView | null>(null);
  const [configOpen, setConfigOpen] = useState(false);
  const [serverUrlInput, setServerUrlInput] = useState("oast.live");
  const [tokenInput, setTokenInput] = useState("");
  const [autoPoll, setAutoPoll] = useState(true);
  const [searchFilter, setSearchFilter] = useState("");
  const [protoFilter, setProtoFilter] = useState<"all" | "http" | "dns" | "smtp">("all");

  const updatePayload = useCallback((domain: string) => {
    setCurrentPayload(domain);
    if (domain) {
      try {
        localStorage.setItem("vexar_oast_payload", domain);
      } catch {}
    }
  }, []);

  const refreshInteractions = useCallback(async () => {
    try {
      const list = await api.oastGetInteractions();
      setInteractions(list || []);
      const st = await api.oastGetStatus();
      setStatus(st);
      if (st.activePayload) {
        updatePayload(st.activePayload);
      } else {
        const saved = localStorage.getItem("vexar_oast_payload");
        if (saved && !currentPayload) {
          updatePayload(saved);
        }
      }
    } catch {
      // Backend not yet ready
    }
  }, [currentPayload, updatePayload]);

  useEffect(() => {
    // Restore saved payload on initial mount
    const saved = localStorage.getItem("vexar_oast_payload");
    if (saved) setCurrentPayload(saved);

    void refreshInteractions();

    const unsub = on("oast:interaction", (item: OASTInteraction) => {
      setInteractions((prev) => {
        if (prev.some((x) => x.id === item.id)) return prev;
        return [item, ...prev];
      });
      notify(`OAST callback received (${(item.protocol || "DNS").toUpperCase()}) from ${item.remoteAddr || item.clientIp || "remote"}`, "info");
    });
    return unsub;
  }, [refreshInteractions]);

  const handleGenerate = async () => {
    setGenerating(true);
    try {
      const res = await api.oastGeneratePayload("manual");
      updatePayload(res.domain);
      const st = await api.oastGetStatus();
      setStatus(st);
      notify("Generated new OAST callback payload", "ok");
    } catch (e: any) {
      notify("Failed to generate payload: " + String(e?.message ?? e), "error");
    } finally {
      setGenerating(false);
    }
  };

  const handlePollNow = async () => {
    setPolling(true);
    try {
      const count = await api.oastPoll();
      const list = await api.oastGetInteractions();
      setInteractions(list || []);
      const st = await api.oastGetStatus();
      setStatus(st);
      notify(`Poll complete: ${count} total interaction(s) recorded.`, "ok");
    } catch (e: any) {
      notify("Poll error: " + String(e?.message ?? e), "warn");
    } finally {
      setPolling(false);
    }
  };

  const handleCopy = async (format: "raw" | "http" | "https") => {
    if (!currentPayload) return;
    let textToCopy = currentPayload;
    if (format === "http") textToCopy = `http://${currentPayload}`;
    if (format === "https") textToCopy = `https://${currentPayload}`;

    await copyText(textToCopy);
    setCopiedFormat(format);
    notify(`Copied ${format.toUpperCase()} payload to clipboard`, "ok");
    setTimeout(() => setCopiedFormat(null), 2000);
  };

  const handleCopyCheat = async (type: string, snippet: string) => {
    await copyText(snippet);
    notify(`Copied ${type} payload snippet to clipboard`, "ok");
  };

  const handleClear = async () => {
    await api.oastClear();
    setInteractions([]);
    setSelected(null);
    notify("Cleared OAST interaction log", "info");
  };

  const handleSaveConfig = async () => {
    try {
      await api.oastConfigure(serverUrlInput.trim(), tokenInput.trim(), autoPoll);
      setConfigOpen(false);
      const st = await api.oastGetStatus();
      setStatus(st);
      notify(`OAST reconfigured: ${serverUrlInput}`, "ok");
    } catch (e: any) {
      notify("Configuration error: " + String(e?.message ?? e), "error");
    }
  };

  const handleSendToRepeater = async () => {
    if (!selected) return;
    const proto = (selected.protocol || "http").toLowerCase();
    const scheme = proto.includes("https") ? "https" : "http";
    const host = selected.remoteAddr || "oast.live";
    const raw = selected.rawRequest || `GET / HTTP/1.1\r\nHost: ${currentPayload || host}\r\nUser-Agent: VEXAR/1.0\r\nAccept: */*\r\n\r\n`;
    try {
      await api.repeaterNewTab(scheme, host, raw);
      notify("Sent interaction request to Repeater tab", "ok");
    } catch (e: any) {
      notify("Failed to send to Repeater: " + String(e?.message ?? e), "error");
    }
  };

  const counts = useMemo(() => {
    let http = 0;
    let dns = 0;
    let smtp = 0;
    for (const it of interactions) {
      const p = (it.protocol || "dns").toLowerCase();
      if (p.startsWith("http")) http++;
      else if (p === "dns") dns++;
      else if (p === "smtp") smtp++;
    }
    return { all: interactions.length, http, dns, smtp };
  }, [interactions]);

  const filteredInteractions = useMemo(() => {
    return interactions.filter((it) => {
      const p = (it.protocol || "dns").toLowerCase();
      if (protoFilter === "http" && !p.startsWith("http")) return false;
      if (protoFilter === "dns" && p !== "dns") return false;
      if (protoFilter === "smtp" && p !== "smtp") return false;

      if (!searchFilter) return true;
      const q = searchFilter.toLowerCase();
      const ip = (it.remoteAddr || it.clientIp || "").toLowerCase();
      const query = (it.qName || it.rawQuery || it.rawRequest || "").toLowerCase();
      const rule = (it.ruleId || it.correlationId || "").toLowerCase();
      return ip.includes(q) || query.includes(q) || rule.includes(q) || p.includes(q);
    });
  }, [interactions, protoFilter, searchFilter]);

  const parsedHttp = useMemo(() => {
    if (!selected || (selected.protocol && !selected.protocol.toLowerCase().startsWith("http"))) {
      return null;
    }
    return parseHttpRequest(selected.rawRequest || "");
  }, [selected]);

  return (
    <div className="view oast-view" style={{ display: "flex", flexDirection: "column", height: "100%", padding: "10px 14px", gap: 10 }}>
      {/* Top Application Toolbar */}
      <div className="card row" style={{ justifyContent: "space-between", alignItems: "center", padding: "8px 12px", border: "1px solid var(--border)", flexWrap: "wrap", gap: 8 }}>
        <div className="row" style={{ alignItems: "center", gap: 10 }}>
          <Icon name="radio" size={16} />
          <span style={{ fontWeight: 700, fontSize: 13, letterSpacing: -0.2 }}>Out-of-Band (OAST) Interaction Engine</span>
          <span className="badge" style={{ background: "rgba(0, 113, 227, 0.12)", color: "var(--accent)", fontSize: 11, border: "1px solid rgba(0, 113, 227, 0.25)" }}>
            {status?.serverUrl || "oast.live"}
          </span>
          <div className="row" style={{ alignItems: "center", gap: 6, paddingLeft: 4 }}>
            <span style={{ width: 8, height: 8, borderRadius: "50%", background: status?.running ? "var(--ok)" : "var(--dim)" }} />
            <span className="dim" style={{ fontSize: 11.5 }}>
              {status?.running ? "Connected · Listening for callbacks" : "Idle"}
            </span>
          </div>
        </div>

        <div className="row" style={{ gap: 8, alignItems: "center" }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleGenerate}
            disabled={generating}
            style={{ fontWeight: 600, height: 30, fontSize: 12, padding: "0 12px" }}
          >
            <Icon name="radio" size={13} /> {generating ? "Generating..." : "Generate OAST Payload"}
          </button>

          <button
            type="button"
            className="btn"
            onClick={handlePollNow}
            disabled={polling}
            style={{ height: 30, fontSize: 12, padding: "0 10px" }}
            title="Poll server immediately for new interactions"
          >
            <Icon name="replay" size={13} /> {polling ? "Polling..." : "Poll Now"}
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => setConfigOpen(!configOpen)}
            style={{ height: 30, fontSize: 12, padding: "0 10px" }}
            title="Configure OAST server and auto-poll"
          >
            <Icon name="settings" size={13} /> Server Config
          </button>

          <button
            type="button"
            className="btn"
            onClick={handleClear}
            disabled={interactions.length === 0}
            style={{ height: 30, fontSize: 12, padding: "0 10px" }}
            title="Clear all recorded interactions"
          >
            <Icon name="trash" size={13} /> Clear History
          </button>
        </div>
      </div>

      {/* Configuration Drawer */}
      {configOpen && (
        <div className="card col" style={{ padding: 12, gap: 10, background: "var(--bg-elev-2)", border: "1px solid var(--border-strong)" }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <span style={{ fontWeight: 600, fontSize: 12 }}>OAST / Interactsh Server Settings</span>
            <button className="btn btn-subtle" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => setConfigOpen(false)}>Close</button>
          </div>
          <div className="row" style={{ gap: 12, alignItems: "flex-end", flexWrap: "wrap" }}>
            <label className="field" style={{ minWidth: 200, flex: 1 }}>
              <span className="dim" style={{ fontSize: 11 }}>Server Host / Domain</span>
              <input
                type="text"
                style={{ fontSize: 12, height: 28 }}
                value={serverUrlInput}
                onChange={(e) => setServerUrlInput(e.target.value)}
                placeholder="oast.live or custom.domain"
              />
            </label>
            <label className="field" style={{ minWidth: 200, flex: 1 }}>
              <span className="dim" style={{ fontSize: 11 }}>Server Token (Optional for Private Instances)</span>
              <input
                type="password"
                style={{ fontSize: 12, height: 28 }}
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Leave blank for public servers"
              />
            </label>
            <label className="row" style={{ gap: 6, alignItems: "center", cursor: "pointer", paddingBottom: 6 }}>
              <input
                type="checkbox"
                checked={autoPoll}
                onChange={(e) => setAutoPoll(e.target.checked)}
              />
              <span style={{ fontSize: 12 }}>Auto-poll every 5 seconds</span>
            </label>
            <button className="btn btn-primary" style={{ height: 28, fontSize: 12 }} onClick={handleSaveConfig}>Save & Reconnect</button>
          </div>
        </div>
      )}

      {/* Active Callback Domain Card */}
      <div className="card col" style={{ padding: "10px 14px", gap: 8, border: "1px solid var(--border)", background: "var(--bg-elev-1)" }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div className="row" style={{ gap: 8, alignItems: "center" }}>
            <span style={{ fontWeight: 700, fontSize: 12, color: "var(--accent)", textTransform: "uppercase", letterSpacing: 0.5 }}>
              Active Callback Payload
            </span>
            <span className="badge" style={{ fontSize: 10.5, fontWeight: 700, background: currentPayload ? "rgba(43, 180, 78, 0.15)" : "var(--bg-elev-2)", color: currentPayload ? "var(--ok)" : "var(--dim)" }}>
              {currentPayload ? "Ready" : "Not Generated"}
            </span>
          </div>
          <span className="dim" style={{ fontSize: 11.5 }}>
            {currentPayload ? "Correlated session domain" : "Click 'Generate OAST Payload' to allocate a unique callback address"}
          </span>
        </div>

        <div className="row" style={{ gap: 8, alignItems: "center" }}>
          <input
            type="text"
            readOnly
            className="mono"
            style={{
              flex: 1,
              height: 32,
              fontSize: 12.5,
              fontWeight: 600,
              background: "var(--editor-bg)",
              color: currentPayload ? "var(--text)" : "var(--dim)",
              padding: "0 10px",
              borderRadius: "var(--radius)",
              border: "1px solid var(--border)",
              boxSizing: "border-box",
            }}
            value={currentPayload || "No payload generated yet. Click 'Generate OAST Payload' above."}
          />
          <button
            type="button"
            className="btn"
            disabled={!currentPayload}
            onClick={() => handleCopy("raw")}
            style={{ height: 32, fontSize: 12, padding: "0 12px" }}
            title="Copy fully qualified domain name (FQDN)"
          >
            <Icon name={copiedFormat === "raw" ? "check" : "copy"} size={13} /> {copiedFormat === "raw" ? "Copied" : "Copy FQDN"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={!currentPayload}
            onClick={() => handleCopy("http")}
            style={{ height: 32, fontSize: 12, padding: "0 12px" }}
            title="Copy http:// URL"
          >
            <Icon name={copiedFormat === "http" ? "check" : "copy"} size={13} /> {copiedFormat === "http" ? "Copied" : "Copy http://"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={!currentPayload}
            onClick={() => handleCopy("https")}
            style={{ height: 32, fontSize: 12, padding: "0 12px" }}
            title="Copy https:// URL"
          >
            <Icon name={copiedFormat === "https" ? "check" : "copy"} size={13} /> {copiedFormat === "https" ? "Copied" : "Copy https://"}
          </button>
        </div>

        {/* Quick Payload Injection Presets / Cheat Sheet */}
        {currentPayload && (
          <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap", paddingTop: 2 }}>
            <span className="dim" style={{ fontSize: 11, fontWeight: 600 }}>Quick Cheat Payloads:</span>
            <button
              type="button"
              className="btn btn-subtle mono"
              style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
              onClick={() => handleCopyCheat("SSRF", `http://${currentPayload}/`)}
              title="Click to copy SSRF URL"
            >
              SSRF: http://{currentPayload}/
            </button>
            <button
              type="button"
              className="btn btn-subtle mono"
              style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
              onClick={() => handleCopyCheat("XXE", `<!ENTITY % oast SYSTEM "http://${currentPayload}/">`)}
              title="Click to copy XXE Entity snippet"
            >
              XXE: &lt;!ENTITY % oast SYSTEM...&gt;
            </button>
            <button
              type="button"
              className="btn btn-subtle mono"
              style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
              onClick={() => handleCopyCheat("cURL", `curl -v http://${currentPayload}`)}
              title="Click to copy cURL command"
            >
              cURL: curl -v http://...
            </button>
            <button
              type="button"
              className="btn btn-subtle mono"
              style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
              onClick={() => handleCopyCheat("DNS", `nslookup ${currentPayload}`)}
              title="Click to copy nslookup command"
            >
              DNS: nslookup ...
            </button>
          </div>
        )}
      </div>

      {/* Main Interactions Split */}
      <div style={{ flex: 1, minHeight: 0 }}>
        <ResizableSplit
          direction="vertical"
          storageKey="oast.split"
          initialSize={48}
          first={
            <div className="card col" style={{ height: "100%", minHeight: 0, overflow: "hidden", border: "1px solid var(--border)" }}>
              {/* Filter and control bar */}
              <div className="card-header row" style={{ justifyContent: "space-between", alignItems: "center", padding: "6px 12px", gap: 10, borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)" }}>
                {/* Protocol Segmented Tabs */}
                <div className="row" style={{ gap: 4, alignItems: "center" }}>
                  <button
                    type="button"
                    className={`btn btn-subtle ${protoFilter === "all" ? "active" : ""}`}
                    style={{ height: 26, fontSize: 11.5, padding: "0 10px", borderRadius: 4 }}
                    onClick={() => setProtoFilter("all")}
                  >
                    All ({counts.all})
                  </button>
                  <button
                    type="button"
                    className={`btn btn-subtle ${protoFilter === "http" ? "active" : ""}`}
                    style={{ height: 26, fontSize: 11.5, padding: "0 10px", borderRadius: 4 }}
                    onClick={() => setProtoFilter("http")}
                  >
                    HTTP ({counts.http})
                  </button>
                  <button
                    type="button"
                    className={`btn btn-subtle ${protoFilter === "dns" ? "active" : ""}`}
                    style={{ height: 26, fontSize: 11.5, padding: "0 10px", borderRadius: 4 }}
                    onClick={() => setProtoFilter("dns")}
                  >
                    DNS ({counts.dns})
                  </button>
                  {counts.smtp > 0 && (
                    <button
                      type="button"
                      className={`btn btn-subtle ${protoFilter === "smtp" ? "active" : ""}`}
                      style={{ height: 26, fontSize: 11.5, padding: "0 10px", borderRadius: 4 }}
                      onClick={() => setProtoFilter("smtp")}
                    >
                      SMTP ({counts.smtp})
                    </button>
                  )}
                </div>

                {/* Search input */}
                <div className="row" style={{ gap: 8, alignItems: "center" }}>
                  <div className="row" style={{ position: "relative", alignItems: "center" }}>
                    <input
                      type="text"
                      placeholder="Filter by IP, domain, query, rule..."
                      value={searchFilter}
                      onChange={(e) => setSearchFilter(e.target.value)}
                      style={{ fontSize: 12, height: 26, width: 230, padding: "0 22px 0 8px", borderRadius: 4, border: "1px solid var(--border)" }}
                    />
                    {searchFilter && (
                      <button
                        type="button"
                        onClick={() => setSearchFilter("")}
                        style={{ position: "absolute", right: 6, background: "none", border: "none", cursor: "pointer", color: "var(--dim)", padding: 0 }}
                      >
                        <Icon name="x" size={11} />
                      </button>
                    )}
                  </div>
                  <span className="dim mono" style={{ fontSize: 11.5 }}>
                    {filteredInteractions.length} / {interactions.length} captured
                  </span>
                </div>
              </div>

              {/* Table */}
              <div style={{ flex: 1, overflowY: "auto" }}>
                <table className="data-table" style={{ width: "100%", borderCollapse: "collapse", fontSize: 12, tableLayout: "fixed" }}>
                  <thead>
                    <tr style={{ background: "var(--bg-elev-2)", borderBottom: "1px solid var(--border)", textAlign: "left" }}>
                      <th style={{ width: 45, padding: "8px 10px" }}>#</th>
                      <th style={{ width: 85, padding: "8px 10px" }}>Type</th>
                      <th style={{ width: 145, padding: "8px 10px" }}>Remote Address</th>
                      <th style={{ padding: "8px 10px" }}>Query / Request</th>
                      <th style={{ width: 130, padding: "8px 10px" }}>Rule / Correlation</th>
                      <th style={{ width: 115, padding: "8px 10px" }}>Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredInteractions.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="dim" style={{ textAlign: "center", padding: 40, fontSize: 12.5 }}>
                          {interactions.length === 0
                            ? "No interactions recorded yet. Generate a payload, inject it into an outbound target, and click 'Poll Now' or wait for auto-poll."
                            : "No interactions matched the filter criteria."}
                        </td>
                      </tr>
                    ) : (
                      filteredInteractions.map((it, idx) => {
                        const isSelected = selected?.id === it.id;
                        const proto = (it.protocol || "dns").toUpperCase();
                        const isDns = proto === "DNS";
                        const isHttp = proto === "HTTP" || proto === "HTTPS";
                        const ip = it.remoteAddr || it.clientIp || "—";
                        const queryText = isDns
                          ? `${it.qType || it.queryType || "A"} ${it.qName || it.rawQuery || ""}`
                          : (it.rawRequest?.split("\r\n")[0] || `${proto} callback`);

                        return (
                          <tr
                            key={it.id || idx}
                            className={isSelected ? "selected" : ""}
                            onClick={() => setSelected(it)}
                            style={{
                              cursor: "pointer",
                              borderBottom: "1px solid var(--border)",
                              background: isSelected ? "var(--accent-subtle)" : idx % 2 === 1 ? "rgba(255,255,255,0.015)" : "transparent",
                            }}
                          >
                            <td className="dim mono" style={{ padding: "8px 10px" }}>{idx + 1}</td>
                            <td style={{ padding: "8px 10px" }}>
                              <span
                                className="badge"
                                style={{
                                  fontSize: 10.5,
                                  fontWeight: 700,
                                  padding: "2px 7px",
                                  borderRadius: 3,
                                  border: `1px solid ${isDns ? "rgba(0, 113, 227, 0.4)" : isHttp ? "rgba(43, 180, 78, 0.4)" : "rgba(175, 82, 222, 0.4)"}`,
                                  background: isDns ? "rgba(0, 113, 227, 0.15)" : isHttp ? "rgba(43, 180, 78, 0.15)" : "rgba(175, 82, 222, 0.15)",
                                  color: isDns ? "var(--accent)" : isHttp ? "var(--ok)" : "var(--purple, #af52de)",
                                }}
                              >
                                {proto}
                              </span>
                            </td>
                            <td className="mono" style={{ fontSize: 12, padding: "8px 10px" }}>{ip}</td>
                            <td className="mono" style={{ fontSize: 12, padding: "8px 10px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {queryText}
                            </td>
                            <td style={{ padding: "8px 10px" }}>
                              {it.ruleId || it.correlationId ? (
                                <span className="badge" style={{ fontSize: 11, padding: "2px 6px" }}>{it.ruleId || it.correlationId}</span>
                              ) : (
                                <span className="dim">—</span>
                              )}
                            </td>
                            <td className="dim" style={{ fontSize: 11.5, padding: "8px 10px" }}>
                              {it.timestamp ? new Date(it.timestamp).toLocaleTimeString() : "—"}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          }
          second={
            selected ? (
              <div className="card col" style={{ height: "100%", minHeight: 0, overflow: "hidden", border: "1px solid var(--border)" }}>
                {/* Inspector Header */}
                <div className="card-header row" style={{ justifyContent: "space-between", alignItems: "center", padding: "8px 12px", borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)" }}>
                  <div className="row" style={{ gap: 8, alignItems: "center" }}>
                    <span style={{ fontWeight: 700, fontSize: 13 }}>Interaction Details</span>
                    <span className="badge" style={{ fontSize: 11, fontWeight: 700 }}>{selected.protocol?.toUpperCase()}</span>
                    <span className="mono" style={{ fontSize: 12, color: "var(--accent)" }}>{selected.remoteAddr || selected.clientIp}</span>
                  </div>

                  <div className="row" style={{ gap: 6, alignItems: "center" }}>
                    {parsedHttp && (
                      <button
                        type="button"
                        className={`btn btn-subtle ${detailTab === "headers" ? "active" : ""}`}
                        style={{ height: 26, fontSize: 11.5, padding: "0 10px" }}
                        onClick={() => setDetailTab("headers")}
                      >
                        Overview & Headers ({parsedHttp.headers.length})
                      </button>
                    )}
                    <button
                      type="button"
                      className={`btn btn-subtle ${detailTab === "request" ? "active" : ""}`}
                      style={{ height: 26, fontSize: 11.5, padding: "0 10px" }}
                      onClick={() => setDetailTab("request")}
                    >
                      {parsedHttp ? "Raw Wire Request" : "Raw DNS Query"}
                    </button>
                    {selected.rawResponse && (
                      <button
                        type="button"
                        className={`btn btn-subtle ${detailTab === "response" ? "active" : ""}`}
                        style={{ height: 26, fontSize: 11.5, padding: "0 10px" }}
                        onClick={() => setDetailTab("response")}
                      >
                        Server Response
                      </button>
                    )}
                    <button
                      type="button"
                      className={`btn btn-subtle ${detailTab === "meta" ? "active" : ""}`}
                      style={{ height: 26, fontSize: 11.5, padding: "0 10px" }}
                      onClick={() => setDetailTab("meta")}
                    >
                      Properties
                    </button>
                    {parsedHttp && (
                      <button
                        type="button"
                        className="btn btn-subtle"
                        style={{ height: 26, fontSize: 11.5, padding: "0 8px" }}
                        onClick={handleSendToRepeater}
                        title="Send captured HTTP interaction to Repeater tab"
                      >
                        <Icon name="replay" size={12} /> Send to Repeater
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-subtle"
                      style={{ height: 26, padding: "0 8px" }}
                      onClick={() => {
                        copyText(selected.rawRequest || selected.rawQuery || "");
                        notify("Copied raw interaction payload", "ok");
                      }}
                      title="Copy raw interaction"
                    >
                      <Icon name="copy" size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-subtle"
                      style={{ height: 26, padding: "0 8px" }}
                      onClick={() => setSelected(null)}
                      title="Close Inspector"
                    >
                      <Icon name="x" size={12} />
                    </button>
                  </div>
                </div>

                {/* Inspector Body */}
                <div style={{ flex: 1, overflowY: "auto", padding: 12 }}>
                  {/* Tab 1: Overview & Headers (for HTTP) */}
                  {detailTab === "headers" && parsedHttp && (
                    <div className="col" style={{ gap: 12 }}>
                      <div className="card row" style={{ padding: "8px 12px", alignItems: "center", gap: 10, background: "var(--bg-elev-2)", border: "1px solid var(--border)" }}>
                        <span className="badge" style={{ background: "rgba(43, 180, 78, 0.2)", color: "var(--ok)", fontWeight: 700, fontSize: 12 }}>
                          {parsedHttp.method}
                        </span>
                        <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>{parsedHttp.path}</span>
                        <span className="dim mono" style={{ fontSize: 12 }}>{parsedHttp.proto}</span>
                      </div>

                      <table className="data-table" style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                        <thead>
                          <tr style={{ background: "var(--bg-elev-2)", borderBottom: "1px solid var(--border)", textAlign: "left" }}>
                            <th style={{ width: 220, padding: "8px 10px" }}>Header Name</th>
                            <th style={{ padding: "8px 10px" }}>Header Value</th>
                          </tr>
                        </thead>
                        <tbody>
                          {parsedHttp.headers.map(([k, v], i) => (
                            <tr key={i} style={{ borderBottom: "1px solid var(--border)" }}>
                              <td className="mono" style={{ fontWeight: 600, color: "var(--accent)", padding: "7px 10px" }}>{k}</td>
                              <td className="mono" style={{ padding: "7px 10px", wordBreak: "break-all" }}>{v}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>

                      {parsedHttp.body && (
                        <div className="col" style={{ gap: 6 }}>
                          <span className="dim" style={{ fontSize: 11.5, fontWeight: 600 }}>Request Body ({parsedHttp.body.length} bytes):</span>
                          <pre className="mono" style={{ margin: 0, padding: 10, background: "var(--editor-bg)", border: "1px solid var(--border)", borderRadius: "var(--radius)", fontSize: 12, lineHeight: "1.5" }}>
                            {parsedHttp.body}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Tab 2: Raw Request / DNS Query */}
                  {detailTab === "request" && (
                    <div className="col" style={{ height: "100%", gap: 6 }}>
                      <pre
                        className="mono"
                        style={{
                          flex: 1,
                          margin: 0,
                          background: "var(--editor-bg)",
                          padding: 12,
                          borderRadius: "var(--radius)",
                          border: "1px solid var(--border)",
                          fontSize: 12,
                          lineHeight: "1.55",
                          whiteSpace: "pre-wrap",
                          overflowX: "auto",
                        }}
                      >
                        {selected.rawRequest || selected.rawQuery || `DNS Query Type: ${selected.qType || selected.queryType || "A"}\nQuery Name: ${selected.qName || "—"}`}
                      </pre>
                    </div>
                  )}

                  {/* Tab 3: Response */}
                  {detailTab === "response" && (
                    <div className="col" style={{ height: "100%", gap: 6 }}>
                      <pre
                        className="mono"
                        style={{
                          flex: 1,
                          margin: 0,
                          background: "var(--editor-bg)",
                          padding: 12,
                          borderRadius: "var(--radius)",
                          border: "1px solid var(--border)",
                          fontSize: 12,
                          lineHeight: "1.55",
                          whiteSpace: "pre-wrap",
                          overflowX: "auto",
                        }}
                      >
                        {selected.rawResponse || "No response recorded."}
                      </pre>
                    </div>
                  )}

                  {/* Tab 4: Metadata Properties */}
                  {detailTab === "meta" && (
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                      <div className="card col" style={{ padding: 10, gap: 4, background: "var(--bg-elev-2)", border: "1px solid var(--border)" }}>
                        <span className="dim" style={{ fontSize: 11 }}>Remote Address / Resolver</span>
                        <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>{selected.remoteAddr || selected.clientIp || "—"}</span>
                      </div>
                      <div className="card col" style={{ padding: 10, gap: 4, background: "var(--bg-elev-2)", border: "1px solid var(--border)" }}>
                        <span className="dim" style={{ fontSize: 11 }}>Protocol Type</span>
                        <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>{(selected.protocol || "DNS").toUpperCase()}</span>
                      </div>
                      <div className="card col" style={{ padding: 10, gap: 4, background: "var(--bg-elev-2)", border: "1px solid var(--border)" }}>
                        <span className="dim" style={{ fontSize: 11 }}>Correlation Token / Rule</span>
                        <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>{selected.correlationId || selected.ruleId || "—"}</span>
                      </div>
                      <div className="card col" style={{ padding: 10, gap: 4, background: "var(--bg-elev-2)", border: "1px solid var(--border)" }}>
                        <span className="dim" style={{ fontSize: 11 }}>Recorded Timestamp</span>
                        <span className="mono" style={{ fontSize: 12.5 }}>{selected.timestamp ? new Date(selected.timestamp).toLocaleString() : "—"}</span>
                      </div>
                      {selected.qName && (
                        <div className="card col" style={{ padding: 10, gap: 4, background: "var(--bg-elev-2)", border: "1px solid var(--border)", gridColumn: "span 2" }}>
                          <span className="dim" style={{ fontSize: 11 }}>Queried Domain FQDN</span>
                          <span className="mono" style={{ fontSize: 12.5 }}>{selected.qName}</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="card row" style={{ height: "100%", justifyContent: "center", alignItems: "center", color: "var(--dim)", border: "1px solid var(--border)" }}>
                <span style={{ fontSize: 12.5 }}>Select any interaction row in the table above to view detailed headers, queries, and network payloads.</span>
              </div>
            )
          }
        />
      </div>
    </div>
  );
}
