import { useState, useEffect, useMemo, useRef, useCallback } from "react";
import { api, on, TamperLogEntry, copyText } from "../lib/api";
import { notify } from "../lib/toast";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";

const DEFAULT_SCRIPT = `// VEXAR JavaScript Tamper Script
// Programmatic request/response transformation engine for security testing

function onRequest(req) {
  // Available properties:
  // req.method, req.url, req.path, req.host
  // req.getHeader(name), req.setHeader(name, value), req.removeHeader(name)
  // req.getBody(), req.setBody(str), req.drop()
  //
  // Cryptographic utilities:
  // crypto.hmacSha256(secret, message)
  // crypto.sha256(data) / crypto.md5(data) / crypto.sha1(data)
  // crypto.hexEncode(data) / crypto.hexDecode(data)
  // base64.encode(data) / base64.decode(data)
  // uuid.v4()

  if (req.path.startsWith("/api/")) {
    console.log("Inspecting outbound API request:", req.method, req.path);
  }
}

function onResponse(res) {
  // Available properties:
  // res.statusCode, res.getHeader(name), res.setHeader(name, val), res.removeHeader(name)
  // res.getBody(), res.setBody(str), res.drop()

  if (res.statusCode >= 400) {
    console.warn("Received error status code:", res.statusCode);
  }
}
`;

const TEMPLATES = [
  {
    category: "Signature & Authentication",
    items: [
      {
        id: "hmac_signature",
        name: "HMAC-SHA256 Request Signer",
        description: "Recalculates signature header over modified request body",
        code: `function onRequest(req) {
  // Automatically recompute HMAC-SHA256 signature when body changes in Repeater/Intruder
  var secret = "my_api_client_secret_key";
  var body = req.getBody() || "";
  var timestamp = String(Date.now());
  
  // Example: signature over timestamp + body
  var signature = crypto.hmacSha256(secret, timestamp + ":" + body);
  
  req.setHeader("X-Signature", signature);
  req.setHeader("X-Timestamp", timestamp);
  console.log("Computed HMAC signature for", req.path, "->", signature.slice(0, 16) + "...");
}

function onResponse(res) {}`,
      },
      {
        id: "bearer_token",
        name: "Dynamic Bearer Token Injector",
        description: "Injects dynamic authentication bearer token into API requests",
        code: `var TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...";

function onRequest(req) {
  if (req.path.startsWith("/api/")) {
    req.setHeader("Authorization", "Bearer " + TOKEN);
    console.log("Injected Bearer token into", req.path);
  }
}

function onResponse(res) {}`,
      },
    ],
  },
  {
    category: "Access Control & Origin Spoofing",
    items: [
      {
        id: "ip_bypass",
        name: "Admin IP Header Bypass",
        description: "Adds X-Forwarded-For and X-Real-IP to bypass reverse proxy ACLs",
        code: `function onRequest(req) {
  // Spoof internal localhost headers to test for reverse-proxy authorization bypasses
  req.setHeader("X-Forwarded-For", "127.0.0.1");
  req.setHeader("X-Real-IP", "127.0.0.1");
  req.setHeader("X-Custom-IP-Authorization", "127.0.0.1");
  req.setHeader("X-Original-URL", req.path);
  console.log("Injected IP spoofing headers into", req.path);
}

function onResponse(res) {}`,
      },
      {
        id: "cors_tester",
        name: "CORS Origin Reflection Probe",
        description: "Injects attacker Origin and null Origin to test CORS misconfigurations",
        code: `function onRequest(req) {
  // Inject malicious origin to test CORS reflection
  req.setHeader("Origin", "https://attacker.evil.com");
}

function onResponse(res) {
  var acao = res.getHeader("Access-Control-Allow-Origin");
  var acac = res.getHeader("Access-Control-Allow-Credentials");
  if (acao === "https://attacker.evil.com" && acac === "true") {
    console.error("CRITICAL CORS VULNERABILITY DETECTED! Origin reflected with credentials on", res.statusCode);
  }
}`,
      },
    ],
  },
  {
    category: "Traffic Hygiene & Noise Reduction",
    items: [
      {
        id: "drop_telemetry",
        name: "Drop Analytics & Telemetry Noise",
        description: "Silently drops Sentry, Datadog, and Google Analytics pings",
        code: `function onRequest(req) {
  var noisyHosts = ["google-analytics.com", "stats.g.doubleclick.net", "sentry.io", "datadoghq.com", "segment.io"];
  for (var i = 0; i < noisyHosts.length; i++) {
    if (req.host.indexOf(noisyHosts[i]) !== -1) {
      console.log("Dropped telemetry noise request to:", req.host);
      return null; // returning null or calling req.drop() cancels the request
    }
  }
}

function onResponse(res) {}`,
      },
      {
        id: "strip_security_headers",
        name: "Strip Security Headers (CSP / HSTS)",
        description: "Removes CSP, X-Frame-Options, and HSTS for local testing",
        code: `function onRequest(req) {}

function onResponse(res) {
  // Strip security headers to facilitate DOM XSS analysis and frame embedding
  res.removeHeader("Content-Security-Policy");
  res.removeHeader("X-Frame-Options");
  res.removeHeader("Strict-Transport-Security");
  res.setHeader("Access-Control-Allow-Origin", "*");
  console.log("Stripped security headers from response status:", res.statusCode);
}`,
      },
    ],
  },
  {
    category: "Data & Response Manipulation",
    items: [
      {
        id: "rewrite_response_json",
        name: "Rewrite JSON Response Body",
        description: "Modifies JSON fields (e.g. isAdmin, role) in API responses",
        code: `function onRequest(req) {}

function onResponse(res) {
  var body = res.getBody();
  if (body && body.indexOf('"role":') !== -1) {
    var modified = body.replace(/"role"\\s*:\\s*"user"/g, '"role":"admin"')
                       .replace(/"isAdmin"\\s*:\\s*false/g, '"isAdmin":true');
    res.setBody(modified);
    console.log("Modified user role in response JSON");
  }
}`,
      },
      {
        id: "header_injection_probe",
        name: "Automated Header Injection Probe",
        description: "Injects blind injection canary into custom headers",
        code: `function onRequest(req) {
  // Inject canary token into common proxy headers
  var canary = "vexar-probe-" + uuid.v4().slice(0, 8);
  req.setHeader("X-Request-ID", canary);
  req.setHeader("X-Forwarded-Host", canary + ".target.local");
  console.log("Attached injection canary:", canary);
}

function onResponse(res) {}`,
      },
    ],
  },
];

type LayoutMode = "split" | "fullscreen" | "stacked";
type LogLevelFilter = "ALL" | "INFO" | "WARN" | "ERROR";

export default function TamperView() {
  const [script, setScript] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [logs, setLogs] = useState<TamperLogEntry[]>([]);
  const [statusMsg, setStatusMsg] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [logFilter, setLogFilter] = useState("");
  const [levelFilter, setLevelFilter] = useState<LogLevelFilter>("ALL");
  const [autoScroll, setAutoScroll] = useState(true);
  const [configOpen, setConfigOpen] = useState(false);
  const [timeoutMs, setTimeoutMs] = useState(100);
  const [layoutMode, setLayoutMode] = useState<LayoutMode>("split");
  const [cursorPos, setCursorPos] = useState({ line: 1, col: 1 });
  const [templatesMenuOpen, setTemplatesMenuOpen] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const consoleBottomRef = useRef<HTMLDivElement | null>(null);
  const templatesMenuRef = useRef<HTMLDivElement | null>(null);

  // Close templates popover on click outside or Escape
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (templatesMenuRef.current && !templatesMenuRef.current.contains(e.target as Node)) {
        setTemplatesMenuOpen(false);
      }
    };
    const handleEscape = (e: KeyboardEvent) => {
      if (e.key === "Escape") setTemplatesMenuOpen(false);
    };
    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleEscape);
    };
  }, []);

  // Load initial script and state
  useEffect(() => {
    const draft = localStorage.getItem("vexar_tamper_draft");
    api.tamperGetScript()
      .then((res: [string, boolean]) => {
        const [code, isEnabled] = res;
        if (code) {
          setScript(code);
        } else if (draft) {
          setScript(draft);
        } else {
          setScript(DEFAULT_SCRIPT);
        }
        setEnabled(isEnabled);
      })
      .catch(() => {
        setScript(draft || DEFAULT_SCRIPT);
      });

    api.tamperGetLogs()
      .then((l: TamperLogEntry[]) => setLogs(l || []))
      .catch(() => {});

    const unsub = on("tamper:log", (entry: TamperLogEntry) => {
      setLogs((prev) => [entry, ...prev.slice(0, 999)]);
    });

    return unsub;
  }, []);

  // Synchronize gutter scroll with textarea
  const handleScroll = useCallback(() => {
    if (textareaRef.current && gutterRef.current) {
      gutterRef.current.scrollTop = textareaRef.current.scrollTop;
    }
  }, []);

  // Auto-scroll console if enabled
  useEffect(() => {
    if (autoScroll && consoleBottomRef.current) {
      consoleBottomRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, autoScroll]);

  // Update cursor position
  const updateCursorPosition = () => {
    const ta = textareaRef.current;
    if (!ta) return;
    const pos = ta.selectionStart;
    const textBefore = ta.value.substring(0, pos);
    const lines = textBefore.split("\n");
    const line = lines.length;
    const col = lines[lines.length - 1].length + 1;
    setCursorPos({ line, col });
  };

  const handleScriptChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const val = e.target.value;
    setScript(val);
    localStorage.setItem("vexar_tamper_draft", val);
    updateCursorPosition();
  };

  const handleSave = async (enableNow = enabled) => {
    setSaving(true);
    setStatusMsg("");
    try {
      await api.tamperSetScript(script);
      await api.tamperSetEnabled(enableNow);
      setEnabled(enableNow);
      setStatusMsg("Script compiled and active.");
      notify("Tamper script saved successfully", "ok");
    } catch (err: any) {
      const msg = err?.message || String(err);
      setStatusMsg(`Compilation error: ${msg}`);
      notify(`Tamper compile error: ${msg}`, "error");
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async () => {
    const nextState = !enabled;
    try {
      if (nextState) {
        await api.tamperSetScript(script);
      }
      await api.tamperSetEnabled(nextState);
      setEnabled(nextState);
      setStatusMsg(nextState ? "Tamper engine active." : "Tamper engine paused.");
      notify(nextState ? "Tamper engine enabled" : "Tamper engine disabled", nextState ? "info" : "ok");
    } catch (err: any) {
      const msg = err?.message || String(err);
      setStatusMsg(`Error: ${msg}`);
      notify(`Error: ${msg}`, "error");
    }
  };

  const handleTestRun = async () => {
    setTesting(true);
    try {
      // First save current script
      await api.tamperSetScript(script);
      const testLogs = await api.tamperTestRun();
      if (testLogs && testLogs.length > 0) {
        setLogs((prev) => [...testLogs.reverse(), ...prev.slice(0, 999)]);
      }
      notify("Dry run completed successfully. View execution console.", "ok");
    } catch (err: any) {
      const msg = err?.message || String(err);
      notify(`Dry run failed: ${msg}`, "error");
    } finally {
      setTesting(false);
    }
  };

  const handleClearLogs = async () => {
    await api.tamperClearLogs();
    setLogs([]);
    notify("Cleared tamper execution logs", "info");
  };

  const handleCopyLogs = async () => {
    if (logs.length === 0) return;
    const txt = logs.map((l) => `[${l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : ""}] [${l.level || "INFO"}] ${l.message}`).join("\n");
    await copyText(txt);
    notify("Copied all logs to clipboard", "ok");
  };

  const loadTemplate = (id: string) => {
    for (const cat of TEMPLATES) {
      const found = cat.items.find((x) => x.id === id);
      if (found) {
        setScript(found.code);
        localStorage.setItem("vexar_tamper_draft", found.code);
        notify(`Loaded template: ${found.name}`, "ok");
        return;
      }
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "s") {
      e.preventDefault();
      void handleSave(enabled);
      return;
    }
    // Handle tab key in code editor
    if (e.key === "Tab") {
      e.preventDefault();
      const ta = textareaRef.current;
      if (!ta) return;
      const start = ta.selectionStart;
      const end = ta.selectionEnd;
      const val = ta.value;
      const next = val.substring(0, start) + "  " + val.substring(end);
      setScript(next);
      localStorage.setItem("vexar_tamper_draft", next);
      setTimeout(() => {
        ta.selectionStart = ta.selectionEnd = start + 2;
        updateCursorPosition();
      }, 0);
    }
  };

  const scriptLines = useMemo(() => script.split("\n"), [script]);

  const counts = useMemo(() => {
    let info = 0;
    let warn = 0;
    let err = 0;
    for (const l of logs) {
      const lvl = (l.level || "INFO").toUpperCase();
      if (lvl === "ERROR") err++;
      else if (lvl === "WARN") warn++;
      else info++;
    }
    return { all: logs.length, info, warn, err };
  }, [logs]);

  const filteredLogs = useMemo(() => {
    return logs.filter((l) => {
      const lvl = (l.level || "INFO").toUpperCase();
      if (levelFilter === "INFO" && lvl !== "INFO") return false;
      if (levelFilter === "WARN" && lvl !== "WARN") return false;
      if (levelFilter === "ERROR" && lvl !== "ERROR") return false;

      if (!logFilter) return true;
      const q = logFilter.toLowerCase();
      return (l.message || "").toLowerCase().includes(q) || lvl.includes(q);
    });
  }, [logs, levelFilter, logFilter]);

  // Code editor subcomponent
  const renderEditor = () => (
    <div className="card col" style={{ height: "100%", minHeight: 0, overflow: "hidden", border: "1px solid var(--border)" }}>
      {/* Editor Sub-header */}
      <div className="card-header row" style={{ justifyContent: "space-between", padding: "6px 12px", alignItems: "center", borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)" }}>
        <div className="row" style={{ gap: 10, alignItems: "center" }}>
          <span style={{ fontWeight: 700, fontSize: 12 }}>JavaScript Code Editor</span>
          <span className="badge" style={{ fontSize: 10.5, background: "var(--bg-elev-1)", border: "1px solid var(--border)" }}>
            {scriptLines.length} lines · {script.length} bytes
          </span>
          <span className="mono dim" style={{ fontSize: 11 }}>
            Ln {cursorPos.line}, Col {cursorPos.col}
          </span>
        </div>
        <div className="row" style={{ gap: 8, alignItems: "center" }}>
          <span className="dim" style={{ fontSize: 11 }}>
            Ctrl+S to save · Tab indents
          </span>
          <button
            type="button"
            className="btn btn-subtle"
            style={{ height: 24, fontSize: 11, padding: "0 8px" }}
            onClick={() => setLayoutMode(layoutMode === "fullscreen" ? "split" : "fullscreen")}
            title={layoutMode === "fullscreen" ? "Exit Full Screen (Split View)" : "Full Screen Editor"}
          >
            <Icon name={layoutMode === "fullscreen" ? "minimize" : "maximize"} size={12} />
            {layoutMode === "fullscreen" ? "Restore Split" : "Full Screen"}
          </button>
        </div>
      </div>

      {/* Editor Body with Gutter */}
      <div style={{ flex: 1, minHeight: 0, display: "flex", position: "relative", background: "var(--editor-bg)" }}>
        {/* Line Numbers Gutter */}
        <div
          ref={gutterRef}
          style={{
            width: 48,
            minWidth: 48,
            height: "100%",
            overflow: "hidden",
            userSelect: "none",
            textAlign: "right",
            padding: "10px 8px 10px 0",
            fontFamily: "var(--font-mono)",
            fontSize: 12,
            lineHeight: "20px",
            background: "var(--bg-elev-1)",
            borderRight: "1px solid var(--border)",
            color: "var(--dim)",
            boxSizing: "border-box",
          }}
        >
          {scriptLines.map((_, i) => {
            const lineNum = i + 1;
            const isCurrent = lineNum === cursorPos.line;
            return (
              <div
                key={i}
                style={{
                  height: 20,
                  color: isCurrent ? "var(--accent)" : "inherit",
                  fontWeight: isCurrent ? 700 : 400,
                }}
              >
                {lineNum}
              </div>
            );
          })}
        </div>

        {/* Textarea */}
        <textarea
          ref={textareaRef}
          value={script}
          onChange={handleScriptChange}
          onKeyDown={handleKeyDown}
          onScroll={handleScroll}
          onClick={updateCursorPosition}
          onKeyUp={updateCursorPosition}
          onSelect={updateCursorPosition}
          spellCheck={false}
          className="mono"
          style={{
            flex: 1,
            height: "100%",
            padding: "10px 12px",
            margin: 0,
            border: "none",
            outline: "none",
            resize: "none",
            background: "transparent",
            color: "var(--text)",
            fontSize: 12,
            lineHeight: "20px",
            fontFamily: "var(--font-mono)",
            boxSizing: "border-box",
            whiteSpace: "pre",
            overflowWrap: "normal",
            overflowX: "auto",
          }}
          placeholder="Enter JavaScript tamper script..."
        />
      </div>

      {/* Editor Footer Status Bar */}
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", padding: "4px 10px", background: "var(--bg-elev-2)", borderTop: "1px solid var(--border)", fontSize: 11, color: "var(--dim)" }}>
        <div className="row" style={{ gap: 12 }}>
          <span>JavaScript (ES6+)</span>
          <span>UTF-8</span>
          <span>Spaces: 2</span>
        </div>
        <div>
          <span>{enabled ? "Live on proxy requests/responses" : "Script saved locally"}</span>
        </div>
      </div>
    </div>
  );

  // Execution console subcomponent
  const renderConsole = () => (
    <div className="card col" style={{ height: "100%", minHeight: 0, overflow: "hidden", border: "1px solid var(--border)" }}>
      {/* Console Sub-header */}
      <div className="card-header row" style={{ justifyContent: "space-between", padding: "6px 10px", alignItems: "center", borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)" }}>
        <div className="row" style={{ gap: 6, alignItems: "center" }}>
          <span style={{ fontWeight: 700, fontSize: 12 }}>Execution Console</span>
          {/* Level Filter Pills */}
          <button
            type="button"
            className={`btn btn-subtle ${levelFilter === "ALL" ? "active" : ""}`}
            style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
            onClick={() => setLevelFilter("ALL")}
          >
            All ({counts.all})
          </button>
          <button
            type="button"
            className={`btn btn-subtle ${levelFilter === "INFO" ? "active" : ""}`}
            style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
            onClick={() => setLevelFilter("INFO")}
          >
            Info ({counts.info})
          </button>
          <button
            type="button"
            className={`btn btn-subtle ${levelFilter === "WARN" ? "active" : ""}`}
            style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
            onClick={() => setLevelFilter("WARN")}
          >
            Warn ({counts.warn})
          </button>
          <button
            type="button"
            className={`btn btn-subtle ${levelFilter === "ERROR" ? "active" : ""}`}
            style={{ height: 22, fontSize: 10.5, padding: "0 6px" }}
            onClick={() => setLevelFilter("ERROR")}
          >
            Error ({counts.err})
          </button>
        </div>

        <div className="row" style={{ gap: 6, alignItems: "center" }}>
          <input
            type="text"
            placeholder="Filter logs..."
            value={logFilter}
            onChange={(e) => setLogFilter(e.target.value)}
            style={{ fontSize: 11, height: 24, width: 110, padding: "0 6px", borderRadius: 4, border: "1px solid var(--border)" }}
          />
          <button
            type="button"
            className={`btn btn-subtle ${autoScroll ? "active" : ""}`}
            style={{ height: 24, fontSize: 11, padding: "0 6px" }}
            onClick={() => setAutoScroll(!autoScroll)}
            title="Toggle automatic scroll on new logs"
          >
            Auto-scroll
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            style={{ height: 24, fontSize: 11, padding: "0 6px" }}
            onClick={handleCopyLogs}
            disabled={logs.length === 0}
            title="Copy all logs"
          >
            <Icon name="copy" size={11} />
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            style={{ height: 24, fontSize: 11, padding: "0 6px" }}
            onClick={handleClearLogs}
            disabled={logs.length === 0}
            title="Clear console output"
          >
            <Icon name="trash" size={11} />
          </button>
        </div>
      </div>

      {/* Console Output Terminal */}
      <div style={{ flex: 1, overflowY: "auto", padding: 8, background: "var(--editor-bg)", display: "flex", flexDirection: "column", gap: 3 }}>
        {filteredLogs.length === 0 ? (
          <div className="dim" style={{ textAlign: "center", padding: 36, fontSize: 12 }}>
            {logs.length === 0
              ? "No execution logs recorded yet. Outputs from console.log(), console.warn(), or console.error() will appear here in real time. Click 'Dry Run' above to test your script."
              : "No logs matched the filter criteria."}
          </div>
        ) : (
          filteredLogs.map((l, i) => {
            const lvl = (l.level || "INFO").toUpperCase();
            const isErr = lvl === "ERROR";
            const isWarn = lvl === "WARN";
            return (
              <div
                key={i}
                className="mono row"
                style={{
                  fontSize: 11.5,
                  lineHeight: "1.45",
                  alignItems: "flex-start",
                  gap: 8,
                  padding: "2px 4px",
                  borderRadius: 3,
                  color: isErr ? "var(--err)" : isWarn ? "var(--warn)" : "var(--text)",
                }}
              >
                <span className="dim" style={{ minWidth: 70, fontSize: 10.5 }}>
                  {l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : "—"}
                </span>
                <span
                  className="badge"
                  style={{
                    fontSize: 9.5,
                    fontWeight: 700,
                    padding: "1px 5px",
                    borderRadius: 3,
                    border: `1px solid ${isErr ? "rgba(224,93,38,0.4)" : isWarn ? "rgba(230,126,34,0.4)" : "rgba(0,113,227,0.3)"}`,
                    background: isErr ? "rgba(224,93,38,0.18)" : isWarn ? "rgba(230,126,34,0.18)" : "rgba(0,113,227,0.12)",
                    color: isErr ? "var(--err)" : isWarn ? "var(--warn)" : "var(--accent)",
                  }}
                >
                  {lvl}
                </span>
                <span style={{ wordBreak: "break-all", flex: 1 }}>{l.message}</span>
              </div>
            );
          })
        )}
        <div ref={consoleBottomRef} />
      </div>
    </div>
  );

  return (
    <div className="view tamper-view" style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, height: "100%", width: "100%", padding: "10px 14px", gap: 10, boxSizing: "border-box" }}>
      {/* Top Application Toolbar */}
      <div className="card row" style={{ justifyContent: "space-between", alignItems: "center", padding: "8px 12px", border: "1px solid var(--border)", flexWrap: "wrap", gap: 10 }}>
        {/* Title and status */}
        <div className="row" style={{ gap: 10, alignItems: "center" }}>
          <Icon name="code" size={16} />
          <span style={{ fontWeight: 700, fontSize: 13, letterSpacing: -0.2 }}>JavaScript Tamper Scripting Engine</span>
          <span
            className="badge"
            style={{
              background: enabled ? "rgba(43, 180, 78, 0.15)" : "var(--bg-elev-2)",
              color: enabled ? "var(--ok)" : "var(--dim)",
              border: `1px solid ${enabled ? "rgba(43, 180, 78, 0.35)" : "var(--border)"}`,
              fontWeight: 700,
              fontSize: 10.5,
              padding: "2px 8px",
            }}
          >
            {enabled ? "ACTIVE · INTERCEPTING" : "DISABLED"}
          </span>
          {statusMsg && (
            <span className="dim" style={{ fontSize: 11.5 }}>
              {statusMsg}
            </span>
          )}
        </div>

        {/* Action Buttons */}
        <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          {/* Quick Security Templates Popover */}
          <div style={{ position: "relative" }} ref={templatesMenuRef}>
            <button
              type="button"
              className={`btn ${templatesMenuOpen ? "active" : ""}`}
              onClick={() => setTemplatesMenuOpen(!templatesMenuOpen)}
              style={{ height: 30, fontSize: 12, padding: "0 10px", gap: 6 }}
              title="Browse and load pre-built tamper security templates"
            >
              <Icon name="code" size={13} />
              <span>Load Security Template</span>
              <Icon name="chevron-down" size={11} />
            </button>

            {templatesMenuOpen && (
              <div
                className="card col"
                style={{
                  position: "absolute",
                  top: "calc(100% + 4px)",
                  left: 0,
                  width: 330,
                  maxHeight: 380,
                  overflowY: "auto",
                  zIndex: 100,
                  background: "var(--bg-elev-2)",
                  border: "1px solid var(--border-strong)",
                  boxShadow: "0 8px 24px rgba(0,0,0,0.6)",
                  borderRadius: "var(--radius)",
                  padding: "6px 4px",
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                }}
              >
                {TEMPLATES.map((cat, ci) => (
                  <div key={ci} style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    <div style={{ fontSize: 10, fontWeight: 700, textTransform: "uppercase", letterSpacing: 0.6, color: "var(--text-dim)", padding: "4px 8px 2px" }}>
                      {cat.category}
                    </div>
                    {cat.items.map((it) => (
                      <button
                        key={it.id}
                        type="button"
                        className="btn btn-subtle col"
                        style={{
                          alignItems: "flex-start",
                          textAlign: "left",
                          padding: "6px 8px",
                          borderRadius: 4,
                          gap: 2,
                          height: "auto",
                          width: "100%",
                        }}
                        onClick={() => {
                          loadTemplate(it.id);
                          setTemplatesMenuOpen(false);
                        }}
                      >
                        <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text)" }}>{it.name}</span>
                        <span className="dim" style={{ fontSize: 11, lineHeight: "1.3" }}>{it.description}</span>
                      </button>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Dry Run / Test Button */}
          <button
            type="button"
            className="btn"
            onClick={handleTestRun}
            disabled={testing}
            style={{ height: 30, fontSize: 12, padding: "0 10px" }}
            title="Execute test run against mock HTTP request and response"
          >
            <Icon name="play" size={12} /> {testing ? "Testing..." : "Dry Run"}
          </button>

          {/* Enable / Disable Button */}
          <button
            type="button"
            className={`btn ${enabled ? "btn-danger" : "btn-primary"}`}
            onClick={handleToggle}
            style={{ fontWeight: 600, height: 30, fontSize: 12, padding: "0 12px", minWidth: 120 }}
          >
            <Icon name={enabled ? "pause" : "play"} size={13} />
            {enabled ? "Disable Engine" : "Enable Engine"}
          </button>

          {/* Save Script Button */}
          <button
            type="button"
            className="btn"
            onClick={() => handleSave(enabled)}
            disabled={saving}
            style={{ height: 30, fontSize: 12, padding: "0 10px" }}
            title="Compile and save script (Ctrl+S)"
          >
            <Icon name="save" size={13} /> {saving ? "Saving..." : "Save Script"}
          </button>

          {/* Config Button */}
          <button
            type="button"
            className="btn"
            onClick={() => setConfigOpen(!configOpen)}
            style={{ height: 30, fontSize: 12, padding: "0 10px" }}
            title="Tamper engine runtime settings"
          >
            <Icon name="settings" size={13} /> Config
          </button>

          {/* Layout Mode Segmented Control */}
          <div className="row" style={{ gap: 2, background: "var(--bg-elev-2)", padding: 2, borderRadius: "var(--radius)", border: "1px solid var(--border)" }}>
            <button
              type="button"
              className={`btn btn-subtle ${layoutMode === "split" ? "active" : ""}`}
              style={{ height: 26, padding: "0 7px" }}
              onClick={() => setLayoutMode("split")}
              title="Split View (Editor on Left, Console on Right)"
            >
              <Icon name="columns" size={13} />
            </button>
            <button
              type="button"
              className={`btn btn-subtle ${layoutMode === "stacked" ? "active" : ""}`}
              style={{ height: 26, padding: "0 7px" }}
              onClick={() => setLayoutMode("stacked")}
              title="Stacked View (Editor on Top, Console on Bottom)"
            >
              <Icon name="layout" size={13} />
            </button>
            <button
              type="button"
              className={`btn btn-subtle ${layoutMode === "fullscreen" ? "active" : ""}`}
              style={{ height: 26, padding: "0 7px" }}
              onClick={() => setLayoutMode("fullscreen")}
              title="Full Screen Editor (Console Minimized)"
            >
              <Icon name="maximize" size={13} />
            </button>
          </div>
        </div>
      </div>

      {/* Configuration Drawer */}
      {configOpen && (
        <div className="card col" style={{ padding: 12, gap: 10, background: "var(--bg-elev-2)", border: "1px solid var(--border-strong)" }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <span style={{ fontWeight: 600, fontSize: 12 }}>Tamper Engine Runtime Settings</span>
            <button className="btn btn-subtle" style={{ padding: "2px 8px", fontSize: 11 }} onClick={() => setConfigOpen(false)}>Close</button>
          </div>
          <div className="row" style={{ gap: 12, alignItems: "flex-end", flexWrap: "wrap" }}>
            <label className="field" style={{ minWidth: 200 }}>
              <span className="dim" style={{ fontSize: 11 }}>Execution Timeout (ms)</span>
              <input
                type="number"
                min={10}
                max={5000}
                style={{ height: 28, fontSize: 12 }}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(Number(e.target.value))}
              />
            </label>
            <span className="dim" style={{ fontSize: 11.5, flex: 1 }}>
              Scripts that exceed the execution timeout are automatically halted to prevent blocking live proxy traffic.
            </span>
          </div>
        </div>
      )}

      {/* Main Content Area based on Layout Mode */}
      <div style={{ flex: 1, minHeight: 0, height: "100%", width: "100%", display: "flex", flexDirection: "column" }}>
        {layoutMode === "fullscreen" ? (
          <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, height: "100%", width: "100%", gap: 6 }}>
            <div style={{ flex: 1, minHeight: 0, height: "100%", width: "100%", display: "flex", flexDirection: "column" }}>
              {renderEditor()}
            </div>
            {/* Minimized Console Bar */}
            <div
              className="card row"
              style={{
                justifyContent: "space-between",
                alignItems: "center",
                padding: "6px 12px",
                border: "1px solid var(--border)",
                background: "var(--bg-elev-2)",
                cursor: "pointer",
              }}
              onClick={() => setLayoutMode("split")}
              title="Click to restore split view with execution console"
            >
              <div className="row" style={{ gap: 8, alignItems: "center" }}>
                <Icon name="terminal" size={13} />
                <span style={{ fontSize: 11.5, fontWeight: 600 }}>Console: {logs.length} log(s)</span>
                {logs.length > 0 && (
                  <span className="dim mono" style={{ fontSize: 11 }}>
                    Last log: {logs[0].message?.slice(0, 80)}
                  </span>
                )}
              </div>
              <span className="dim" style={{ fontSize: 11 }}>
                Click to restore Console Split View
              </span>
            </div>
          </div>
        ) : layoutMode === "stacked" ? (
          <ResizableSplit
            direction="vertical"
            storageKey="tamper.stacked.split"
            initialSize={60}
            first={renderEditor()}
            second={renderConsole()}
          />
        ) : (
          <ResizableSplit
            direction="horizontal"
            storageKey="tamper.split"
            initialSize={60}
            first={renderEditor()}
            second={renderConsole()}
          />
        )}
      </div>
    </div>
  );
}
