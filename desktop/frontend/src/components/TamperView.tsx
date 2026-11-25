import { useState, useEffect, useMemo, useRef, useCallback } from "react";
import { api, on, TamperLogEntry, TamperScriptItem, copyText } from "../lib/api";
import { notify } from "../lib/toast";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";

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
  const [library, setLibrary] = useState<TamperScriptItem[]>([]);
  const [selectedLibId, setSelectedLibId] = useState<string>("");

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
    api.tamperGetLibrary()
      .then((items) => setLibrary(items || []))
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
    <div className="split-v" style={{ minWidth: 0 }}>
      <div className="toolbar workbench-bar">
        <b>Script Editor</b>
        <span className="dim mono">{scriptLines.length} lines, {script.length} bytes</span>
        <span className="mono dim">Ln {cursorPos.line}, Col {cursorPos.col}</span>
        <span className="grow" />
        <span className="dim">Ctrl+S save, Tab indent</span>
        <button
          type="button"
          className="btn-subtle"
          onClick={async () => {
            const name = prompt("Name this script in Tamper Library:", "Custom Script");
            if (!name?.trim()) return;
            const item: TamperScriptItem = {
              id: selectedLibId || `tamper-${Date.now()}`,
              name: name.trim(),
              enabled: true,
              code: script,
              tools: ["proxy", "repeater"],
            };
            const next = selectedLibId
              ? library.map((x) => (x.id === selectedLibId ? { ...x, name: item.name, code: script } : x))
              : [...library, item];
            try {
              await api.tamperSetLibrary(next);
              setLibrary(next);
              setSelectedLibId(item.id);
              notify("Saved script to multi-script library.", "ok");
            } catch (err: any) {
              notify(`Library error: ${err?.message ?? err}`, "error");
            }
          }}
        >
          + Save to Library ({library.length})
        </button>
        {library.length > 0 && (
          <SelectMenu
            ariaLabel="Multi-script Tamper Library"
            value={selectedLibId}
            options={[
              { value: "", label: "Active Draft" },
              ...library.map((it) => ({
                value: it.id,
                label: `${it.enabled ? "[ON] " : "[OFF] "}${it.name}`,
              })),
            ]}
            onChange={(val) => {
              const found = library.find((x) => x.id === val);
              setSelectedLibId(val);
              if (found) setScript(found.code);
            }}
          />
        )}
        <button
          type="button"
          className="btn-subtle"
          onClick={() => setLayoutMode(layoutMode === "fullscreen" ? "split" : "fullscreen")}
          title={layoutMode === "fullscreen" ? "Exit Full Screen (Split View)" : "Full Screen Editor"}
        >
          <Icon name={layoutMode === "fullscreen" ? "minimize" : "maximize"} size={12} />
          {layoutMode === "fullscreen" ? "Restore Split" : "Full Screen"}
        </button>
      </div>

      {/* Editor Body with Gutter */}
      <div style={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", position: "relative", background: "var(--bg)" }}>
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
            fontFamily: "var(--editor-font-family, var(--mono))",
            fontSize: 12,
            lineHeight: "20px",
            background: "var(--bg-elev)",
            borderRight: "1px solid var(--border)",
            color: "var(--text-dim)",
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
            minWidth: 0,
            height: "100%",
            padding: "10px 12px",
            margin: 0,
            border: "none",
            outline: "none",
            boxShadow: "none",
            resize: "none",
            background: "transparent",
            color: "var(--text)",
            fontSize: 12,
            lineHeight: "20px",
            fontFamily: "var(--editor-font-family, var(--mono))",
            boxSizing: "border-box",
            whiteSpace: "pre",
            overflowWrap: "normal",
            overflowX: "auto",
          }}
          placeholder="Enter JavaScript tamper script..."
        />
      </div>

      {/* Editor Footer Status Bar */}
      <div className="toolbar" style={{ borderTop: "1px solid var(--border)", borderBottom: 0, fontSize: 11, color: "var(--text-dim)" }}>
        <span>JavaScript (ES6+)</span>
        <span>UTF-8</span>
        <span>Spaces: 2</span>
        <span className="grow" />
        <span>{enabled ? "Live on proxy traffic" : "Saved locally"}</span>
      </div>
    </div>
  );

  // Execution console subcomponent
  const renderConsole = () => (
    <div className="split-v" style={{ minWidth: 0 }}>
      <div className="toolbar workbench-bar">
        <b>Console</b>
        <nav className="workbench-views" aria-label="Console log levels">
          <button type="button" aria-pressed={levelFilter === "ALL"} onClick={() => setLevelFilter("ALL")}>
            All ({counts.all})
          </button>
          <button type="button" aria-pressed={levelFilter === "INFO"} onClick={() => setLevelFilter("INFO")}>
            Info ({counts.info})
          </button>
          <button type="button" aria-pressed={levelFilter === "WARN"} onClick={() => setLevelFilter("WARN")}>
            Warn ({counts.warn})
          </button>
          <button type="button" aria-pressed={levelFilter === "ERROR"} onClick={() => setLevelFilter("ERROR")}>
            Error ({counts.err})
          </button>
        </nav>
        <span className="grow" />
        <input
          type="search"
          placeholder="Filter logs..."
          value={logFilter}
          onChange={(e) => setLogFilter(e.target.value)}
          style={{ width: 130 }}
        />
        <button
          type="button"
          className="btn-subtle"
          aria-pressed={autoScroll}
          onClick={() => setAutoScroll(!autoScroll)}
          title="Toggle automatic scroll on new logs"
        >
          Auto-scroll
        </button>
        <button type="button" className="btn-subtle" onClick={handleCopyLogs} disabled={logs.length === 0} title="Copy all logs">
          <Icon name="copy" size={12} />
        </button>
        <button type="button" className="btn-subtle" onClick={handleClearLogs} disabled={logs.length === 0} title="Clear console output">
          <Icon name="trash" size={12} />
        </button>
      </div>

      {/* Console Output Terminal */}
      <div className="pane pad col" style={{ gap: 4, background: "var(--bg)" }}>
        {filteredLogs.length === 0 ? (
          <div className="dim" style={{ textAlign: "center", padding: 36 }}>
            {logs.length === 0
              ? "No execution logs recorded yet. Output from console.log(), console.warn(), or console.error() appears here. Click 'Dry Run' above to test your script."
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
                  color: isErr ? "var(--err)" : isWarn ? "var(--warn)" : "var(--text)",
                }}
              >
                <span className="dim" style={{ minWidth: 72, flexShrink: 0 }}>
                  {l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : "—"}
                </span>
                <span
                  className={isErr ? "err-text" : isWarn ? "dim" : "dim"}
                  style={{ minWidth: 46, flexShrink: 0, fontWeight: 700 }}
                >
                  [{lvl}]
                </span>
                <span style={{ wordBreak: "break-word", whiteSpace: "pre-wrap", flex: 1, minWidth: 0 }}>{l.message}</span>
              </div>
            );
          })
        )}
        <div ref={consoleBottomRef} />
      </div>
    </div>
  );

  return (
    <div className="split-v tamper-view">
      {/* Top Application Toolbar */}
      <div className="toolbar workbench-bar">
        <Icon name="code" size={14} />
        <b>Tamper Script</b>
        <span className={enabled ? "ok-text" : "dim"}>{enabled ? "Active" : "Disabled"}</span>
        {statusMsg && <span className="dim">{statusMsg}</span>}
        <span className="grow" />

        {/* Security Templates Popover */}
        <div style={{ position: "relative" }} ref={templatesMenuRef}>
          <button
            type="button"
            aria-pressed={templatesMenuOpen}
            onClick={() => setTemplatesMenuOpen(!templatesMenuOpen)}
            title="Browse and load pre-built tamper security templates"
          >
            <Icon name="code" size={13} />
            <span>Load Security Template</span>
            <Icon name="chevron-down" size={11} />
          </button>

          {templatesMenuOpen && (
            <div
              className="col"
              style={{
                position: "absolute",
                top: "calc(100% + 4px)",
                right: 0,
                width: 330,
                maxHeight: 380,
                overflowY: "auto",
                zIndex: 100,
                background: "var(--bg-elev-2)",
                border: "1px solid var(--border-strong)",
                boxShadow: "0 10px 28px rgba(0, 0, 0, 0.45)",
                borderRadius: "var(--radius)",
                padding: "8px 6px",
                gap: 8,
              }}
            >
              {TEMPLATES.map((cat, ci) => (
                <div key={ci} className="col" style={{ gap: 2 }}>
                  <div style={{ fontSize: 11, fontWeight: 600, color: "var(--text-dim)", padding: "2px 8px" }}>
                    {cat.category}
                  </div>
                  {cat.items.map((it) => (
                    <button
                      key={it.id}
                      type="button"
                      className="btn-subtle col"
                      style={{
                        alignItems: "flex-start",
                        textAlign: "left",
                        padding: "6px 8px",
                        gap: 2,
                        width: "100%",
                      }}
                      onClick={() => {
                        loadTemplate(it.id);
                        setTemplatesMenuOpen(false);
                      }}
                    >
                      <span style={{ fontWeight: 600, color: "var(--text)" }}>{it.name}</span>
                      <span className="dim" style={{ fontSize: 11, lineHeight: "1.3" }}>{it.description}</span>
                    </button>
                  ))}
                </div>
              ))}
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={handleTestRun}
          disabled={testing}
          title="Execute test run against mock HTTP request and response"
        >
          <Icon name="play" size={12} /> {testing ? "Testing..." : "Dry Run"}
        </button>

        <button
          type="button"
          className={enabled ? "danger" : "primary"}
          onClick={handleToggle}
        >
          <Icon name={enabled ? "pause" : "play"} size={13} />
          {enabled ? "Disable Engine" : "Enable Engine"}
        </button>

        <button
          type="button"
          onClick={() => handleSave(enabled)}
          disabled={saving}
          title="Compile and save script (Ctrl+S)"
        >
          <Icon name="save" size={13} /> {saving ? "Saving..." : "Save Script"}
        </button>

        <button
          type="button"
          aria-pressed={configOpen}
          onClick={() => setConfigOpen(!configOpen)}
          title="Tamper engine runtime settings"
        >
          <Icon name="settings" size={13} /> Config
        </button>

        <nav className="workbench-views" aria-label="Editor layout">
          <button
            type="button"
            aria-pressed={layoutMode === "split"}
            onClick={() => setLayoutMode("split")}
            title="Split View (Editor on Left, Console on Right)"
          >
            <Icon name="columns" size={13} />
          </button>
          <button
            type="button"
            aria-pressed={layoutMode === "stacked"}
            onClick={() => setLayoutMode("stacked")}
            title="Stacked View (Editor on Top, Console on Bottom)"
          >
            <Icon name="layout" size={13} />
          </button>
          <button
            type="button"
            aria-pressed={layoutMode === "fullscreen"}
            onClick={() => setLayoutMode("fullscreen")}
            title="Full Screen Editor (Console Minimized)"
          >
            <Icon name="maximize" size={13} />
          </button>
        </nav>
      </div>

      {/* Configuration Strip */}
      {configOpen && (
        <div className="workbench-feedback col" style={{ gap: 8 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <b>Tamper Engine Runtime Settings</b>
            <button type="button" className="btn-subtle" onClick={() => setConfigOpen(false)}>Close</button>
          </div>
          <div className="row wrap" style={{ gap: 12, alignItems: "flex-end" }}>
            <label className="field" style={{ minWidth: 200 }}>
              <span>Execution Timeout (ms)</span>
              <input
                type="number"
                min={10}
                max={5000}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(Number(e.target.value))}
              />
            </label>
            <span className="dim grow">
              Scripts that exceed the execution timeout are halted to avoid blocking live proxy traffic.
            </span>
          </div>
        </div>
      )}

      {/* Main Content Area based on Layout Mode */}
      <div className="split-v">
        {layoutMode === "fullscreen" ? (
          <div className="split-v">
            {renderEditor()}
            <div
              className="toolbar"
              style={{ borderTop: "1px solid var(--border)", borderBottom: 0, cursor: "pointer" }}
              onClick={() => setLayoutMode("split")}
              title="Click to restore split view with execution console"
            >
              <Icon name="terminal" size={13} />
              <b>Console: {logs.length} log(s)</b>
              {logs.length > 0 && (
                <span className="dim mono sitemap-truncate">
                  {logs[0].message?.slice(0, 80)}
                </span>
              )}
              <span className="grow" />
              <span className="dim">Restore Split View</span>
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
