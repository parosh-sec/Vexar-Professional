import { useState, useEffect, useMemo, useRef } from "react";
import { api, on, TamperLogEntry, TamperScriptItem, TamperState, copyText } from "../lib/api";
import { notify } from "../lib/toast";
import { promptDialog } from "../lib/dialogs";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import LazyCodeEditor, { CodeEditorHandle } from "./LazyCodeEditor";

const DEFAULT_SCRIPT = `function onRequest(req) {
  // req: method, url, path, host, getHeader/setHeader/removeHeader, getBody/setBody, drop
  // utils: crypto.{hmacSha256,sha256,md5,sha1,hexEncode,hexDecode}, base64.{encode,decode}, uuid.v4()
  if (req.path.startsWith("/api/")) console.log("API:", req.method, req.path);
}

function onResponse(res) {
  // res: statusCode, getHeader/setHeader/removeHeader, getBody/setBody, drop
  if (res.statusCode >= 400) console.warn("Status:", res.statusCode);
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
  var secret = "my_api_client_secret_key", body = req.getBody() || "", ts = String(Date.now());
  var sig = crypto.hmacSha256(secret, ts + ":" + body);
  req.setHeader("X-Signature", sig);
  req.setHeader("X-Timestamp", ts);
}
function onResponse(res) {}`,
      },
      {
        id: "bearer_token",
        name: "Dynamic Bearer Token Injector",
        description: "Injects dynamic authentication bearer token into API requests",
        code: `var TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...";
function onRequest(req) {
  if (req.path.startsWith("/api/")) req.setHeader("Authorization", "Bearer " + TOKEN);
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
  ["X-Forwarded-For", "X-Real-IP", "X-Custom-IP-Authorization"].forEach(function (h) { req.setHeader(h, "127.0.0.1"); });
  req.setHeader("X-Original-URL", req.path);
}
function onResponse(res) {}`,
      },
      {
        id: "cors_tester",
        name: "CORS Origin Reflection Probe",
        description: "Injects attacker Origin and null Origin to test CORS misconfigurations",
        code: `function onRequest(req) { req.setHeader("Origin", "https://attacker.evil.com"); }
function onResponse(res) {
  if (res.getHeader("Access-Control-Allow-Origin") === "https://attacker.evil.com" && res.getHeader("Access-Control-Allow-Credentials") === "true") {
    console.error("CORS reflection with credentials:", res.statusCode);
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
  if (/google-analytics\\.com|doubleclick\\.net|sentry\\.io|datadoghq\\.com|segment\\.io/.test(req.host)) return null;
}
function onResponse(res) {}`,
      },
      {
        id: "strip_security_headers",
        name: "Strip Security Headers (CSP / HSTS)",
        description: "Removes CSP, X-Frame-Options, and HSTS for local testing",
        code: `function onRequest(req) {}
function onResponse(res) {
  res.removeHeader("Content-Security-Policy");
  res.removeHeader("X-Frame-Options");
  res.removeHeader("Strict-Transport-Security");
  res.setHeader("Access-Control-Allow-Origin", "*");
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
    res.setBody(body.replace(/"role"\\s*:\\s*"user"/g, '"role":"admin"').replace(/"isAdmin"\\s*:\\s*false/g, '"isAdmin":true'));
  }
}`,
      },
      {
        id: "header_injection_probe",
        name: "Automated Header Injection Probe",
        description: "Injects blind injection canary into custom headers",
        code: `function onRequest(req) {
  var c = "vexar-probe-" + uuid.v4().slice(0, 8);
  req.setHeader("X-Request-ID", c);
  req.setHeader("X-Forwarded-Host", c + ".target.local");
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

  const editorRef = useRef<CodeEditorHandle | null>(null);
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
      .then((res: TamperState) => {
        const code = res?.script ?? "";
        const isEnabled = Boolean(res?.enabled);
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
    const unsubChanged = on("tamper:changed", () => {
      api.tamperGetScript()
        .then((res: TamperState) => {
          const code = res?.script ?? "";
          if (code) setScript(code);
          setEnabled(Boolean(res?.enabled));
        })
        .catch(() => {});
      api.tamperGetLibrary().then((items) => setLibrary(items || [])).catch(() => {});
    });

    return () => {
      unsub();
      unsubChanged();
    };
  }, []);

  // Auto-scroll console if enabled
  useEffect(() => {
    if (autoScroll && consoleBottomRef.current) {
      consoleBottomRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, autoScroll]);

  const updateCursorFromEditor = () => {
    const pos = editorRef.current?.selectionStart ?? 0;
    const before = script.slice(0, pos);
    const lines = before.split("\n");
    setCursorPos({ line: lines.length, col: lines[lines.length - 1].length + 1 });
  };

  const handleScriptChange = (val: string) => {
    setScript(val);
    localStorage.setItem("vexar_tamper_draft", val);
    const pos = editorRef.current?.selectionStart ?? val.length;
    const before = val.slice(0, pos);
    const lines = before.split("\n");
    setCursorPos({ line: lines.length, col: lines[lines.length - 1].length + 1 });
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
    setTimeout(updateCursorFromEditor, 0);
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
        <b>Script editor</b>
        <span className="dim mono">{scriptLines.length} lines, {script.length} bytes</span>
        <span className="mono dim">Ln {cursorPos.line}, Col {cursorPos.col}</span>
        <span className="grow" />
        <span className="dim">Ctrl+S save, Tab indent</span>
        <button
          type="button"
          className="btn-subtle"
          onClick={async () => {
            const name = await promptDialog("Name this script in Tamper Library:", "Custom Script", { title: "Save Tamper Script" });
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
          title={layoutMode === "fullscreen" ? "Exit Full screen (Split View)" : "Full screen Editor"}
        >
          <Icon name={layoutMode === "fullscreen" ? "minimize" : "maximize"} size={12} />
          {layoutMode === "fullscreen" ? "Restore split" : "Full screen"}
        </button>
      </div>

      <div className="f1 pr oh" style={{ display: "flex", background: "var(--bg)" }}>
        <LazyCodeEditor
          ref={editorRef}
          value={script}
          language="javascript"
          editLineEndings="lf"
          wordWrap={false}
          editable
          onChange={handleScriptChange}
          ariaLabel="JavaScript Tamper script editor"
          placeholder="Enter JavaScript"
          editorAttributes={{ onKeyDown: handleKeyDown }}
        />
      </div>

      {/* Editor Footer Status Bar */}
      <div className="toolbar bt fs11 c-dim" style={{ borderBottom: 0 }}>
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
                <span className="dim sh0" style={{ minWidth: 72 }}>
                  {l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : "—"}
                </span>
                <span className={`${isErr ? "err-text" : "dim"} sh0 fw7`} style={{ minWidth: 46 }}>
                  [{lvl}]
                </span>
                <span className="f1 pre-wrap" style={{ wordBreak: "break-word" }}>{l.message}</span>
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
        <b>Tamper script</b>
        <span className={enabled ? "ok-text" : "dim"}>{enabled ? "Active" : "Disabled"}</span>
        {statusMsg && <span className="dim">{statusMsg}</span>}
        <span className="grow" />

        {/* Security Templates Popover */}
        <div className="pr" ref={templatesMenuRef}>
          <button
            type="button"
            aria-pressed={templatesMenuOpen}
            onClick={() => setTemplatesMenuOpen(!templatesMenuOpen)}
            title="Browse and load pre-built tamper security templates"
          >
            <Icon name="code" size={13} />
            <span>Load template</span>
            <Icon name="chevron-down" size={11} />
          </button>

          {templatesMenuOpen && (
            <div className="col tamper-pop">
              {TEMPLATES.map((cat, ci) => (
                <div key={ci} className="col" style={{ gap: 2 }}>
                  <div className="fs11 fw6 c-dim" style={{ padding: "2px 8px" }}>{cat.category}</div>
                  {cat.items.map((it) => (
                    <button
                      key={it.id}
                      type="button"
                      className="btn-subtle col w100 as-fs"
                      style={{ textAlign: "left", padding: "6px 8px", gap: 2 }}
                      onClick={() => {
                        loadTemplate(it.id);
                        setTemplatesMenuOpen(false);
                      }}
                    >
                      <span className="fw6" style={{ color: "var(--text)" }}>{it.name}</span>
                      <span className="dim fs11" style={{ lineHeight: "1.3" }}>{it.description}</span>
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
          {([
            ["split", "columns", "Split View (Editor on Left, Console on Right)"],
            ["stacked", "layout", "Stacked View (Editor on Top, Console on Bottom)"],
            ["fullscreen", "maximize", "Full screen Editor (Console Minimized)"],
          ] as const).map(([m, icon, title]) => (
            <button key={m} type="button" aria-pressed={layoutMode === m} onClick={() => setLayoutMode(m)} title={title}>
              <Icon name={icon} size={13} />
            </button>
          ))}
        </nav>
      </div>

      {/* Configuration Strip */}
      {configOpen && (
        <div className="workbench-feedback col g8">
          <div className="row row-bet">
            <b>Tamper Engine Runtime Settings</b>
            <button type="button" className="btn-subtle" onClick={() => setConfigOpen(false)}>Close</button>
          </div>
          <div className="row wrap g12 ae">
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
              className="toolbar bt cp"
              style={{ borderBottom: 0 }}
              onClick={() => setLayoutMode("split")}
              title="Click to restore split view with execution console"
            >
              <Icon name="terminal" size={13} />
              <b>Console</b>
              <span className="dim">{logs.length} entries</span>
              {logs.length > 0 && (
                <span className="dim mono sitemap-truncate">
                  {logs[0].message?.slice(0, 80)}
                </span>
              )}
              <span className="grow" />
              <span className="dim">Restore split view</span>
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
