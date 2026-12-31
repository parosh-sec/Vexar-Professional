import { useState, useEffect, useMemo, useRef, useCallback } from "react";
import { api, copyText, on, TamperLogEntry, TamperScriptItem, TamperState } from "../lib/api";
import { confirmDialog, promptDialog } from "../lib/dialogs";
import { notify, runToast } from "../lib/toast";
import CheckPill from "./CheckPill";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import LazyCodeEditor, { CodeEditorHandle } from "./LazyCodeEditor";
import NumberStepper from "./NumberStepper";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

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

const LIBRARY_TOOLS = ["proxy", "repeater", "intruder"] as const;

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

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err || "Unknown error");
}

function formatLogLine(l: TamperLogEntry): string {
  return `[${l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : ""}] [${(l.level || "INFO").toUpperCase()}] ${l.message}`;
}

export default function TamperView() {
  const [script, setScript] = useState("");
  const [savedCode, setSavedCode] = useState("");
  const [activeDraftCode, setActiveDraftCode] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [logs, setLogs] = useState<TamperLogEntry[]>([]);
  const [loadError, setLoadError] = useState("");
  const [statusMsg, setStatusMsg] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [logFilter, setLogFilter] = useState("");
  const [levelFilter, setLevelFilter] = useState<LogLevelFilter>("ALL");
  const [autoScroll, setAutoScroll] = useState(true);
  const [configOpen, setConfigOpen] = useState(false);
  const [libraryOpen, setLibraryOpen] = useState(false);
  const [timeoutMs, setTimeoutMs] = useState(50);
  const [savedTimeoutMs, setSavedTimeoutMs] = useState(50);
  const [layoutMode, setLayoutMode] = useState<LayoutMode>("split");
  const [cursorPos, setCursorPos] = useState({ line: 1, col: 1 });
  const [templatesMenuOpen, setTemplatesMenuOpen] = useState(false);
  const [library, setLibrary] = useState<TamperScriptItem[]>([]);
  const [selectedLibId, setSelectedLibId] = useState<string>("");
  const [logCtx, setLogCtx] = useState<{ x: number; y: number; entry: TamperLogEntry } | null>(null);

  const editorRef = useRef<CodeEditorHandle | null>(null);
  const consoleTopRef = useRef<HTMLDivElement | null>(null);
  const templatesMenuRef = useRef<HTMLDivElement | null>(null);
  const cursorRafRef = useRef<number | null>(null);
  const isDirty = script !== savedCode;
  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;

  useEffect(() => {
    return () => {
      if (cursorRafRef.current !== null) cancelAnimationFrame(cursorRafRef.current);
    };
  }, []);

  const loadAll = useCallback(async () => {
    const draft = localStorage.getItem("vexar_tamper_draft") || "";
    try {
      const [stateRes, logsRes, libRes, timeoutRes] = await Promise.all([
        api.tamperGetScript(),
        api.tamperGetLogs(),
        api.tamperGetLibrary(),
        api.tamperGetTimeoutMs(),
      ]);
      const st = stateRes as TamperState;
      const code = st?.script || "";
      setActiveDraftCode(code);
      const initial = code || draft || DEFAULT_SCRIPT;
      setScript(initial);
      setSavedCode(code || initial);
      setEnabled(Boolean(st?.enabled));
      setLogs(logsRes || []);
      setLibrary(libRes || []);
      const ms = Number.isFinite(timeoutRes) && timeoutRes >= 10 ? timeoutRes : 50;
      setTimeoutMs(ms);
      setSavedTimeoutMs(ms);
      setLoadError("");
    } catch (err) {
      setLoadError(errorMessage(err));
      setScript((cur) => cur || draft || DEFAULT_SCRIPT);
    }
  }, []);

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

  useEffect(() => {
    void loadAll();

    const unsub = on("tamper:log", (entry: TamperLogEntry) => {
      setLogs((prev) => [entry, ...prev.slice(0, 999)]);
    });
    const unsubChanged = on("tamper:changed", () => {
      api
        .tamperGetScript()
        .then((res: TamperState) => {
          const code = res?.script ?? "";
          setActiveDraftCode(code);
          setEnabled(Boolean(res?.enabled));
          if (!isDirtyRef.current && code) {
            setScript(code);
            setSavedCode(code);
          }
        })
        .catch(() => {});
      api
        .tamperGetLibrary()
        .then((items) => setLibrary(items || []))
        .catch(() => {});
    });

    return () => {
      unsub();
      unsubChanged();
    };
  }, [loadAll]);

  // Newest logs are prepended at top, so auto-scroll keeps the top in view.
  useEffect(() => {
    if (autoScroll && consoleTopRef.current) {
      consoleTopRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [logs, autoScroll]);

  const updateCursorFromEditor = (sourceText = script) => {
    const pos = editorRef.current?.selectionStart ?? 0;
    const before = sourceText.slice(0, pos);
    const lines = before.split("\n");
    setCursorPos({ line: lines.length, col: lines[lines.length - 1].length + 1 });
  };

  const handleScriptChange = (val: string) => {
    setScript(val);
    setStatusMsg("");
    localStorage.setItem("vexar_tamper_draft", val);
    updateCursorFromEditor(val);
  };

  const confirmDiscardIfDirty = async (actionLabel: string): Promise<boolean> => {
    if (!isDirty) return true;
    return confirmDialog(`You have unsaved script changes. Discard them and ${actionLabel}?`, {
      confirmLabel: "Discard",
      danger: true,
    });
  };

  const handleSave = async (enableNow = enabled) => {
    setSaving(true);
    setStatusMsg("");
    try {
      if (selectedLibId) {
        const next = library.map((x) =>
          x.id === selectedLibId ? { ...x, code: script } : x
        );
        await api.tamperSetLibrary(next);
        setLibrary(next);
        await api.tamperSetEnabled(enableNow);
        setEnabled(enableNow);
        setSavedCode(script);
        setStatusMsg("Library script compiled and saved.");
        notify("Tamper library script saved", "ok");
      } else {
        await api.tamperSetScript(script);
        await api.tamperSetEnabled(enableNow);
        setEnabled(enableNow);
        setActiveDraftCode(script);
        setSavedCode(script);
        setStatusMsg("Script compiled and active.");
        notify("Tamper script saved successfully", "ok");
      }
    } catch (err: unknown) {
      const msg = errorMessage(err);
      setStatusMsg(`Compilation error: ${msg}`);
      notify(`Tamper compile error: ${msg}`, "error");
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = () => {
    const next = !enabled;
    return runToast(async () => {
      if (next && !selectedLibId) {
        await api.tamperSetScript(script);
        setActiveDraftCode(script);
        setSavedCode(script);
      }
      await api.tamperSetEnabled(next);
      setEnabled(next);
      setStatusMsg(next ? "Tamper engine active." : "Tamper engine paused.");
      notify(next ? "Tamper engine enabled" : "Tamper engine disabled", next ? "info" : "ok");
    });
  };

  // Runs inside an isolated sandbox without modifying the live proxy script.
  const handleTestRun = async () => {
    setTesting(true);
    await runToast(async () => {
      const testLogs = await api.tamperTestRunCode(script);
      if (testLogs?.length) {
        const ordered = [...testLogs].reverse();
        setLogs((prev) => [...ordered, ...prev.slice(0, Math.max(0, 1000 - ordered.length))]);
      }
    }, "Dry run completed in sandbox. View console.");
    setTesting(false);
  };

  const handleClearLogs = async () => {
    const ok = await confirmDialog("Clear all tamper execution logs?", {
      confirmLabel: "Clear Logs",
      danger: true,
    });
    if (!ok) return;
    await runToast(async () => {
      await api.tamperClearLogs();
      setLogs([]);
    }, "Cleared tamper execution logs");
  };

  const handleCopyLogs = async () => {
    if (logs.length === 0) return;
    const txt = logs.map(formatLogLine).join("\n");
    const ok = await copyText(txt);
    notify(ok ? "Copied all logs to clipboard" : "Clipboard unavailable.", ok ? "ok" : "error");
  };

  const applyLibraryUpdate = async (next: TamperScriptItem[], okMsg: string) => {
    await runToast(async () => {
      await api.tamperSetLibrary(next);
      setLibrary(next);
    }, okMsg);
  };

  const handleSaveToLibrary = async () => {
    const existing = library.find((x) => x.id === selectedLibId);
    const name = await promptDialog(
      "Name this script in Tamper Library:",
      existing?.name || "Custom Script",
      { title: existing ? "Update Tamper Script" : "Save Tamper Script" }
    );
    if (!name?.trim()) return;
    const item: TamperScriptItem = existing
      ? { ...existing, name: name.trim(), code: script }
      : {
          id: `tamper-${Date.now()}`,
          name: name.trim(),
          enabled: true,
          code: script,
          tools: ["proxy", "repeater"],
        };
    const next = existing
      ? library.map((x) => (x.id === existing.id ? item : x))
      : [...library, item];
    await runToast(async () => {
      await api.tamperSetLibrary(next);
      setLibrary(next);
      setSelectedLibId(item.id);
      setSavedCode(script);
    }, existing ? "Updated library script." : "Saved script to multi-script library.");
  };

  const handleSelectLibraryId = async (val: string) => {
    if (val === selectedLibId) return;
    const ok = await confirmDiscardIfDirty("switch script");
    if (!ok) return;
    setSelectedLibId(val);
    setStatusMsg("");
    if (!val) {
      const nextCode = activeDraftCode || DEFAULT_SCRIPT;
      setScript(nextCode);
      setSavedCode(nextCode);
      return;
    }
    const found = library.find((x) => x.id === val);
    if (found) {
      setScript(found.code);
      setSavedCode(found.code);
    }
  };

  const handleToggleLibEnabled = (id: string, nextEnabled: boolean) =>
    void applyLibraryUpdate(
      library.map((x) => (x.id === id ? { ...x, enabled: nextEnabled } : x)),
      nextEnabled ? "Library script enabled." : "Library script disabled."
    );

  const handleToggleLibTool = (id: string, tool: string) => {
    const target = library.find((x) => x.id === id);
    if (!target) return;
    const curTools = target.tools?.length ? target.tools : ["proxy", "repeater"];
    const nextTools = curTools.includes(tool)
      ? curTools.filter((t) => t !== tool)
      : [...curTools, tool];
    void applyLibraryUpdate(
      library.map((x) => (x.id === id ? { ...x, tools: nextTools } : x)),
      "Updated script tool scope."
    );
  };

  const handleDeleteLibItem = async (item: TamperScriptItem) => {
    const ok = await confirmDialog(`Delete library script "${item.name}"?`, {
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    const next = library.filter((x) => x.id !== item.id);
    await runToast(async () => {
      await api.tamperSetLibrary(next);
      setLibrary(next);
      if (selectedLibId === item.id) {
        setSelectedLibId("");
        const fallback = activeDraftCode || DEFAULT_SCRIPT;
        setScript(fallback);
        setSavedCode(fallback);
      }
    }, "Deleted library script.");
  };

  const handleRenameLibItem = async (item: TamperScriptItem) => {
    const name = await promptDialog("Rename library script:", item.name, {
      title: "Rename Script",
    });
    if (!name?.trim()) return;
    await applyLibraryUpdate(
      library.map((x) => (x.id === item.id ? { ...x, name: name.trim() } : x)),
      "Renamed library script."
    );
  };

  const loadTemplate = async (id: string) => {
    for (const cat of TEMPLATES) {
      const found = cat.items.find((x) => x.id === id);
      if (found) {
        const ok = await confirmDiscardIfDirty(`load template "${found.name}"`);
        if (!ok) return;
        setScript(found.code);
        setStatusMsg("");
        localStorage.setItem("vexar_tamper_draft", found.code);
        notify(`Loaded template: ${found.name}`, "ok");
        return;
      }
    }
  };

  const handleSaveTimeout = () =>
    void runToast(async () => {
      await api.tamperSetTimeoutMs(timeoutMs);
      const actual = await api.tamperGetTimeoutMs();
      setTimeoutMs(actual);
      setSavedTimeoutMs(actual);
    }, `Execution timeout updated to ${timeoutMs}ms.`);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "s") {
      e.preventDefault();
      void handleSave(enabled);
      return;
    }
    if (cursorRafRef.current !== null) cancelAnimationFrame(cursorRafRef.current);
    cursorRafRef.current = requestAnimationFrame(() => {
      cursorRafRef.current = null;
      updateCursorFromEditor();
    });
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

  const selectedLibItem = library.find((x) => x.id === selectedLibId) ?? null;

  const logCtxItems: ContextMenuItem[] = useMemo(() => {
    if (!logCtx) return [];
    const lvl = (logCtx.entry.level || "INFO").toUpperCase() as LogLevelFilter;
    return [
      {
        label: "Copy Entry",
        icon: "copy",
        onClick: async () => {
          const ok = await copyText(formatLogLine(logCtx.entry));
          notify(ok ? "Copied log entry." : "Clipboard unavailable.", ok ? "ok" : "error");
        },
      },
      {
        label: "Copy Message Only",
        icon: "copy",
        onClick: async () => {
          const ok = await copyText(logCtx.entry.message || "");
          notify(ok ? "Copied message." : "Clipboard unavailable.", ok ? "ok" : "error");
        },
      },
      { separator: true },
      {
        label: `Filter by ${lvl}`,
        icon: "filter",
        onClick: () => setLevelFilter(lvl),
      },
      ...(levelFilter !== "ALL" || logFilter
        ? [
            {
              label: "Reset Console Filters",
              onClick: () => {
                setLevelFilter("ALL");
                setLogFilter("");
              },
            },
          ]
        : []),
    ];
  }, [logCtx, levelFilter, logFilter]);

  const renderEditor = () => (
    <div className="split-v mw0">
      <div className="toolbar workbench-bar">
        <b>{selectedLibItem ? selectedLibItem.name : "Script editor"}</b>
        <span className="dim mono">
          {scriptLines.length} lines, {script.length} bytes
        </span>
        <span className="mono dim">
          Ln {cursorPos.line}, Col {cursorPos.col}
        </span>
        {isDirty && <span className="pill sc-warn">Unsaved</span>}
        <span className="grow" />
        <button
          type="button"
          className="btn-subtle row g4"
          onClick={() => void handleSaveToLibrary()}
        >
          <Icon name="plus" size={12} />
          <span>{selectedLibItem ? "Update Library" : "Save to Library"}</span>
        </button>
        <button
          type="button"
          className="btn-subtle"
          aria-pressed={libraryOpen}
          onClick={() => setLibraryOpen((o) => !o)}
        >
          Library ({library.length})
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
            onChange={(val) => void handleSelectLibraryId(val)}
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

      {libraryOpen && (
        <div className="workbench-feedback col g6 bb">
          <div className="row row-bet">
            <b>Multi-Script Library ({library.length})</b>
            <button type="button" className="btn-subtle" onClick={() => setLibraryOpen(false)}>
              Close
            </button>
          </div>
          {library.length === 0 ? (
            <span className="dim fs115">
              No saved library scripts yet. Click Save to Library to manage multiple tool-scoped scripts.
            </span>
          ) : (
            <div className="col g4" style={{ maxHeight: 180, overflowY: "auto" }}>
              {library.map((it) => {
                const curTools = it.tools?.length ? it.tools : ["proxy", "repeater"];
                return (
                  <div key={it.id} className="sc-row row wrap g8">
                    <CheckPill
                      checked={it.enabled}
                      onChange={(next) => handleToggleLibEnabled(it.id, next)}
                      label={<strong className={selectedLibId === it.id ? "c-acc" : ""}>{it.name}</strong>}
                    />
                    <div className="row g4">
                      {LIBRARY_TOOLS.map((tool) => (
                        <CheckPill
                          key={tool}
                          checked={curTools.includes(tool)}
                          onChange={() => handleToggleLibTool(it.id, tool)}
                          label={tool}
                        />
                      ))}
                    </div>
                    <div className="grow" />
                    <div className="row g4">
                      <button type="button" onClick={() => void handleSelectLibraryId(it.id)}>
                        Load
                      </button>
                      <button type="button" onClick={() => void handleRenameLibItem(it)}>
                        Rename
                      </button>
                      <button
                        type="button"
                        className="danger"
                        onClick={() => void handleDeleteLibItem(it)}
                      >
                        <Icon name="trash" size={12} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div className="f1 pr oh df" style={{ background: "var(--bg)" }}>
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
          editorAttributes={{
            onKeyDown: handleKeyDown,
          }}
        />
      </div>

      {/* Editor Footer Status Bar */}
      <div className="toolbar bt fs11 c-dim" style={{ borderBottom: 0 }}>
        <span>JavaScript (ES6+)</span>
        <span>UTF-8</span>
        <span>Timeout: {savedTimeoutMs}ms</span>
        <span className="grow" />
        <span>
          {isDirty
            ? "Unsaved changes (Ctrl+S to save)"
            : enabled
              ? "Live on proxy traffic"
              : "Saved (engine paused)"}
        </span>
      </div>
    </div>
  );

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
        {(levelFilter !== "ALL" || logFilter) && (
          <button
            type="button"
            className="btn-subtle"
            onClick={() => {
              setLevelFilter("ALL");
              setLogFilter("");
            }}
          >
            Reset
          </button>
        )}
        <button
          type="button"
          className="btn-subtle"
          aria-pressed={autoScroll}
          onClick={() => setAutoScroll(!autoScroll)}
          title="Keep newest entries at top visible"
        >
          Auto-scroll
        </button>
        <button
          type="button"
          className="btn-subtle"
          onClick={() => void handleCopyLogs()}
          disabled={logs.length === 0}
          title="Copy all logs"
        >
          <Icon name="copy" size={12} />
        </button>
        <button
          type="button"
          className="btn-subtle"
          onClick={() => void handleClearLogs()}
          disabled={logs.length === 0}
          title="Clear console output"
        >
          <Icon name="trash" size={12} />
        </button>
      </div>

      {/* Console Output Terminal (newest first) */}
      <div className="pane pad col" style={{ gap: 4, background: "var(--bg)" }}>
        <div ref={consoleTopRef} />
        {filteredLogs.length === 0 ? (
          <EmptyState title={logs.length === 0 ? "No execution logs" : "No matching logs"}>
            {logs.length === 0
              ? "Output from console.log(), console.warn(), or console.error() appears here. Click Dry Run to test in an isolated sandbox."
              : "Adjust level or search filters."}
          </EmptyState>
        ) : (
          filteredLogs.map((l, i) => {
            const lvl = (l.level || "INFO").toUpperCase();
            const isErr = lvl === "ERROR";
            const isWarn = lvl === "WARN";
            return (
              <div
                key={`${l.timestamp}-${i}`}
                className="mono row fs115"
                onContextMenu={(e) => {
                  e.preventDefault();
                  setLogCtx({ x: e.clientX, y: e.clientY, entry: l });
                }}
                style={{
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
                <span className="f1 pre-wrap" style={{ wordBreak: "break-word" }}>
                  {l.message}
                </span>
              </div>
            );
          })
        )}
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
                  <div className="fs11 fw6 c-dim" style={{ padding: "2px 8px" }}>
                    {cat.category}
                  </div>
                  {cat.items.map((it) => (
                    <button
                      key={it.id}
                      type="button"
                      className="btn-subtle col w100 as-fs"
                      style={{ textAlign: "left", padding: "6px 8px", gap: 2 }}
                      onClick={() => {
                        setTemplatesMenuOpen(false);
                        void loadTemplate(it.id);
                      }}
                    >
                      <span className="fw6" style={{ color: "var(--text)" }}>
                        {it.name}
                      </span>
                      <span className="dim fs11" style={{ lineHeight: "1.3" }}>
                        {it.description}
                      </span>
                    </button>
                  ))}
                </div>
              ))}
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={() => void handleTestRun()}
          disabled={testing}
          title="Execute isolated dry run against mock HTTP request and response without changing live script"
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
          onClick={() => void handleSave(enabled)}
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
          {(
            [
              ["split", "columns", "Split View (Editor on Left, Console on Right)"],
              ["stacked", "layout", "Stacked View (Editor on Top, Console on Bottom)"],
              ["fullscreen", "maximize", "Full screen Editor (Console Minimized)"],
            ] as const
          ).map(([m, icon, title]) => (
            <button
              key={m}
              type="button"
              aria-pressed={layoutMode === m}
              onClick={() => setLayoutMode(m)}
              title={title}
            >
              <Icon name={icon} size={13} />
            </button>
          ))}
        </nav>
      </div>

      {loadError && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>Failed to load Tamper state: {loadError}</span>
          <button type="button" onClick={() => void loadAll()}>
            Retry
          </button>
        </div>
      )}

      {/* Configuration Strip */}
      {configOpen && (
        <div className="workbench-feedback col g8">
          <div className="row row-bet">
            <b>Tamper Engine Runtime Settings</b>
            <button type="button" className="btn-subtle" onClick={() => setConfigOpen(false)}>
              Close
            </button>
          </div>
          <div className="row wrap g12 ae">
            <label className="field">
              <span>Execution Timeout (ms)</span>
              <NumberStepper
                ariaLabel="Execution timeout ms"
                min={10}
                max={5000}
                step={10}
                value={timeoutMs}
                onChange={setTimeoutMs}
              />
            </label>
            <button
              type="button"
              className="primary"
              disabled={timeoutMs === savedTimeoutMs}
              onClick={handleSaveTimeout}
            >
              Apply Timeout
            </button>
            <span className="dim grow">
              Active backend limit: <b>{savedTimeoutMs}ms</b>. Scripts exceeding the timeout are halted to avoid blocking live proxy traffic.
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
                <span className="dim mono sitemap-truncate">{logs[0].message?.slice(0, 80)}</span>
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

      {logCtx && (
        <ContextMenu
          x={logCtx.x}
          y={logCtx.y}
          items={logCtxItems}
          onClose={() => setLogCtx(null)}
        />
      )}
    </div>
  );
}
