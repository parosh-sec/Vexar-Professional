import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, on, FlowView, MCPStatus, ProxyStatus, RepeaterTab, TrustStatus } from "./lib/api";
import { applyFontSize, FontSize, getFontSize } from "./lib/theme";
import { isTypingTarget } from "./lib/shortcuts";
import { notify } from "./lib/toast";
import { parseRawHttp } from "./lib/httpMessage";
import { WorkbenchActions, WorkbenchActionsContext } from "./lib/workbenchActions";
import HistoryView from "./components/HistoryView";
const ComparerView = lazy(() => import("./components/ComparerView"));
const JwtView = lazy(() => import("./components/JwtView"));
const DecoderView = lazy(() => import("./components/DecoderView"));
const InterceptView = lazy(() => import("./components/InterceptView"));
const RepeaterView = lazy(() => import("./components/RepeaterView"));
const IntruderView = lazy(() => import("./components/IntruderView"));
const RulesView = lazy(() => import("./components/RulesView"));
const TamperView = lazy(() => import("./components/TamperView"));
const OASTView = lazy(() => import("./components/OASTView"));
const ScannerView = lazy(() => import("./components/ScannerView"));
const WebSocketView = lazy(() => import("./components/WebSocketView"));
const SiteMapView = lazy(() => import("./components/SiteMapView"));
const SettingsView = lazy(() => import("./components/SettingsView"));
const OrganizerView = lazy(() => import("./components/OrganizerView"));
const AIView = lazy(() => import("./components/AIView"));
import Icon, { IconName } from "./components/Icon";
import Sidebar, { NavItem } from "./components/Sidebar";
import SelectMenu from "./components/SelectMenu";
import { ThemeToggle } from "./components/ThemeToggle";
import ShortcutsHelp from "./components/ShortcutsHelp";
import Toaster from "./components/Toaster";
import StartSession from "./components/StartSession";
import { DialogHost } from "./lib/dialogs";
import ContextMenu, { ContextMenuItem } from "./components/ContextMenu";

type TabKey =
  | "history"
  | "websocket"
  | "intercept"
  | "sitemap"
  | "organizer"
  | "repeater"
  | "intruder"
  | "findings"
  | "decoder"
  | "jwt"
  | "comparer"
  | "rules"
  | "tamper"
  | "oast"
  | "ai"
  | "settings";

const PRIMARY_NAV: { key: TabKey; label: string; icon: IconName; shortcut?: string }[] = [
  { key: "history", label: "History", icon: "history", shortcut: "Ctrl+1" },
  { key: "intercept", label: "Intercept", icon: "intercept", shortcut: "Ctrl+2" },
  { key: "websocket", label: "WebSocket", icon: "radio", shortcut: "Ctrl+3" },
  { key: "sitemap", label: "Target", icon: "sitemap", shortcut: "Ctrl+4" },
  { key: "repeater", label: "Repeater", icon: "replay", shortcut: "Ctrl+R" },
  { key: "intruder", label: "Intruder", icon: "crosshair", shortcut: "Ctrl+I" },
  { key: "findings", label: "Scanner", icon: "search", shortcut: "Ctrl+7" },
  { key: "oast", label: "OAST", icon: "radio", shortcut: "Ctrl+8" },
  { key: "settings", label: "Settings", icon: "settings" },
];

const TABS: NavItem<TabKey>[] = [
  { key: "history", label: "Proxy History", icon: "history", group: "traffic", shortcut: "Ctrl+1" },
  { key: "intercept", label: "Intercept", icon: "intercept", group: "traffic", shortcut: "Ctrl+2" },
  { key: "websocket", label: "WebSocket", icon: "radio", group: "traffic", shortcut: "Ctrl+3" },
  { key: "sitemap", label: "Target / Site Map", icon: "sitemap", group: "traffic", shortcut: "Ctrl+4" },
  { key: "organizer", label: "Organizer", icon: "check", group: "traffic" },

  { key: "repeater", label: "Repeater", icon: "replay", group: "attack", shortcut: "Ctrl+R" },
  { key: "intruder", label: "Intruder", icon: "crosshair", group: "attack", shortcut: "Ctrl+I" },
  { key: "findings", label: "Scanner", icon: "search", group: "attack", shortcut: "Ctrl+7" },
  { key: "oast", label: "OAST Engine", icon: "radio", group: "attack", shortcut: "Ctrl+8" },

  { key: "tamper", label: "Tamper Script", icon: "code", group: "automation" },
  { key: "rules", label: "Match & Replace", icon: "rewrite", group: "automation" },

  { key: "decoder", label: "Decoder", icon: "decoder", group: "tools" },
  { key: "comparer", label: "Comparer", icon: "compare", group: "tools" },
  { key: "jwt", label: "JWT Editor", icon: "key", group: "tools" },

  { key: "settings", label: "Settings", icon: "settings", group: "system" },
  { key: "ai", label: "AI Agent (MCP)", icon: "bot", group: "system" },
];

export default function App() {
  const [tab, setTab] = useState<TabKey>("history");
  const [scanSeed, setScanSeed] = useState<number | null>(null);
  const [targetScopeTrigger, setTargetScopeTrigger] = useState(0);
  const [status, setStatus] = useState<ProxyStatus>({ running: false, addr: "127.0.0.1:8080" });
  const [addr, setAddr] = useState("127.0.0.1:8080");
  const [intercepting, setIntercepting] = useState(false);
  const [queueCount, setQueueCount] = useState(0);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const toggleSidebar = useCallback(() => {
    setSidebarOpen((prev) => !prev);
  }, []);

  useEffect(() => {
    const refreshHeld = () => api.getPendingHeld().then((held) => setQueueCount(held.length)).catch(() => { });
    refreshHeld();
    const offHold = on("intercept:hold", refreshHeld);
    const offChanged = on("intercept:changed", refreshHeld);
    return () => {
      offHold();
      offChanged();
    };
  }, []);
  const [busy, setBusy] = useState("");
  const [ai, setAi] = useState<MCPStatus | null>(null);
  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [trustErr, setTrustErr] = useState("");
  const [trustLater, setTrustLater] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [globalCtx, setGlobalCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [showStart, setShowStart] = useState(true);
  const [startBusy, setStartBusy] = useState(false);

  useEffect(() => {
    const readClipboard = async (): Promise<string> => {
      try {
        if (window.runtime?.ClipboardGetText) {
          return await window.runtime.ClipboardGetText();
        }
      } catch {}
      try {
        return await navigator.clipboard.readText();
      } catch {
        return "";
      }
    };
    const writeClipboard = async (text: string) => {
      try {
        if (window.runtime?.ClipboardSetText) {
          const ok = await window.runtime.ClipboardSetText(text);
          if (ok) return true;
        }
      } catch {}
      return copyText(text);
    };
    const setEditableSlice = (el: HTMLInputElement | HTMLTextAreaElement, start: number, end: number, replacement: string) => {
      const nextVal = el.value.slice(0, start) + replacement + el.value.slice(end);
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
      if (setter) setter.call(el, nextVal);
      else el.value = nextVal;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      const caret = start + replacement.length;
      try {
        el.setSelectionRange(caret, caret);
      } catch {}
      el.focus();
    };
    const onGlobalContextMenu = (e: MouseEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      if (!target) return;

      const inputEl = target instanceof HTMLTextAreaElement || (target instanceof HTMLInputElement && !["checkbox", "radio", "range", "button", "submit", "reset", "file", "color"].includes(target.type))
        ? target
        : null;

      if (inputEl) {
        const start = inputEl.selectionStart ?? 0;
        const end = inputEl.selectionEnd ?? 0;
        const hasSel = end > start;
        const selected = hasSel ? inputEl.value.slice(start, end) : "";
        const editable = !inputEl.readOnly && !inputEl.disabled;
        const items: ContextMenuItem[] = [];
        if (editable) {
          items.push({
            label: "Cut",
            icon: "code",
            hint: "Ctrl+X",
            disabled: !hasSel,
            onClick: () => {
              void writeClipboard(selected);
              setEditableSlice(inputEl, start, end, "");
            },
          });
        }
        items.push({
          label: "Copy",
          icon: "copy",
          hint: "Ctrl+C",
          disabled: !hasSel,
          onClick: () => {
            void writeClipboard(selected).then((ok) => ok && notify("Copied to clipboard.", "ok"));
          },
        });
        if (editable) {
          items.push({
            label: "Paste",
            icon: "upload",
            hint: "Ctrl+V",
            onClick: () => {
              void readClipboard().then((txt) => {
                if (txt !== undefined && txt !== null) {
                  setEditableSlice(inputEl, start, end, txt);
                }
              });
            },
          });
        }
        items.push({ separator: true });
        items.push({
          label: "Select All",
          hint: "Ctrl+A",
          disabled: !inputEl.value,
          onClick: () => {
            inputEl.focus();
            inputEl.select();
          },
        });
        e.preventDefault();
        setGlobalCtx({ x: e.clientX, y: e.clientY, items });
        return;
      }

      const selectedText = window.getSelection()?.toString() || "";
      if (selectedText) {
        e.preventDefault();
        setGlobalCtx({
          x: e.clientX,
          y: e.clientY,
          items: [
            {
              label: "Copy",
              icon: "copy",
              hint: "Ctrl+C",
              onClick: () => {
                void writeClipboard(selectedText).then((ok) => ok && notify("Copied selection.", "ok"));
              },
            },
          ],
        });
      }
    };
    window.addEventListener("contextmenu", onGlobalContextMenu);
    return () => window.removeEventListener("contextmenu", onGlobalContextMenu);
  }, []);
  const projectMenuRef = useRef<HTMLDetailsElement>(null);
  const quickTabsRef = useRef<HTMLDivElement>(null);
  const [tabOverflow, setTabOverflow] = useState({ left: false, right: false });

  const updateTabOverflow = useCallback(() => {
    const el = quickTabsRef.current;
    if (!el) return;
    setTabOverflow({
      left: el.scrollLeft > 4,
      right: el.scrollLeft + el.clientWidth < el.scrollWidth - 4,
    });
  }, []);

  useEffect(() => {
    const el = quickTabsRef.current;
    if (!el) return;
    updateTabOverflow();
    const ro = new ResizeObserver(updateTabOverflow);
    ro.observe(el);
    el.addEventListener("scroll", updateTabOverflow, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener("scroll", updateTabOverflow);
    };
  }, [tab, showStart, ai?.running, updateTabOverflow]);

  useEffect(() => {
    const closeProjectMenu = (event: MouseEvent) => {
      if (!projectMenuRef.current?.contains(event.target as Node)) {
        projectMenuRef.current?.removeAttribute("open");
      }
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") projectMenuRef.current?.removeAttribute("open");
    };
    document.addEventListener("mousedown", closeProjectMenu);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("mousedown", closeProjectMenu);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, []);

  // Cross-tab hand-offs from History / Findings / Intercept.
  const [repeaterQueue, setRepeaterQueue] = useState<(number | RepeaterTab)[]>([]);
  const [repeaterWorkspace, setRepeaterWorkspace] = useState<RepeaterTab[]>([]);
  const [intruderSeed, setIntruderSeed] = useState<FlowView | null>(null);
  const [focusFlow, setFocusFlow] = useState<number | null>(null);
  const [comparerSeed, setComparerSeed] = useState<{ seq: number; text: string; slot?: "a" | "b" } | null>(null);
  const [decoderSeed, setDecoderSeed] = useState<{ seq: number; text: string } | null>(null);
  const [jwtSeed, setJwtSeed] = useState<{ seq: number; token: string; flowId?: number } | null>(null);

  useEffect(() => {
    api.getMCPStatus().then(setAi).catch(() => { });
    api.getTrustStatus().then(setTrust).catch(() => { });
    // Installing/removing CA or updating MCP settings updates header indicators live.
    const offTrust = on("trust:status", (t: TrustStatus) => setTrust(t));
    const offMCP = on("mcp:status", (s: MCPStatus) => setAi(s));
    return () => {
      offTrust();
      offMCP();
    };
  }, []);

  const trustCA = async () => {
    setTrustErr("");
    setTrustBusy(true);
    try {
      setTrust(await api.installCA());
      notify("Certificate installed and trusted.", "ok");
    } catch (e: any) {
      const msg = String(e?.message ?? e);
      setTrustErr(msg);
      notify(`Trust failed: ${msg}`, "error");
    } finally {
      setTrustBusy(false);
    }
  };

  useEffect(() => {
    api.getStatus().then((s) => {
      setStatus(s);
      setAddr(s.addr);
    });
    // Opening the VEXAR browser starts the proxy if it isn't running yet.
    const offProxy = on("proxy:status", (s: ProxyStatus) => {
      setStatus(s);
      setAddr(s.addr);
    });
    const offStorageErr = on("storage:error", (msg: string) => {
      notify(`Workspace persistence failed (kept in memory for retry): ${msg}`, "error");
    });
    return () => {
      offProxy();
      offStorageErr();
    };
  }, []);

  const toggleProxy = async () => {
    if (status.running) {
      await api.stopProxy();
      setStatus({ running: false, addr });
    } else {
      const s = await api.startProxy(addr);
      setStatus(s);
      setAddr(s.addr);
    }
  };

  const enterSession = async (listenerAddr: string, startProxy: boolean, openProject: boolean) => {
    setStartBusy(true);
    try {
      if (openProject && !(await api.loadProject())) return;
      const nextAddr = listenerAddr.trim() || "127.0.0.1:8080";
      setAddr(nextAddr);
      if (startProxy && !status.running) {
        setStatus(await api.startProxy(nextAddr));
      }
      setShowStart(false);
    } catch (e: any) {
      notify(`Session setup failed: ${e?.message ?? e}`, "error");
    } finally {
      setStartBusy(false);
    }
  };

  const projectAction = async (label: string, fn: () => Promise<unknown>) => {
    projectMenuRef.current?.removeAttribute("open");
    await run(label, fn);
  };

  const sendToRepeater = useCallback((flowId: number) => {
    setRepeaterQueue((q) => [...q, flowId]);
    setTab("repeater");
  }, []);
  const openRepeaterTab = useCallback((repTab: RepeaterTab) => {
    setRepeaterQueue((q) => [...q, repTab]);
    setTab("repeater");
  }, []);
  const openRepeaterTabs = useCallback((repTabs: RepeaterTab[]) => {
    if (!repTabs.length) return;
    setRepeaterQueue((q) => [...q, ...repTabs]);
    setTab("repeater");
  }, []);
  const sendToIntruder = useCallback((flow: FlowView) => {
    setIntruderSeed(flow);
    setTab("intruder");
  }, []);
  const openFlow = useCallback((flowId: number) => {
    setFocusFlow(flowId);
    setTab("history");
  }, []);

  const workbenchActions = useMemo<WorkbenchActions>(() => ({
    openRepeaterTabs,
    sendToRepeater: ({ flowId, raw, scheme, host }) => {
      if (flowId && flowId > 0 && !raw) {
        sendToRepeater(flowId);
        return;
      }
      const openFromRaw = () => {
        if (!raw) return;
        const parsed = parseRawHttp(raw);
        const targetHost = host || parsed.headers.find((h) => h.name.toLowerCase() === "host")?.value || "example.com";
        const targetScheme = scheme || (parsed.url.startsWith("http://") ? "http" : "https");
        void api.repeaterNewTab(targetScheme, targetHost, raw)
          .then((created) => openRepeaterTab(created))
          .catch((e: any) => notify(`Send to Repeater failed: ${e?.message ?? e}`, "error"));
      };
      if (flowId && flowId > 0) {
        void api.repeaterFromFlow(flowId)
          .then((created) => openRepeaterTab(created))
          .catch(() => openFromRaw());
        return;
      }
      openFromRaw();
    },
    sendToIntruder: ({ flowId, raw, scheme, host, url }) => {
      if (flowId && flowId > 0) {
        void api.getFlow(flowId)
          .then((f) => sendToIntruder(f))
          .catch((e: any) => notify(`Send to Intruder failed: ${e?.message ?? e}`, "error"));
        return;
      }
      if (!raw) return;
      const parsed = parseRawHttp(raw, url);
      const targetHost = host || parsed.headers.find((h) => h.name.toLowerCase() === "host")?.value || "";
      const targetScheme = scheme || (parsed.url.startsWith("http://") ? "http" : "https");
      sendToIntruder({
        id: -Date.now(),
        scheme: targetScheme,
        method: parsed.method || "GET",
        host: targetHost,
        path: parsed.target || "/",
        url: url || parsed.url || `${targetScheme}://${targetHost}${parsed.target || "/"}`,
        statusCode: 0,
        durationMs: 0,
        reqHeaders: {},
        respHeaders: {},
        requestRaw: raw,
        responseRaw: "",
        respLength: 0,
        mime: "",
      });
    },
    sendToScanner: (flowId) => {
      setScanSeed(flowId);
      setTab("findings");
    },
    sendToComparer: (text, slot) => {
      setComparerSeed({ seq: Date.now(), text, slot });
      setTab("comparer");
    },
    sendToDecoder: (text) => {
      setDecoderSeed({ seq: Date.now(), text });
      setTab("decoder");
    },
    sendToJwt: (token, flowId) => {
      setJwtSeed({ seq: Date.now(), token, flowId });
      setTab("jwt");
    },
    addToOrganizer: ({ flowId, label, raw }) => {
      if (flowId && flowId > 0) {
        void api.organizerAddFlow(flowId, label || "", "medium")
          .then(() => notify(`Added flow #${flowId} to Organizer.`, "ok"))
          .catch((e: any) => notify(`Organizer failed: ${e?.message ?? e}`, "error"));
        return;
      }
      const parsed = raw ? parseRawHttp(raw) : null;
      void api.organizerAdd({
        id: 0,
        method: parsed?.method || "GET",
        url: parsed?.url || label || "",
        title: label || parsed?.url || "Request Note",
        statusCode: parsed?.statusCode || 0,
        priority: "medium",
        status: "todo",
        notes: raw || "",
        createdAt: "",
      })
        .then(() => notify("Added item to Organizer.", "ok"))
        .catch((e: any) => notify(`Organizer failed: ${e?.message ?? e}`, "error"));
    },
  }), [sendToRepeater, openRepeaterTab, openRepeaterTabs, sendToIntruder]);

  const run = async (label: string, fn: () => Promise<unknown>) => {
    setBusy(label);
    try {
      await fn();
    } catch (e: any) {
      // Surface backend errors without a blocking modal.
      console.error(e);
      notify(`${label} failed: ${e?.message ?? e}`, "error");
    } finally {
      setBusy("");
    }
  };

  const tabs = useMemo(
    () =>
      TABS.map((t) =>
        t.key === "intercept" && queueCount ? { ...t, badge: queueCount } : t
      ),
    [queueCount]
  );

  const toggleIntercept = useCallback(async () => {
    const next = !intercepting;
    setIntercepting(next);
    await api.setIntercept(next);
    notify(`Intercept ${next ? "enabled" : "disabled"}.`, next ? "info" : "ok");
  }, [intercepting]);

  // Global keyboard shortcuts with ref to prevent stale state closures.
  const shortcutStateRef = useRef({
    tab,
    toggleSidebar,
    toggleIntercept,
  });
  shortcutStateRef.current = { tab, toggleSidebar, toggleIntercept };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const state = shortcutStateRef.current;
      const mod = e.metaKey || e.ctrlKey;
      if (e.key === "?" && !mod && !isTypingTarget(e.target)) {
        e.preventDefault();
        setHelpOpen((v) => !v);
        return;
      }
      if (e.key === "/" && !mod && !isTypingTarget(e.target)) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:focus-filter"));
        return;
      }
      if (!mod) return;
      const key = e.key.toLowerCase();
      if (key === "k" && !e.shiftKey) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:focus-filter"));
        return;
      }
      if (key === "r" && !e.shiftKey) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:send-to-repeater"));
        return;
      }
      if (key === "i" && !e.shiftKey) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:send-to-intruder"));
        return;
      }
      if (key === "b" && !e.shiftKey) {
        e.preventDefault();
        state.toggleSidebar();
        return;
      }
      if (key === "t" && !e.shiftKey) {
        e.preventDefault();
        void state.toggleIntercept();
        return;
      }
      if (e.code === "Space" || e.key === " ") {
        if (state.tab === "intercept") {
          e.preventDefault();
          window.dispatchEvent(new CustomEvent("vexar:intercept-forward"));
          return;
        }
      }
      if (key === "l" && e.shiftKey) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:cycle-theme"));
        return;
      }
      if (mod && (e.key === "=" || e.key === "+")) {
        e.preventDefault();
        const cur = getFontSize();
        const order: FontSize[] = ["small", "medium", "large", "xlarge"];
        const nextIdx = Math.min(order.indexOf(cur) + 1, order.length - 1);
        applyFontSize(order[nextIdx]);
        return;
      }
      if (mod && (e.key === "-" || e.key === "_")) {
        e.preventDefault();
        const cur = getFontSize();
        const order: FontSize[] = ["small", "medium", "large", "xlarge"];
        const nextIdx = Math.max(order.indexOf(cur) - 1, 0);
        applyFontSize(order[nextIdx]);
        return;
      }
      if (mod && e.key === "0") {
        e.preventDefault();
        applyFontSize("medium");
        return;
      }
      const n = Number(e.key);
      if (!e.shiftKey && Number.isInteger(n) && n >= 1 && n <= 9) {
        const match = PRIMARY_NAV.find((p) => p.shortcut === `Ctrl+${n}`) || PRIMARY_NAV[n - 1];
        if (match) {
          e.preventDefault();
          setTab(match.key);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <WorkbenchActionsContext.Provider value={workbenchActions}>
    <div className="app">
      {showStart ? (
        <StartSession defaultAddr={addr} busy={startBusy}
          onTemporary={(listener, startProxy) => void enterSession(listener, startProxy, false)}
          onOpen={(listener, startProxy) => void enterSession(listener, startProxy, true)} />
      ) : (
        <>
          {trust?.supported && !trust.trusted && !trustLater && (
            <div className="trust-banner">
              <Icon name="shield" size={16} />
              <span className="grow">
                <b>HTTPS isn't trusted yet.</b> Your own browser shows certificate
                warnings until this computer trusts VEXAR's certificate. (Open
                browser works without it.)
                {trustErr && <span className="err-text"> {trustErr}</span>}
              </span>
              <button className="primary" disabled={trustBusy} onClick={trustCA}>
                {trustBusy ? "Waiting for authorisation…" : "Trust certificate"}
              </button>
              <button disabled={trustBusy} onClick={() => setTrustLater(true)}>
                Not now
              </button>
            </div>
          )}

          <header className="app-header">
            <div className="app-header-left">
              <button
                type="button"
                className={`sidebar-toggle-btn${sidebarOpen ? " active" : ""}`}
                onClick={toggleSidebar}
                title={sidebarOpen ? "Close Navigation Menu (Ctrl+B)" : "Open Navigation Menu (Ctrl+B)"}
                aria-label="Toggle Navigation Menu"
              >
                <Icon name="menu" size={16} />
              </button>
              <div className="app-header-brand" title="VEXAR Professional">
                <img src="/favicon.svg" width={20} height={20} alt="" />
                <span className="app-header-brand-name">VEXAR</span>
                <span className="app-header-brand-badge">PRO</span>
              </div>
              <div className="app-header-divider" />
              {tabOverflow.left && (
                <button
                  type="button"
                  className="header-scroll-btn"
                  aria-label="Scroll navigation tabs left"
                  title="Scroll tabs left"
                  onClick={() => quickTabsRef.current?.scrollBy({ left: -180, behavior: "smooth" })}
                >
                  <span style={{ display: "inline-flex", transform: "rotate(180deg)" }}>
                    <Icon name="chevron-right" size={13} />
                  </span>
                </button>
              )}
              <div className="app-header-quick-tabs" ref={quickTabsRef}>
                {PRIMARY_NAV.map((p) => {
                  const isAct = tab === p.key;
                  return (
                    <button
                      key={p.key}
                      type="button"
                      className={`header-tab-pill${isAct ? " active" : ""}`}
                      onClick={() => setTab(p.key)}
                      title={p.shortcut ? `${p.label} (${p.shortcut})` : p.label}
                    >
                      <Icon name={p.icon} size={14} />
                      <span>{p.label}</span>
                      {p.key === "intercept" && queueCount > 0 ? (
                        <span className="badge">{queueCount}</span>
                      ) : null}
                    </button>
                  );
                })}
              </div>
              {tabOverflow.right && (
                <button
                  type="button"
                  className="header-scroll-btn"
                  aria-label="Scroll navigation tabs right"
                  title="Scroll tabs right"
                  onClick={() => quickTabsRef.current?.scrollBy({ left: 180, behavior: "smooth" })}
                >
                  <Icon name="chevron-right" size={13} />
                </button>
              )}
            </div>

            <div className="app-header-actions">
              <SelectMenu
                ariaLabel="Security utilities and extensions"
                placeholder="Tools"
                value={!PRIMARY_NAV.some((p) => p.key === tab) && tab !== "ai" ? tab : ""}
                onChange={(val) => setTab(val as TabKey)}
                className={`workspace-tools-select${!PRIMARY_NAV.some((p) => p.key === tab) && tab !== "ai" ? " active" : ""}`}
                options={TABS.filter((t) => !PRIMARY_NAV.some((p) => p.key === t.key) && t.key !== "ai").map((t) => ({
                  value: t.key,
                  label: t.label,
                }))}
              />
              <button
                type="button"
                className={`workspace-mcp-btn${ai?.running ? " running" : ""}${tab === "ai" ? " active" : ""}`}
                title={
                  ai?.running
                    ? "MCP server is active - click to manage AI Agent (MCP) settings"
                    : "Open AI Agent (MCP) settings"
                }
                onClick={() => setTab("ai")}
              >
                <span className={`status-dot${ai?.running ? " on" : ""}`} />
                <span>{ai?.running ? "MCP Active" : "MCP Settings"}</span>
              </button>
              <button
                className="workspace-proxy-btn"
                title={`${status.running ? "Stop" : "Start"} proxy (${status.addr})`}
                onClick={() => void run("Proxy", toggleProxy)}
              >
                <span className={"status-dot" + (status.running ? " on" : "")} />
                <span className="workspace-proxy-label">{status.running ? "Proxy on" : "Proxy off"}</span>
              </button>
              <button
                className="workspace-browser-btn"
                disabled={!!busy}
                title="Open browser through VEXAR"
                onClick={() => void run("Open browser", async () => {
                  const name = await api.openBrowser();
                  notify(`Opened ${name} via proxy.`, "ok");
                })}
              >
                <Icon name="globe" size={15} /><span className="workspace-browser-label">Browser</span>
              </button>
              <details className="project-menu" ref={projectMenuRef}>
                <summary title="Project and workspace actions" aria-label="Project menu"><Icon name="more" size={18} /></summary>
                <div className="project-menu-popover">
                  <strong>Project</strong>
                  <button onClick={() => void projectAction("Open project", api.loadProject)}><Icon name="folder-open" size={14} />Open project</button>
                  <button onClick={() => void projectAction("Save project", () => api.saveProjectWithWorkspace(repeaterWorkspace))}><Icon name="save" size={14} />Save project</button>
                  <button onClick={() => void projectAction("Import HAR", api.importHAR)}><Icon name="upload" size={14} />Import HAR</button>
                  <button onClick={() => void projectAction("Export HAR", api.exportHAR)}><Icon name="download" size={14} />Export HAR</button>
                  <div className="project-menu-divider" />
                  <label htmlFor="workspace-listener">Proxy listener</label>
                  <input id="workspace-listener" className="mono" value={addr} disabled={status.running}
                    onChange={(e) => setAddr(e.target.value)} />
                  <button onClick={() => void projectAction("Proxy", toggleProxy)}>
                    <Icon name={status.running ? "stop" : "play"} size={14} />{status.running ? "Stop proxy" : "Start proxy"}
                  </button>
                  <div className="project-menu-divider" />
                  <button onClick={() => { projectMenuRef.current?.removeAttribute("open"); setTab("ai"); }}><Icon name="bot" size={14} />MCP Settings</button>
                  <button onClick={() => { projectMenuRef.current?.removeAttribute("open"); setTab("settings"); }}><Icon name="settings" size={14} />Settings</button>
                  <button onClick={() => { projectMenuRef.current?.removeAttribute("open"); setHelpOpen(true); }}><Icon name="info" size={14} />Shortcuts</button>
                  <div className="project-menu-theme"><span>Theme</span><ThemeToggle /></div>
                </div>
              </details>
            </div>
          </header>

          <div className="app-body">
            <Sidebar
              items={tabs}
              active={tab}
              onSelect={setTab}
              isOpen={sidebarOpen}
              onClose={() => setSidebarOpen(false)}
              onOpenHelp={() => setHelpOpen(true)}
            />
            <main className="content">
              <Suspense fallback={<div className="pad dim">Loading workspace module…</div>}>
                <div style={{ display: tab === "history" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <HistoryView
                  onSendToRepeater={sendToRepeater}
                  onSendToIntruder={sendToIntruder}
                  onOpenScanner={() => setTab("findings")}
                  onConfigureScan={(flowId) => { setScanSeed(flowId); setTab("findings"); }}
                  focusFlow={focusFlow}
                  clearFocus={() => setFocusFlow(null)}
                  isVisible={tab === "history"}
                />
              </div>
              <div style={{ display: tab === "intercept" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <InterceptView
                  intercepting={intercepting}
                  setIntercepting={setIntercepting}
                  onQueueChange={setQueueCount}
                  onSendToRepeater={sendToRepeater}
                  onOpenRepeaterTab={openRepeaterTab}
                  onSendToIntruder={sendToIntruder}
                />
              </div>
              <div style={{ display: tab === "repeater" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <RepeaterView
                  pending={repeaterQueue}
                  clearPending={() => setRepeaterQueue([])}
                  isVisible={tab === "repeater"}
                  onWorkspaceChange={setRepeaterWorkspace}
                  onSendToIntruder={sendToIntruder}
                />
              </div>
              <div style={{ display: tab === "intruder" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <IntruderView seed={intruderSeed} clearSeed={() => setIntruderSeed(null)} />
              </div>
              <div style={{ display: tab === "findings" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <ScannerView onOpenFlow={openFlow} onOpenScope={() => { setTargetScopeTrigger((n) => n + 1); setTab("sitemap"); }} scanSeed={scanSeed} clearScanSeed={() => setScanSeed(null)} />
              </div>
              <div style={{ display: tab === "oast" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <OASTView />
              </div>
              <div style={{ display: tab === "tamper" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <TamperView />
              </div>
              <div style={{ display: tab === "websocket" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <WebSocketView />
              </div>
              <div style={{ display: tab === "sitemap" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <SiteMapView onOpenFindings={() => setTab("findings")} onSendToRepeater={sendToRepeater} onSendToIntruder={sendToIntruder} onOpenIntercept={() => setTab("intercept")} isVisible={tab === "sitemap"} focusScopeTrigger={targetScopeTrigger} />
              </div>
              <div style={{ display: tab === "organizer" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <OrganizerView onSendToRepeater={sendToRepeater} onOpenFlow={openFlow} />
              </div>
              <div style={{ display: tab === "comparer" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <ComparerView seed={comparerSeed} clearSeed={() => setComparerSeed(null)} />
              </div>
              <div style={{ display: tab === "jwt" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <JwtView seed={jwtSeed} clearSeed={() => setJwtSeed(null)} />
              </div>
              <div style={{ display: tab === "decoder" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <DecoderView seed={decoderSeed} clearSeed={() => setDecoderSeed(null)} />
              </div>
              <div style={{ display: tab === "rules" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <RulesView />
              </div>
              <div style={{ display: tab === "ai" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <AIView onStatus={setAi} onOpenFlow={openFlow} onOpenTargets={() => { setTargetScopeTrigger((n) => n + 1); setTab("sitemap"); }} />
              </div>
              <div style={{ display: tab === "settings" ? "flex" : "none", flex: 1, minHeight: 0, height: "100%", width: "100%", flexDirection: "column" }}>
                <SettingsView />
              </div>
              </Suspense>
            </main>
          </div>
        </>
      )}

      <ShortcutsHelp open={helpOpen} onClose={() => setHelpOpen(false)} />
      {globalCtx && (
        <ContextMenu x={globalCtx.x} y={globalCtx.y} items={globalCtx.items} onClose={() => setGlobalCtx(null)} />
      )}
      <Toaster />
      <DialogHost />
    </div>
    </WorkbenchActionsContext.Provider>
  );
}
