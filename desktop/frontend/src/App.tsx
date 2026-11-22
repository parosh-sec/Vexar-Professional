import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, on, FlowView, MCPStatus, ProxyStatus, RepeaterTab, TrustStatus } from "./lib/api";
import { applyFontSize, FontSize, getFontSize } from "./lib/theme";
import { isTypingTarget } from "./lib/shortcuts";
import { notify } from "./lib/toast";
import HistoryView from "./components/HistoryView";
import ComparerView from "./components/ComparerView";
import JwtView from "./components/JwtView";
import DecoderView from "./components/DecoderView";
import InterceptView from "./components/InterceptView";
import RepeaterView from "./components/RepeaterView";
import IntruderView from "./components/IntruderView";
import RulesView from "./components/RulesView";
import ScannerView from "./components/ScannerView";
import WebSocketView from "./components/WebSocketView";
import SiteMapView from "./components/SiteMapView";
import SettingsView from "./components/SettingsView";
import AIView from "./components/AIView";
import Icon, { IconName } from "./components/Icon";
import { ThemeToggle } from "./components/ThemeToggle";
import ShortcutsHelp from "./components/ShortcutsHelp";
import Toaster from "./components/Toaster";
import StartSession from "./components/StartSession";

type TabKey =
  | "history"
  | "websocket"
  | "intercept"
  | "sitemap"
  | "repeater"
  | "intruder"
  | "findings"
  | "decoder"
  | "jwt"
  | "comparer"
  | "rules"
  | "ai"
  | "settings";

interface TabDef {
  key: TabKey;
  label: string;
  icon: IconName;
  badge?: number;
}

const TABS: TabDef[] = [
  { key: "history", label: "Proxy History", icon: "history" },
  { key: "websocket", label: "WebSocket", icon: "radio" },
  { key: "intercept", label: "Intercept", icon: "pause" },
  { key: "sitemap", label: "Site Map", icon: "sitemap" },
  { key: "repeater", label: "Repeater", icon: "repeat" },
  { key: "intruder", label: "Intruder", icon: "zap" },
  { key: "findings", label: "Scanner", icon: "search" },
  { key: "decoder", label: "Decoder", icon: "code" },
  { key: "jwt", label: "JWT", icon: "key" },
  { key: "comparer", label: "Comparer", icon: "compare" },
  { key: "rules", label: "Match/Replace", icon: "replace" },
  { key: "ai", label: "MCP", icon: "bot" },
  { key: "settings", label: "Settings", icon: "settings" },
];

export default function App() {
  const [tab, setTab] = useState<TabKey>("history");
  const [scanSeed, setScanSeed] = useState<number | null>(null);
  const [status, setStatus] = useState<ProxyStatus>({ running: false, addr: "127.0.0.1:8080" });
  const [addr, setAddr] = useState("127.0.0.1:8080");
  const [intercepting, setIntercepting] = useState(false);
  const [queueCount, setQueueCount] = useState(0);

  useEffect(() => {
    const refreshHeld = () => api.getPendingHeld().then((held) => setQueueCount(held.length)).catch(() => {});
    refreshHeld();
    return on("intercept:hold", refreshHeld);
  }, []);
  const [busy, setBusy] = useState("");
  const [ai, setAi] = useState<MCPStatus | null>(null);
  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [trustErr, setTrustErr] = useState("");
  const [trustLater, setTrustLater] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [showStart, setShowStart] = useState(true);
  const [startBusy, setStartBusy] = useState(false);
  const projectMenuRef = useRef<HTMLDetailsElement>(null);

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

  // Cross-tab hand-offs from History / Findings.
  const [repeaterQueue, setRepeaterQueue] = useState<number[]>([]);
  const [repeaterWorkspace, setRepeaterWorkspace] = useState<RepeaterTab[]>([]);
  const [intruderSeed, setIntruderSeed] = useState<FlowView | null>(null);
  const [focusFlow, setFocusFlow] = useState<number | null>(null);

  useEffect(() => {
    api.getMCPStatus().then(setAi).catch(() => {});
    api.getTrustStatus().then(setTrust).catch(() => {});
    // Installing or removing the certificate in CA / Settings updates the banner.
    return on("trust:status", (t: TrustStatus) => setTrust(t));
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
    return on("proxy:status", (s: ProxyStatus) => {
      setStatus(s);
      setAddr(s.addr);
    });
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
  const sendToIntruder = useCallback((flow: FlowView) => {
    setIntruderSeed(flow);
    setTab("intruder");
  }, []);
  const openFlow = useCallback((flowId: number) => {
    setFocusFlow(flowId);
    setTab("history");
  }, []);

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

  // Global keyboard shortcuts.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (e.key === "?" && !mod && !isTypingTarget(e.target)) {
        e.preventDefault();
        setHelpOpen((v) => !v);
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
        // Prevent browser page reload on Ctrl+R, route to Repeater action
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:send-to-repeater"));
        return;
      }
      if (key === "i" && !e.shiftKey) {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:send-to-intruder"));
        return;
      }
      if (key === "t" && !e.shiftKey) {
        e.preventDefault();
        void toggleIntercept();
        return;
      }
      if (e.code === "Space" || e.key === " ") {
        if (tab === "intercept") {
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
        e.preventDefault();
        setTab(TABS[n - 1].key);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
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

      <div className="workspace-nav">
      <div className="workspace-brand" title="VEXAR workspace">V<span>EXAR</span></div>
      <div className="tabs" role="tablist" aria-label="Modules">
        {tabs.map((t, i) => (
          <div
            key={t.key}
            role="tab"
            aria-selected={tab === t.key}
            tabIndex={0}
            title={`${t.label}${i < 9 ? ` (Ctrl+${i + 1})` : ""}`}
            className={"tab" + (tab === t.key ? " active" : "")}
            aria-label={t.label}
            onClick={() => setTab(t.key)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setTab(t.key);
              }
            }}
          >
            <Icon name={t.icon} size={13} />
            <span className="tab-label">{t.label}</span>
            {t.badge ? <span className="badge">{t.badge}</span> : null}
          </div>
        ))}
      </div>
      <div className="workspace-actions">
        {ai?.running && <button title="MCP is on · open MCP settings" onClick={() => setTab("ai")}>MCP</button>}
        <button className="workspace-proxy-btn" title={`${status.running ? "Stop" : "Start"} proxy · ${status.addr}`}
          onClick={() => void run("Proxy", toggleProxy)}>
          <span className={"status-dot" + (status.running ? " on" : "")} />
          <span className="workspace-proxy-label">{status.running ? "Proxy on" : "Proxy off"}</span>
        </button>
        <button className="workspace-browser-btn" disabled={!!busy} title="Open browser through VEXAR"
          onClick={() => void run("Open browser", async () => void (await api.openBrowser()))}>
          <Icon name="globe" size={14} /><span className="workspace-browser-label">Browser</span>
        </button>
        <details className="project-menu" ref={projectMenuRef}>
          <summary title="Project and workspace actions" aria-label="Project menu"><Icon name="more" size={17} /></summary>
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
            <button onClick={() => { projectMenuRef.current?.removeAttribute("open"); setTab("settings"); }}><Icon name="settings" size={14} />Settings</button>
            <button onClick={() => { projectMenuRef.current?.removeAttribute("open"); setHelpOpen(true); }}><Icon name="info" size={14} />Shortcuts</button>
            <div className="project-menu-theme"><span>Theme</span><ThemeToggle /></div>
          </div>
        </details>
      </div>
      </div>

      <div className="content">
        {tab === "history" && (
          <HistoryView
            onSendToRepeater={sendToRepeater}
            onSendToIntruder={sendToIntruder}
            onOpenScanner={() => setTab("findings")}
            onConfigureScan={(flowId) => { setScanSeed(flowId); setTab("findings"); }}
            focusFlow={focusFlow}
            clearFocus={() => setFocusFlow(null)}
          />
        )}
        {tab === "intercept" && (
          <InterceptView
            intercepting={intercepting}
            setIntercepting={setIntercepting}
            onQueueChange={setQueueCount}
            onSendToRepeater={sendToRepeater}
            onSendToIntruder={sendToIntruder}
          />
        )}
        <div style={{ display: tab === "repeater" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <RepeaterView
            pending={repeaterQueue}
            clearPending={() => setRepeaterQueue([])}
            isVisible={tab === "repeater"}
            onWorkspaceChange={setRepeaterWorkspace}
            onSendToIntruder={sendToIntruder}
          />
        </div>
        <div style={{ display: tab === "intruder" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <IntruderView seed={intruderSeed} clearSeed={() => setIntruderSeed(null)} />
        </div>
        {tab === "comparer" && <ComparerView />}
        {tab === "jwt" && <JwtView />}
        {tab === "decoder" && <DecoderView />}
        {tab === "rules" && <RulesView />}
        {tab === "findings" && <ScannerView onOpenFlow={openFlow} scanSeed={scanSeed} clearScanSeed={() => setScanSeed(null)} />}
        {tab === "websocket" && <WebSocketView />}
        {tab === "sitemap" && <SiteMapView onOpenFindings={() => setTab("findings")} onSendToRepeater={sendToRepeater} onSendToIntruder={sendToIntruder} onOpenIntercept={() => setTab("intercept")} />}
        {tab === "ai" && <AIView onStatus={setAi} onOpenTargets={() => setTab("findings")} />}
        {tab === "settings" && <SettingsView />}
      </div>
        </>
      )}

      <ShortcutsHelp open={helpOpen} onClose={() => setHelpOpen(false)} />
      <Toaster />
    </div>
  );
}
