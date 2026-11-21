import { useCallback, useEffect, useMemo, useState } from "react";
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

type TabKey =
  | "history"
  | "sitemap"
  | "intercept"
  | "repeater"
  | "comparer"
  | "jwt"
  | "decoder"
  | "intruder"
  | "rules"
  | "findings"
  | "websocket"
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
  { key: "sitemap", label: "Site Map", icon: "sitemap" },
  { key: "intercept", label: "Intercept", icon: "pause" },
  { key: "repeater", label: "Repeater", icon: "repeat" },
  { key: "comparer", label: "Comparer", icon: "compare" },
  { key: "jwt", label: "JWT", icon: "key" },
  { key: "decoder", label: "Decoder", icon: "code" },
  { key: "intruder", label: "Intruder", icon: "zap" },
  { key: "rules", label: "Match/Replace", icon: "replace" },
  { key: "findings", label: "Scanner", icon: "search" },
  { key: "websocket", label: "WebSocket", icon: "radio" },
  { key: "ai", label: "AI Assistant", icon: "bot" },
  { key: "settings", label: "Settings", icon: "settings" },
];

export default function App() {
  const [tab, setTab] = useState<TabKey>("history");
  const [status, setStatus] = useState<ProxyStatus>({ running: false, addr: "127.0.0.1:8080" });
  const [addr, setAddr] = useState("127.0.0.1:8080");
  const [intercepting, setIntercepting] = useState(false);
  const [queueCount, setQueueCount] = useState(0);
  const [busy, setBusy] = useState("");
  const [ai, setAi] = useState<MCPStatus | null>(null);
  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [trustErr, setTrustErr] = useState("");
  const [trustLater, setTrustLater] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);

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

  const run = async (label: string, fn: () => Promise<void>) => {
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
      if (key === "r") {
        // Prevent browser page reload on Ctrl+R, route to Repeater action
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("vexar:send-to-repeater"));
        return;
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
      <div className="topbar">
        <div className="brand" title="VEXAR Professional — security testing proxy">
          <svg
            className="brand-mark"
            viewBox="0 0 24 24"
            width="22"
            height="22"
            aria-hidden="true"
          >
            <path
              d="M3.5 5.5 L8.5 5.5 L12 17.5 L9 17.5 Z"
              fill="currentColor"
              opacity="0.9"
            />
            <path
              d="M20.5 5.5 L15.5 5.5 L12 17.5 L15 17.5 Z"
              fill="var(--accent)"
            />
            <polygon points="12,14 13.5,17.5 12,20 10.5,17.5" fill="var(--accent-2)" />
            <circle cx="12" cy="17.5" r="0.7" fill="#ffffff" />
          </svg>
          VEXAR <span className="brand-badge">PRO</span>
        </div>
        <span className={"status-dot" + (status.running ? " on" : "")} />
        <span className="dim status-text">
          {status.running ? (
            <>
              listening<span className="wide-only"> on {status.addr}</span>
            </>
          ) : (
            "stopped"
          )}
        </span>
        <input
          className="addr-input"
          value={addr}
          disabled={status.running}
          onChange={(e) => setAddr(e.target.value)}
        />
        <button
          className={status.running ? "danger" : "primary"}
          onClick={toggleProxy}
          title={status.running ? "Stop the proxy listener" : "Start the proxy listener"}
        >
          <Icon name={status.running ? "stop" : "play"} size={13} />
          {status.running ? "Stop proxy" : "Start proxy"}
        </button>
        <button
          disabled={!!busy}
          title="Open Chrome, Edge or Brave in a separate profile that is already routed through VEXAR. HTTPS works without installing the certificate."
          onClick={() => run("Open browser", async () => void (await api.openBrowser()))}
        >
          <Icon name="globe" size={13} />
          Open browser
        </button>
        <span className="grow" />
        {ai?.running && (
          <button
            className="ai-on"
            title={`AI assistants can use VEXAR (${ai.level === "read" ? "read only" : "read and test"}${ai.mask ? ", secrets masked" : ""})`}
            onClick={() => setTab("ai")}
          >
            <span className="status-dot on" />
            AI on
          </button>
        )}
        <button
          className="icon-btn"
          disabled={!!busy}
          title="Open project"
          onClick={() => run("Open project", api.loadProject)}
        >
          <Icon name="folder-open" size={14} />
          <span className="wide-only">Open</span>
        </button>
        <button
          className="icon-btn"
          disabled={!!busy}
          title="Save project"
          onClick={() => run("Save project", () => api.saveProjectWithWorkspace(repeaterWorkspace))}
        >
          <Icon name="save" size={14} />
          <span className="wide-only">Save</span>
        </button>
        <button
          className="icon-btn"
          disabled={!!busy}
          title="Import a HAR file"
          onClick={() => run("Import HAR", api.importHAR)}
        >
          <Icon name="upload" size={14} />
          <span className="wide-only">Import HAR</span>
        </button>
        <button
          className="icon-btn"
          disabled={!!busy}
          title="Export captured traffic as HAR"
          onClick={() => run("Export HAR", api.exportHAR)}
        >
          <Icon name="download" size={14} />
          <span className="wide-only">Export HAR</span>
        </button>
        <ThemeToggle />
        <button
          className="icon-btn"
          title="Keyboard shortcuts (?)"
          onClick={() => setHelpOpen(true)}
        >
          <kbd>?</kbd>
        </button>
      </div>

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

      <div className="tabs" role="tablist" aria-label="Modules">
        {tabs.map((t, i) => (
          <div
            key={t.key}
            role="tab"
            aria-selected={tab === t.key}
            tabIndex={0}
            title={`${t.label}${i < 9 ? ` (Ctrl+${i + 1})` : ""}`}
            className={"tab" + (tab === t.key ? " active" : "")}
            onClick={() => setTab(t.key)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setTab(t.key);
              }
            }}
          >
            <Icon name={t.icon} size={13} />
            <span>{t.label}</span>
            {t.badge ? <span className="badge">{t.badge}</span> : null}
          </div>
        ))}
      </div>

      <div className="content">
        {tab === "history" && (
          <HistoryView
            onSendToRepeater={sendToRepeater}
            onSendToIntruder={sendToIntruder}
            focusFlow={focusFlow}
            clearFocus={() => setFocusFlow(null)}
          />
        )}
        {tab === "intercept" && (
          <InterceptView
            intercepting={intercepting}
            setIntercepting={setIntercepting}
            onQueueChange={setQueueCount}
          />
        )}
        <div style={{ display: tab === "repeater" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <RepeaterView
            pending={repeaterQueue}
            clearPending={() => setRepeaterQueue([])}
            isVisible={tab === "repeater"}
            onWorkspaceChange={setRepeaterWorkspace}
          />
        </div>
        <div style={{ display: tab === "intruder" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <IntruderView seed={intruderSeed} clearSeed={() => setIntruderSeed(null)} />
        </div>
        {tab === "comparer" && <ComparerView />}
        {tab === "jwt" && <JwtView />}
        {tab === "decoder" && <DecoderView />}
        {tab === "rules" && <RulesView />}
        {tab === "findings" && <ScannerView onOpenFlow={openFlow} />}
        {tab === "websocket" && <WebSocketView />}
        {tab === "sitemap" && <SiteMapView onOpenFindings={() => setTab("findings")} />}
        {tab === "ai" && <AIView onStatus={setAi} onOpenTargets={() => setTab("findings")} />}
        {tab === "settings" && <SettingsView />}
      </div>

      <ShortcutsHelp open={helpOpen} onClose={() => setHelpOpen(false)} />
      <Toaster />
    </div>
  );
}
