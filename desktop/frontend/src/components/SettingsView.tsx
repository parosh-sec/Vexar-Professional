import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { api, CAInfo, copyText, ExtraListenerView, HistoryStats, NetworkSettings, on, PerformanceSettings, ResourcePoolSpec, SessionRule, StoredCookie, TrustStatus } from "../lib/api";
import { notify, runToast } from "../lib/toast";
import { confirmDialog } from "../lib/dialogs";
import { ThemePicker } from "./ThemeToggle";
import {
  ACCENT_PRESETS,
  CATPPUCCIN_ACCENTS,
  JAPANDI_ACCENTS,
  currentColorMode,
  subscribeAppearance,
  DARK_FLAVORS,
  DarkFlavor,
  AccentKey,
  AppearanceSettings,
  applyAppearanceSettings,
  applyFontSize,
  DEFAULT_APPEARANCE,
  DENSITY_MODES,
  DensityKey,
  FONT_SIZES,
  FontSize,
  getAppearanceSettings,
  getFontSize,
  getCustomFontSize,
  MIN_UI_FONT_SIZE,
  MAX_UI_FONT_SIZE,
  UI_FONT_SIZE_CHANGED,
  RADIUS_MODES,
  RadiusKey,
  INTERFACE_STYLES,
  InterfaceStyle,
  UI_FONTS,
  UIFontKey,
} from "../lib/theme";
import Icon, { IconName } from "./Icon";
import { SHORTCUTS } from "../lib/shortcuts";
import { applyEditorSettings, EDITOR_FONTS, resetEditorSettings, useEditorSettings } from "../lib/editorSettings";
import ScopeEditor from "./ScopeEditor";
import CheckPill from "./CheckPill";
import ToggleSwitch from "./ToggleSwitch";
import SyntaxColorPicker from "./SyntaxColorPicker";
import LazyCodeEditor from "./LazyCodeEditor";
import SelectMenu from "./SelectMenu";
import NumberStepper from "./NumberStepper";

function platformName(p?: string): string {
  if (p === "darwin") return "macOS";
  if (p === "linux") return "Linux";
  if (p === "windows") return "Windows";
  return "this computer";
}

const EDITOR_PREVIEW = [
  "POST /api/items?include=details HTTP/1.1",
  "Host: example.test",
  "Content-Type: application/json",
  "Accept: application/json, application/problem+json;q=0.9, text/plain;q=0.8, */*;q=0.5",
  "",
  "{",
  '\t"item": "sample",',
  '\t"count": 7',
  "}",
].join("\n");

const RESPONSE_PREVIEW = [
  "HTTP/1.1 200 OK",
  "Content-Type: application/json",
  "",
  "{",
  '\t"status": "ready",',
  '\t"items": 7,',
  '\t"active": true',
  "}",
].join("\n");

type SettingsCategory = "cert" | "proxy" | "scope" | "session" | "scan" | "performance" | "appearance" | "shortcuts" | "browser";

interface CategoryDef {
  key: SettingsCategory;
  label: string;
  icon: IconName;
}

const MACRO_EXTRACT_OPTIONS = [
  { value: "json", label: "Extract JSON" },
  { value: "regex", label: "Extract Regex" },
  { value: "header", label: "Extract Header" },
  { value: "cookie", label: "Extract Cookie" },
];
const MACRO_TARGET_OPTIONS = [
  { value: "header", label: "Inject Header" },
  { value: "cookie", label: "Inject Cookie" },
  { value: "query", label: "Inject Query" },
  { value: "body", label: "Inject Body" },
];
const TRIGGER_OPTIONS = [
  { value: "before_send", label: "Before Send" },
  { value: "on_status", label: "On Status (e.g. 401/403)" },
];
const SCHEME_OPTIONS = [
  { value: "https", label: "https" },
  { value: "http", label: "http" },
];
const CATEGORIES: CategoryDef[] = [
  { key: "cert", label: "Certificates", icon: "shield" },
  { key: "proxy", label: "Proxy", icon: "globe" },
  { key: "scope", label: "Scope", icon: "filter" },
  { key: "session", label: "Session & Cookies", icon: "key" },
  { key: "scan", label: "Resource Pools", icon: "settings" },
  { key: "performance", label: "Performance", icon: "zap" },
  { key: "appearance", label: "Appearance", icon: "sun" },
  { key: "shortcuts", label: "Shortcuts", icon: "terminal" },
  { key: "browser", label: "Browser", icon: "globe" },
];

export default function SettingsView({ focusProxyTick = 0 }: { focusProxyTick?: number }) {
  const [category, setCategory] = useState<SettingsCategory>(focusProxyTick > 0 ? "proxy" : "cert");
  useEffect(() => {
    if (focusProxyTick > 0) setCategory("proxy");
  }, [focusProxyTick]);
  const [ca, setCa] = useState("");
  const [info, setInfo] = useState<CAInfo | null>(null);
  const [copiedKey, setCopiedKey] = useState("");
  const copiedTimerRef = useRef<number | null>(null);
  const [settingsErr, setSettingsErr] = useState("");
  const [sessionDirty, setSessionDirty] = useState(false);
  const sessionDirtyRef = useRef(false);
  sessionDirtyRef.current = sessionDirty;
  const [poolsDirty, setPoolsDirty] = useState(false);
  const [expandedStepKey, setExpandedStepKey] = useState<string>("");
  const [browserBusy, setBrowserBusy] = useState(false);
  const [browserMsg, setBrowserMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [extDir, setExtDir] = useState("");
  const [extErr, setExtErr] = useState("");
  const [shortcutFilter, setShortcutFilter] = useState("");
  const [currentFontSize, setCurrentFontSize] = useState<FontSize>(getFontSize());
  const [customFontPx, setCustomFontPx] = useState<number>(() => getCustomFontSize());
  useEffect(() => {
    const sync = () => {
      setCurrentFontSize(getFontSize());
      setCustomFontPx(getCustomFontSize());
    };
    window.addEventListener(UI_FONT_SIZE_CHANGED, sync);
    return () => window.removeEventListener(UI_FONT_SIZE_CHANGED, sync);
  }, []);
  const [appearance, setAppearance] = useState<AppearanceSettings>(getAppearanceSettings());
  const editor = useEditorSettings();
  const [previewSide, setPreviewSide] = useState<"Request" | "Response">("Request");
  const lightMode = useSyncExternalStore(subscribeAppearance, currentColorMode) === "light";
  const catppuccin = appearance.interfaceStyle === "catppuccin";
  const japandi = appearance.interfaceStyle === "japandi";
  const accentField = japandi ? "japandiAccent" : catppuccin ? "catppuccinAccent" : appearance.interfaceStyle === "brutalist" ? "brutalistAccent" : "accent";
  const accentOptions = catppuccin
    ? CATPPUCCIN_ACCENTS.map(key => ({ key, label: key[0].toUpperCase() + key.slice(1), swatch: `var(--ctp-${key})` }))
    : japandi
      ? JAPANDI_ACCENTS.map(key => ({ key, label: key[0].toUpperCase() + key.slice(1), swatch: `var(--japandi-${key})` }))
      : (Object.keys(ACCENT_PRESETS) as AccentKey[]).map(key => ({ key, ...ACCENT_PRESETS[key] }));
  const [perf, setPerf] = useState<PerformanceSettings | null>(null);
  const [histStats, setHistStats] = useState<HistoryStats | null>(null);

  const [network, setNetwork] = useState<NetworkSettings>({ listenerAddr: "127.0.0.1:8080", insecureUpstream: false });
  const [proxyRunning, setProxyRunning] = useState(false);
  const [networkBusy, setNetworkBusy] = useState(false);
  const [networkError, setNetworkError] = useState("");

  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [caMsg, setCaMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [extraListeners, setExtraListeners] = useState<ExtraListenerView[]>([]);
  const [extraAddr, setExtraAddr] = useState("127.0.0.1:8081");
  const [extraInvisible, setExtraInvisible] = useState(false);
  const [extraH2, setExtraH2] = useState(true);
  const [pools, setPools] = useState<ResourcePoolSpec[]>([]);
  const [cookieJarEnabled, setCookieJarEnabled] = useState(false);
  const [cookies, setCookies] = useState<StoredCookie[]>([]);
  const [sessionRules, setSessionRules] = useState<SessionRule[]>([]);
  const [macroTestOut, setMacroTestOut] = useState("");

  const platform = platformName(trust?.platform);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const loadSessionAndNetworkExtras = () => {
    api.getExtraListeners().then(setExtraListeners).catch((e) => setSettingsErr(`Extra listeners: ${String(e?.message ?? e)}`));
    api.getResourcePools().then((p) => { setPools(p || []); setPoolsDirty(false); }).catch((e) => setSettingsErr(`Resource pools: ${String(e?.message ?? e)}`));
    api.getCookieJarEnabled().then(setCookieJarEnabled).catch((e) => setSettingsErr(`Cookie jar: ${String(e?.message ?? e)}`));
    api.getCookieJar().then(setCookies).catch((e) => setSettingsErr(`Cookies: ${String(e?.message ?? e)}`));
    api.getSessionRules().then((r) => { if (!sessionDirtyRef.current) setSessionRules(r || []); }).catch((e) => setSettingsErr(`Session rules: ${String(e?.message ?? e)}`));
  };

  useEffect(() => {
    api.getTrustStatus().then(setTrust).catch(() => setTrust(null));
    api.getRootCA().then(setCa).catch(() => setCa(""));
    api.getCAInfo().then(setInfo).catch(() => setInfo(null));
    api.getNetworkSettings().then(setNetwork).catch((e) => setSettingsErr(`Network settings: ${String(e?.message ?? e)}`));
    api.getPerformanceSettings().then(setPerf).catch((e) => setSettingsErr(`Performance settings: ${String(e?.message ?? e)}`));
    api.getHistoryStats().then(setHistStats).catch((e) => setSettingsErr(`History stats: ${String(e?.message ?? e)}`));
    api.getStatus().then((s) => setProxyRunning(s.running)).catch(() => {});
    loadSessionAndNetworkExtras();

    const offTrust = on("trust:status", (t: TrustStatus) => setTrust(t));
    const offProxy = on("proxy:status", (s: { running: boolean }) => setProxyRunning(s.running));
    const offSession = on("session:changed", loadSessionAndNetworkExtras);
    const offProject = on("project:loaded", () => {
          loadSessionAndNetworkExtras();
    });
    return () => {
      offTrust();
      offProxy();
      offSession();
      offProject();
    };
  }, []);

  const runCaAction = async (fn: () => Promise<string | void>, busy = false, withToast = false) => {
    setCaMsg(null);
    if (busy) setTrustBusy(true);
    try {
      const msg = await fn();
      if (msg) {
        setCaMsg({ ok: true, text: msg });
        if (withToast) notify(msg, "ok");
      }
    } catch (e: any) {
      const text = String(e?.message ?? e);
      setCaMsg({ ok: false, text });
      if (withToast) notify(text, "error");
      if (busy) api.getTrustStatus().then(setTrust).catch(() => {});
    } finally {
      if (busy) setTrustBusy(false);
    }
  };

  const changeTrust = (install: boolean) =>
    runCaAction(async () => {
      setTrust(install ? await api.installCA() : await api.removeCA());
      return install ? `Installed and trusted on ${platform}.` : `Removed from ${platform}.`;
    }, true, true);

  const saveNetwork = async () => {
    setNetworkBusy(true);
    setNetworkError("");
    try {
      setNetwork(await api.setNetworkSettings(network));
      notify("Network settings saved.", "ok");
    } catch (e: any) {
      setNetworkError(String(e?.message ?? e));
    } finally {
      setNetworkBusy(false);
    }
  };

  const exportCA = () =>
    runCaAction(async () => {
      const path = await api.exportRootCA();
      if (!path) return;
      notify("Root certificate exported.", "ok");
      return `Saved to ${path}`;
    });

  const handleRegenerate = async () => {
    if (
      !(await confirmDialog(
        "Regenerate the VEXAR Root certificate authority?\n\nWarning: This generates a new private key and root certificate. All previously signed certificates will become untrusted, and you will need to re-install/trust the new root CA in your browser and operating system.\n\nAre you sure you want to proceed?",
        { title: "Regenerate Root CA", confirmLabel: "Regenerate CA", danger: true }
      ))
    ) return;
    await runCaAction(async () => {
      setInfo(await api.regenerateCA());
      setCa(await api.getRootCA());
      notify("VEXAR Root CA regenerated successfully.", "ok");
      return "New CA generated. Re-install or trust it in your browsers to intercept HTTPS.";
    }, false, true);
  };

  const copy = async (key: string, text: string, label: string) => {
    if (await copyText(text)) {
      setCopiedKey(key);
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => {
        setCopiedKey((k) => (k === key ? "" : k));
        copiedTimerRef.current = null;
      }, 1500);
      notify(`${label} copied.`, "ok");
    } else {
      notify("Copy failed — select the text manually.", "error");
    }
  };

  const openBrowser = async () => {
    setBrowserMsg(null);
    setBrowserBusy(true);
    try {
      const name = await api.openBrowser();
      setBrowserMsg({ ok: true, text: `Opened ${name}. It starts on http://vexar/, and MCP can attach to this logged-in session.` });
    } catch (e: any) {
      setBrowserMsg({ ok: false, text: String(e?.message ?? e) });
    } finally {
      setBrowserBusy(false);
    }
  };

  const stopAgentBrowser = async () => {
    try {
      await api.stopAgentBrowser();
      setBrowserMsg({ ok: true, text: "Stopped MCP AI browser session." });
    } catch (e: any) {
      setBrowserMsg({ ok: false, text: String(e?.message ?? e) });
    }
  };

  const getExtension = async () => {
    setExtErr("");
    try {
      setExtDir(await api.exportExtension());
    } catch (e: any) {
      setExtErr(String(e?.message ?? e));
    }
  };

  const installLabel = trustBusy
    ? trust?.platform === "darwin"
      ? "Waiting for macOS…"
      : "Waiting for authorisation…"
    : trust?.platform === "darwin"
      ? "Install on this Mac"
      : trust?.platform === "linux"
        ? "Install on this system"
        : "Install certificate";

  const filteredShortcuts = SHORTCUTS.filter(
    (s) =>
      s.label.toLowerCase().includes(shortcutFilter.toLowerCase()) ||
      s.keys.some((k) => k.toLowerCase().includes(shortcutFilter.toLowerCase()))
  );

  return (
    <div className="settings-layout">
      {/* Vertical Left Settings Navigation */}
      <aside className="settings-sidebar" aria-label="Settings categories">
        <div className="settings-sidebar-header">Settings</div>
        {CATEGORIES.map((c) => (
          <button
            key={c.key}
            type="button"
            className={`settings-nav-btn${category === c.key ? " active" : ""}`}
            onClick={() => setCategory(c.key)}
          >
            <Icon name={c.icon} size={15} />
            <span>{c.label}</span>
          </button>
        ))}
      </aside>

      {category === "scope" ? (
        <div className="settings-scope-pane">
          <ScopeEditor />
        </div>
      ) : (
        <main className="settings-content pane">
          {settingsErr && (
            <div className="sc-alert fs115" role="alert">
              <Icon name="alert" size={13} />
              <span>{settingsErr}</span>
              <button type="button" onClick={() => { setSettingsErr(""); loadSessionAndNetworkExtras(); }}>Retry</button>
              <button type="button" onClick={() => setSettingsErr("")}>Dismiss</button>
            </div>
          )}
          {category === "cert" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Root certificate authority</h3>
                <p className="dim">
                  Local ECDSA root certificate generated and kept inside <span className="mono">~/.vexar</span> for TLS interception.
                </p>

                {trust && (
                  <div
                    className="row settings-notice"
                    style={{
                      background: trust.trusted ? "var(--ok-subtle)" : "var(--warn-subtle)",
                      borderColor: trust.trusted ? "var(--ok)" : "var(--warn)",
                    }}
                  >
                    <span className={`status-dot ${trust.trusted ? "on" : ""}`} />
                    <span>
                      {trust.trusted
                        ? "Trusted by this system. HTTPS interception is active."
                        : "Not trusted in the OS store yet. Managed browser still routes HTTPS cleanly."}
                    </span>
                  </div>
                )}

                {info && (
                  <div className="ca-grid">
                    {[
                      ["Common Name", info.commonName || "VEXAR Root CA", true],
                      ["Organization", info.organization || "VEXAR Professional", true],
                      ["Serial Number", info.serial || "—"],
                      ["Key / Algorithm", `${info.keyType} / ${info.signatureAlgorithm}`],
                      ["Valid From", info.notBefore ? new Date(info.notBefore).toLocaleDateString() : "—"],
                      ["Valid Until", info.notAfter ? new Date(info.notAfter).toLocaleDateString() : "—"],
                    ].map(([label, val, bold]) => (
                      <div key={String(label)} className="ca-field">
                        <span className="dim">{label}</span>
                        {bold ? <b>{val}</b> : <span className="mono">{val}</span>}
                      </div>
                    ))}
                    <div className="ca-field ca-field-wide">
                      <span className="dim">SHA-256 Fingerprint</span>
                      <div className="row">
                        <span className="mono ca-fingerprint">{info.fingerprint || "—"}</span>
                        <button
                          className="icon-btn"
                          title="Copy fingerprint"
                          disabled={!info.fingerprint}
                          onClick={() => void copy("fingerprint", info.fingerprint, "Fingerprint")}
                        >
                          <Icon name={copiedKey === "fingerprint" ? "check" : "copy"} size={13} />
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="row wrap">
                  {trust?.supported &&
                    (trust.trusted ? (
                      <button disabled={trustBusy} onClick={() => changeTrust(false)}>
                        {trust.platform === "darwin" ? "Remove from this Mac" : "Remove from this system"}
                      </button>
                    ) : (
                      <button className="primary" disabled={trustBusy} onClick={() => changeTrust(true)}>
                        <Icon name="shield" size={13} />
                        {installLabel}
                      </button>
                    ))}
                  <button onClick={exportCA}>
                    <Icon name="download" size={13} />
                    Export PEM
                  </button>
                  <button onClick={() => void copy("pem", ca, "PEM certificate")} disabled={!ca}>
                    <Icon name={copiedKey === "pem" ? "check" : "copy"} size={13} />
                    {copiedKey === "pem" ? "Copied" : "Copy PEM"}
                  </button>
                  <button className="danger" onClick={handleRegenerate}>
                    <Icon name="replace" size={13} />
                    Regenerate CA
                  </button>
                </div>

                {caMsg && <p className={caMsg.ok ? "ok-text" : "err-text"}>{caMsg.text}</p>}
              </section>

              <section className="settings-section col">
                <div className="row row-bet">
                  <h3 className="m0">Certificate PEM</h3>
                  <button onClick={() => void copy("pem-side", ca, "PEM certificate")} disabled={!ca}>
                    <Icon name={copiedKey === "pem-side" ? "check" : "copy"} size={13} /> {copiedKey === "pem-side" ? "Copied" : "Copy"}
                  </button>
                </div>
                <textarea className="payloads mono grow w100 p12" style={{ minHeight: 220, resize: "none", background: "var(--editor-bg)" }} readOnly value={ca} />
                <div className="ca-grid mt4">
                  <div className="ca-field ca-field-wide">
                    <span className="dim">CLI / cURL Trust Verification</span>
                    <span className="mono">curl -x http://{network.listenerAddr} --cacert ~/.vexar/root-ca.pem https://example.com</span>
                  </div>
                  <div className="ca-field ca-field-wide">
                    <span className="dim">Manual Browser Import</span>
                    <span>Import exported PEM into Firefox Settings → Privacy &amp; Security → Certificates → Authorities, or launch the built-in sandboxed Browser.</span>
                  </div>
                </div>
              </section>

            </div>
          )}

          {category === "proxy" && (
            <div className="split-v g12">
              <div className="row row-bet wrap g10 settings-section" style={{ padding: "10px 14px" }}>
                <div className="row wrap g10">
                  <button className="primary" onClick={saveNetwork} disabled={proxyRunning || networkBusy}>
                    {networkBusy ? "Saving…" : "Apply Network Settings"}
                  </button>
                  {proxyRunning ? (
                    <span className="dim fs12">Stop the proxy before applying listener, routing, or mTLS changes.</span>
                  ) : (
                    <span className="dim fs12">Applies to Listener, Upstream Rules, Hostname Overrides, Pass-Through, and mTLS.</span>
                  )}
                </div>
                {networkError && <span className="err-text fs12">{networkError}</span>}
              </div>

            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Proxy listener and upstream TLS</h3>
                <p className="dim">
                  Configure the local listening socket and certificate validation policy for outbound traffic.
                </p>

                <label className="field maw260">
                  Listener Binding
                  <input
                    value={network.listenerAddr}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, listenerAddr: e.target.value }))}
                    className="mono"
                  />
                </label>

                <label className="field">
                  Default Upstream Proxy (Optional)
                  <input
                    value={network.upstreamProxy || ""}
                    placeholder="http://127.0.0.1:8080 or socks5://127.0.0.1:1080"
                    onChange={(e) => setNetwork((prev) => ({ ...prev, upstreamProxy: e.target.value }))}
                    className="mono"
                  />
                </label>

                {([
                  ["insecureUpstream", "Allow invalid or self-signed upstream TLS certificates"],
                  ["enableHttp2", "Enable client/upstream HTTP/2 MITM (ALPN h2)"],
                  ["invisibleProxy", "Invisible Proxy Mode (route non-proxy requests via Host / TLS SNI)"],
                ] as const).map(([key, label]) => (
                  <CheckPill key={key} label={label} checked={Boolean(network[key])} onChange={(v) => setNetwork((p) => ({ ...p, [key]: v }))} />
                ))}
                <label className="field maw420">
                  SSL Pass-Through Hosts (comma-separated)
                  <input
                    value={(network.sslPassThrough || []).join(", ")}
                    placeholder="auth.example.com, *.pinned.internal"
                    onChange={(e) =>
                      setNetwork((prev) => ({
                        ...prev,
                        sslPassThrough: e.target.value.split(",").map((x) => x.trim()).filter(Boolean),
                      }))
                    }
                    className="mono"
                  />
                </label>
                <p className="dim fs12">
                  Applies across Proxy, Repeater, and Intruder. Keep insecure TLS disabled unless testing self-signed targets.
                </p>
              </section>

              <section className="settings-section">
                <h3>Client routing and additional listeners</h3>
                <p className="dim">
                  Point external HTTP clients, mobile devices, or secondary interfaces at bound listeners.
                </p>
                <div className="ca-grid">
                  <div className="ca-field">
                    <span className="dim">HTTP Proxy</span>
                    <span className="mono">{network.listenerAddr}</span>
                  </div>
                  <div className="ca-field">
                    <span className="dim">HTTPS Proxy</span>
                    <span className="mono">{network.listenerAddr}</span>
                  </div>
                  <div className="ca-field ca-field-wide">
                    <div className="row row-bet">
                      <span className="dim">cURL Example</span>
                      <button
                        type="button"
                        className="icon-btn"
                        title="Copy cURL example"
                        onClick={() => void copy("proxy-curl", `curl -x http://${network.listenerAddr} https://example.com`, "cURL example")}
                      >
                        <Icon name={copiedKey === "proxy-curl" ? "check" : "copy"} size={12} />
                      </button>
                    </div>
                    <span className="mono settings-code-line">curl -x http://{network.listenerAddr} https://example.com</span>
                  </div>
                </div>
                <div className="row wrap g8 mt4">
                  <input className="mono grow" style={{ minWidth: 140 }} placeholder="127.0.0.1:8081" value={extraAddr} onChange={(e) => setExtraAddr(e.target.value)} />
                  <CheckPill label="Invisible" checked={extraInvisible} onChange={setExtraInvisible} />
                  <CheckPill label="HTTP/2" checked={extraH2} onChange={setExtraH2} />
                  <button
                    className="row g4"
                    onClick={() => void runToast(async () => {
                      await api.startExtraListener(extraAddr, extraInvisible, extraH2);
                      setExtraListeners(await api.getExtraListeners());
                    }, `Listener started on ${extraAddr}`)}
                  >
                    <Icon name="plus" size={12} />
                    <span>Start Listener</span>
                  </button>
                </div>
                {extraListeners.length > 0 && (
                  <div className="split-v g6 mt8">
                    {extraListeners.map((l) => (
                      <div key={l.addr} className="row row-bet bg-e2 p6-10 br4">
                        <span className="mono">{l.addr} {l.invisibleProxy ? "[Invisible]" : ""} {l.enableHttp2 ? "[H2]" : ""}</span>
                        <button
                          className="danger"
                          onClick={() => void runToast(async () => {
                            await api.stopExtraListener(l.addr);
                            setExtraListeners(await api.getExtraListeners());
                          }, `Stopped listener ${l.addr}`)}
                        >
                          Stop
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="settings-section">
                <div className="row row-bet">
                  <h3 className="m0">Per-host upstream proxy rules</h3>
                  <button
                    type="button"
                    className="row g4"
                    onClick={() =>
                      setNetwork((p) => ({
                        ...p,
                        upstreamRules: [
                          ...(p.upstreamRules || []),
                          { id: `up-${Date.now()}`, enabled: true, hostPattern: "*.internal", upstreamUrl: "" },
                        ],
                      }))
                    }
                  >
                    <Icon name="plus" size={12} />
                    <span>Add Rule</span>
                  </button>
                </div>
                <p className="dim fs12">
                  First enabled match wins. Leave upstream URL empty to bypass the default upstream proxy (direct connection).
                </p>
                {(network.upstreamRules || []).length === 0 ? (
                  <p className="dim fs12 m0">No per-host upstream rules configured.</p>
                ) : (
                  <div className="rule-list">
                    {(network.upstreamRules || []).map((r, idx) => {
                      const patchRule = (patch: Partial<typeof r>) =>
                        setNetwork((p) => ({
                          ...p,
                          upstreamRules: (p.upstreamRules || []).map((x, i) => (i === idx ? { ...x, ...patch } : x)),
                        }));
                      return (
                        <div key={r.id || idx} className="row wrap g6 bg-e2 p6 br4">
                          <input type="checkbox" checked={r.enabled} aria-label="Enable upstream rule" onChange={(e) => patchRule({ enabled: e.target.checked })} />
                          <input className="mono grow" style={{ minWidth: 120 }} placeholder="*.internal or api.test:8443" value={r.hostPattern} onChange={(e) => patchRule({ hostPattern: e.target.value })} />
                          <input className="mono grow" style={{ minWidth: 160 }} placeholder="(direct) or socks5://127.0.0.1:9050" value={r.upstreamUrl} onChange={(e) => patchRule({ upstreamUrl: e.target.value })} />
                          <button type="button" className="danger" onClick={() => setNetwork((p) => ({ ...p, upstreamRules: (p.upstreamRules || []).filter((_, i) => i !== idx) }))}>Remove</button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              <section className="settings-section">
                <div className="row row-bet">
                  <h3 className="m0">Hostname resolution overrides</h3>
                  <button
                    type="button"
                    className="row g4"
                    onClick={() =>
                      setNetwork((p) => ({
                        ...p,
                        hostOverrides: [
                          ...(p.hostOverrides || []),
                          { id: `ho-${Date.now()}`, enabled: true, hostPattern: "api.target.test", resolveTo: "127.0.0.1" },
                        ],
                      }))
                    }
                  >
                    <Icon name="plus" size={12} />
                    <span>Add Override</span>
                  </button>
                </div>
                <p className="dim fs12">
                  Redirects direct TCP dials to an IP or hostname while preserving HTTP <span className="mono">Host</span> and TLS SNI.
                </p>
                {(network.hostOverrides || []).length === 0 ? (
                  <p className="dim fs12 m0">No hostname overrides configured.</p>
                ) : (
                  <div className="rule-list">
                    {(network.hostOverrides || []).map((o, idx) => {
                      const patchOverride = (patch: Partial<typeof o>) =>
                        setNetwork((p) => ({
                          ...p,
                          hostOverrides: (p.hostOverrides || []).map((x, i) => (i === idx ? { ...x, ...patch } : x)),
                        }));
                      return (
                        <div key={o.id || idx} className="row wrap g6 bg-e2 p6 br4">
                          <input type="checkbox" checked={o.enabled} aria-label="Enable host override" onChange={(e) => patchOverride({ enabled: e.target.checked })} />
                          <input className="mono grow" style={{ minWidth: 120 }} placeholder="*.target.test" value={o.hostPattern} onChange={(e) => patchOverride({ hostPattern: e.target.value })} />
                          <input className="mono grow" style={{ minWidth: 120 }} placeholder="127.0.0.1 or ::1" value={o.resolveTo} onChange={(e) => patchOverride({ resolveTo: e.target.value })} />
                          <button type="button" className="danger" onClick={() => setNetwork((p) => ({ ...p, hostOverrides: (p.hostOverrides || []).filter((_, i) => i !== idx) }))}>Remove</button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              <section className="settings-section settings-span-full">
                <div className="row row-bet">
                  <h3 className="m0">Client certificates (mTLS)</h3>
                  <button
                    type="button"
                    className="row g4"
                    onClick={() => setNetwork((p) => ({ ...p, clientCerts: [...(p.clientCerts || []), { hostPattern: "*", certPem: "", keyPem: "" }] }))}
                  >
                    <Icon name="plus" size={12} />
                    <span>Add Client Cert</span>
                  </button>
                </div>
                <p className="dim">
                  Present upstream PEM client certificates for matching hosts (e.g. <span className="mono">*.api.example.com</span> or <span className="mono">*</span>). Stop proxy and click Apply Network Settings to save.
                </p>
                {(network.clientCerts || []).length === 0 ? (
                  <p className="dim fs12 m0">No client certificates configured.</p>
                ) : (
                  <div className="rule-list">
                    {(network.clientCerts || []).map((cc, idx) => {
                      const patchCert = (patch: Partial<typeof cc>) =>
                        setNetwork((p) => ({ ...p, clientCerts: (p.clientCerts || []).map((x, i) => (i === idx ? { ...x, ...patch } : x)) }));
                      const loadPem = (field: "certPem" | "keyPem") => {
                        const inp = Object.assign(document.createElement("input"), { type: "file", accept: ".pem,.crt,.cer,.key" });
                        inp.onchange = () => {
                          const f = inp.files?.[0];
                          if (!f) return;
                          const r = new FileReader();
                          r.onload = (ev) => patchCert({ [field]: String(ev.target?.result || "") });
                          r.onerror = () => notify(`Failed to read ${f.name}.`, "error");
                          r.readAsText(f);
                        };
                        inp.click();
                      };
                      const ready = cc.certPem.trim().includes("BEGIN ") && cc.keyPem.trim().includes("BEGIN ");
                      return (
                        <div key={idx} className="rule-card col" style={{ alignItems: "stretch" }}>
                          <div className="row wrap g6">
                            <input className="mono grow" placeholder="Host pattern (* or *.example.com)" value={cc.hostPattern} onChange={(e) => patchCert({ hostPattern: e.target.value })} />
                            <span className={`pill ${ready ? "status-2" : "dim"}`}>{ready ? "PEM Ready" : "Incomplete"}</span>
                            <button type="button" onClick={() => loadPem("certPem")}>Load Cert…</button>
                            <button type="button" onClick={() => loadPem("keyPem")}>Load Key…</button>
                            <button type="button" className="danger" onClick={() => setNetwork((p) => ({ ...p, clientCerts: (p.clientCerts || []).filter((_, i) => i !== idx) }))}>Remove</button>
                          </div>
                          <div className="intruder-form-grid">
                            {([["-----BEGIN CERTIFICATE-----", "certPem"], ["-----BEGIN PRIVATE KEY-----", "keyPem"]] as const).map(([ph, fld]) => (
                              <textarea key={fld} rows={3} className="mono fs11 p6" placeholder={ph} value={cc[fld]} onChange={(e) => patchCert({ [fld]: e.target.value })} />
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            </div>
            </div>
          )}

          {category === "session" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Shared cookie jar</h3>
                <p className="dim">
                  Captures Set-Cookie headers across Proxy, Repeater, and Intruder and injects matching cookies into outbound requests.
                </p>
                <div className="row wrap g10">
                  <CheckPill
                    label="Enable Shared cookie jar"
                    checked={cookieJarEnabled}
                    onChange={(enabled) =>
                      void runToast(async () => {
                        await api.setCookieJarEnabled(enabled);
                        setCookieJarEnabled(enabled);
                      }, `Cookie Jar ${enabled ? "enabled" : "disabled"}.`)
                    }
                  />
                  <button onClick={() => void runToast(() => api.getCookieJar().then(setCookies))}>Refresh</button>
                  <button
                    className="danger"
                    disabled={cookies.length === 0}
                    onClick={async () => {
                      if (
                        await confirmDialog("Clear all cookies from the shared session jar?", {
                          title: "Clear Cookie Jar",
                          confirmLabel: "Clear All",
                          danger: true,
                        })
                      ) {
                        void runToast(async () => {
                          await api.clearCookieJar();
                          setCookies([]);
                        }, "Cookie jar cleared.");
                      }
                    }}
                  >
                    Clear All
                  </button>
                </div>
                <div className="ova mt8 bdr" style={{ maxHeight: 240, borderRadius: "var(--radius)" }}>
                  <table className="results-table">
                    <thead><tr><th>Domain</th><th>Name</th><th>Value</th><th>Path</th></tr></thead>
                    <tbody>
                      {cookies.map((c, idx) => (
                        <tr key={`${c.domain}-${c.name}-${idx}`}>
                          <td className="mono">{c.domain}</td>
                          <td className="mono">{c.name}</td>
                          <td className="mono dim trunc" style={{ maxWidth: 180 }}>{c.value}</td>
                          <td className="mono dim">{c.path || "/"}</td>
                        </tr>
                      ))}
                      {cookies.length === 0 && <tr><td colSpan={4} className="dim">No cookies stored in the session jar yet.</td></tr>}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="settings-section">
                <div className="row row-bet">
                  <div className="row g8">
                    <h3>Session rules and macros</h3>
                    {sessionDirty && <span className="pill sc-warn">Unsaved</span>}
                  </div>
                  <div className="row g6">
                    <button
                      className="row g4"
                      onClick={() => {
                        setSessionDirty(true);
                        setSessionRules((prev) => [
                          ...prev,
                          {
                            id: `rule-${Date.now()}`,
                            name: "Refresh Auth Token",
                            enabled: true,
                            tools: ["repeater", "intruder"],
                            scopeHost: "",
                            trigger: "on_status",
                            matchStatuses: [401, 403],
                            macro: {
                              steps: [
                                {
                                  name: "Fetch Token",
                                  scheme: "https",
                                  host: "api.example.com",
                                  raw: "POST /auth/refresh HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                                  extractType: "json",
                                  extractExpr: "access_token",
                                  targetType: "header",
                                  targetKey: "Authorization",
                                },
                              ],
                            },
                          },
                        ]);
                      }}
                    >
                      <Icon name="plus" size={12} />
                      <span>Add Rule</span>
                    </button>
                    <button
                      className="primary"
                      onClick={() => void runToast(async () => {
                        await api.setSessionRules(sessionRules);
                        setSessionDirty(false);
                      }, "Session rules saved with project.")}
                    >
                      Save Rules
                    </button>
                  </div>
                </div>
                <p className="dim">Automatically run multi-step macros before sending or upon HTTP 401/403 token expiration.</p>
                {sessionRules.map((rule, idx) => {
                  const patchRule = (patch: Partial<SessionRule>) => {
                    setSessionDirty(true);
                    setSessionRules((p) => p.map((x, i) => (i === idx ? { ...x, ...patch } : x)));
                  };
                  const patchStep = (sIdx: number, patch: Partial<SessionRule["macro"]["steps"][number]>) =>
                    patchRule({ macro: { steps: rule.macro.steps.map((m, mi) => (mi === sIdx ? { ...m, ...patch } : m)) } });
                  const ruleTools = rule.tools?.length ? rule.tools : ["repeater", "intruder"];
                  return (
                    <div key={rule.id} className={`rule-card col ${!rule.enabled ? "disabled-rule" : ""}`} style={{ alignItems: "stretch" }}>
                      <div className="row wrap g6">
                        <input type="checkbox" checked={rule.enabled} onChange={(e) => patchRule({ enabled: e.target.checked })} />
                        <input value={rule.name} placeholder="Rule name" onChange={(e) => patchRule({ name: e.target.value })} />
                        <SelectMenu ariaLabel="Session rule trigger" value={rule.trigger} options={TRIGGER_OPTIONS} onChange={(val) => patchRule({ trigger: val as "before_send" | "on_status" })} />
                        {rule.trigger === "on_status" && (
                          <input
                            className="mono"
                            style={{ width: 96 }}
                            aria-label="Match HTTP statuses"
                            placeholder="401,403"
                            value={(rule.matchStatuses || []).join(",")}
                            onChange={(e) => {
                              const parsed = e.target.value
                                .split(",")
                                .map((s) => Number(s.trim()))
                                .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
                              patchRule({ matchStatuses: parsed });
                            }}
                          />
                        )}
                        <input className="mono" style={{ width: 140 }} placeholder="Host scope (blank=all)" value={rule.scopeHost || ""} onChange={(e) => patchRule({ scopeHost: e.target.value })} />
                        <button
                          onClick={() => void runToast(async () => {
                            const updated = await api.runSessionMacro(rule.macro, "GET / HTTP/1.1\r\nHost: " + (rule.macro.steps[0]?.host || "example.com") + "\r\n\r\n");
                            setMacroTestOut(updated.updatedRaw || JSON.stringify(updated, null, 2));
                          })}
                        >
                          Test Macro
                        </button>
                        <button
                          className="danger"
                          onClick={async () => {
                            if (
                              await confirmDialog(`Remove session rule "${rule.name}"?`, {
                                title: "Remove Session Rule",
                                confirmLabel: "Remove",
                                danger: true,
                              })
                            ) {
                              setSessionDirty(true);
                              setSessionRules((p) => p.filter((_, i) => i !== idx));
                            }
                          }}
                        >
                          Remove
                        </button>
                      </div>
                      <div className="row wrap g6 fs115">
                        <span className="dim">Tools:</span>
                        {(["proxy", "repeater", "intruder"] as const).map((tool) => (
                          <CheckPill
                            key={tool}
                            label={tool}
                            checked={ruleTools.includes(tool)}
                            onChange={(on) =>
                              patchRule({
                                tools: on ? [...new Set([...ruleTools, tool])] : ruleTools.filter((t) => t !== tool),
                              })
                            }
                          />
                        ))}
                        <span className="grow" />
                        <button
                          type="button"
                          className="btn-xs row g4"
                          onClick={() =>
                            patchRule({
                              macro: {
                                steps: [
                                  ...rule.macro.steps,
                                  {
                                    name: `Step ${rule.macro.steps.length + 1}`,
                                    scheme: rule.macro.steps[0]?.scheme || "https",
                                    host: rule.macro.steps[0]?.host || "api.example.com",
                                    raw: "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                                    extractType: "json",
                                    extractExpr: "",
                                    targetType: "header",
                                    targetKey: "Authorization",
                                  },
                                ],
                              },
                            })
                          }
                        >
                          <Icon name="plus" size={11} />
                          <span>Step</span>
                        </button>
                      </div>
                      {rule.macro.steps.map((st, sIdx) => {
                        const stepKey = `${rule.id}:${sIdx}`;
                        const expanded = expandedStepKey === stepKey;
                        return (
                          <div key={sIdx} className="col g6">
                            <div className="row wrap g6">
                              <SelectMenu ariaLabel="Macro step scheme" value={st.scheme} options={SCHEME_OPTIONS} onChange={(val) => patchStep(sIdx, { scheme: val })} />
                              <input className="mono" style={{ width: 150 }} placeholder="Macro host" value={st.host} onChange={(e) => patchStep(sIdx, { host: e.target.value })} />
                              <SelectMenu ariaLabel="Macro extract source" value={st.extractType || "json"} options={MACRO_EXTRACT_OPTIONS} onChange={(val) => patchStep(sIdx, { extractType: val as any })} />
                              <input className="mono" style={{ width: 130 }} placeholder="Expr / key" value={st.extractExpr || ""} onChange={(e) => patchStep(sIdx, { extractExpr: e.target.value })} />
                              <SelectMenu ariaLabel="Macro target injection" value={st.targetType || "header"} options={MACRO_TARGET_OPTIONS} onChange={(val) => patchStep(sIdx, { targetType: val as any })} />
                              <input className="mono grow" placeholder="Target header/param" value={st.targetKey || ""} onChange={(e) => patchStep(sIdx, { targetKey: e.target.value })} />
                              <button type="button" className="btn-xs" onClick={() => setExpandedStepKey(expanded ? "" : stepKey)}>
                                {expanded ? "Hide Raw" : "Edit Raw"}
                              </button>
                              {rule.macro.steps.length > 1 && (
                                <button
                                  type="button"
                                  className="btn-xs danger"
                                  aria-label={`Remove step ${sIdx + 1}`}
                                  onClick={() => patchRule({ macro: { steps: rule.macro.steps.filter((_, mi) => mi !== sIdx) } })}
                                >
                                  <Icon name="x" size={11} />
                                </button>
                              )}
                            </div>
                            {expanded && (
                              <textarea
                                className="sc-mono-box"
                                rows={5}
                                aria-label={`Macro step ${sIdx + 1} raw HTTP request`}
                                value={st.raw}
                                onChange={(e) => patchStep(sIdx, { raw: e.target.value })}
                              />
                            )}
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
                {macroTestOut && (
                  <pre className="mono fs115 p8 bdr br4 ova" style={{ background: "var(--editor-bg)", maxHeight: 140 }}>{macroTestOut}</pre>
                )}
              </section>

            </div>
          )}

          {category === "scan" && (
            <div className="col g16">
              <section className="settings-section">
                <div className="row row-bet">
                  <div className="row g8">
                    <h3>Resource pools</h3>
                    {poolsDirty && <span className="pill sc-warn">Unsaved</span>}
                  </div>
                  <div className="row g6">
                    <button
                      type="button"
                      className="row g4"
                      onClick={() => {
                        setPoolsDirty(true);
                        const id = `pool-${Date.now()}`;
                        setPools((p) => [...p, { id, name: "Custom Pool", concurrency: 5, requestsPerSec: 10, minDelayMs: 0, jitterMs: 0, perHost: false }]);
                      }}
                    >
                      <Icon name="plus" size={12} />
                      <span>Add Pool</span>
                    </button>
                    <button
                      className="primary"
                      onClick={() => void runToast(async () => {
                        await api.setResourcePools(pools);
                        setPoolsDirty(false);
                      }, "Resource pools saved.")}
                    >
                      Save Pools
                    </button>
                  </div>
                </div>
                <p className="dim">Configure reusable request concurrency, RPS, and delay limits shared across Intruder and Active Scanner.</p>
                <div className="split-v g8">
                  {pools.map((pool, idx) => {
                    const patchPool = (patch: Partial<ResourcePoolSpec>) => {
                      setPoolsDirty(true);
                      setPools((p) => p.map((x, i) => (i === idx ? { ...x, ...patch } : x)));
                    };
                    return (
                      <div key={pool.id} className="rule-card col g10" style={{ alignItems: "stretch", padding: "12px 14px" }}>
                        <div className="row wrap g10" style={{ alignItems: "center" }}>
                          <input
                            className="mono fw6"
                            style={{ flex: "1 1 240px", minWidth: 200 }}
                            aria-label="Pool name"
                            value={pool.name}
                            onChange={(e) => patchPool({ name: e.target.value })}
                          />
                          <CheckPill label="Per-host quota" checked={Boolean(pool.perHost)} onChange={(v) => patchPool({ perHost: v })} />
                          {pools.length > 1 && (
                            <button
                              type="button"
                              className="danger btn-xs"
                              title={`Delete ${pool.name}`}
                              aria-label={`Delete ${pool.name}`}
                              onClick={async () => {
                                if (
                                  await confirmDialog(`Delete resource pool "${pool.name}"?`, {
                                    title: "Delete Pool",
                                    confirmLabel: "Delete",
                                    danger: true,
                                  })
                                ) {
                                  setPoolsDirty(true);
                                  setPools((p) => p.filter((_, i) => i !== idx));
                                }
                              }}
                            >
                              <Icon name="trash" size={12} />
                            </button>
                          )}
                        </div>
                        <div
                          className="fs12"
                          style={{
                            display: "grid",
                            gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))",
                            gap: "10px 14px",
                            alignItems: "end",
                          }}
                        >
                          <label className="field g4">
                            <span className="dim">Concurrency</span>
                            <NumberStepper ariaLabel={`${pool.name} concurrency`} min={1} max={100} value={pool.concurrency} onChange={(v) => patchPool({ concurrency: v })} />
                          </label>
                          <label className="field g4">
                            <span className="dim">Max RPS (0 = Unlimited)</span>
                            <NumberStepper ariaLabel={`${pool.name} RPS`} min={0} max={5000} step={5} value={pool.requestsPerSec} onChange={(v) => patchPool({ requestsPerSec: v })} />
                          </label>
                          <label className="field g4">
                            <span className="dim">Min delay (ms)</span>
                            <NumberStepper ariaLabel={`${pool.name} min delay`} min={0} max={60000} step={50} value={pool.minDelayMs ?? 0} onChange={(v) => patchPool({ minDelayMs: v })} />
                          </label>
                          <label className="field g4">
                            <span className="dim">Jitter (ms)</span>
                            <NumberStepper ariaLabel={`${pool.name} jitter`} min={0} max={60000} step={50} value={pool.jitterMs ?? 0} onChange={(v) => patchPool({ jitterMs: v })} />
                          </label>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>

            </div>
          )}

          {category === "performance" && (
            <div className="settings-grid-two performance-layout">
              <section className="settings-section">
                <h3>Traffic retention</h3>
                <p className="dim">
                  Choose a profile or set your own retention limits.
                </p>
                <div className="row wrap">
                  {[
                    { id: "low-end", label: "Low memory (4–8 GB)" },
                    { id: "balanced", label: "Balanced (16 GB)" },
                    { id: "heavy", label: "High volume" },
                  ].map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className={perf?.preset === p.id ? "primary" : ""}
                      onClick={() => void runToast(async () => {
                        const next = await api.applyPerformancePreset(p.id);
                        setPerf(next);
                        if (p.id === "low-end") {
                          setAppearance(applyAppearanceSettings({ ...appearance, reducedEffects: true }));
                        }
                        api.getHistoryStats().then(setHistStats).catch(() => {});
                      }, `Applied ${p.label} profile.`)}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                {perf && (
                  <>
                    <div className="settings-form-grid mt8">
                      {([
                        ["Max Proxy History flows", "Max Proxy History flows", 10000, 500000, 10000, "maxHistoryFlows"],
                        ["Uncompressed flows in memory", "Hot RAM flows", 200, 20000, 500, "hotHistoryFlows"],
                        ["Per-message capture cap (MiB)", "Capture limit MiB", 1, 64, 2, "maxCaptureMb"],
                        ["Intruder raw inspection cache", "Intruder raw cache", 100, 5000, 100, "intruderFlowLimit"],
                        ["WebSocket frames / session", "WebSocket frames limit", 500, 20000, 500, "wsFrameLimit"],
                      ] as [string, string, number, number, number, "maxHistoryFlows" | "hotHistoryFlows" | "maxCaptureMb" | "intruderFlowLimit" | "wsFrameLimit"][]).map(([label, aria, min, max, step, key]) => (
                        <label key={key} className="field">
                          {label}
                          <NumberStepper ariaLabel={aria} min={min} max={max} step={step} value={perf[key]} onChange={(v) => setPerf({ ...perf, preset: "custom", [key]: v })} />
                        </label>
                      ))}
                    </div>
                    <div className="row wrap g10 mt8">
                      <CheckPill label="Spool cold flow bodies to disk (recommended)" checked={perf.diskSpool} onChange={(v) => setPerf({ ...perf, preset: "custom", diskSpool: v })} />
                    </div>
                    <div className="row mt10">
                      <button
                        className="primary"
                        onClick={() => void runToast(async () => {
                          const saved = await api.setPerformanceSettings(perf);
                          setPerf(saved);
                          api.getHistoryStats().then(setHistStats).catch(() => {});
                        }, "Performance & retention settings saved.")}
                      >
                        Save limits
                      </button>
                    </div>
                  </>
                )}
              </section>

              <section className="settings-section">
                <div className="row row-bet">
                  <h3>Engine resource usage</h3>
                  <button type="button" onClick={() => api.getHistoryStats().then(setHistStats).catch(() => { })}>Refresh</button>
                </div>
                <p className="dim">
                  Recent requests stay uncompressed in RAM for instant inspection. Older bodies are automatically gzip-compressed and spooled cleanly to disk while remaining searchable.
                </p>
                {histStats && (
                  <div className="settings-form-grid">
                    {[
                      ["Captured flows", `${histStats.total.toLocaleString("en-US")} / ${histStats.maxFlows.toLocaleString("en-US")}`],
                      ["In memory", histStats.hotFlows.toLocaleString("en-US")],
                      ["Compressed in RAM", histStats.compressed.toLocaleString("en-US")],
                      ["Stored on disk", `${histStats.spooled.toLocaleString("en-US")} (${(histStats.spoolBytes / (1024 * 1024)).toFixed(2)} MiB)`],
                    ].map(([k, v]) => (
                      <div key={k} className="stat-box"><span className="dim">{k}</span><b className="mono">{v}</b></div>
                    ))}
                  </div>
                )}
              </section>

            </div>
          )}

          {category === "appearance" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Theme and interface scale</h3>
                <ThemePicker />
                <div className="scale-segmented-track" role="group" aria-label="Interface scale">
                  {(["small", "medium", "large", "xlarge", "custom"] as FontSize[]).map((sz) => {
                    const match = FONT_SIZES[sz].label.match(/^(.+?)\s*\((.+)\)$/);
                    const title = match ? match[1] : FONT_SIZES[sz].label;
                    const sub = match ? match[2] : `${getCustomFontSize()}px`;
                    return (
                      <button
                        key={sz}
                        type="button"
                        title={FONT_SIZES[sz].label}
                        aria-pressed={currentFontSize === sz}
                        className={currentFontSize === sz ? "active" : ""}
                        onClick={() => {
                          applyFontSize(sz);
                          setCurrentFontSize(sz);
                        }}
                      >
                        <span>{title === "Extra Large" ? "XL" : title}</span>
                        <span className="scale-sub">{sub}</span>
                      </button>
                    );
                  })}
                </div>
                {currentFontSize === "custom" && (
                  <div className="row wrap g8" style={{ alignItems: "center" }}>
                    <span className="dim fs12">Custom interface font size (px)</span>
                    <NumberStepper
                      ariaLabel="Custom interface font size"
                      min={MIN_UI_FONT_SIZE}
                      max={MAX_UI_FONT_SIZE}
                      step={0.5}
                      value={customFontPx}
                      onChange={(n) => {
                        applyFontSize("custom", n);
                        setCustomFontPx(getCustomFontSize());
                      }}
                    />
                  </div>
                )}
                <span className="dim fs12">
                  Shortcuts: <kbd>Ctrl</kbd> + <kbd>+</kbd> / <kbd>-</kbd> / <kbd>0</kbd>
                </span>
                <div className="split-v g10 bt pt10" style={{ paddingTop: 12 }}>
                  <div className="row row-bet">
                    <h4>Interface customization</h4>
                    <button
                      onClick={() => {
                        const next = applyAppearanceSettings(DEFAULT_APPEARANCE);
                        setAppearance(next);
                        applyFontSize("medium");
                      }}
                    >
                      Reset defaults
                    </button>
                  </div>
                  <div className="appearance-options-grid">
                    <label className="field">Interface Style
                      <SelectMenu
                        ariaLabel="Interface style"
                        value={appearance.interfaceStyle}
                        options={Object.entries(INTERFACE_STYLES).map(([value, label]) => ({
                          value,
                          label: value === "japandi" ? `${label} · ${lightMode ? "Ivory Paper" : "Smoked Walnut"}` : label,
                        }))}
                        onChange={(val) => setAppearance(applyAppearanceSettings({ ...appearance, interfaceStyle: val as InterfaceStyle }))}
                      />
                    </label>
                    {catppuccin && lightMode && (
                      <label className="field">Light flavor
                        <input aria-label="Catppuccin light flavor" readOnly value="Latte" />
                      </label>
                    )}
                    {catppuccin && !lightMode && (
                      <label className="field">Dark flavor
                        <SelectMenu ariaLabel="Catppuccin dark flavor" value={appearance.darkFlavor}
                          options={Object.entries(DARK_FLAVORS).map(([value, label]) => ({ value, label }))}
                          onChange={(value) => setAppearance(applyAppearanceSettings({ ...appearance, darkFlavor: value as DarkFlavor }))} />
                      </label>
                    )}
                  </div>
                  <div className="field g6">
                    <span className="dim fs12">Accent color</span>
                    <div className="appearance-accent-grid">
                      {accentOptions.map(({ key, label, swatch }) => {
                        const active = appearance[accentField] === key;
                        return (
                          <button
                            key={key}
                            type="button"
                            className={`appearance-accent-btn ${active ? "primary" : ""}`}
                            aria-pressed={active}
                            onClick={() => setAppearance(applyAppearanceSettings({ ...appearance, [accentField]: key }))}
                          >
                            <span className="sh0" style={{ width: 10, height: 10, borderRadius: "50%", background: swatch, border: "1px solid rgba(255,255,255,0.4)" }} />
                            <span>{label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  <div className="appearance-options-grid">
                    {([
                      ["Interface font", "Interface font", appearance.uiFont, (Object.keys(UI_FONTS) as UIFontKey[]).map((k) => ({ value: k, label: UI_FONTS[k].label })), "uiFont"],
                      ["Text emphasis", "Text emphasis", appearance.textEmphasis, [{ value: "standard", label: "Standard" }, { value: "stronger", label: "Stronger weight and contrast" }], "textEmphasis"],
                      ["Interface density", "UI density", appearance.density, (Object.keys(DENSITY_MODES) as DensityKey[]).map((k) => ({ value: k, label: DENSITY_MODES[k].label })), "density"],
                      ["Corner Style", "Corner style", appearance.radius, (Object.keys(RADIUS_MODES) as RadiusKey[]).map((k) => ({ value: k, label: RADIUS_MODES[k].label })), "radius"],
                    ] as const).map(([label, aria, value, opts, field]) => (
                      <label key={field} className="field">{label}
                        <SelectMenu ariaLabel={aria} value={value} options={[...opts]} onChange={(val) => setAppearance(applyAppearanceSettings({ ...appearance, [field]: val as any }))} />
                      </label>
                    ))}
                  </div>
                  <label className="toggle-row">
                    <span>Reduced Effects (Low-End Performance Mode — disables blur &amp; UI animations)</span>
                    <ToggleSwitch
                      checked={Boolean(appearance.reducedEffects)}
                      onChange={(e) => setAppearance(applyAppearanceSettings({ ...appearance, reducedEffects: e.target.checked }))}
                    />
                  </label>
                </div>
              </section>

              <section className="settings-section">
                <div className="row wrap">
                  <h3 className="grow">HTTP message editor</h3>
                  <button type="button" aria-label="Reset HTTP editor defaults" onClick={resetEditorSettings}>Reset defaults</button>
                </div>
                <div className="row wrap g12">
                  <label className="field">Font
                    <SelectMenu
                      ariaLabel="Editor font"
                      value={editor.fontFamily}
                      options={EDITOR_FONTS.map((f) => ({ value: f.value, label: f.label }))}
                      onChange={(val) => applyEditorSettings({ ...editor, fontFamily: val })}
                    />
                  </label>
                  <label className="field">Size
                    <NumberStepper
                      ariaLabel="Editor font size"
                      min={10}
                      max={22}
                      value={editor.fontSize}
                      onChange={(n) => applyEditorSettings({ ...editor, fontSize: n })}
                    />
                  </label>
                  <label className="field">Line spacing
                    <SelectMenu
                      ariaLabel="Editor line spacing"
                      value={String(editor.lineHeight)}
                      options={[
                        { value: "1.3", label: "Compact" },
                        { value: "1.5", label: "Standard" },
                        { value: "1.75", label: "Spacious" },
                      ]}
                      onChange={(val) => applyEditorSettings({ ...editor, lineHeight: Number(val) })}
                    />
                  </label>
                  <label className="field">Tab width
                    <SelectMenu
                      ariaLabel="Editor tab width"
                      value={String(editor.tabSize)}
                      options={[
                        { value: "2", label: "2 spaces" },
                        { value: "4", label: "4 spaces" },
                        { value: "8", label: "8 spaces" },
                      ]}
                      onChange={(val) => applyEditorSettings({ ...editor, tabSize: Number(val) })}
                    />
                  </label>
                </div>
                <label className="toggle-row">
                  <span>Wrap long lines</span>
                  <ToggleSwitch
                    checked={editor.wrap}
                    onChange={(e) => applyEditorSettings({ ...editor, wrap: e.target.checked })}
                  />
                </label>
                <SyntaxColorPicker editor={editor} />
                <section className="appearance-preview" aria-label="Appearance preview">
                  <header className="toolbar">
                    <strong>Appearance preview</strong>
                    <span className="grow" />
                    <span className="dim">Sample exchange</span>
                  </header>
                  <div className="table-scroll-container appearance-preview-table">
                    <table className="hist-table">
                      <thead><tr><th>Method</th><th>Path</th><th>Status</th></tr></thead>
                      <tbody><tr className="sel">
                        <td><span className="http-badge" data-method="POST">POST</span></td>
                        <td className="mono">/api/items</td>
                        <td className="status-2">200</td>
                      </tr></tbody>
                    </table>
                  </div>
                <div className="preview-underline-tabs" role="tablist" aria-label="Preview message">
                  {(["Request", "Response"] as const).map((side) => (
                    <button type="button" role="tab" key={side} aria-selected={side === previewSide}
                      className={side === previewSide ? "active" : ""} onClick={() => setPreviewSide(side)}>
                      {side}
                    </button>
                  ))}
                </div>
                <div className="editor-settings-preview">
                  <LazyCodeEditor
                    ariaLabel="HTTP message editor preview"
                    value={previewSide === "Request" ? EDITOR_PREVIEW : RESPONSE_PREVIEW}
                  />
                </div>
                <footer className="appearance-preview-footer">
                  <span>Sample exchange · HTTP/1.1</span>
                  <span>{previewSide === "Request" ? "POST · application/json" : "200 OK · JSON"}</span>
                </footer>
                </section>
              </section>

            </div>
          )}

          {category === "shortcuts" && (
            <div className="col g16">
              <div className="settings-section">
                <div className="row row-bet wrap g8">
                  <div>
                    <h3 className="m0">Keyboard shortcuts</h3>
                    <span className="dim fs12">{filteredShortcuts.length} shortcut{filteredShortcuts.length === 1 ? "" : "s"} available across VEXAR</span>
                  </div>
                  <div className="row g6">
                    <input
                      placeholder="Filter shortcuts…"
                      value={shortcutFilter}
                      onChange={(e) => setShortcutFilter(e.target.value)}
                      className="w220"
                    />
                    {shortcutFilter && (
                      <button type="button" onClick={() => setShortcutFilter("")}>
                        Reset
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {filteredShortcuts.length === 0 ? (
                <section className="settings-section">
                  <div className="dim">No shortcuts matching &ldquo;{shortcutFilter}&rdquo;.</div>
                </section>
              ) : (
                <div className="settings-grid-two">
                  {(["Proxy & Intercept", "Navigation", "Repeater", "View & General"] as const).map((group) => {
                    const items = filteredShortcuts.filter((s) => (s.category || "View & General") === group);
                    if (!items.length) return null;
                    return (
                      <section key={group} className="settings-section">
                        <h4>{group}</h4>
                        <div className="col g8">
                          {items.map((s) => (
                            <div key={s.label} className="shortcut-row">
                              <div className="col mw0" style={{ gap: 2 }}>
                                <span>{s.label}</span>
                                {s.hint && <span className="dim fs11">{s.hint}</span>}
                              </div>
                              <span className="shortcut-keys">
                                {s.keys.map((k) => (
                                  <kbd key={k}>{k}</kbd>
                                ))}
                              </span>
                            </div>
                          ))}
                        </div>
                      </section>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {category === "browser" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Managed browser</h3>
                <p className="dim">
                  Launches an isolated Chromium profile configured for the VEXAR proxy with local root CA trust pre-loaded.
                </p>
                <div className="row wrap g8">
                  <button className="primary" disabled={browserBusy} onClick={openBrowser}>
                    <Icon name="globe" size={14} />
                    {browserBusy ? "Launching Browser…" : "Launch Sandboxed Browser"}
                  </button>
                  <button onClick={stopAgentBrowser} title="Disconnect and stop any active MCP AI browser session">
                    <Icon name="stop" size={14} />
                    Stop AI Browser
                  </button>
                </div>
                {browserMsg && (
                  <p className={browserMsg.ok ? "ok-text" : "err-text"}>{browserMsg.text}</p>
                )}
              </section>

              <section className="settings-section">
                <h3>Browser extension</h3>
                <p className="dim">
                  Export the unpacked Manifest v3 extension to switch proxy routing directly inside your primary browser.
                </p>
                <div className="row">
                  <button onClick={getExtension}>
                    <Icon name="download" size={14} />
                    Export Extension Files
                  </button>
                </div>
                {extErr && <p className="err-text">{extErr}</p>}
                {extDir && (
                  <ol className="steps mt4 mb0">
                    <li>Open <span className="mono">chrome://extensions</span> (or <span className="mono">edge://extensions</span>).</li>
                    <li>Enable <b>Developer mode</b>.</li>
                    <li>Click <b>Load unpacked</b> and select <span className="mono">{extDir}</span>.</li>
                  </ol>
                )}
              </section>

            </div>
          )}
        </main>
      )}
    </div>
  );
}
