import { useEffect, useState, useSyncExternalStore } from "react";
import { api, CAInfo, copyText, ExtraListenerView, HistoryStats, NetworkSettings, on, PerformanceSettings, ResourcePoolSpec, SessionRule, SingleScanOptions, StoredCookie, TrustStatus } from "../lib/api";
import { notify } from "../lib/toast";
import { confirmDialog } from "../lib/dialogs";
import { ThemePicker } from "./ThemeToggle";
import {
  ACCENT_PRESETS,
  CATPPUCCIN_ACCENTS,
  TextEmphasis,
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
  RADIUS_MODES,
  RadiusKey,
  INTERFACE_STYLES,
  InterfaceStyle,
  SURFACE_FINISHES,
  SurfaceFinish,
  UI_FONTS,
  UIFontKey,
} from "../lib/theme";
import Icon, { IconName } from "./Icon";
import { SHORTCUTS } from "../lib/shortcuts";
import { applyEditorSettings, EDITOR_FONTS, resetEditorSettings, useEditorSettings } from "../lib/editorSettings";
import ScopeEditor from "./ScopeEditor";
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

const CATEGORIES: CategoryDef[] = [
  { key: "cert", label: "Certificates", icon: "shield" },
  { key: "proxy", label: "Proxy", icon: "globe" },
  { key: "scope", label: "Scope", icon: "filter" },
  { key: "session", label: "Session & Cookies", icon: "key" },
  { key: "scan", label: "Scanning", icon: "search" },
  { key: "performance", label: "Performance", icon: "zap" },
  { key: "appearance", label: "Appearance", icon: "sun" },
  { key: "shortcuts", label: "Shortcuts", icon: "terminal" },
  { key: "browser", label: "Browser", icon: "terminal" },
];

export default function SettingsView() {
  const [category, setCategory] = useState<SettingsCategory>("cert");
  const [ca, setCa] = useState("");
  const [info, setInfo] = useState<CAInfo | null>(null);
  const [copied, setCopied] = useState(false);
  const [browserBusy, setBrowserBusy] = useState(false);
  const [browserMsg, setBrowserMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [extDir, setExtDir] = useState("");
  const [extErr, setExtErr] = useState("");
  const [shortcutFilter, setShortcutFilter] = useState("");
  const [currentFontSize, setCurrentFontSize] = useState<FontSize>(getFontSize());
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
  const [scanDefaults, setScanDefaults] = useState<SingleScanOptions | null>(null);
  const [scanRetention, setScanRetention] = useState(2500);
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

  const loadSessionAndNetworkExtras = () => {
    api.getExtraListeners().then(setExtraListeners).catch(() => { });
    api.getResourcePools().then(setPools).catch(() => { });
    api.getCookieJarEnabled().then(setCookieJarEnabled).catch(() => { });
    api.getCookieJar().then(setCookies).catch(() => { });
    api.getSessionRules().then(setSessionRules).catch(() => { });
  };

  useEffect(() => {
    api.getTrustStatus().then(setTrust).catch(() => setTrust(null));
    api.getRootCA().then(setCa).catch(() => setCa(""));
    api.getCAInfo().then(setInfo).catch(() => setInfo(null));
    api.getNetworkSettings().then(setNetwork).catch(() => { });
    api.getScanDefaults().then(setScanDefaults).catch(() => { });
    api.getScanRetention().then(setScanRetention).catch(() => { });
    api.getPerformanceSettings().then(setPerf).catch(() => { });
    api.getHistoryStats().then(setHistStats).catch(() => { });
    api.getStatus().then((s) => setProxyRunning(s.running)).catch(() => { });
    loadSessionAndNetworkExtras();

    const offTrust = on("trust:status", (t: TrustStatus) => setTrust(t));
    const offProxy = on("proxy:status", (s: { running: boolean }) => setProxyRunning(s.running));
    const offSession = on("session:changed", loadSessionAndNetworkExtras);
    const offProject = on("project:loaded", () => {
      api.getScanDefaults().then(setScanDefaults).catch(() => { });
      api.getScanRetention().then(setScanRetention).catch(() => { });
      loadSessionAndNetworkExtras();
    });
    return () => {
      offTrust();
      offProxy();
      offSession();
      offProject();
    };
  }, []);

  const changeTrust = async (install: boolean) => {
    setCaMsg(null);
    setTrustBusy(true);
    try {
      setTrust(install ? await api.installCA() : await api.removeCA());
      const text = install
        ? `Installed and trusted on ${platform}.`
        : `Removed from ${platform}.`;
      setCaMsg({ ok: true, text });
      notify(text, "ok");
    } catch (e: any) {
      const text = String(e?.message ?? e);
      setCaMsg({ ok: false, text });
      notify(text, "error");
      api.getTrustStatus().then(setTrust).catch(() => { });
    } finally {
      setTrustBusy(false);
    }
  };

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


  const exportCA = async () => {
    setCaMsg(null);
    try {
      const path = await api.exportRootCA();
      if (path) {
        setCaMsg({ ok: true, text: `Saved to ${path}` });
        notify("Root certificate exported.", "ok");
      }
    } catch (e: any) {
      setCaMsg({ ok: false, text: String(e?.message ?? e) });
    }
  };

  const handleRegenerate = async () => {
    if (
      !(await confirmDialog(
        "Regenerate the VEXAR Root certificate authority?\n\nWarning: This generates a new private key and root certificate. All previously signed certificates will become untrusted, and you will need to re-install/trust the new root CA in your browser and operating system.\n\nAre you sure you want to proceed?",
        { title: "Regenerate Root CA", confirmLabel: "Regenerate CA", danger: true }
      ))
    ) {
      return;
    }
    setCaMsg(null);
    try {
      const newInfo = await api.regenerateCA();
      setInfo(newInfo);
      const newPEM = await api.getRootCA();
      setCa(newPEM);
      notify("VEXAR Root CA regenerated successfully.", "ok");
      setCaMsg({
        ok: true,
        text: "New CA generated. Re-install or trust it in your browsers to intercept HTTPS.",
      });
    } catch (e: any) {
      const text = String(e?.message ?? e);
      setCaMsg({ ok: false, text });
      notify(text, "error");
    }
  };

  const copy = async (text: string, label: string) => {
    if (await copyText(text)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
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
      setBrowserMsg({ ok: true, text: `Opened ${name}. It starts on http://vexar/, which confirms routing.` });
    } catch (e: any) {
      setBrowserMsg({ ok: false, text: String(e?.message ?? e) });
    } finally {
      setBrowserBusy(false);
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
                    <div className="ca-field">
                      <span className="dim">Common Name</span>
                      <b>{info.commonName || "VEXAR Root CA"}</b>
                    </div>
                    <div className="ca-field">
                      <span className="dim">Organization</span>
                      <b>{info.organization || "VEXAR Professional"}</b>
                    </div>
                    <div className="ca-field">
                      <span className="dim">Serial Number</span>
                      <span className="mono">{info.serial || "—"}</span>
                    </div>
                    <div className="ca-field">
                      <span className="dim">Key / Algorithm</span>
                      <span className="mono">{info.keyType} / {info.signatureAlgorithm}</span>
                    </div>
                    <div className="ca-field">
                      <span className="dim">Valid From</span>
                      <span className="mono">{info.notBefore ? new Date(info.notBefore).toLocaleDateString() : "—"}</span>
                    </div>
                    <div className="ca-field">
                      <span className="dim">Valid Until</span>
                      <span className="mono">{info.notAfter ? new Date(info.notAfter).toLocaleDateString() : "—"}</span>
                    </div>
                    <div className="ca-field ca-field-wide">
                      <span className="dim">SHA-256 Fingerprint</span>
                      <div className="row" style={{ gap: 8 }}>
                        <span className="mono ca-fingerprint">{info.fingerprint || "—"}</span>
                        <button
                          className="icon-btn"
                          title="Copy fingerprint"
                          disabled={!info.fingerprint}
                          onClick={() => copy(info.fingerprint, "Fingerprint")}
                        >
                          <Icon name="copy" size={13} />
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="row wrap" style={{ gap: 8 }}>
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
                  <button onClick={() => copy(ca, "PEM certificate")} disabled={!ca}>
                    <Icon name="copy" size={13} />
                    {copied ? "Copied" : "Copy PEM"}
                  </button>
                  <button className="danger" onClick={handleRegenerate}>
                    <Icon name="replace" size={13} />
                    Regenerate CA
                  </button>
                </div>

                {caMsg && <p className={caMsg.ok ? "ok-text" : "err-text"}>{caMsg.text}</p>}
              </section>

              <section className="settings-section col">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <h3 style={{ margin: 0 }}>Certificate PEM</h3>
                  <button onClick={() => copy(ca, "PEM certificate")} disabled={!ca}>
                    <Icon name="copy" size={13} /> Copy
                  </button>
                </div>
                <textarea
                  className="payloads mono grow"
                  style={{ minHeight: 220, width: "100%", resize: "none", padding: 12, background: "var(--editor-bg)" }}
                  readOnly
                  value={ca}
                />
                <div className="ca-grid" style={{ marginTop: 4 }}>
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
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Proxy listener and upstream TLS</h3>
                <p className="dim">
                  Configure the local listening socket and certificate validation policy for outbound traffic.
                </p>

                <label className="field" style={{ maxWidth: 260 }}>
                  Listener Binding
                  <input
                    value={network.listenerAddr}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, listenerAddr: e.target.value }))}
                    className="mono"
                  />
                </label>

                <label className="field" style={{ maxWidth: 360 }}>
                  Upstream Proxy (Optional)
                  <input
                    value={network.upstreamProxy || ""}
                    placeholder="http://127.0.0.1:8080 or socks5://127.0.0.1:1080"
                    onChange={(e) => setNetwork((prev) => ({ ...prev, upstreamProxy: e.target.value }))}
                    className="mono"
                  />
                </label>

                <label className={`check-pill ${network.insecureUpstream ? "checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={network.insecureUpstream}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, insecureUpstream: e.target.checked }))}
                  />
                  <span>Allow invalid or self-signed upstream TLS certificates</span>
                </label>
                <label className={`check-pill ${network.enableHttp2 ? "checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={network.enableHttp2 ?? false}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, enableHttp2: e.target.checked }))}
                  />
                  <span>Enable client/upstream HTTP/2 MITM (ALPN h2)</span>
                </label>
                <label className={`check-pill ${network.invisibleProxy ? "checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={network.invisibleProxy ?? false}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, invisibleProxy: e.target.checked }))}
                  />
                  <span>Invisible Proxy Mode (route non-proxy requests via Host / TLS SNI)</span>
                </label>
                <label className="field" style={{ maxWidth: 420 }}>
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
                <p className="dim" style={{ fontSize: 12 }}>
                  Applies across Proxy, Repeater, Intruder, and Active Scanner. Keep insecure TLS disabled unless testing self-signed targets.
                </p>

                <div className="row" style={{ gap: 10 }}>
                  <button className="primary" onClick={saveNetwork} disabled={proxyRunning || networkBusy}>
                    {networkBusy ? "Saving…" : "Apply Network Settings"}
                  </button>
                  {proxyRunning && <span className="dim">Stop the proxy before changing listener settings.</span>}
                </div>
                {networkError && <p className="err-text">{networkError}</p>}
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
                    <span className="dim">cURL Example</span>
                    <span className="mono">curl -x http://{network.listenerAddr} https://example.com</span>
                  </div>
                </div>
                <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
                  <input
                    className="mono"
                    style={{ width: 170 }}
                    placeholder="127.0.0.1:8081"
                    value={extraAddr}
                    onChange={(e) => setExtraAddr(e.target.value)}
                  />
                  <label className={`check-pill ${extraInvisible ? "checked" : ""}`}>
                    <input type="checkbox" checked={extraInvisible} onChange={(e) => setExtraInvisible(e.target.checked)} />
                    <span>Invisible</span>
                  </label>
                  <label className={`check-pill ${extraH2 ? "checked" : ""}`}>
                    <input type="checkbox" checked={extraH2} onChange={(e) => setExtraH2(e.target.checked)} />
                    <span>HTTP/2</span>
                  </label>
                  <button
                    onClick={async () => {
                      try {
                        await api.startExtraListener(extraAddr, extraInvisible, extraH2);
                        setExtraListeners(await api.getExtraListeners());
                        notify(`Listener started on ${extraAddr}`, "ok");
                      } catch (e: any) {
                        notify(String(e?.message ?? e), "error");
                      }
                    }}
                  >
                    + Start Listener
                  </button>
                </div>
                {extraListeners.length > 0 && (
                  <div className="split-v" style={{ gap: 6, marginTop: 8 }}>
                    {extraListeners.map((l) => (
                      <div key={l.addr} className="row" style={{ justifyContent: "space-between", background: "var(--bg-elev-2)", padding: "6px 10px", borderRadius: "var(--radius)" }}>
                        <span className="mono">{l.addr} {l.invisibleProxy ? "[Invisible]" : ""} {l.enableHttp2 ? "[H2]" : ""}</span>
                        <button className="danger" onClick={async () => { await api.stopExtraListener(l.addr); setExtraListeners(await api.getExtraListeners()); }}>
                          Stop
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          )}

          {category === "session" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Shared cookie jar</h3>
                <p className="dim">
                  Captures Set-Cookie headers across Proxy, Repeater, Intruder, and Scanner and injects matching cookies into outbound requests.
                </p>
                <div className="row wrap" style={{ gap: 10 }}>
                  <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={cookieJarEnabled}
                      onChange={async (e) => {
                        await api.setCookieJarEnabled(e.target.checked);
                        setCookieJarEnabled(e.target.checked);
                        notify(`Cookie Jar ${e.target.checked ? "enabled" : "disabled"}.`, "ok");
                      }}
                    />
                    <span>Enable Shared cookie jar</span>
                  </label>
                  <button onClick={() => api.getCookieJar().then(setCookies).catch(() => { })}>Refresh</button>
                  <button className="danger" disabled={cookies.length === 0} onClick={async () => { await api.clearCookieJar(); setCookies([]); }}>Clear All</button>
                </div>
                <div style={{ maxHeight: 240, overflow: "auto", marginTop: 8, border: "1px solid var(--border)", borderRadius: "var(--radius)" }}>
                  <table className="results-table">
                    <thead><tr><th>Domain</th><th>Name</th><th>Value</th><th>Path</th></tr></thead>
                    <tbody>
                      {cookies.map((c, idx) => (
                        <tr key={`${c.domain}-${c.name}-${idx}`}>
                          <td className="mono">{c.domain}</td>
                          <td className="mono">{c.name}</td>
                          <td className="mono dim" style={{ maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis" }}>{c.value}</td>
                          <td className="mono dim">{c.path || "/"}</td>
                        </tr>
                      ))}
                      {cookies.length === 0 && <tr><td colSpan={4} className="dim">No cookies stored in the session jar yet.</td></tr>}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="settings-section">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <h3>Session rules and macros</h3>
                  <div className="row" style={{ gap: 6 }}>
                    <button
                      onClick={() =>
                        setSessionRules((prev) => [
                          ...prev,
                          {
                            id: `rule-${Date.now()}`,
                            name: "Refresh Auth Token",
                            enabled: true,
                            tools: ["repeater", "intruder", "scanner"],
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
                        ])
                      }
                    >
                      + Add Rule
                    </button>
                    <button
                      className="primary"
                      onClick={async () => {
                        try {
                          await api.setSessionRules(sessionRules);
                          notify("Session rules saved with project.", "ok");
                        } catch (e: any) {
                          notify(String(e?.message ?? e), "error");
                        }
                      }}
                    >
                      Save Rules
                    </button>
                  </div>
                </div>
                <p className="dim">Automatically run multi-step macros before sending or upon HTTP 401/403 token expiration.</p>
                {sessionRules.map((rule, idx) => (
                  <div key={rule.id} className={`rule-card ${!rule.enabled ? "disabled-rule" : ""}`} style={{ flexDirection: "column", alignItems: "stretch" }}>
                    <div className="row wrap" style={{ gap: 8 }}>
                      <input type="checkbox" checked={rule.enabled} onChange={(e) => setSessionRules((p) => p.map((x, i) => (i === idx ? { ...x, enabled: e.target.checked } : x)))} />
                      <input value={rule.name} placeholder="Rule name" onChange={(e) => setSessionRules((p) => p.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))} />
                      <SelectMenu
                        ariaLabel="Session rule trigger"
                        value={rule.trigger}
                        options={[
                          { value: "before_send", label: "Before Send" },
                          { value: "on_status", label: "On Status (e.g. 401/403)" },
                        ]}
                        onChange={(val) => setSessionRules((p) => p.map((x, i) => (i === idx ? { ...x, trigger: val as "before_send" | "on_status" } : x)))}
                      />
                      <input className="mono" style={{ width: 140 }} placeholder="Host scope (blank=all)" value={rule.scopeHost || ""} onChange={(e) => setSessionRules((p) => p.map((x, i) => (i === idx ? { ...x, scopeHost: e.target.value } : x)))} />
                      <button
                        onClick={async () => {
                          try {
                            const updated = await api.runSessionMacro(rule.macro, "GET / HTTP/1.1\r\nHost: " + (rule.macro.steps[0]?.host || "example.com") + "\r\n\r\n");
                            setMacroTestOut(updated.updatedRaw || JSON.stringify(updated, null, 2));
                          } catch (e: any) {
                            notify(String(e?.message ?? e), "error");
                          }
                        }}
                      >
                        Test Macro
                      </button>
                      <button className="danger" onClick={() => setSessionRules((p) => p.filter((_, i) => i !== idx))}>Remove</button>
                    </div>
                    {rule.macro.steps.map((st, sIdx) => (
                      <div key={sIdx} className="row wrap" style={{ gap: 6 }}>
                        <SelectMenu
                          ariaLabel="Macro step scheme"
                          value={st.scheme}
                          options={[
                            { value: "https", label: "https" },
                            { value: "http", label: "http" },
                          ]}
                          onChange={(val) => setSessionRules((p) => p.map((x, i) => i === idx ? { ...x, macro: { steps: x.macro.steps.map((m, mi) => mi === sIdx ? { ...m, scheme: val } : m) } } : x))}
                        />
                        <input className="mono" style={{ width: 150 }} placeholder="Macro host" value={st.host} onChange={(e) => setSessionRules((p) => p.map((x, i) => i === idx ? { ...x, macro: { steps: x.macro.steps.map((m, mi) => mi === sIdx ? { ...m, host: e.target.value } : m) } } : x))} />
                        <SelectMenu
                          ariaLabel="Macro extract source"
                          value={st.extractType || "json"}
                          options={[
                            { value: "json", label: "Extract JSON" },
                            { value: "regex", label: "Extract Regex" },
                            { value: "header", label: "Extract Header" },
                            { value: "cookie", label: "Extract Cookie" },
                          ]}
                          onChange={(val) => setSessionRules((p) => p.map((x, i) => i === idx ? { ...x, macro: { steps: x.macro.steps.map((m, mi) => mi === sIdx ? { ...m, extractType: val as any } : m) } } : x))}
                        />
                        <input className="mono" style={{ width: 130 }} placeholder="Expr / key" value={st.extractExpr || ""} onChange={(e) => setSessionRules((p) => p.map((x, i) => i === idx ? { ...x, macro: { steps: x.macro.steps.map((m, mi) => mi === sIdx ? { ...m, extractExpr: e.target.value } : m) } } : x))} />
                        <SelectMenu
                          ariaLabel="Macro target injection"
                          value={st.targetType || "header"}
                          options={[
                            { value: "header", label: "Inject Header" },
                            { value: "cookie", label: "Inject Cookie" },
                            { value: "query", label: "Inject Query" },
                            { value: "body", label: "Inject Body" },
                          ]}
                          onChange={(val) => setSessionRules((p) => p.map((x, i) => i === idx ? { ...x, macro: { steps: x.macro.steps.map((m, mi) => mi === sIdx ? { ...m, targetType: val as any } : m) } } : x))}
                        />
                        <input className="mono grow" placeholder="Target header/param" value={st.targetKey || ""} onChange={(e) => setSessionRules((p) => p.map((x, i) => i === idx ? { ...x, macro: { steps: x.macro.steps.map((m, mi) => mi === sIdx ? { ...m, targetKey: e.target.value } : m) } } : x))} />
                      </div>
                    ))}
                  </div>
                ))}
                {macroTestOut && (
                  <pre className="mono" style={{ fontSize: 11.5, padding: 8, background: "var(--editor-bg)", borderRadius: "var(--radius)", border: "1px solid var(--border)", maxHeight: 140, overflow: "auto" }}>{macroTestOut}</pre>
                )}
              </section>
            </div>
          )}

          {category === "scan" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Project scan defaults</h3>
                <p className="dim">These defaults pre-fill new Active Scan jobs and persist inside saved projects.</p>
                {scanDefaults ? (
                  <div className="settings-form-grid">
                    <label className="field">
                      Request budget
                      <NumberStepper ariaLabel="Request budget" min={1} max={1000} value={scanDefaults.maxRequests} onChange={(v) => setScanDefaults({ ...scanDefaults, maxRequests: v })} />
                    </label>
                    <label className="field">
                      Max parameters
                      <NumberStepper ariaLabel="Max parameters" min={1} max={100} value={scanDefaults.maxParams} onChange={(v) => setScanDefaults({ ...scanDefaults, maxParams: v })} />
                    </label>
                    <label className="field">
                      Request delay (ms)
                      <NumberStepper ariaLabel="Request delay ms" min={0} max={5000} step={50} value={scanDefaults.rateLimitMs} onChange={(v) => setScanDefaults({ ...scanDefaults, rateLimitMs: v })} />
                    </label>
                    <label className="field">
                      Timing probe delay (ms)
                      <NumberStepper ariaLabel="Timing probe delay ms" min={500} max={10000} step={250} value={scanDefaults.timeDelayMs} onChange={(v) => setScanDefaults({ ...scanDefaults, timeDelayMs: v })} />
                    </label>
                    <label className="field">
                      Retained scan exchanges
                      <NumberStepper ariaLabel="Retained scan exchanges" min={50} max={25000} step={250} value={scanRetention} onChange={setScanRetention} />
                    </label>
                  </div>
                ) : (
                  <span className="dim">Loading scan settings…</span>
                )}
                {scanDefaults && (
                  <>
                    <div className="row wrap" style={{ gap: 10 }}>
                      <label className={`check-pill ${scanDefaults.aggressive ? "checked" : ""}`}>
                        <input type="checkbox" checked={scanDefaults.aggressive} onChange={(e) => setScanDefaults({ ...scanDefaults, aggressive: e.target.checked })} />
                        <span>Aggressive checks by default</span>
                      </label>
                      <label className={`check-pill ${scanDefaults.plus ? "checked" : ""}`}>
                        <input type="checkbox" checked={scanDefaults.plus} onChange={(e) => setScanDefaults({ ...scanDefaults, plus: e.target.checked })} />
                        <span>Extended checks (ActiveScan++)</span>
                      </label>
                    </div>
                    <div className="row">
                      <button
                        className="primary"
                        onClick={() =>
                          Promise.all([api.setScanDefaults(scanDefaults), api.setScanRetention(scanRetention)])
                            .then(([next, retention]) => {
                              setScanDefaults(next);
                              setScanRetention(retention);
                              notify("Scan settings saved with this project.", "ok");
                            })
                            .catch((e) => notify(String(e?.message ?? e), "error"))
                        }
                      >
                        Save Defaults
                      </button>
                    </div>
                  </>
                )}
              </section>
              <section className="settings-section">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <h3>Resource pools</h3>
                  <button
                    className="primary"
                    onClick={async () => {
                      try {
                        await api.setResourcePools(pools);
                        notify("Resource pools saved.", "ok");
                      } catch (e: any) {
                        notify(String(e?.message ?? e), "error");
                      }
                    }}
                  >
                    Save Pools
                  </button>
                </div>
                <p className="dim">Configure reusable request concurrency and RPS rate limits for Intruder and Scanner.</p>
                <div className="split-v" style={{ gap: 8 }}>
                  {pools.map((pool, idx) => (
                    <div key={pool.id} className="rule-card" style={{ gap: 12 }}>
                      <span className="mono" style={{ width: 90, fontWeight: 600 }}>{pool.name}</span>
                      <label className="row" style={{ gap: 6, fontSize: 12 }}>
                        <span className="dim">Concurrency</span>
                        <NumberStepper ariaLabel={`${pool.name} concurrency`} min={1} max={100} value={pool.concurrency} onChange={(v) => setPools((p) => p.map((x, i) => (i === idx ? { ...x, concurrency: v } : x)))} />
                      </label>
                      <label className="row" style={{ gap: 6, fontSize: 12 }}>
                        <span className="dim">Max RPS (0=∞)</span>
                        <NumberStepper ariaLabel={`${pool.name} RPS`} min={0} max={5000} step={5} value={pool.requestsPerSec} onChange={(v) => setPools((p) => p.map((x, i) => (i === idx ? { ...x, requestsPerSec: v } : x)))} />
                      </label>
                    </div>
                  ))}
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
                <div className="row wrap" style={{ gap: 8 }}>
                  {[
                    { id: "low-end", label: "Low memory (4–8 GB)" },
                    { id: "balanced", label: "Balanced (16 GB)" },
                    { id: "heavy", label: "High volume" },
                  ].map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className={perf?.preset === p.id ? "primary" : ""}
                      onClick={async () => {
                        try {
                          const next = await api.applyPerformancePreset(p.id);
                          setPerf(next);
                          setScanRetention(next.scanRetention);
                          if (p.id === "low-end") {
                            setAppearance(applyAppearanceSettings({ ...appearance, reducedEffects: true }));
                          } else if (appearance.reducedEffects) {
                            setAppearance(applyAppearanceSettings({ ...appearance, reducedEffects: false }));
                          }
                          api.getHistoryStats().then(setHistStats).catch(() => { });
                          notify(`Applied ${p.label} profile.`, "ok");
                        } catch (e: any) {
                          notify(String(e?.message ?? e), "error");
                        }
                      }}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                {perf && (
                  <>
                    <div className="settings-form-grid" style={{ marginTop: 8 }}>
                      <label className="field">
                        Max Proxy History flows
                        <NumberStepper ariaLabel="Max Proxy History flows" min={10000} max={500000} step={10000} value={perf.maxHistoryFlows} onChange={(v) => setPerf({ ...perf, preset: "custom", maxHistoryFlows: v })} />
                      </label>
                      <label className="field">
                        Uncompressed flows in memory
                        <NumberStepper ariaLabel="Hot RAM flows" min={200} max={20000} step={500} value={perf.hotHistoryFlows} onChange={(v) => setPerf({ ...perf, preset: "custom", hotHistoryFlows: v })} />
                      </label>
                      <label className="field">
                        Per-message capture cap (MiB)
                        <NumberStepper ariaLabel="Capture limit MiB" min={1} max={64} step={2} value={perf.maxCaptureMb} onChange={(v) => setPerf({ ...perf, preset: "custom", maxCaptureMb: v })} />
                      </label>
                      <label className="field">
                        Scanner probe retention
                        <NumberStepper ariaLabel="Scanner probe retention" min={50} max={25000} step={250} value={perf.scanRetention} onChange={(v) => setPerf({ ...perf, preset: "custom", scanRetention: v })} />
                      </label>
                      <label className="field">
                        Scanner activity log cap
                        <NumberStepper ariaLabel="Scanner activity log cap" min={200} max={5000} step={200} value={perf.scanActivityLimit} onChange={(v) => setPerf({ ...perf, preset: "custom", scanActivityLimit: v })} />
                      </label>
                      <label className="field">
                        Intruder raw inspection cache
                        <NumberStepper ariaLabel="Intruder raw cache" min={100} max={5000} step={100} value={perf.intruderFlowLimit} onChange={(v) => setPerf({ ...perf, preset: "custom", intruderFlowLimit: v })} />
                      </label>
                      <label className="field">
                        WebSocket frames / session
                        <NumberStepper ariaLabel="WebSocket frames limit" min={500} max={20000} step={500} value={perf.wsFrameLimit} onChange={(v) => setPerf({ ...perf, preset: "custom", wsFrameLimit: v })} />
                      </label>
                    </div>
                    <div className="row wrap" style={{ gap: 10, marginTop: 8 }}>
                      <label className={`check-pill ${perf.diskSpool ? "checked" : ""}`}>
                        <input type="checkbox" checked={perf.diskSpool} onChange={(e) => setPerf({ ...perf, preset: "custom", diskSpool: e.target.checked })} />
                        <span>Spool cold flow bodies to disk (recommended)</span>
                      </label>
                    </div>
                    <div className="row" style={{ marginTop: 10 }}>
                      <button
                        className="primary"
                        onClick={async () => {
                          try {
                            const saved = await api.setPerformanceSettings(perf);
                            setPerf(saved);
                            setScanRetention(saved.scanRetention);
                            api.getHistoryStats().then(setHistStats).catch(() => { });
                            notify("Performance & retention settings saved.", "ok");
                          } catch (e: any) {
                            notify(String(e?.message ?? e), "error");
                          }
                        }}
                      >
                        Save limits
                      </button>
                    </div>
                  </>
                )}
              </section>

              <section className="settings-section">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <h3>Engine resource usage</h3>
                  <button type="button" onClick={() => api.getHistoryStats().then(setHistStats).catch(() => { })}>Refresh</button>
                </div>
                <p className="dim">
                  Recent requests stay uncompressed in RAM for instant inspection. Older bodies are automatically gzip-compressed and spooled cleanly to disk while remaining searchable.
                </p>
                {histStats && (
                  <div className="settings-form-grid">
                    <div className="stat-box"><span className="dim">Captured flows</span><b className="mono">{histStats.total.toLocaleString("en-US")} / {histStats.maxFlows.toLocaleString("en-US")}</b></div>
                    <div className="stat-box"><span className="dim">In memory</span><b className="mono">{histStats.hotFlows.toLocaleString("en-US")}</b></div>
                    <div className="stat-box"><span className="dim">Compressed in RAM</span><b className="mono">{histStats.compressed.toLocaleString("en-US")}</b></div>
                    <div className="stat-box"><span className="dim">Stored on disk</span><b className="mono">{histStats.spooled.toLocaleString("en-US")} ({(histStats.spoolBytes / (1024 * 1024)).toFixed(2)} MiB)</b></div>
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
                <div className="row wrap" style={{ gap: 8 }}>
                  {(["small", "medium", "large", "xlarge"] as FontSize[]).map((sz) => (
                    <button
                      key={sz}
                      className={currentFontSize === sz ? "primary" : ""}
                      onClick={() => {
                        applyFontSize(sz);
                        setCurrentFontSize(sz);
                        notify(`Font scale set to ${FONT_SIZES[sz].label}`, "ok");
                      }}
                    >
                      {FONT_SIZES[sz].label}
                    </button>
                  ))}
                </div>
                <span className="dim" style={{ fontSize: 12 }}>
                  Shortcuts: <kbd>Ctrl</kbd> + <kbd>+</kbd> / <kbd>-</kbd> / <kbd>0</kbd>
                </span>
                <div className="split-v" style={{ gap: 10, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <h4>Interface customization</h4>
                    <button
                      onClick={() => {
                        const next = applyAppearanceSettings(DEFAULT_APPEARANCE);
                        setAppearance(next);
                        notify("Reset interface customization to defaults.", "ok");
                      }}
                    >
                      Reset Defaults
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
                    {appearance.interfaceStyle === "solid" && (
                      <label className="field">Surface finish
                        <SelectMenu
                          ariaLabel="Surface finish"
                          value={appearance.surfaceFinish}
                          options={Object.entries(SURFACE_FINISHES).map(([value, label]) => ({ value, label }))}
                          disabled={appearance.reducedEffects}
                          title={appearance.reducedEffects ? "Turn off Reduced Effects to apply Frosted or Deep blur" : undefined}
                          onChange={(val) => setAppearance(applyAppearanceSettings({ ...appearance, surfaceFinish: val as SurfaceFinish }))}
                        />
                      </label>
                    )}
                  </div>
                  <div className="field" style={{ gap: 6 }}>
                    <span className="dim" style={{ fontSize: 12 }}>Accent color</span>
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
                            <span style={{ width: 10, height: 10, borderRadius: "50%", background: swatch, display: "inline-block", flexShrink: 0, border: "1px solid rgba(255,255,255,0.4)" }} />
                            <span>{label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  <div className="appearance-options-grid">
                    <label className="field">Interface font
                      <SelectMenu
                        ariaLabel="Interface font"
                        value={appearance.uiFont}
                        options={(Object.keys(UI_FONTS) as UIFontKey[]).map((k) => ({ value: k, label: UI_FONTS[k].label }))}
                        onChange={(val) => setAppearance(applyAppearanceSettings({ ...appearance, uiFont: val as UIFontKey }))}
                      />
                    </label>
                    <label className="field">Text emphasis
                      <SelectMenu
                        ariaLabel="Text emphasis"
                        value={appearance.textEmphasis}
                        options={[
                          { value: "standard", label: "Standard" },
                          { value: "stronger", label: "Stronger weight and contrast" },
                        ]}
                        onChange={(value) => setAppearance(applyAppearanceSettings({
                          ...appearance,
                          textEmphasis: value as TextEmphasis,
                        }))}
                      />
                    </label>
                    <label className="field">Interface density
                      <SelectMenu
                        ariaLabel="UI density"
                        value={appearance.density}
                        options={(Object.keys(DENSITY_MODES) as DensityKey[]).map((k) => ({ value: k, label: DENSITY_MODES[k].label }))}
                        onChange={(val) => setAppearance(applyAppearanceSettings({ ...appearance, density: val as DensityKey }))}
                      />
                    </label>
                    <label className="field">Corner Style
                      <SelectMenu
                        ariaLabel="Corner style"
                        value={appearance.radius}
                        options={(Object.keys(RADIUS_MODES) as RadiusKey[]).map((k) => ({ value: k, label: RADIUS_MODES[k].label }))}
                        onChange={(val) => setAppearance(applyAppearanceSettings({ ...appearance, radius: val as RadiusKey }))}
                      />
                    </label>
                  </div>
                  <label className={`check-pill ${appearance.reducedEffects ? "checked" : ""}`} style={{ alignSelf: "flex-start" }}>
                    <ToggleSwitch
                      checked={Boolean(appearance.reducedEffects)}
                      onChange={(e) => setAppearance(applyAppearanceSettings({ ...appearance, reducedEffects: e.target.checked }))}
                    />
                    <span>Reduced Effects (Low-End Performance Mode — disables blur &amp; UI animations)</span>
                  </label>
                </div>
              </section>

              <section className="settings-section">
                <div className="row wrap">
                  <h3 className="grow">HTTP message editor</h3>
                  <button type="button" aria-label="Reset HTTP editor defaults" onClick={resetEditorSettings}>Reset defaults</button>
                </div>
                <div className="row wrap" style={{ gap: 12 }}>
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
                <div className="row wrap" style={{ gap: 10 }}>
                  <label className={`check-pill ${editor.wrap ? "checked" : ""}`}><ToggleSwitch checked={editor.wrap}
                    onChange={(e) => applyEditorSettings({ ...editor, wrap: e.target.checked })} /> Wrap long lines</label>
                </div>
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
                <div className="toolbar" role="group" aria-label="Preview message">
                  {(["Request", "Response"] as const).map((side) => (
                    <button type="button" key={side} aria-pressed={side === previewSide}
                      className={side === previewSide ? "primary" : ""} onClick={() => setPreviewSide(side)}>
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
                </section>
              </section>
            </div>
          )}

          {category === "shortcuts" && (
            <section className="settings-section">
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <h3 style={{ margin: 0 }}>Keyboard shortcuts</h3>
                <input
                  placeholder="Filter shortcuts…"
                  value={shortcutFilter}
                  onChange={(e) => setShortcutFilter(e.target.value)}
                  style={{ width: 220 }}
                />
              </div>

              <div className="shortcuts-grid">
                {filteredShortcuts.map((s) => (
                  <div key={s.label} className="shortcut-row">
                    <span>{s.label}</span>
                    <span className="shortcut-keys">
                      {s.keys.map((k) => (
                        <kbd key={k}>{k}</kbd>
                      ))}
                    </span>
                  </div>
                ))}
                {filteredShortcuts.length === 0 && (
                  <div className="dim" style={{ padding: "16px 0" }}>
                    No shortcuts matching "{shortcutFilter}".
                  </div>
                )}
              </div>
            </section>
          )}

          {category === "browser" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Managed browser</h3>
                <p className="dim">
                  Launches an isolated Chromium profile configured for the VEXAR proxy with local root CA trust pre-loaded.
                </p>
                <div className="row">
                  <button className="primary" disabled={browserBusy} onClick={openBrowser}>
                    <Icon name="globe" size={14} />
                    {browserBusy ? "Launching Browser…" : "Launch Sandboxed Browser"}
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
                  <ol className="steps" style={{ margin: "4px 0 0" }}>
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
