import { useEffect, useState, useSyncExternalStore } from "react";
import { api, CAInfo, copyText, ExtraListenerView, HistoryStats, NetworkSettings, on, PerformanceSettings, ResourcePoolSpec, SessionRule, SingleScanOptions, StoredCookie, TrustStatus } from "../lib/api";
import { notify } from "../lib/toast";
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
import CheckPill from "./CheckPill";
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
                          onClick={() => copy(info.fingerprint, "Fingerprint")}
                        >
                          <Icon name="copy" size={13} />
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
                <div className="row row-bet">
                  <h3 className="m0">Certificate PEM</h3>
                  <button onClick={() => copy(ca, "PEM certificate")} disabled={!ca}>
                    <Icon name="copy" size={13} /> Copy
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

                <label className="field maw360">
                  Upstream Proxy (Optional)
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
                  Applies across Proxy, Repeater, Intruder, and Active Scanner. Keep insecure TLS disabled unless testing self-signed targets.
                </p>

                <div className="row g10">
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
                <div className="row wrap g8 mt12">
                  <input className="mono w170" placeholder="127.0.0.1:8081" value={extraAddr} onChange={(e) => setExtraAddr(e.target.value)} />
                  <CheckPill label="Invisible" checked={extraInvisible} onChange={setExtraInvisible} />
                  <CheckPill label="HTTP/2" checked={extraH2} onChange={setExtraH2} />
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
                  <div className="split-v g6 mt8">
                    {extraListeners.map((l) => (
                      <div key={l.addr} className="row row-bet bg-e2 p6-10 br4">
                        <span className="mono">{l.addr} {l.invisibleProxy ? "[Invisible]" : ""} {l.enableHttp2 ? "[H2]" : ""}</span>
                        <button className="danger" onClick={async () => { await api.stopExtraListener(l.addr); setExtraListeners(await api.getExtraListeners()); }}>
                          Stop
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="settings-section">
                <div className="row row-bet">
                  <h3 className="m0">Client certificates (mTLS)</h3>
                  <button
                    type="button"
                    onClick={() => setNetwork((p) => ({ ...p, clientCerts: [...(p.clientCerts || []), { hostPattern: "*", certPem: "", keyPem: "" }] }))}
                  >
                    + Add Client Cert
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
                        const inp = document.createElement("input");
                        inp.type = "file";
                        inp.accept = ".pem,.crt,.cer,.key";
                        inp.onchange = () => {
                          const f = inp.files?.[0];
                          if (!f) return;
                          const r = new FileReader();
                          r.onload = (ev) => patchCert({ [field]: String(ev.target?.result || "") });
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
                            <textarea rows={3} className="mono fs11 p6" placeholder="-----BEGIN CERTIFICATE-----" value={cc.certPem} onChange={(e) => patchCert({ certPem: e.target.value })} />
                            <textarea rows={3} className="mono fs11 p6" placeholder="-----BEGIN PRIVATE KEY-----" value={cc.keyPem} onChange={(e) => patchCert({ keyPem: e.target.value })} />
                          </div>
                        </div>
                      );
                    })}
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
                <div className="row wrap g10">
                  <label className="row g8 cp">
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
                  <h3>Session rules and macros</h3>
                  <div className="row g6">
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
                {sessionRules.map((rule, idx) => {
                  const patchRule = (patch: Partial<SessionRule>) =>
                    setSessionRules((p) => p.map((x, i) => (i === idx ? { ...x, ...patch } : x)));
                  const patchStep = (sIdx: number, patch: Partial<SessionRule["macro"]["steps"][number]>) =>
                    patchRule({ macro: { steps: rule.macro.steps.map((m, mi) => (mi === sIdx ? { ...m, ...patch } : m)) } });
                  return (
                    <div key={rule.id} className={`rule-card col ${!rule.enabled ? "disabled-rule" : ""}`} style={{ alignItems: "stretch" }}>
                      <div className="row wrap">
                        <input type="checkbox" checked={rule.enabled} onChange={(e) => patchRule({ enabled: e.target.checked })} />
                        <input value={rule.name} placeholder="Rule name" onChange={(e) => patchRule({ name: e.target.value })} />
                        <SelectMenu ariaLabel="Session rule trigger" value={rule.trigger} options={TRIGGER_OPTIONS} onChange={(val) => patchRule({ trigger: val as "before_send" | "on_status" })} />
                        <input className="mono" style={{ width: 140 }} placeholder="Host scope (blank=all)" value={rule.scopeHost || ""} onChange={(e) => patchRule({ scopeHost: e.target.value })} />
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
                        <div key={sIdx} className="row wrap g6">
                          <SelectMenu ariaLabel="Macro step scheme" value={st.scheme} options={SCHEME_OPTIONS} onChange={(val) => patchStep(sIdx, { scheme: val })} />
                          <input className="mono" style={{ width: 150 }} placeholder="Macro host" value={st.host} onChange={(e) => patchStep(sIdx, { host: e.target.value })} />
                          <SelectMenu ariaLabel="Macro extract source" value={st.extractType || "json"} options={MACRO_EXTRACT_OPTIONS} onChange={(val) => patchStep(sIdx, { extractType: val as any })} />
                          <input className="mono" style={{ width: 130 }} placeholder="Expr / key" value={st.extractExpr || ""} onChange={(e) => patchStep(sIdx, { extractExpr: e.target.value })} />
                          <SelectMenu ariaLabel="Macro target injection" value={st.targetType || "header"} options={MACRO_TARGET_OPTIONS} onChange={(val) => patchStep(sIdx, { targetType: val as any })} />
                          <input className="mono grow" placeholder="Target header/param" value={st.targetKey || ""} onChange={(e) => patchStep(sIdx, { targetKey: e.target.value })} />
                        </div>
                      ))}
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
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Project scan defaults</h3>
                <p className="dim">These defaults pre-fill new Active Scan jobs and persist inside saved projects.</p>
                {scanDefaults ? (
                  <div className="settings-form-grid">
                    {([
                      ["Request budget", 1, 1000, 1, scanDefaults.maxRequests, (v: number) => setScanDefaults({ ...scanDefaults, maxRequests: v }), "Request budget"],
                      ["Max parameters", 1, 100, 1, scanDefaults.maxParams, (v: number) => setScanDefaults({ ...scanDefaults, maxParams: v }), "Max parameters"],
                      ["Request delay (ms)", 0, 5000, 50, scanDefaults.rateLimitMs, (v: number) => setScanDefaults({ ...scanDefaults, rateLimitMs: v }), "Request delay ms"],
                      ["Timing probe delay (ms)", 500, 10000, 250, scanDefaults.timeDelayMs, (v: number) => setScanDefaults({ ...scanDefaults, timeDelayMs: v }), "Timing probe delay ms"],
                      ["Retained scan exchanges", 50, 25000, 250, scanRetention, setScanRetention, "Retained scan exchanges"],
                    ] as [string, number, number, number, number, (v: number) => void, string][]).map(([label, min, max, step, val, onChange, aria]) => (
                      <label key={label} className="field">
                        {label}
                        <NumberStepper ariaLabel={aria} min={min} max={max} step={step} value={val} onChange={onChange} />
                      </label>
                    ))}
                  </div>
                ) : (
                  <span className="dim">Loading scan settings…</span>
                )}
                {scanDefaults && (
                  <>
                    <div className="row wrap g10">
                      <CheckPill label="Aggressive checks by default" checked={scanDefaults.aggressive} onChange={(v) => setScanDefaults({ ...scanDefaults, aggressive: v })} />
                      <CheckPill label="Extended checks (ActiveScan++)" checked={scanDefaults.plus} onChange={(v) => setScanDefaults({ ...scanDefaults, plus: v })} />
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
                <div className="row row-bet">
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
                <div className="split-v g8">
                  {pools.map((pool, idx) => (
                    <div key={pool.id} className="rule-card g12">
                      <span className="mono fw6" style={{ width: 90 }}>{pool.name}</span>
                      <label className="row g6 fs12">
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
                    <div className="settings-form-grid mt8">
                      {([
                        ["Max Proxy History flows", "Max Proxy History flows", 10000, 500000, 10000, "maxHistoryFlows"],
                        ["Uncompressed flows in memory", "Hot RAM flows", 200, 20000, 500, "hotHistoryFlows"],
                        ["Per-message capture cap (MiB)", "Capture limit MiB", 1, 64, 2, "maxCaptureMb"],
                        ["Scanner probe retention", "Scanner probe retention", 50, 25000, 250, "scanRetention"],
                        ["Scanner activity log cap", "Scanner activity log cap", 200, 5000, 200, "scanActivityLimit"],
                        ["Intruder raw inspection cache", "Intruder raw cache", 100, 5000, 100, "intruderFlowLimit"],
                        ["WebSocket frames / session", "WebSocket frames limit", 500, 20000, 500, "wsFrameLimit"],
                      ] as [string, string, number, number, number, "maxHistoryFlows" | "hotHistoryFlows" | "maxCaptureMb" | "scanRetention" | "scanActivityLimit" | "intruderFlowLimit" | "wsFrameLimit"][]).map(([label, aria, min, max, step, key]) => (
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
                <div className="row wrap">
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
                  <CheckPill toggle className="as-fs" label="Reduced Effects (Low-End Performance Mode — disables blur & UI animations)" checked={Boolean(appearance.reducedEffects)} onChange={(v) => setAppearance(applyAppearanceSettings({ ...appearance, reducedEffects: v }))} />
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
                <div className="row wrap g10">
                  <CheckPill toggle label="Wrap long lines" checked={editor.wrap} onChange={(v) => applyEditorSettings({ ...editor, wrap: v })} />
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
              <div className="row row-bet">
                <h3 className="m0">Keyboard shortcuts</h3>
                <input
                  placeholder="Filter shortcuts…"
                  value={shortcutFilter}
                  onChange={(e) => setShortcutFilter(e.target.value)}
                  className="w220"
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
