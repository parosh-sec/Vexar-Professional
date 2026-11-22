import { useEffect, useState } from "react";
import { api, CAInfo, copyText, NetworkSettings, on, ScopeConfig, SingleScanOptions, TrustStatus } from "../lib/api";
import { notify } from "../lib/toast";
import { ThemePicker } from "./ThemeToggle";
import { applyFontSize, FONT_SIZES, FontSize, getFontSize } from "../lib/theme";
import Icon, { IconName } from "./Icon";
import { SHORTCUTS } from "../lib/shortcuts";
import { applyEditorSettings, EDITOR_FONTS, EditorSettings, getEditorSettings } from "../lib/editorSettings";

function platformName(p?: string): string {
  if (p === "darwin") return "macOS";
  if (p === "linux") return "Linux";
  if (p === "windows") return "Windows";
  return "this computer";
}

type SettingsCategory = "cert" | "proxy" | "scope" | "scan" | "appearance" | "shortcuts" | "browser";

interface CategoryDef {
  key: SettingsCategory;
  label: string;
  icon: IconName;
  desc: string;
}

const CATEGORIES: CategoryDef[] = [
  { key: "cert", label: "Certificates", icon: "shield", desc: "Export and trust the proxy certificate" },
  { key: "proxy", label: "Proxy", icon: "globe", desc: "Listener address and upstream TLS" },
  { key: "scope", label: "Scope", icon: "shield", desc: "Target hosts and capture filter" },
  { key: "scan", label: "Scanning", icon: "search", desc: "Project scan defaults" },
  { key: "appearance", label: "Appearance", icon: "sun", desc: "Theme and editor text" },
  { key: "shortcuts", label: "Shortcuts", icon: "zap", desc: "Keyboard shortcuts" },
  { key: "browser", label: "Browser", icon: "terminal", desc: "Browser and extension setup" },
];

export default function SettingsView() {
  const [category, setCategory] = useState<SettingsCategory>("cert");
  const [ca, setCa] = useState("");
  const [info, setInfo] = useState<CAInfo | null>(null);
  const [copied, setCopied] = useState(false);
  const [browserMsg, setBrowserMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [extDir, setExtDir] = useState("");
  const [extErr, setExtErr] = useState("");
  const [shortcutFilter, setShortcutFilter] = useState("");
  const [currentFontSize, setCurrentFontSize] = useState<FontSize>(getFontSize());
  const [editor, setEditor] = useState<EditorSettings>(getEditorSettings());
  const [scanDefaults, setScanDefaults] = useState<SingleScanOptions | null>(null);
  const [scanRetention, setScanRetention] = useState(500);

  // Scope configuration state
  const [scope, setScopeState] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [newTarget, setNewTarget] = useState("");

  // Proxy status
  const [network, setNetwork] = useState<NetworkSettings>({ listenerAddr: "127.0.0.1:8080", insecureUpstream: false });
  const [proxyRunning, setProxyRunning] = useState(false);
  const [networkBusy, setNetworkBusy] = useState(false);
  const [networkError, setNetworkError] = useState("");

  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustBusy, setTrustBusy] = useState(false);
  const [caMsg, setCaMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const platform = platformName(trust?.platform);

  useEffect(() => {
    api.getTrustStatus().then(setTrust).catch(() => setTrust(null));
    api.getRootCA().then(setCa).catch(() => setCa(""));
    api.getCAInfo().then(setInfo).catch(() => setInfo(null));
    api.getScope().then(setScopeState).catch(() => {});
    api.getNetworkSettings().then(setNetwork).catch(() => {});
    api.getScanDefaults().then(setScanDefaults).catch(() => {});
    api.getScanRetention().then(setScanRetention).catch(() => {});
    api.getStatus().then((s) => setProxyRunning(s.running)).catch(() => {});

    const offTrust = on("trust:status", (t: TrustStatus) => setTrust(t));
    const offScope = on("scope:changed", (s: ScopeConfig) => setScopeState(s));
    const offProxy = on("proxy:status", (s: { running: boolean }) => setProxyRunning(s.running));
    const offProject = on("project:loaded", () => { api.getScanDefaults().then(setScanDefaults).catch(() => {}); api.getScanRetention().then(setScanRetention).catch(() => {}); });
    return () => {
      offTrust();
      offScope();
      offProxy();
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
      api.getTrustStatus().then(setTrust).catch(() => {});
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

  const updateEditor = (next: EditorSettings) => {
    setEditor(next);
    applyEditorSettings(next);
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
      !confirm(
        "Regenerate the VEXAR Root Certificate Authority?\n\nWarning: This generates a new private key and root certificate. All previously signed certificates will become untrusted, and you will need to re-install/trust the new root CA in your browser and operating system.\n\nAre you sure you want to proceed?"
      )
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
    try {
      const name = await api.openBrowser();
      setBrowserMsg({ ok: true, text: `Opened ${name}. It starts on http://vexar/, which confirms routing.` });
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

  // Target scope handlers
  const toggleScopeEnabled = async () => {
    const updated = { ...scope, enabled: !scope?.enabled, hosts: targetHosts };
    setScopeState(updated);
    await api.setScope(updated);
    notify(
      updated.enabled
        ? "Scope filter enabled: proxy will only record traffic matching target hosts."
        : "Scope filter disabled: proxy records all traffic.",
      "ok"
    );
  };

  const targetHosts = scope?.hosts || [];

  const addTargetHost = async () => {
    const t = newTarget.trim();
    if (!t) return;
    if (targetHosts.includes(t)) {
      notify(`Target "${t}" is already in scope.`, "warn");
      return;
    }
    try {
      const next = await api.addTarget(t);
      setScopeState(next);
      setNewTarget("");
      notify(`Added "${t}" to target scope.`, "ok");
    } catch (e: any) {
      notify(`Failed to add target: ${e?.message ?? e}`, "error");
    }
  };

  const removeTargetHost = async (hostToRemove: string) => {
    const updatedHosts = targetHosts.filter((h) => h !== hostToRemove);
    const updated = { ...scope, hosts: updatedHosts };
    setScopeState(updated);
    await api.setScope(updated);
    notify(`Removed "${hostToRemove}" from target scope.`, "ok");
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
      {/* Left Sidebar Navigation */}
      <aside className="settings-sidebar">
        <div className="settings-sidebar-header">Settings & Configuration</div>
        {CATEGORIES.map((c) => (
          <button
            key={c.key}
            className={`settings-nav-btn ${category === c.key ? "active" : ""}`}
            onClick={() => setCategory(c.key)}
          >
            <Icon name={c.icon} size={15} />
            <span>{c.label}</span>
          </button>
        ))}
      </aside>

      {/* Right Content Pane */}
      <main className="settings-content">
        {/* Category: Root CA & Certificates */}
        {category === "cert" && (
          <>
            <div className="settings-card">
              <h3>VEXAR Root Certificate Authority (CA)</h3>
              <p className="dim" style={{ margin: 0 }}>
                VEXAR generates a completely independent, unique root certificate authority to intercept and inspect TLS/HTTPS traffic.
                The private signing key is securely generated and kept strictly in <span className="mono">~/.vexar</span>.
              </p>

              {trust && (
                <div
                  className="row"
                  style={{
                    padding: "10px 14px",
                    borderRadius: "var(--radius)",
                    background: trust.trusted ? "var(--ok-subtle)" : "var(--warn-subtle)",
                    border: `1px solid ${trust.trusted ? "var(--ok)" : "var(--warn)"}`,
                    gap: 8,
                  }}
                >
                  <span className={`status-dot ${trust.trusted ? "on" : ""}`} />
                  <span style={{ fontWeight: 500 }}>
                    {trust.trusted
                      ? "This computer trusts VEXAR's Root CA. HTTPS interception is active and verified."
                      : "Not trusted by this computer yet. HTTPS sites will show certificate warnings in native browsers."}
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

              <div className="row wrap" style={{ gap: 8, marginTop: 4 }}>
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
                  Export to file…
                </button>
                <button onClick={() => copy(ca, "PEM certificate")} disabled={!ca}>
                  <Icon name="copy" size={13} />
                  {copied ? "Copied!" : "Copy PEM"}
                </button>
                <button
                  className="danger"
                  onClick={handleRegenerate}
                  title="Generate a brand-new root CA and private signing key"
                >
                  <Icon name="replace" size={13} />
                  Regenerate Root CA
                </button>
              </div>

              {caMsg && <p className={caMsg.ok ? "ok-text" : "err-text"}>{caMsg.text}</p>}

              <details style={{ marginTop: 8 }}>
                <summary className="dim" style={{ cursor: "pointer", fontWeight: 600 }}>
                  Show Raw Certificate PEM
                </summary>
                <textarea
                  className="payloads mono"
                  style={{ minHeight: 160, marginTop: 8, width: "100%" }}
                  readOnly
                  value={ca}
                />
              </details>
            </div>
          </>
        )}

        {/* Category: Proxy & Listeners */}
        {category === "proxy" && (
          <>
            <div className="settings-card">
              <h3>Proxy Listener Configuration</h3>
              <p className="dim" style={{ margin: 0 }}>
                Configure local intercepting proxy endpoints. By default, VEXAR listens on loopback <span className="mono">127.0.0.1:8080</span>.
              </p>

              <div className="row" style={{ gap: 12, alignItems: "center" }}>
                <label className="field">
                  Listener Binding
                  <input
                    value={network.listenerAddr}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, listenerAddr: e.target.value }))}
                    style={{ width: 180, fontFamily: "var(--mono)" }}
                  />
                </label>
              </div>

              <label className="row" style={{ gap: 8 }}>
                <input
                  type="checkbox"
                  checked={network.insecureUpstream}
                  onChange={(e) => setNetwork((prev) => ({ ...prev, insecureUpstream: e.target.checked }))}
                />
                Allow invalid upstream TLS certificates
              </label>
              <p className="dim" style={{ margin: 0, fontSize: 12 }}>
                Applies to proxy, Repeater, Intruder and active scans. Leave off to verify server certificates.
              </p>
              <div className="row" style={{ gap: 8 }}>
                <button className="primary" onClick={saveNetwork} disabled={proxyRunning || networkBusy}>
                  {networkBusy ? "Saving…" : "Apply network settings"}
                </button>
                {proxyRunning && <span className="dim">Stop the proxy before applying changes.</span>}
              </div>
              {networkError && <p className="err-text">{networkError}</p>}

              <h4>Manual Browser / System Setup</h4>
              <div className="callout" style={{ fontSize: 12 }}>
                To route third-party tools, cURL, or phones through VEXAR:
                <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                  <li>Listener: <span className="mono">{network.listenerAddr}</span></li>
                  <li>HTTPS Proxy: Same as HTTP</li>
                </ul>
              </div>
            </div>
          </>
        )}

        {/* Category: Target Scope */}
        {category === "scope" && (
          <>
            <div className="settings-card">
              <h3>Target Scope Definition</h3>
              <p className="dim" style={{ margin: 0 }}>
                Target scope limits testing activities (Active Scans, Site Scans, AI interactions) strictly to hosts you own or are authorized to test.
              </p>

              <label className="row" style={{ cursor: "pointer", gap: 8, padding: "8px 0" }}>
                <input
                  type="checkbox"
                  className="hist-checkbox"
                  checked={!!scope?.enabled}
                  onChange={toggleScopeEnabled}
                />
                <div>
                  <b>Limit Proxy Recording to In-Scope Targets</b>
                  <div className="dim" style={{ fontSize: 12 }}>
                    When enabled, out-of-scope traffic is forwarded transparently but not recorded into Proxy History or Site Map.
                  </div>
                </div>
              </label>

              <h4>In-Scope Target Hosts</h4>
              <div className="row" style={{ gap: 8 }}>
                <input
                  className="grow mono"
                  placeholder="e.g. example.com, *.target.com, api.service.io"
                  value={newTarget}
                  onChange={(e) => setNewTarget(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") addTargetHost();
                  }}
                />
                <button className="primary" onClick={addTargetHost}>
                  <Icon name="shield" size={13} />
                  Add Target
                </button>
              </div>

              <div
                style={{
                  border: "1px solid var(--border)",
                  borderRadius: "var(--radius)",
                  overflow: "hidden",
                  marginTop: 4,
                }}
              >
                <table className="race-table">
                  <thead>
                    <tr>
                      <th style={{ width: 40 }}>#</th>
                      <th>Target Pattern</th>
                      <th>Match Type</th>
                      <th style={{ width: 80, textAlign: "right" }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {targetHosts.map((h, i) => (
                      <tr key={h}>
                        <td className="dim">{i + 1}</td>
                        <td className="mono" style={{ fontWeight: 600 }}>{h}</td>
                        <td className="dim">
                          {h.startsWith("*.") ? "Wildcard subdomain" : "Domain & subdomains"}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <button
                            className="danger"
                            style={{ padding: "2px 8px", fontSize: 11 }}
                            onClick={() => removeTargetHost(h)}
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                    {targetHosts.length === 0 && (
                      <tr>
                        <td colSpan={4} className="dim" style={{ textAlign: "center", padding: "16px 0" }}>
                          No targets configured. All proxied traffic is currently treated as in-scope.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <div className="callout" style={{ fontSize: 12 }}>
                <b>Scope Wildcard Tips:</b>
                <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                  <li><span className="mono">example.com</span> matches <span className="mono">example.com</span> and any subdomain like <span className="mono">api.example.com</span>.</li>
                  <li><span className="mono">*.example.com</span> matches subdomains only.</li>
                </ul>
              </div>
            </div>
          </>
        )}

        {category === "scan" && (
          <div className="settings-card">
            <h3>Project Scan Defaults</h3>
            <p className="dim">These settings fill new request scans and are saved with the project.</p>
            {scanDefaults ? <div className="scan-options row wrap">
              <label>Request budget <input type="number" min="1" max="1000" value={scanDefaults.maxRequests} onChange={(e) => setScanDefaults({ ...scanDefaults, maxRequests: Number(e.target.value) })} /></label>
              <label>Max parameters <input type="number" min="1" max="100" value={scanDefaults.maxParams} onChange={(e) => setScanDefaults({ ...scanDefaults, maxParams: Number(e.target.value) })} /></label>
              <label>Delay between requests (ms) <input type="number" min="0" max="5000" value={scanDefaults.rateLimitMs} onChange={(e) => setScanDefaults({ ...scanDefaults, rateLimitMs: Number(e.target.value) })} /></label>
              <label>Timing probe delay (ms) <input type="number" min="500" max="10000" value={scanDefaults.timeDelayMs} onChange={(e) => setScanDefaults({ ...scanDefaults, timeDelayMs: Number(e.target.value) })} /></label>
              <label>Retained scan exchanges <input type="number" min="50" max="500" value={scanRetention} onChange={(e) => setScanRetention(Number(e.target.value))} /></label>
              <label><input type="checkbox" checked={scanDefaults.aggressive} onChange={(e) => setScanDefaults({ ...scanDefaults, aggressive: e.target.checked })} /> Aggressive checks</label>
              <label><input type="checkbox" checked={scanDefaults.plus} onChange={(e) => setScanDefaults({ ...scanDefaults, plus: e.target.checked })} /> Extended checks</label>
              <button className="primary" onClick={() => Promise.all([api.setScanDefaults(scanDefaults), api.setScanRetention(scanRetention)]).then(([next, retention]) => { setScanDefaults(next); setScanRetention(retention); notify("Scan settings saved with this project.", "ok"); }).catch((e) => notify(String(e?.message ?? e), "error"))}>Save Defaults</button>
            </div> : <span className="dim">Loading scan settings…</span>}
          </div>
        )}

        {/* Category: Appearance & Themes */}
        {category === "appearance" && (
          <>
            <div className="settings-card">
              <h3>Visual Theme & Palette</h3>
              <p className="dim" style={{ margin: "0 0 12px" }}>
                Select your preferred theme. <b>System</b> dynamically syncs with your desktop OS preference.
              </p>
              <ThemePicker />

              <h4 style={{ marginTop: 22 }}>Interface Font Size & UI Scale</h4>
              <p className="dim" style={{ margin: "0 0 10px", fontSize: 12 }}>
                Adjust application font sizing and information density. Shortcuts: <kbd>Ctrl</kbd> + <kbd>+</kbd> / <kbd>-</kbd> / <kbd>0</kbd>.
              </p>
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

              <h4 style={{ marginTop: 22 }}>HTTP message editor</h4>
              <div className="row wrap" style={{ gap: 12 }}>
                <label className="field">Font
                  <select value={editor.fontFamily} onChange={(e) => updateEditor({ ...editor, fontFamily: e.target.value })}>
                    {EDITOR_FONTS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
                  </select>
                </label>
                <label className="field">Size
                  <input type="number" min={10} max={22} value={editor.fontSize}
                    onChange={(e) => updateEditor({ ...editor, fontSize: Math.min(22, Math.max(10, Number(e.target.value) || 12)) })} />
                </label>
                <label className="field">Line spacing
                  <select value={editor.lineHeight} onChange={(e) => updateEditor({ ...editor, lineHeight: Number(e.target.value) })}>
                    <option value={1.3}>Compact</option><option value={1.5}>Standard</option><option value={1.75}>Spacious</option>
                  </select>
                </label>
                <label className="field">Tab width
                  <select value={editor.tabSize} onChange={(e) => updateEditor({ ...editor, tabSize: Number(e.target.value) })}>
                    <option value={2}>2</option><option value={4}>4</option><option value={8}>8</option>
                  </select>
                </label>
              </div>
              <div className="row wrap" style={{ gap: 18 }}>
                <label className="row"><input type="checkbox" checked={editor.wrap}
                  onChange={(e) => updateEditor({ ...editor, wrap: e.target.checked })} /> Wrap long lines</label>
                <label className="row"><input type="checkbox" checked={editor.syntaxColors}
                  onChange={(e) => updateEditor({ ...editor, syntaxColors: e.target.checked })} /> Syntax colors</label>
              </div>
              <pre className="editor-settings-preview">GET /api/items?id=7 HTTP/1.1{"\n"}Host: example.com{"\n"}Accept: application/json</pre>
            </div>
          </>
        )}

        {/* Category: Keyboard Shortcuts */}
        {category === "shortcuts" && (
          <>
            <div className="settings-card">
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <div>
                  <h3 style={{ margin: 0 }}>Global Keyboard Shortcuts</h3>
                  <p className="dim" style={{ margin: "4px 0 0", fontSize: 12 }}>
                    Speed up navigation and workflows with desktop hotkeys.
                  </p>
                </div>
                <input
                  placeholder="Filter shortcuts…"
                  value={shortcutFilter}
                  onChange={(e) => setShortcutFilter(e.target.value)}
                  style={{ width: 180 }}
                />
              </div>

              <div
                style={{
                  border: "1px solid var(--border)",
                  borderRadius: "var(--radius)",
                  overflow: "hidden",
                  marginTop: 8,
                }}
              >
                {filteredShortcuts.map((s) => (
                  <div
                    key={s.label}
                    className="row"
                    style={{
                      justifyContent: "space-between",
                      padding: "8px 12px",
                      borderBottom: "1px solid var(--border-subtle)",
                      fontSize: 12,
                    }}
                  >
                    <span>{s.label}</span>
                    <span className="shortcut-keys">
                      {s.keys.map((k) => (
                        <kbd key={k}>{k}</kbd>
                      ))}
                    </span>
                  </div>
                ))}
                {filteredShortcuts.length === 0 && (
                  <div className="dim" style={{ textAlign: "center", padding: "16px 0" }}>
                    No shortcuts matching “{shortcutFilter}”.
                  </div>
                )}
              </div>
            </div>
          </>
        )}

        {/* Category: Browser & Extensions */}
        {category === "browser" && (
          <>
            <div className="settings-card">
              <h3>Pre-Configured Sandboxed Browser</h3>
              <p className="dim" style={{ margin: 0 }}>
                VEXAR can launch an isolated Chrome, Edge, or Brave instance pre-configured to route through the local proxy.
                HTTPS interception works immediately without requiring certificate installation into your OS trust store.
              </p>
              <div className="row" style={{ gap: 8 }}>
                <button className="primary" onClick={openBrowser}>
                  <Icon name="globe" size={13} />
                  Launch Sandboxed Browser
                </button>
              </div>
              {browserMsg && (
                <p className={browserMsg.ok ? "ok-text" : "err-text"} style={{ margin: 0 }}>
                  {browserMsg.text}
                </p>
              )}

              <h4 style={{ marginTop: 12 }}>VEXAR Helper Extension</h4>
              <p className="dim" style={{ margin: 0 }}>
                Export the bundled browser extension to easily toggle proxy routing directly inside your personal browser.
              </p>
              <div className="row" style={{ gap: 8 }}>
                <button onClick={getExtension}>
                  <Icon name="download" size={13} />
                  Export Extension Files
                </button>
              </div>
              {extErr && <p className="err-text" style={{ margin: 0 }}>{extErr}</p>}
              {extDir && (
                <ol className="steps" style={{ margin: "4px 0 0" }}>
                  <li>Open <span className="mono">chrome://extensions</span> (or <span className="mono">edge://extensions</span>).</li>
                  <li>Enable the <b>Developer mode</b> toggle in the top right.</li>
                  <li>Click <b>Load unpacked</b> and select <span className="mono">{extDir}</span>.</li>
                </ol>
              )}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
