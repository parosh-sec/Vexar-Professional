import { useEffect, useState } from "react";
import { api, CAInfo, copyText, NetworkSettings, on, SingleScanOptions, TrustStatus } from "../lib/api";
import { notify } from "../lib/toast";
import { ThemePicker } from "./ThemeToggle";
import { applyFontSize, FONT_SIZES, FontSize, getFontSize } from "../lib/theme";
import Icon, { IconName } from "./Icon";
import { SHORTCUTS } from "../lib/shortcuts";
import { applyEditorSettings, EDITOR_FONTS, EditorSettings, getEditorSettings } from "../lib/editorSettings";
import ScopeEditor from "./ScopeEditor";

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
}

const CATEGORIES: CategoryDef[] = [
  { key: "cert", label: "Certificates", icon: "shield" },
  { key: "proxy", label: "Proxy", icon: "globe" },
  { key: "scope", label: "Scope", icon: "filter" },
  { key: "scan", label: "Scanning", icon: "search" },
  { key: "appearance", label: "Appearance", icon: "sun" },
  { key: "shortcuts", label: "Shortcuts", icon: "zap" },
  { key: "browser", label: "Browser", icon: "terminal" },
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
    api.getNetworkSettings().then(setNetwork).catch(() => {});
    api.getScanDefaults().then(setScanDefaults).catch(() => {});
    api.getScanRetention().then(setScanRetention).catch(() => {});
    api.getStatus().then((s) => setProxyRunning(s.running)).catch(() => {});

    const offTrust = on("trust:status", (t: TrustStatus) => setTrust(t));
    const offProxy = on("proxy:status", (s: { running: boolean }) => setProxyRunning(s.running));
    const offProject = on("project:loaded", () => {
      api.getScanDefaults().then(setScanDefaults).catch(() => {});
      api.getScanRetention().then(setScanRetention).catch(() => {});
    });
    return () => {
      offTrust();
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
                <h3>Root Certificate Authority</h3>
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
                  style={{ minHeight: 280, width: "100%", resize: "none", padding: 12, background: "var(--editor-bg)" }}
                  readOnly
                  value={ca}
                />
              </section>
            </div>
          )}

          {category === "proxy" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Proxy Listener & Upstream TLS</h3>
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

                <label className="row" style={{ gap: 8, cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={network.insecureUpstream}
                    onChange={(e) => setNetwork((prev) => ({ ...prev, insecureUpstream: e.target.checked }))}
                  />
                  <span>Allow invalid or self-signed upstream TLS certificates</span>
                </label>
                <p className="dim" style={{ fontSize: 12 }}>
                  Applies across Proxy, Repeater, Intruder, and Active Scanner. Keep disabled to verify target certificates.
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
                <h3>Client Proxy Routing</h3>
                <p className="dim">
                  Point external HTTP clients, mobile devices, or command-line tools at the active listener.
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
              </section>
            </div>
          )}

          {category === "scan" && (
            <section className="settings-section">
              <h3>Project Scan Defaults</h3>
              <p className="dim">These defaults pre-fill new Active Scan jobs and persist inside saved projects.</p>
              {scanDefaults ? (
                <div className="settings-form-grid">
                  <label className="field">
                    Request budget
                    <input type="number" min="1" max="1000" value={scanDefaults.maxRequests} onChange={(e) => setScanDefaults({ ...scanDefaults, maxRequests: Number(e.target.value) })} />
                  </label>
                  <label className="field">
                    Max parameters
                    <input type="number" min="1" max="100" value={scanDefaults.maxParams} onChange={(e) => setScanDefaults({ ...scanDefaults, maxParams: Number(e.target.value) })} />
                  </label>
                  <label className="field">
                    Request delay (ms)
                    <input type="number" min="0" max="5000" value={scanDefaults.rateLimitMs} onChange={(e) => setScanDefaults({ ...scanDefaults, rateLimitMs: Number(e.target.value) })} />
                  </label>
                  <label className="field">
                    Timing probe delay (ms)
                    <input type="number" min="500" max="10000" value={scanDefaults.timeDelayMs} onChange={(e) => setScanDefaults({ ...scanDefaults, timeDelayMs: Number(e.target.value) })} />
                  </label>
                  <label className="field">
                    Retained scan exchanges
                    <input type="number" min="50" max="500" value={scanRetention} onChange={(e) => setScanRetention(Number(e.target.value))} />
                  </label>
                </div>
              ) : (
                <span className="dim">Loading scan settings…</span>
              )}
              {scanDefaults && (
                <>
                  <div className="row wrap" style={{ gap: 18 }}>
                    <label className="row" style={{ cursor: "pointer" }}>
                      <input type="checkbox" checked={scanDefaults.aggressive} onChange={(e) => setScanDefaults({ ...scanDefaults, aggressive: e.target.checked })} />
                      <span>Aggressive checks by default</span>
                    </label>
                    <label className="row" style={{ cursor: "pointer" }}>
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
          )}

          {category === "appearance" && (
            <div className="settings-grid-two">
              <section className="settings-section">
                <h3>Theme & Interface Scale</h3>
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
              </section>

              <section className="settings-section">
                <h3>HTTP Message Editor</h3>
                <div className="row wrap" style={{ gap: 12 }}>
                  <label className="field">Font
                    <select value={editor.fontFamily} onChange={(e) => updateEditor({ ...editor, fontFamily: e.target.value })}>
                      {EDITOR_FONTS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
                    </select>
                  </label>
                  <label className="field">Size
                    <input type="number" min={10} max={22} style={{ width: 72 }} value={editor.fontSize}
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
              </section>
            </div>
          )}

          {category === "shortcuts" && (
            <section className="settings-section">
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <h3 style={{ margin: 0 }}>Keyboard Shortcuts</h3>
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
                <h3>Managed Browser</h3>
                <p className="dim">
                  Launches an isolated Chromium profile configured for the VEXAR proxy with local root CA trust pre-loaded.
                </p>
                <div className="row">
                  <button className="primary" onClick={openBrowser}>
                    <Icon name="globe" size={14} />
                    Launch Sandboxed Browser
                  </button>
                </div>
                {browserMsg && (
                  <p className={browserMsg.ok ? "ok-text" : "err-text"}>{browserMsg.text}</p>
                )}
              </section>

              <section className="settings-section">
                <h3>Browser Helper Extension</h3>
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
