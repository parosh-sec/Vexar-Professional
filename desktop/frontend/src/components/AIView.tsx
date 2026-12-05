import { useEffect, useState } from "react";
import { api, copyText, on, MCPActivity, MCPLevel, MCPStatus, ScopeConfig } from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { hideToken, resolveOpencodeExport, resolveOpencodeRemote } from "../lib/opencode";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";
import ToggleSwitch from "./ToggleSwitch";
import EmptyState from "./EmptyState";
import SelectMenu from "./SelectMenu";

const PROMPTS = [
  "Use VEXAR to review the traffic I captured and list the most interesting endpoints to test.",
  "Check the API requests in VEXAR for IDOR and broken access control, and verify anything you suspect.",
  "Look for injection points (SQLi, XSS, SSTI) in what I browsed and run VEXAR's active scan where it makes sense.",
];

interface Props {
  onStatus: (s: MCPStatus) => void;
  onOpenTargets: () => void;
}

type Msg = { ok: boolean; text: string } | null;

// hideToken lives in lib/opencode.ts (unit-tested); re-exported here so
// existing imports keep working.
export { hideToken } from "../lib/opencode";

function errText(e: any): string {
  return String(e?.message ?? e);
}

export default function AIView({ onStatus, onOpenTargets }: Props) {
  const [st, setSt] = useState<MCPStatus | null>(null);
  const [scope, setScope] = useState<ScopeConfig | null>(null);
  const [newTarget, setNewTarget] = useState("");
  const [activity, setActivity] = useState<MCPActivity[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Msg>(null);
  const [desktopMsg, setDesktopMsg] = useState<Msg>(null);
  const [copied, setCopied] = useState("");

  const apply = (s: MCPStatus) => {
    setSt(s);
    onStatus(s);
  };

  useEffect(() => {
    const syncMCP = () => {
      api.getMCPStatus().then(apply).catch((e) => setMsg({ ok: false, text: errText(e) }));
      api.getMCPActivity().then((a) => setActivity(a ?? [])).catch(() => {});
      api.getScope().then(setScope).catch(() => {});
    };
    syncMCP();
    const offActivity = on("mcp:activity", (a: MCPActivity) => {
      setActivity((list) => [...list.slice(-199), a]);
      // Keeps the request counter current.
      api.getMCPStatus().then(apply).catch(() => {});
    });
    const offStatus = on("mcp:status", (s: MCPStatus) => apply(s));
    const offScope = on("scope:changed", (s: ScopeConfig) => setScope(s));
    const offLoaded = on("project:loaded", syncMCP);
    return () => {
      offActivity();
      offStatus();
      offScope();
      offLoaded();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const change = async (
    enabled: boolean,
    level: MCPLevel,
    mask: boolean,
    allowDelete: boolean
  ) => {
    setMsg(null);
    setBusy(true);
    try {
      const s = await api.setMCPSettings(enabled, level, mask, allowDelete);
      apply(s);
      if (enabled !== st?.enabled) setActivity([]);
    } catch (e) {
      setMsg({ ok: false, text: errText(e) });
    } finally {
      setBusy(false);
    }
  };

  const changeAutomation = async (
    fullRaw: boolean,
    budget: number,
    unlimitedBudget: boolean,
    maxBodyBytes: number,
    allowAllScope: boolean
  ) => {
    setMsg(null);
    setBusy(true);
    try {
      const s = await api.setMCPAutomationSettings(fullRaw, budget, unlimitedBudget, maxBodyBytes, allowAllScope);
      apply(s);
    } catch (e: any) {
      setMsg({ ok: false, text: errText(e) });
    } finally {
      setBusy(false);
    }
  };

  const newToken = async () => {
    if (
      !(await confirmDialog(
        "Remote MCP clients will need the new token. Local stdio clients, including Codex, read it automatically through the VEXAR bridge.\n\nCreate a new token?",
        { title: "Regenerate MCP Token", confirmLabel: "Regenerate", danger: true }
      ))
    )
      return;
    setMsg(null);
    try {
      apply(await api.regenerateMCPToken());
      setActivity([]);
      setMsg({ ok: true, text: "Token changed. Reconfigure remote clients; local stdio clients will reconnect through the bridge." });
    } catch (e) {
      setMsg({ ok: false, text: errText(e) });
    }
  };

  const addToDesktop = async () => {
    setDesktopMsg(null);
    try {
      const path = await api.addToClaudeDesktop();
      setDesktopMsg({
        ok: true,
        text: `Added to ${path} (the previous file was kept as .bak). Quit and reopen Claude Desktop to load VEXAR.`,
      });
    } catch (e) {
      setDesktopMsg({ ok: false, text: errText(e) });
    }
  };

  const copy = async (key: string, text: string) => {
    if (!text) {
      setMsg({ ok: false, text: "Nothing to copy yet, wait for the backend status to load." });
      return;
    }
    if (await copyText(text)) {
      setCopied(key);
      setTimeout(() => setCopied((k) => (k === key ? "" : k)), 1500);
    } else {
      setMsg({ ok: false, text: "Copy failed in this browser — select the text manually." });
    }
  };

  if (!st) {
    return (
      <div className="pane pad col">
        {msg ? <p className="err-text">{msg.text}</p> : <p className="dim">Loading…</p>}
      </div>
    );
  }

  const scopeHosts = scope?.hosts ?? [];
  const safeLevel: MCPLevel = st.level === "readwrite" ? "readwrite" : "read";
  const canTest = safeLevel === "readwrite";
  // Old backends lack opencode* fields; resolvers build the same snippets
  // locally so Copy never writes "undefined".
  const opRemote = resolveOpencodeRemote(st.opencodeRemote, st.url);
  const opExport = resolveOpencodeExport(st.opencodeExport);

  return (
    <ResizableSplit
      direction="horizontal"
      storageKey="ai.workbench"
      initialSize={55}
      first={
        <div className="pane pad col mcp-settings">
          <header className="mcp-heading">
            <h3>MCP Access</h3>
            <span className="control-status" data-state={st.error ? "error" : st.running ? "running" : "off"}>
              {st.error ? "Server error" : st.running ? "Listening" : "Off"}
            </span>
          </header>
          <label className="mcp-setting mcp-server">
            <span><b>Enable MCP server</b><small className="mono">{st.url}</small></span>
            <ToggleSwitch checked={st.enabled} disabled={busy}
              onChange={(e) => change(e.target.checked, safeLevel, st.mask, st.allowDelete)} />
          </label>
          <p className="dim">Local clients connect on 127.0.0.1 using a token.</p>
          {st.error && <p className="err-text" role="alert">Couldn't start: {st.error}</p>}
          {st.running && canTest && (
            <p className="dim" style={{ margin: 0, fontSize: 12 }}>
              Requests sent by assistant this session: <b>{st.sent}</b>{" "}
              {st.unlimitedBudget ? "(Unlimited budget)" : `of ${st.budget}`}
              {st.fullRaw ? " • Full Raw Mode active" : ""}.
            </p>
          )}
          {msg && <p className={msg.ok ? "ok-text" : "err-text"}>{msg.text}</p>}

          <fieldset className="mcp-permissions"><legend>Assistant permissions</legend>
            <div className="permission-options">
          <label className="permission-card">
            <input
              type="radio"
              name="ai-level"
              checked={st.level === "read"}
              disabled={busy}
              onChange={() => change(st.enabled, "read", st.mask, st.allowDelete)}
            />
            <Icon name="history" size={16} />
            <span>
              <b>Read only</b>
              <span className="dim">
                {" "}
                Browse history, site map, Repeater tabs, and findings. Cannot send requests or change project data.
              </span>
            </span>
          </label>
          <label className="permission-card">
            <input
              type="radio"
              name="ai-level"
              checked={st.level === "readwrite"}
              disabled={busy}
              onChange={() => change(st.enabled, "readwrite", st.mask, st.allowDelete)}
            />
            <Icon name="shield" size={16} />
            <span>
              <b>Read and test</b>
              <span className="dim">
                {" "}
                Send targeted requests, Repeater/Intruder runs, auth matrix checks, and race probes against authorized targets ({st.unlimitedBudget ? "unlimited session budget" : `${st.budget} requests/session`}). Flows tagged <span className="ai-tag">MCP</span>.
              </span>
            </span>
          </label>
            </div>
          </fieldset>

          {canTest && (() => {
            const activeIncludeRules = (scope?.include ?? []).filter((r) => r.enabled);
            const hasConfiguredScope = scopeHosts.length > 0 || activeIncludeRules.length > 0;
            const canSendToTargets = Boolean(st.allowAllScope) || hasConfiguredScope;
            const addInlineTarget = async () => {
              const t = newTarget.trim();
              if (!t) return;
              setMsg(null);
              try {
                const updated = await api.addTarget(t);
                setScope(updated);
                if ((updated.hosts?.length ?? 0) === 0 && !(updated.include ?? []).some((r) => r.enabled)) {
                  setMsg({ ok: false, text: `Could not parse target "${t}". Enter a host, IP, wildcard, or URL.` });
                  return;
                }
                setNewTarget("");
              } catch (err: any) {
                setMsg({ ok: false, text: errText(err) });
              }
            };
            return (
              <div
                className={canSendToTargets ? undefined : "ai-warn"}
                style={{
                  margin: "6px 0",
                  padding: "10px 12px",
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                  ...(canSendToTargets
                    ? {
                        border: "1px solid var(--border)",
                        borderRadius: 8,
                        background: "var(--bg-elev)",
                      }
                    : undefined),
                }}
              >
                <div className="row wrap" style={{ gap: 6, alignItems: "center" }}>
                  <b>Target scope</b>
                  {st.allowAllScope && <strong className="mcp-warning">Unrestricted scope</strong>}
                  {!canSendToTargets ? (
                    <span className="grow" style={{ fontSize: 12 }}>
                      No target scope defined. Add target hosts below or open Target &gt; Scope before testing.
                    </span>
                  ) : scopeHosts.length > 0 ? (
                    scopeHosts.map((h) => (
                      <span key={h} className="target-chip">
                        <span className="mono">{h}</span>
                        <button
                          type="button"
                          title={`Remove ${h}`}
                          onClick={() => void api.removeTarget(h).then(setScope)}
                        >
                          ×
                        </button>
                      </span>
                    ))
                  ) : activeIncludeRules.length > 0 ? (
                    <span className="dim grow" style={{ fontSize: 12 }}>
                      {activeIncludeRules.length} custom Target &gt; Scope rule{activeIncludeRules.length === 1 ? "" : "s"} active
                    </span>
                  ) : (
                    <span className="dim grow" style={{ fontSize: 12 }}>
                      Allow testing any host is enabled
                    </span>
                  )}
                  <button type="button" className="btn-tertiary" style={{ marginLeft: "auto" }} onClick={onOpenTargets}>
                    Open Target &gt; Scope
                  </button>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <input
                    className="grow"
                    aria-label="Target host or URL"
                    placeholder="Add target: example.com, *.example.com or a URL"
                    spellCheck={false}
                    value={newTarget}
                    onChange={(e) => setNewTarget(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void addInlineTarget(); } }}
                  />
                  <button type="button" disabled={!newTarget.trim() || busy} onClick={() => void addInlineTarget()}>
                    Add target
                  </button>
                </div>
              </div>
            );
          })()}

          <h4>Privacy and data access</h4>
          <label className="mcp-setting">
            <ToggleSwitch
              checked={st.mask}
              disabled={busy}
              onChange={(e) => change(st.enabled, safeLevel, e.target.checked, st.allowDelete)}
            />
            <span>
              <b>Mask credentials in MCP responses</b>
              <span className="dim">
                {" "}
                Off by default. MCP clients receive real request and response data, including tokens and passwords. Turn on to replace recognized credentials with placeholders.
              </span>
            </span>
          </label>
          <h4>Automation limits</h4>
          <div className="row wrap" style={{ gap: 10, marginTop: 4 }}>
            <label className="field" style={{ minWidth: 185 }}>
              Session Request Budget
              <SelectMenu
                ariaLabel="MCP request budget"
                value={st.unlimitedBudget ? "unlimited" : String(st.budget || 500)}
                options={[
                  { value: "500", label: "500 requests (Default)" },
                  { value: "2500", label: "2,500 requests (Standard)" },
                  { value: "10000", label: "10,000 requests (Heavy)" },
                  { value: "unlimited", label: "Unlimited (Automation)" },
                ]}
                onChange={(val) => {
                  const unlim = val === "unlimited";
                  const num = unlim ? (st.budget || 500) : Number(val);
                  void changeAutomation(Boolean(st.fullRaw), num, unlim, st.maxBodyBytes || 0, Boolean(st.allowAllScope));
                }}
              />
            </label>
            <label className="field" style={{ minWidth: 195 }}>
              Default Body Inspection Limit
              <SelectMenu
                ariaLabel="MCP default body limit"
                value={String(st.maxBodyBytes || 0)}
                options={[
                  { value: "0", label: st.fullRaw ? "512 KiB (Full Raw default)" : "20 KiB (Compact default)" },
                  { value: "102400", label: "100 KiB" },
                  { value: "524288", label: "512 KiB" },
                  { value: "1048576", label: "1 MiB" },
                  { value: "4194304", label: "4 MiB (Complete Raw)" },
                ]}
                onChange={(val) =>
                  void changeAutomation(Boolean(st.fullRaw), st.budget || 500, Boolean(st.unlimitedBudget), Number(val), Boolean(st.allowAllScope))
                }
              />
            </label>
          </div>
          <section className="mcp-advanced">
            <h4><Icon name="alert" size={15} /> Advanced permissions</h4>
          <label className="mcp-setting">
            <ToggleSwitch
              checked={st.allowDelete}
              disabled={busy}
              onChange={(e) =>
                change(st.enabled, safeLevel, st.mask, e.target.checked)
              }
            />
            <span>
              <b>Allow HTTP DELETE methods</b>
              <span className="dim">
                {" "}
                Off by default to prevent unintentional remote resource destruction during automated testing.
              </span>
            </span>
          </label>
          <label className="mcp-setting">
            <ToggleSwitch
              checked={Boolean(st.fullRaw)}
              disabled={busy}
              onChange={(e) => {
                const enabled = e.target.checked;
                void changeAutomation(
                  enabled,
                  st.budget || 500,
                  Boolean(st.unlimitedBudget),
                  enabled ? (st.maxBodyBytes || 524288) : (st.maxBodyBytes || 0),
                  Boolean(st.allowAllScope)
                );
              }}
            />
            <span>
              <b>Full Raw Unfiltered Mode (Automated Bug Hunting)</b>
              <span className="dim">
                {" "}
                Returns complete unmasked requests, cookies, tokens, OAST captures, and WebSocket payloads with expanded body limits and no 500-char clipping.
              </span>
            </span>
          </label>
          <label className="mcp-setting">
            <ToggleSwitch
              checked={Boolean(st.allowAllScope)}
              disabled={busy}
              onChange={(e) =>
                void changeAutomation(Boolean(st.fullRaw), st.budget || 500, Boolean(st.unlimitedBudget), st.maxBodyBytes || 0, e.target.checked)
              }
            />
            <span>
              <b>Allow testing any host without explicit scope (Authorized Labs Only)</b>
              <span className="dim">
                {" "}
                Bypasses per-host Target Scope checks for full-scope automated hunting. Keep off when testing shared networks.
              </span>
            </span>
          </label>
          <label className="mcp-setting">
            <ToggleSwitch
              checked={Boolean(st.allowScopeMutation)}
              disabled={busy}
              onChange={async (e) => {
                setBusy(true);
                setMsg(null);
                try {
                  apply(await api.setMCPScopeMutation(e.target.checked));
                } catch (err: any) {
                  setMsg({ ok: false, text: String(err?.message ?? err) });
                } finally {
                  setBusy(false);
                }
              }}
            />
            <span>
              <b>Allow modifying Target Scope &amp; global proxy settings</b>
              <span className="dim">
                {" "}
                Lets connected assistants add/remove target scope rules and update upstream proxy or interception switches (requires Read and test).
              </span>
            </span>
          </label>
          </section>
          <h4 style={{ margin: "12px 0 4px" }}>Client Setup</h4>
          <div className="setup-grid">
            <div className="setup-card">
              <b>Codex CLI and IDE</b>
              <p className="dim" style={{ fontSize: 11.5 }}>Run once in a terminal. Codex uses the local stdio bridge and keeps the token out of its config.</p>
              <pre className="code-box">{st.codexCLI || "Update VEXAR to get the Codex command."}</pre>
              <button className="primary" disabled={!st.codexCLI} onClick={() => copy("codex", st.codexCLI || "")}>
                <Icon name="copy" size={13} />{copied === "codex" ? "Copied!" : "Copy command"}
              </button>
            </div>
            <div className="setup-card">
              <b>Claude Code (CLI)</b>
              <p className="dim" style={{ fontSize: 11.5 }}>Run once in terminal:</p>
              <pre className="code-box">{hideToken(st.claudeCode)}</pre>
              <div className="row">
                <button className="primary" onClick={() => copy("code", st.claudeCode)}>
                  <Icon name="copy" size={13} />
                  {copied === "code" ? "Copied!" : "Copy command"}
                </button>
                <button onClick={newToken}>Regenerate Token</button>
              </div>
            </div>

            <div className="setup-card">
              <b>Claude Desktop (GUI)</b>
              <p className="dim" style={{ fontSize: 11.5 }}>
                Writes VEXAR configuration into Claude Desktop settings automatically:
              </p>
              <div className="row">
                <button
                  className="primary"
                  disabled={!st.claudeDesktopPath}
                  onClick={addToDesktop}
                >
                  Configure Desktop
                </button>
                <button onClick={() => copy("desktop", st.claudeDesktop)}>
                  <Icon name="copy" size={13} />
                  {copied === "desktop" ? "Copied!" : "Copy JSON"}
                </button>
              </div>
              {desktopMsg && (
                <p className={desktopMsg.ok ? "ok-text" : "err-text"}>{desktopMsg.text}</p>
              )}
            </div>

            <div className="setup-card">
              <b>OpenCode</b>
              <p className="dim" style={{ fontSize: 11.5 }}>
                Add the local bridge to <span className="mono">opencode.json</span>. The remote option uses the MCP token.
              </p>
              <div className="row" style={{ gap: 6 }}>
                <button className="primary" onClick={() => copy("op-local", st.opencodeLocal || "")} disabled={!st.opencodeLocal}>
                  <Icon name="copy" size={13} />
                  {copied === "op-local" ? "Copied!" : "Local config"}
                </button>
                <button onClick={() => copy("op-export", opExport)}>
                  <Icon name="copy" size={13} />
                  {copied === "op-export" ? "Copied!" : "Token export"}
                </button>
                <button onClick={() => copy("op-remote", opRemote)}>
                  <Icon name="copy" size={13} />
                  {copied === "op-remote" ? "Copied!" : "Remote config"}
                </button>
              </div>
            </div>
            <div className="setup-card">
              <b>Cursor / Windsurf / Antigravity</b>
              <p className="dim" style={{ fontSize: 11.5 }}>
                Paste into <span className="mono">mcpServers</span> (local stdio bridge) or copy VS Code Copilot <span className="mono">.vscode/mcp.json</span>:
              </p>
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <button
                  className="primary"
                  onClick={() => copy("cursor-stdio", st.claudeDesktop || "")}
                  disabled={!st.claudeDesktop}
                >
                  <Icon name="copy" size={13} />
                  {copied === "cursor-stdio" ? "Copied!" : "Copy mcpServers JSON"}
                </button>
                <button
                  onClick={() => {
                    const vsCfg = JSON.stringify({
                      servers: {
                        vexar: {
                          type: "http",
                          url: st.url,
                          headers: { Authorization: "Bearer ${env:VEXAR_MCP_TOKEN}" },
                        },
                      },
                    }, null, 2);
                    void copy("vscode-mcp", vsCfg);
                  }}
                >
                  <Icon name="copy" size={13} />
                  {copied === "vscode-mcp" ? "Copied!" : "VS Code mcp.json"}
                </button>
              </div>
            </div>
            <div className="setup-card">
              <b>ChatGPT</b>
              <p className="dim" style={{ fontSize: 11.5 }}>
                ChatGPT cannot connect to this local address directly. In a supported workspace, configure a Secure MCP Tunnel with this local stdio command, then add the tunnel as a custom MCP server in ChatGPT.
              </p>
              <pre className="code-box">{st.stdioCommand || ""}</pre>
              <div className="row">
                <button onClick={() => copy("tunnel-stdio", st.stdioCommand || "")} disabled={!st.stdioCommand}>
                  <Icon name="copy" size={13} />{copied === "tunnel-stdio" ? "Copied!" : "Copy bridge command"}
                </button>
                <a href="https://developers.openai.com/api/docs/guides/secure-mcp-tunnels" target="_blank" rel="noreferrer">Tunnel setup</a>
              </div>
            </div>
          </div>
        </div>
      }
      second={
        <div className="split-v pad" style={{ width: "100%", height: "100%", gap: 10, overflowY: "auto" }}>
          <div className="split-v" style={{ flex: 1, minHeight: 250, marginTop: 8 }}>
            <div className="row" style={{ marginBottom: 6 }}>
              <h4 style={{ margin: 0 }}>Recent MCP calls</h4>
              <span className="pill">{activity.length}</span>
              <span className="dim" style={{ fontSize: 11.5 }}>Calls from connected clients</span>
            </div>
            <div className="table-scroll-container mcp-log">
              <table className="results-table">
                <thead>
                  <tr>
                    <th style={{ width: 85 }}>Time</th>
                    <th style={{ width: "40%" }}>Action</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {[...activity].reverse().map((a, i) => (
                    <tr key={activity.length - i}>
                      <td className="dim mono">{new Date(a.at).toLocaleTimeString()}</td>
                      <td className="ai-cell" style={{ fontWeight: 600 }}>{a.action}</td>
                      <td className={"ai-cell " + (a.error ? "err-text" : "dim")}>{a.result}</td>
                    </tr>
                  ))}
                  {activity.length === 0 && (
                    <tr>
                      <td colSpan={3} className="empty">
                        <EmptyState icon="history" title="No recent calls">
                        {st.running
                          ? "Listening on 127.0.0.1. Assistant requests will stream here live."
                          : "Enable the MCP server to accept client connections."}
                        </EmptyState>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
          <div>
            <h4 style={{ margin: "0 0 6px" }}>Example tasks</h4>
            <div className="col" style={{ gap: 6 }}>
              {PROMPTS.map((p, i) => (
                <div key={i} className="mcp-task row">
                  <span className="grow">{p}</span>
                  <button className="btn-tertiary" aria-label={`Copy example task ${i + 1}`} onClick={() => copy(`p${i}`, p)}>
                    <Icon name="copy" size={12} />
                    {copied === `p${i}` ? "Copied" : "Copy"}
                  </button>
                </div>
              ))}
            </div>
          </div>

        </div>
      }
    />
  );
}
