import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, copyText, on, MCPActivity, MCPLevel, MCPStatus, ScopeConfig } from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { hideToken, resolveOpencodeExport, resolveOpencodeRemote } from "../lib/opencode";
import Icon from "./Icon";
import ToggleSwitch from "./ToggleSwitch";
import CheckPill from "./CheckPill";
import EmptyState from "./EmptyState";
import SelectMenu from "./SelectMenu";

const PROMPTS = [
  "Use VEXAR to review the traffic I captured and list the most interesting endpoints to test.",
  "Check the API requests in VEXAR for IDOR and broken access control, and verify anything you suspect.",
  "Look for injection points (SQLi, XSS, SSTI) in what I browsed and run VEXAR's active scan where it makes sense.",
];

interface Props {
  onStatus: (s: MCPStatus) => void;
  onOpenFlow: (id: number) => void;
  onOpenTargets: () => void;
}

type Msg = { ok: boolean; text: string } | null;
type IndexedActivity = { seq: number; item: MCPActivity };

// hideToken lives in lib/opencode.ts (unit-tested); re-exported here so
// existing imports keep working.
export { hideToken } from "../lib/opencode";

function errText(e: any): string {
  return String(e?.message ?? e);
}

export default function AIView({ onStatus, onOpenTargets, onOpenFlow }: Props) {
  const [page, setPage] = useState<"access" | "calls">("access");
  const [query, setQuery] = useState("");
  const [errorsOnly, setErrorsOnly] = useState(false);
  const [st, setSt] = useState<MCPStatus | null>(null);
  const [scope, setScope] = useState<ScopeConfig | null>(null);
  const [scopeErr, setScopeErr] = useState("");
  const [newTarget, setNewTarget] = useState("");
  const [pausedCalls, setPausedCalls] = useState<IndexedActivity[] | null>(null);
  const callList = useRef<HTMLDivElement>(null);
  const jumpAfterResume = useRef(false);
  const copiedTimerRef = useRef<number | null>(null);
  const seqRef = useRef(1);
  const indexList = (list: MCPActivity[]): IndexedActivity[] =>
    list.map((item) => ({ seq: seqRef.current++, item }));
  useLayoutEffect(() => {
    if (!pausedCalls && jumpAfterResume.current && callList.current) {
      callList.current.scrollTop = 0;
      jumpAfterResume.current = false;
    }
  }, [pausedCalls]);
  const [activity, setActivity] = useState<IndexedActivity[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Msg>(null);
  const [desktopMsg, setDesktopMsg] = useState<Msg>(null);
  const [copied, setCopied] = useState("");

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  const apply = (s: MCPStatus) => {
    setSt(s);
    onStatus(s);
  };

  const syncMCP = () => {
    api.getMCPStatus().then(apply).catch((e) => setMsg({ ok: false, text: errText(e) }));
    api
      .getMCPActivity()
      .then((a) => setActivity(indexList(a ?? [])))
      .catch((e) => setMsg({ ok: false, text: `Failed to load MCP call log: ${errText(e)}` }));
    api
      .getScope()
      .then((s) => {
        setScope(s);
        setScopeErr("");
      })
      .catch((e) => setScopeErr(errText(e)));
  };

  useEffect(() => {
    syncMCP();
    const offActivity = on("mcp:activity", (a: MCPActivity) => {
      setActivity((list) => [...list.slice(-199), { seq: seqRef.current++, item: a }]);
      api.getMCPStatus().then(apply).catch(() => {});
    });
    const offStatus = on("mcp:status", (s: MCPStatus) => apply(s));
    const offScope = on("scope:changed", (s: ScopeConfig) => {
      setScope(s);
      setScopeErr("");
    });
    const offLoaded = on("project:loaded", () => {
      setPausedCalls(null);
      setActivity([]);
      syncMCP();
    });
    return () => {
      offActivity();
      offStatus();
      offScope();
      offLoaded();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const runMcp = async (fn: () => Promise<void>) => {
    setMsg(null);
    setBusy(true);
    try { await fn(); } catch (e) { setMsg({ ok: false, text: errText(e) }); } finally { setBusy(false); }
  };

  const change = (enabled: boolean, level: MCPLevel, mask: boolean, allowDelete: boolean) =>
    runMcp(async () => {
      apply(await api.setMCPSettings(enabled, level, mask, allowDelete));
      if (enabled !== st?.enabled) setActivity([]);
    });

  const changeAutomation = (fullRaw: boolean, budget: number, unlimitedBudget: boolean, maxBodyBytes: number, allowAllScope: boolean) =>
    runMcp(async () => { apply(await api.setMCPAutomationSettings(fullRaw, budget, unlimitedBudget, maxBodyBytes, allowAllScope)); });

  const newToken = async () => {
    if (
      !(await confirmDialog(
        "Remote MCP clients will need the new token. Local stdio clients, including Codex, read it automatically through the VEXAR bridge.\n\nCreate a new token?",
        { title: "Regenerate MCP Token", confirmLabel: "Regenerate", danger: true }
      ))
    ) return;
    await runMcp(async () => {
      apply(await api.regenerateMCPToken());
      setActivity([]);
      setMsg({ ok: true, text: "Token changed. Reconfigure remote clients; local stdio clients will reconnect through the bridge." });
    });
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
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => {
        setCopied((k) => (k === key ? "" : k));
        copiedTimerRef.current = null;
      }, 1500);
    } else {
      setMsg({ ok: false, text: "Copy failed in this browser — select the text manually." });
    }
  };

  if (!st) {
    return (
      <div className="pane pad col g8">
        {msg ? (
          <div className="sc-alert fs115" role="alert">
            <span>{msg.text}</span>
            <button type="button" onClick={syncMCP}>Retry</button>
          </div>
        ) : (
          <p className="dim">Loading…</p>
        )}
      </div>
    );
  }

  const filter = query.trim().toLowerCase();
  const visibleCalls = (pausedCalls ?? activity).filter(
    ({ item: call }) =>
      (!errorsOnly || call.error) &&
      `${call.tool} ${call.action} ${call.result}`.toLowerCase().includes(filter)
  );

  const scopeHosts = scope?.hosts ?? [];
  const safeLevel: MCPLevel = st.level === "readwrite" ? "readwrite" : "read";
  const canTest = safeLevel === "readwrite";
  // Old backends lack opencode* fields; resolvers build the same snippets
  // locally so Copy never writes "undefined".
  const opRemote = resolveOpencodeRemote(st.opencodeRemote, st.url);
  const opExport = resolveOpencodeExport(st.opencodeExport);

  return (
    <div className="split-v mcp-workspace">
      <nav className="toolbar" aria-label="MCP workspace">
        <button type="button" aria-pressed={page === "access"} onClick={() => setPage("access")}>MCP Access</button>
        <button type="button" aria-pressed={page === "calls"} onClick={() => setPage("calls")}>Live Calls ({activity.length})</button>
      </nav>
      {page === "access" ? (
        <div className="pane mcp-access-scroll"><div className="pad col mcp-settings">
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
              {st.fullRaw ? " • Unmasked captures enabled" : ""}.
            </p>
          )}
          {msg && (
            <div className={msg.ok ? "ok-text row g8" : "err-text row g8"} role={msg.ok ? "status" : "alert"}>
              <span>{msg.text}</span>
              <button type="button" className="btn-xs" onClick={() => setMsg(null)}>Dismiss</button>
            </div>
          )}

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
                View HTTP history, the site map, Repeater tabs, and findings.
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
              <div className={canSendToTargets ? "col g8 p10 bdr bg-e" : "ai-warn col g8 p10"} style={{ margin: "6px 0", borderRadius: 8 }}>
                <div className="row wrap g6">
                  <b>Target scope</b>
                  {st.allowAllScope && <strong className="mcp-warning">Unrestricted scope</strong>}
                  {scopeErr ? (
                    <span className="err-text grow fs12" role="alert">
                      Could not load target scope: {scopeErr}
                    </span>
                  ) : !canSendToTargets ? (
                    <span className="grow fs12">
                      No target scope defined. Add target hosts below or open Target &gt; Scope before testing.
                    </span>
                  ) : scopeHosts.length > 0 ? (
                    scopeHosts.map((h) => (
                      <span key={h} className="target-chip">
                        <span className="mono">{h}</span>
                        <button
                          type="button"
                          title={`Remove ${h}`}
                          aria-label={`Remove target ${h}`}
                          onClick={() =>
                            void api
                              .removeTarget(h)
                              .then((s) => {
                                setScope(s);
                                setScopeErr("");
                              })
                              .catch((err: unknown) => setMsg({ ok: false, text: errText(err) }))
                          }
                        >
                          <Icon name="x" size={11} />
                        </button>
                      </span>
                    ))
                  ) : activeIncludeRules.length > 0 ? (
                    <span className="dim grow fs12">
                      {activeIncludeRules.length} custom Target &gt; Scope rule{activeIncludeRules.length === 1 ? "" : "s"} active
                    </span>
                  ) : (
                    <span className="dim grow fs12">
                      Allow testing any host is enabled
                    </span>
                  )}
                  <button type="button" className="btn-tertiary mla" onClick={onOpenTargets}>
                    Manage target scope
                  </button>
                </div>
                <div className="row wrap mcp-target-controls" style={{ gap: 8 }}>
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
                Replace recognized tokens, passwords, and other credentials with placeholders in MCP responses.
              </span>
            </span>
          </label>
          <h4>Automation limits</h4>
          <div className="row wrap" style={{ gap: 10, marginTop: 4 }}>
            <label className="field" style={{ minWidth: 185 }}>
              Session request budget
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
              Default body inspection limit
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
          {([
            ["allowDelete", st.allowDelete, "Allow HTTP DELETE requests", "Off by default to prevent unintentional remote resource destruction during automated testing.", (v: boolean) => change(st.enabled, safeLevel, st.mask, v)],
            ["fullRaw", Boolean(st.fullRaw), "Return full, unmasked captures", "Expose unmasked HTTP, OAST, and WebSocket data with higher body limits and without the 500-character preview limit.", (v: boolean) => void changeAutomation(v, st.budget || 500, Boolean(st.unlimitedBudget), v ? (st.maxBodyBytes || 524288) : (st.maxBodyBytes || 0), Boolean(st.allowAllScope))],
            ["allowAllScope", Boolean(st.allowAllScope), "Allow testing outside target scope", "Removes the requirement for a host to match target scope before testing.", (v: boolean) => void changeAutomation(Boolean(st.fullRaw), st.budget || 500, Boolean(st.unlimitedBudget), st.maxBodyBytes || 0, v)],
            ["allowScopeMutation", Boolean(st.allowScopeMutation), "Allow changes to scope and proxy settings", "Clients with Read and test access can edit scope rules and change proxy or interception settings.", async (v: boolean) => {
              setBusy(true); setMsg(null);
              try { apply(await api.setMCPScopeMutation(v)); } catch (err: any) { setMsg({ ok: false, text: String(err?.message ?? err) }); } finally { setBusy(false); }
            }],
            ["toolProfile", st.toolProfile === "focused", `Focused Pentest MCP profile (${st.toolProfile === "focused" ? "61" : "114"} tools active)`, "Advertises only high-leverage pentest tools instead of all 114 tools to save AI context tokens. Reconnect your AI client after toggling to refresh tools/list.", async (v: boolean) => {
              setBusy(true); setMsg(null);
              try { apply(await api.setMCPToolProfile(v ? "focused" : "full")); } catch (err: any) { setMsg({ ok: false, text: String(err?.message ?? err) }); } finally { setBusy(false); }
            }],
          ] as const).map(([key, checked, title, desc, onChg]) => (
            <label key={key} className="mcp-setting">
              <ToggleSwitch checked={checked} disabled={busy} onChange={(e) => onChg(e.target.checked)} />
              <span><b>{title}</b><span className="dim"> {desc}</span></span>
            </label>
          ))}
          </section>
          <h4 style={{ margin: "12px 0 4px" }}>Client setup</h4>
          <div className="setup-grid">
            <div className="setup-card">
              <b>Codex CLI and IDE</b>
              <p className="dim fs115">Run once in a terminal. Codex uses the local stdio bridge and keeps the token out of its config.</p>
              <pre className="code-box">{st.codexCLI || "Update VEXAR to get the Codex command."}</pre>
              <button className="primary" disabled={!st.codexCLI} onClick={() => copy("codex", st.codexCLI || "")}>
                <Icon name="copy" size={13} />{copied === "codex" ? "Copied!" : "Copy command"}
              </button>
            </div>
            <div className="setup-card">
              <b>Claude Code (CLI)</b>
              <p className="dim fs115">Run once in terminal:</p>
              <pre className="code-box">{hideToken(st.claudeCode)}</pre>
              <div className="row wrap g6">
                <button className="primary" onClick={() => copy("code", st.claudeCode)}>
                  <Icon name="copy" size={13} />
                  {copied === "code" ? "Copied!" : "Copy command"}
                </button>
                <button onClick={newToken}>Regenerate Token</button>
              </div>
            </div>

            <div className="setup-card">
              <b>Claude Desktop (GUI)</b>
              <p className="dim fs115">
                Writes VEXAR configuration into Claude Desktop settings automatically:
              </p>
              <div className="row wrap g6">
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
              <p className="dim fs115">
                Add the local bridge to <span className="mono">opencode.json</span>. The remote option uses the MCP token.
              </p>
              <div className="row wrap g6">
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
              <p className="dim fs115">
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
              <p className="dim fs115">
                ChatGPT cannot connect to this local address directly. In a supported workspace, configure a Secure MCP Tunnel with this local stdio command, then add the tunnel as a custom MCP server in ChatGPT.
              </p>
              <pre className="code-box">{st.stdioCommand || ""}</pre>
              <div className="row wrap g6">
                <button onClick={() => copy("tunnel-stdio", st.stdioCommand || "")} disabled={!st.stdioCommand}>
                  <Icon name="copy" size={13} />{copied === "tunnel-stdio" ? "Copied!" : "Copy bridge command"}
                </button>
                <a href="https://developers.openai.com/api/docs/guides/secure-mcp-tunnels" target="_blank" rel="noreferrer">Tunnel setup</a>
              </div>
            </div>
          </div>
          <div>
            <h4 style={{ margin: "0 0 6px" }}>Example tasks</h4>
            <div className="col g6">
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
        </div></div>
      ) : (
        <div className="split-v pad wh100 g10 ovy">
          <div className="split-v f1 mt8">
            <div className="row wrap mb6">
              <h4 className="m0">Recent calls</h4>
              <span className="pill">{visibleCalls.length} shown</span>
              <button type="button" aria-pressed={pausedCalls !== null} onClick={() => setPausedCalls(pausedCalls ? null : activity)}>
                {pausedCalls ? "Resume live view" : "Pause live view"}
              </button>
              <button type="button" onClick={() => {
                if (pausedCalls) {
                  jumpAfterResume.current = true;
                  setPausedCalls(null);
                } else if (callList.current) {
                  callList.current.scrollTop = 0;
                }
              }}>Jump to newest</button>
              <input type="search" className="grow" aria-label="Filter MCP calls" placeholder="Filter by tool, action, or result"
                value={query} onChange={event => setQuery(event.target.value)} />
              <CheckPill label="Errors only" checked={errorsOnly} onChange={setErrorsOnly} />
              {(query || errorsOnly) && (
                <button type="button" onClick={() => { setQuery(""); setErrorsOnly(false); }}>
                  Reset
                </button>
              )}
            </div>
            <div className="mcp-stream-status dim" role="status">
              {pausedCalls ? "Paused · new calls continue arriving" : st.running ? "Live · listening for calls" : "Server offline"}
            </div>
            <div className="table-scroll-container mcp-log" ref={callList}>
              <table className="results-table">
                <thead>
                  <tr>
                    <th style={{ width: 85 }}>Time</th>
                    <th style={{ width: "40%" }}>Action</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {[...visibleCalls].reverse().map(({ seq, item: a }) => (
                    <tr key={seq}>
                      <td className="dim mono">{new Date(a.at).toLocaleTimeString()}</td>
                      <td className="ai-cell fw6">{a.action}</td>
                      <td className="ai-cell">
                        <details className="mcp-call-detail">
                          <summary className={a.error ? "err-text" : "dim"}>{a.error ? "Error" : "Details"}</summary>
                          <div><b>Tool</b> <span title={a.tool}>{a.tool ? a.tool.replace(/_/g, " ").replace(/^./, first => first.toUpperCase()) : "—"}</span> · <time dateTime={a.at}>{new Date(a.at).toLocaleString()}</time></div>
                          <pre>{a.result}</pre>
                          <div className="row g6">
                            <button type="button" onClick={() => void copy(`call-${seq}`, a.result || "")}>
                              <Icon name="copy" size={12} /> {copied === `call-${seq}` ? "Copied" : "Copy result"}
                            </button>
                            {!!a.flowId && <button type="button" onClick={() => onOpenFlow(a.flowId!)}>Open in History</button>}
                          </div>
                        </details>
                      </td>
                    </tr>
                  ))}
                  {visibleCalls.length === 0 && (
                    <tr>
                      <td colSpan={3} className="empty">
                        <EmptyState icon="history" title={(filter || errorsOnly) ? "No matching calls" : "No recent calls"}>
                        {(filter || errorsOnly) ? "Change the call filters to see more results." : st.running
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
        </div>
      )}
    </div>
  );
}
