import { useCallback, useEffect, useState } from "react";
import { api, copyText, on, ScopeConfig, ScopeRule, ScopeTestResult } from "../lib/api";
import { notify } from "../lib/toast";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

interface RuleDialogState {
  target: "include" | "exclude";
  index: number | null; // null = adding new rule
  rule: ScopeRule;
}

function emptyRule(protocol = "any", regex = false): ScopeRule {
  return {
    id: "",
    enabled: true,
    protocol,
    host: "",
    port: "",
    file: "",
    regex,
  };
}

function sanitizeUrlInput(raw: string): string {
  let s = raw.trim().replace(/^["'<]+|["'>]+$/g, "").trim();
  const parts = s.split(/\s+/);
  if (parts.length >= 2 && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)$/i.test(parts[0])) {
    s = parts[1].replace(/^["'<]+|["'>]+$/g, "");
  }
  return s;
}

function parseUrlIntoRule(raw: string, regex = false): ScopeRule {
  const s = sanitizeUrlInput(raw);
  if (!s) return emptyRule("any", regex);
  const r = emptyRule("any", regex);
  if (s.includes("://")) {
    try {
      const u = new URL(s.replace(/ /g, "%20"));
      if (u.protocol === "http:" || u.protocol === "https:") {
        r.protocol = u.protocol.replace(":", "");
      }
      r.host = u.hostname;
      r.port = u.port;
      if (u.pathname && u.pathname !== "/") {
        r.file = u.pathname;
      }
      return r;
    } catch {
      // fall back to simple host extraction
    }
  }
  const withoutUser = s.includes("@") ? s.split("@").pop() || s : s;
  const slashIdx = withoutUser.search(/[/?#]/);
  const authority = slashIdx >= 0 ? withoutUser.slice(0, slashIdx) : withoutUser;
  const pathPart = slashIdx >= 0 ? withoutUser.slice(slashIdx).split(/[?#]/)[0] : "";
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close > 0) {
      r.host = authority.slice(1, close);
      if (authority[close + 1] === ":") r.port = authority.slice(close + 2);
    } else {
      r.host = authority;
    }
  } else if (authority.split(":").length === 2) {
    const [h, p] = authority.split(":");
    r.host = h;
    r.port = p;
  } else {
    r.host = authority;
  }
  if (pathPart && pathPart !== "/") r.file = pathPart;
  return r;
}

function deriveHostsFromRules(rules: ScopeRule[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const r of rules) {
    if (!r.enabled || r.regex || !r.host.trim()) continue;
    const h = r.host.trim().toLowerCase();
    if (!seen.has(h)) {
      seen.add(h);
      out.push(h);
    }
  }
  return out;
}

export default function ScopeEditor() {
  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, advanced: false, hosts: [], include: [], exclude: [] });
  const [includeInput, setIncludeInput] = useState("");
  const [excludeInput, setExcludeInput] = useState("");
  const [testUrl, setTestUrl] = useState("");
  const [testResult, setTestResult] = useState<ScopeTestResult | null>(null);
  const [dialog, setDialog] = useState<RuleDialogState | null>(null);
  const [pasteInput, setPasteInput] = useState("");
  const [ctx, setCtx] = useState<{
    x: number;
    y: number;
    target: "include" | "exclude";
    index: number | null;
  } | null>(null);

  const normalizeLocalScope = useCallback((raw: ScopeConfig): ScopeConfig => {
    const include = raw.include && raw.include.length > 0
      ? raw.include
      : (raw.hosts || []).map((h, i) => ({
          id: `inc-${i + 1}`,
          enabled: true,
          protocol: "any",
          host: h,
          port: "",
          file: "",
          regex: false,
        }));
    return {
      enabled: !!raw.enabled,
      advanced: !!raw.advanced,
      hosts: raw.hosts || [],
      include,
      exclude: raw.exclude || [],
    };
  }, []);

  useEffect(() => {
    const syncScope = () => api.getScope().then((s) => setScope(normalizeLocalScope(s))).catch(() => {});
    syncScope();
    const offChanged = on("scope:changed", (s: ScopeConfig) => setScope(normalizeLocalScope(s)));
    const offLoaded = on("project:loaded", syncScope);
    return () => {
      offChanged();
      offLoaded();
    };
  }, [normalizeLocalScope]);

  const persistScope = async (next: ScopeConfig, toastMsg?: string) => {
    const synced: ScopeConfig = {
      ...next,
      hosts: deriveHostsFromRules(next.include || []),
    };
    setScope(synced);
    await api.setScope(synced);
    if (toastMsg) notify(toastMsg, "ok");
    if (testUrl.trim()) {
      api.testScopeURL(testUrl.trim()).then(setTestResult).catch(() => {});
    }
  };

  const includeRules = scope.include || [];
  const excludeRules = scope.exclude || [];

  const quickAdd = async (target: "include" | "exclude") => {
    const raw = (target === "include" ? includeInput : excludeInput).trim();
    if (!raw) return;
    const beforeCount = (target === "include" ? includeRules : excludeRules).length;
    const next = normalizeLocalScope(await api.addScopeRule(target === "exclude", raw));
    const afterCount = (target === "include" ? next.include : next.exclude)?.length ?? 0;
    setScope(next);
    if (afterCount > beforeCount) {
      if (target === "include") setIncludeInput("");
      else setExcludeInput("");
      notify(
        target === "include" ? `Added "${raw}" to Include rules.` : `Added "${raw}" to Exclude rules.`,
        "ok"
      );
    } else {
      notify(`Could not add "${raw}" (check URL/host format or duplicate rule).`, "warn");
    }
    if (testUrl.trim()) {
      api.testScopeURL(testUrl.trim()).then(setTestResult).catch(() => {});
    }
  };

  const toggleRuleEnabled = async (target: "include" | "exclude", idx: number) => {
    const list = [...(target === "include" ? includeRules : excludeRules)];
    if (!list[idx]) return;
    list[idx] = { ...list[idx], enabled: !list[idx].enabled };
    await persistScope({ ...scope, [target]: list });
  };

  const removeRule = async (target: "include" | "exclude", idx: number) => {
    const list = [...(target === "include" ? includeRules : excludeRules)];
    const removed = list[idx];
    list.splice(idx, 1);
    await persistScope({ ...scope, [target]: list }, removed ? `Removed rule "${removed.host || removed.file}".` : undefined);
  };

  const duplicateRule = async (target: "include" | "exclude", idx: number) => {
    const list = [...(target === "include" ? includeRules : excludeRules)];
    const orig = list[idx];
    if (!orig) return;
    list.splice(idx + 1, 0, { ...orig, id: "" });
    await persistScope({ ...scope, [target]: list }, "Rule duplicated.");
  };

  const moveRuleOpposite = async (target: "include" | "exclude", idx: number) => {
    const src = [...(target === "include" ? includeRules : excludeRules)];
    const otherKey = target === "include" ? "exclude" : "include";
    const dst = [...(otherKey === "include" ? includeRules : excludeRules)];
    const item = src[idx];
    if (!item) return;
    src.splice(idx, 1);
    dst.push({ ...item, id: "" });
    await persistScope(
      { ...scope, [target]: src, [otherKey]: dst },
      `Moved rule to ${otherKey === "include" ? "Include" : "Exclude"} list.`
    );
  };

  const clearRules = async (target: "include" | "exclude") => {
    await persistScope({ ...scope, [target]: [] }, `Cleared all ${target} rules.`);
  };

  const pasteFromClipboard = async (target: "include" | "exclude") => {
    try {
      const text = await navigator.clipboard.readText();
      const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length === 0) {
        notify("Clipboard is empty.", "warn");
        return;
      }
      const nextRules = lines.map((l) => parseUrlIntoRule(l, !!scope.advanced));
      const existing = target === "include" ? includeRules : excludeRules;
      await persistScope({ ...scope, [target]: [...existing, ...nextRules] }, `Added ${nextRules.length} rule(s) from clipboard.`);
    } catch {
      openAddDialog(target);
      notify("Clipboard read unavailable in this context; paste the URL into the rule dialog.", "info");
    }
  };

  const openAddDialog = (target: "include" | "exclude") => {
    setPasteInput("");
    setDialog({ target, index: null, rule: emptyRule("any", !!scope.advanced) });
  };

  const openEditDialog = (target: "include" | "exclude", idx: number) => {
    const list = target === "include" ? includeRules : excludeRules;
    const rule = list[idx];
    if (!rule) return;
    setPasteInput("");
    setDialog({ target, index: idx, rule: { ...rule } });
  };

  const saveDialog = async () => {
    if (!dialog) return;
    const { target, index, rule } = dialog;
    if (!rule.host.trim() && !(rule.file || "").trim()) {
      notify("Enter at least a host or file pattern.", "warn");
      return;
    }
    const list = [...(target === "include" ? includeRules : excludeRules)];
    if (index === null) list.push({ ...rule, id: "" });
    else list[index] = rule;
    setDialog(null);
    await persistScope({ ...scope, [target]: list }, index === null ? "Scope rule added." : "Scope rule updated.");
  };

  const runTestUrl = async () => {
    const raw = testUrl.trim();
    if (!raw) {
      setTestResult(null);
      return;
    }
    try {
      setTestResult(await api.testScopeURL(raw));
    } catch (e: any) {
      setTestResult({ inScope: false, reason: String(e?.message ?? e) });
    }
  };

  const buildContextItems = (): ContextMenuItem[] => {
    if (!ctx) return [];
    const { target, index } = ctx;
    const list = target === "include" ? includeRules : excludeRules;
    const rule = index !== null ? list[index] : null;
    const oppositeLabel = target === "include" ? "Move to Exclude from scope" : "Move to Include in scope";

    if (!rule) {
      return [
        { label: `Add ${target} rule…`, icon: "shield", onClick: () => openAddDialog(target) },
        { label: "Paste URL / host from clipboard", icon: "copy", onClick: () => void pasteFromClipboard(target) },
        ...(list.length > 0
          ? [{ separator: true } as ContextMenuItem, { label: `Clear all ${target} rules`, icon: "trash" as const, danger: true, onClick: () => void clearRules(target) }]
          : []),
      ];
    }

    const patternText = [
      rule.protocol && rule.protocol !== "any" ? `${rule.protocol}://` : "",
      rule.host,
      rule.port ? `:${rule.port}` : "",
      rule.file || "",
    ].join("");

    return [
      { label: "Edit rule…", icon: "code", onClick: () => openEditDialog(target, index!) },
      { label: rule.enabled ? "Disable rule" : "Enable rule", icon: rule.enabled ? "pause" : "play", onClick: () => void toggleRuleEnabled(target, index!) },
      { label: "Duplicate rule", icon: "duplicate", onClick: () => void duplicateRule(target, index!) },
      { label: oppositeLabel, icon: "repeat", onClick: () => void moveRuleOpposite(target, index!) },
      { separator: true },
      { label: "Add new rule…", icon: "shield", onClick: () => openAddDialog(target) },
      { label: "Copy pattern", icon: "copy", onClick: () => { void copyText(patternText); notify("Copied rule pattern.", "ok"); } },
      { label: "Paste URLs from clipboard", icon: "upload", onClick: () => void pasteFromClipboard(target) },
      { separator: true },
      { label: "Remove rule", icon: "trash", danger: true, onClick: () => void removeRule(target, index!) },
      ...(list.length > 1
        ? [{ label: `Clear all ${target} rules`, icon: "trash" as const, danger: true, onClick: () => void clearRules(target) }]
        : []),
    ];
  };

  const addCommonExclusions = async () => {
    const presets: ScopeRule[] = [
      { id: "", enabled: true, protocol: "any", host: ".*", port: "", file: "^/static/.*", regex: true },
      { id: "", enabled: true, protocol: "any", host: ".*", port: "", file: "\\.(css|png|jpg|jpeg|gif|svg|woff2?|ico)(\\?.*)?$", regex: true },
    ];
    const existingKeys = new Set(excludeRules.map((r) => `${r.host}|${r.file}|${r.regex}`));
    const toAdd = presets.filter((p) => !existingKeys.has(`${p.host}|${p.file}|${p.regex}`));
    if (toAdd.length === 0) {
      notify("Common static asset exclusions are already present.", "info");
      return;
    }
    await persistScope(
      { ...scope, exclude: [...excludeRules, ...toAdd] },
      `Added ${toAdd.length} common static asset exclusion rule(s).`
    );
  };

  const renderSection = (target: "include" | "exclude") => {
    const isInc = target === "include";
    const list = isInc ? includeRules : excludeRules;
    const quickVal = isInc ? includeInput : excludeInput;
    const setQuickVal = isInc ? setIncludeInput : setExcludeInput;

    return (
      <div className="split-v" style={{ height: "100%", minHeight: 0 }}>
        <div className="scope-section-bar">
          <div className="row" style={{ gap: 8 }}>
            <strong className="scope-section-title">{isInc ? "Include in scope" : "Exclude from scope"}</strong>
            <span className="pill mono">{list.length} {list.length === 1 ? "rule" : "rules"}</span>
            <span className="dim">
              {isInc ? "Traffic, Site Map, and Scanner match these rules." : "Exclusions override Include rules."}
            </span>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <input
              className="grow mono"
              aria-label={isInc ? "Add include target" : "Add exclude target"}
              placeholder={
                isInc
                  ? "example.com, *.target.com, or https://app.test:8443/api"
                  : "/logout, *.analytics.example, or https://cdn.test/assets"
              }
              value={quickVal}
              onChange={(e) => setQuickVal(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void quickAdd(target);
              }}
            />
            <button className={isInc ? "primary" : ""} disabled={!quickVal.trim()} onClick={() => void quickAdd(target)}>
              Add
            </button>
            <button onClick={() => openAddDialog(target)}>Add rule…</button>
            {!isInc && (
              <button onClick={() => void addCommonExclusions()} title="Exclude common static asset paths and extensions">
                Static Presets
              </button>
            )}
          </div>
        </div>

        <div
          className="table-scroll-container"
          onContextMenu={(e) => {
            e.preventDefault();
            setCtx({ x: e.clientX, y: e.clientY, target, index: null });
          }}
        >
          <table className="hist-table scope-rules-table">
            <thead>
              <tr>
                <th style={{ width: 58, textAlign: "center" }}>On</th>
                <th style={{ width: 92 }}>Protocol</th>
                <th>Host / IP range</th>
                <th style={{ width: 88 }}>Port</th>
                <th>File / Path</th>
                <th style={{ width: 100 }}>Match</th>
                <th style={{ width: 148, textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {list.map((rule, idx) => (
                <tr
                  key={rule.id || `${target}-${idx}`}
                  style={!rule.enabled ? { opacity: 0.55 } : undefined}
                  onDoubleClick={() => openEditDialog(target, idx)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setCtx({ x: e.clientX, y: e.clientY, target, index: idx });
                  }}
                >
                  <td style={{ textAlign: "center" }}>
                    <input
                      type="checkbox"
                      className="hist-checkbox"
                      checked={rule.enabled}
                      onChange={() => void toggleRuleEnabled(target, idx)}
                      aria-label={`Toggle ${rule.host || rule.file}`}
                    />
                  </td>
                  <td className="mono">{(rule.protocol || "any").toUpperCase()}</td>
                  <td className="mono" style={{ fontWeight: 600 }}>{rule.host || "Any host"}</td>
                  <td className="mono dim">{rule.port || "Any"}</td>
                  <td className="mono dim">{rule.file || "All paths"}</td>
                  <td className="dim">
                    {rule.regex ? "Regex" : rule.host?.startsWith("*.") ? "Subdomain" : rule.file ? "URL prefix" : "Domain"}
                  </td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    <button
                      className="scope-row-btn"
                      onClick={() => openEditDialog(target, idx)}
                    >
                      Edit
                    </button>
                    <button
                      className="danger scope-row-btn"
                      onClick={() => void removeRule(target, idx)}
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
              {list.length === 0 && (
                <tr
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setCtx({ x: e.clientX, y: e.clientY, target, index: null });
                  }}
                >
                  <td colSpan={7} className="dim" style={{ textAlign: "center", padding: "22px 12px" }}>
                    {isInc
                      ? "No Include rules configured. Add targets above or right-click any item in History or Site Map."
                      : "No Exclude rules configured. Excluded paths and hosts take precedence over Include rules."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    );
  };

  return (
    <div className="split-v" style={{ height: "100%", width: "100%", minHeight: 0 }}>
      {/* Global Scope Options */}
      <div className="toolbar workbench-bar scope-controls-bar">
        <label
          className={`check-pill ${scope.enabled ? "checked" : ""}`}
          title="When checked, Proxy History ignores requests outside Target Scope"
        >
          <input
            type="checkbox"
            checked={scope.enabled}
            onChange={(e) =>
              void persistScope(
                { ...scope, enabled: e.target.checked },
                e.target.checked
                  ? "Out-of-scope recording disabled: Proxy now only logs in-scope requests."
                  : "Proxy recording unrestricted: all traffic is logged."
              )
            }
          />
          <span>Drop out-of-scope traffic</span>
        </label>

        <label
          className={`check-pill ${scope.advanced ? "checked" : ""}`}
          title="Parse new quick-add entries and dialogs as regular expressions"
        >
          <input
            type="checkbox"
            checked={!!scope.advanced}
            onChange={(e) => void persistScope({ ...scope, advanced: e.target.checked })}
          />
          <span>Regex rules</span>
        </label>
      </div>

      {/* Dedicated Full-Width Scope URL Tester */}
      <div className="scope-tester-bar">
        <span className="oast-section-label">Test URL</span>
        <input
          className="mono grow"
          placeholder="Enter URL or domain (e.g. https://api.example.com:8443/v2/users)"
          value={testUrl}
          onChange={(e) => {
            const val = e.target.value;
            setTestUrl(val);
            if (!val.trim()) setTestResult(null);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") void runTestUrl();
          }}
        />
        <button className="primary" onClick={() => void runTestUrl()} disabled={!testUrl.trim()}>
          Test URL
        </button>
        {testResult && (
          <div className="row" style={{ gap: 8 }}>
            <span className={`pill ${testResult.inScope ? "ok-text" : "err-text"}`} style={{ fontWeight: 600 }}>
              {testResult.inScope ? "In Scope" : testResult.ruleId ? "Excluded" : "Out of Scope"}
            </span>
            <span className="dim">{testResult.reason}</span>
            <button onClick={() => setTestResult(null)} title="Dismiss test result">Clear</button>
          </div>
        )}
      </div>

      {/* Include & Exclude Scope Rule Split Tables */}
      <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
        <ResizableSplit
          direction="vertical"
          storageKey="scope.includeExclude"
          initialSize={54}
          minSize={25}
          maxSize={75}
          first={renderSection("include")}
          second={renderSection("exclude")}
        />
      </div>

      {/* Right-Click Context Menu */}
      {ctx && <ContextMenu x={ctx.x} y={ctx.y} items={buildContextItems()} onClose={() => setCtx(null)} />}

      {/* Add / Edit Scope Rule Dialog */}
      {dialog && (
        <div className="modal-scrim" onClick={() => setDialog(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <h3>
                {dialog.index === null ? "Add" : "Edit"} {dialog.target === "include" ? "Include" : "Exclude"} Scope Rule
              </h3>
              <button onClick={() => setDialog(null)}>Close</button>
            </div>
            <div className="modal-body col" style={{ gap: 12 }}>
              <div className="row" style={{ gap: 8 }}>
                <input
                  className="grow mono"
                  placeholder="Paste URL to auto-fill fields (optional, e.g. https://api.example.com:8443/v1)"
                  value={pasteInput}
                  onChange={(e) => setPasteInput(e.target.value)}
                />
                <button
                  disabled={!pasteInput.trim()}
                  onClick={() => {
                    const parsed = parseUrlIntoRule(pasteInput, dialog.rule.regex);
                    setDialog({ ...dialog, rule: { ...dialog.rule, ...parsed, id: dialog.rule.id } });
                  }}
                >
                  Paste URL
                </button>
              </div>

              <div className="row wrap" style={{ gap: 12 }}>
                <label className="field" style={{ minWidth: 110 }}>
                  Protocol
                  <SelectMenu
                    ariaLabel="Rule protocol"
                    value={dialog.rule.protocol || "any"}
                    options={[
                      { value: "any", label: "Any" },
                      { value: "http", label: "HTTP" },
                      { value: "https", label: "HTTPS" },
                    ]}
                    onChange={(val) => setDialog({ ...dialog, rule: { ...dialog.rule, protocol: val } })}
                  />
                </label>

                <label className="field grow" style={{ minWidth: 220 }}>
                  {dialog.rule.regex ? "Host or IP range (regex)" : "Host, domain, or *.wildcard"}
                  <input
                    className="mono"
                    placeholder={dialog.rule.regex ? "^(.*\\.)?example\\.com$" : "example.com or *.example.com"}
                    value={dialog.rule.host}
                    onChange={(e) => setDialog({ ...dialog, rule: { ...dialog.rule, host: e.target.value } })}
                  />
                </label>

                <label className="field" style={{ width: 110 }}>
                  {dialog.rule.regex ? "Port (regex)" : "Port"}
                  <input
                    className="mono"
                    placeholder={dialog.rule.regex ? "80|443|8443" : "Any"}
                    value={dialog.rule.port || ""}
                    onChange={(e) => setDialog({ ...dialog, rule: { ...dialog.rule, port: e.target.value } })}
                  />
                </label>
              </div>

              <label className="field">
                {dialog.rule.regex ? "File / URL path (regex)" : "File / Path prefix (optional)"}
                <input
                  className="mono"
                  placeholder={dialog.rule.regex ? "^/api/v[12]/.*" : "/api/v1"}
                  value={dialog.rule.file || ""}
                  onChange={(e) => setDialog({ ...dialog, rule: { ...dialog.rule, file: e.target.value } })}
                />
              </label>

              <div className="row wrap" style={{ gap: 10 }}>
                <label className={`check-pill ${dialog.rule.regex ? "checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={!!dialog.rule.regex}
                    onChange={(e) => setDialog({ ...dialog, rule: { ...dialog.rule, regex: e.target.checked } })}
                  />
                  <span>Match using regular expressions</span>
                </label>

                <label className={`check-pill ${dialog.rule.enabled ? "checked" : ""}`}>
                  <input
                    type="checkbox"
                    checked={dialog.rule.enabled}
                    onChange={(e) => setDialog({ ...dialog, rule: { ...dialog.rule, enabled: e.target.checked } })}
                  />
                  <span>Rule enabled</span>
                </label>
              </div>
            </div>
            <div className="modal-foot">
              <button onClick={() => setDialog(null)}>Cancel</button>
              <button className="primary" onClick={() => void saveDialog()}>
                {dialog.index === null ? "Add Rule" : "Save Rule"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
