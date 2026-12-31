import { useEffect, useState } from "react";
import { api, AuthCompareRow, AuthRoleSpec, AuthWatchStatus, on, SavedAuthRole } from "../../lib/api";
import { notify, runToast } from "../../lib/toast";
import Icon from "../Icon";

interface Props {
  scopeHosts: string[];
  onSendToRepeater: (flowId: number) => void;
}

function headersTextToMap(text: string): Record<string, string> | undefined {
  const hdrMap: Record<string, string> = {};
  for (const line of (text || "").split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon > 0) {
      const k = line.slice(0, colon).trim();
      if (k) hdrMap[k] = line.slice(colon + 1).trim();
    }
  }
  return Object.keys(hdrMap).length > 0 ? hdrMap : undefined;
}

function mapToHeadersText(headers?: Record<string, string>): string {
  if (!headers) return "";
  return Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

function countHeaderLines(text: string): number {
  return (text || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.includes(":")).length;
}

export default function AuthComparePanel({ scopeHosts, onSendToRepeater }: Props) {
  const [authRoles, setAuthRoles] = useState<AuthRoleSpec[]>([
    { name: "Unauthenticated", cookie: "", authorization: "", unauthenticated: true },
    { name: "Low-Privilege", cookie: "", authorization: "" },
  ]);
  const [authRoleHeadersText, setAuthRoleHeadersText] = useState<string[]>(["", ""]);
  const [openHeadersIdx, setOpenHeadersIdx] = useState<Record<number, boolean>>({});
  const [savedRoles, setSavedRoles] = useState<SavedAuthRole[]>([]);
  const [importFlowId, setImportFlowId] = useState("");
  const [importRoleName, setImportRoleName] = useState("");
  const [authFlowIds, setAuthFlowIds] = useState("");
  const [authResults, setAuthResults] = useState<AuthCompareRow[]>([]);
  const [watchStatus, setWatchStatus] = useState<AuthWatchStatus>({
    enabled: false,
    inScopeOnly: true,
    skipStatic: true,
    roleCount: 0,
    totalRows: 0,
    sameAccess: 0,
    diffCount: 0,
    deniedCount: 0,
    errorCount: 0,
    queueDepth: 0,
  });
  const [onlyBypass, setOnlyBypass] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [idorBusy, setIdorBusy] = useState(false);
  const [idorMsg, setIdorMsg] = useState("");
  const [authInspect, setAuthInspect] = useState<{ rowIdx: number; outIdx: number } | null>(null);

  const prepareRoles = (): AuthRoleSpec[] =>
    authRoles.map((r, i) => ({
      ...r,
      headers: headersTextToMap(authRoleHeadersText[i] || ""),
    }));

  useEffect(() => {
    api.listAuthRoles().then(setSavedRoles).catch(() => {});
    api.getAuthWatchStatus().then(setWatchStatus).catch(() => {});
    api.listAuthWatchResults().then((rows) => {
      if (rows.length > 0) setAuthResults(rows);
    }).catch(() => {});

    const offRoles = on("authroles:changed", (next: SavedAuthRole[]) => {
      if (Array.isArray(next)) setSavedRoles(next);
    });
    const offStatus = on("authwatch:status", (st: AuthWatchStatus) => {
      if (st) setWatchStatus(st);
    });
    const offResult = on("authwatch:result", (row: AuthCompareRow) => {
      if (!row) return;
      setAuthResults((prev) => [row, ...prev.filter((r) => r.flowId !== row.flowId)].slice(0, 500));
      api.getAuthWatchStatus().then(setWatchStatus).catch(() => {});
    });
    return () => {
      offRoles();
      offStatus();
      offResult();
    };
  }, []);

  const getIds = () => {
    const ids = authFlowIds.split(",").map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n > 0);
    if (!ids.length) notify("Enter valid numeric Flow IDs.", "warn");
    return ids;
  };

  const toggleLiveWatch = async () => {
    const nextEnabled = !watchStatus.enabled;
    const roles = prepareRoles();
    if (nextEnabled && roles.length === 0) {
      notify("Add at least one role before enabling Live AuthZ Watch.", "warn");
      return;
    }
    await runToast(async () => {
      const st = await api.configureAuthWatch({
        enabled: nextEnabled,
        inScopeOnly: watchStatus.inScopeOnly,
        skipStatic: watchStatus.skipStatic,
        roles,
      });
      setWatchStatus(st);
      notify(nextEnabled ? "Live AuthZ Watch enabled on incoming proxy traffic." : "Live AuthZ Watch paused.", "ok");
    });
  };

  const addRoleToMatrix = (role: AuthRoleSpec) => {
    const hdrText = mapToHeadersText(role.headers);
    setAuthRoles((prev) => [...prev, role]);
    setAuthRoleHeadersText((prev) => [...prev, hdrText]);
  };

  const visibleResults = onlyBypass
    ? authResults.filter((r) => r.outcomes.some((o) => o.verdict === "SAME_ACCESS"))
    : authResults;

  return (
    <div className="discovery-scroll-view">
      {/* Live AuthZ Watch bar */}
      <div className="rule-card row wrap g8" style={{ alignItems: "center", justifyContent: "space-between" }}>
        <div className="row wrap g8" style={{ alignItems: "center" }}>
          <button
            type="button"
            className={watchStatus.enabled ? "primary" : ""}
            onClick={() => void toggleLiveWatch()}
            title="Automatically replay every new unique in-scope 2xx proxy flow against the roles below"
          >
            {watchStatus.enabled ? "Live Watch: ON" : "Live Watch: OFF"}
          </button>
          <label className="row fs115 g5 cp">
            <input
              type="checkbox"
              checked={watchStatus.inScopeOnly}
              onChange={(e) => {
                const inScopeOnly = e.target.checked;
                setWatchStatus((s) => ({ ...s, inScopeOnly }));
                if (watchStatus.enabled) {
                  void api.configureAuthWatch({
                    enabled: true,
                    inScopeOnly,
                    skipStatic: watchStatus.skipStatic,
                    roles: prepareRoles(),
                  }).then(setWatchStatus);
                }
              }}
            />
            In-scope only
          </label>
          <span className="dim fs115">
            {watchStatus.totalRows} tested · {watchStatus.sameAccess} bypass lead(s)
          </span>
        </div>
        <div className="row wrap g8" style={{ alignItems: "center" }}>
          <label className="row fs115 g5 cp">
            <input type="checkbox" checked={onlyBypass} onChange={(e) => setOnlyBypass(e.target.checked)} />
            SAME_ACCESS only
          </label>
          <button
            type="button"
            onClick={() =>
              void runToast(async () => {
                await api.clearAuthWatchResults();
                setAuthResults([]);
                setAuthInspect(null);
              }, "Cleared AuthZ results.")
            }
          >
            Clear Results
          </button>
        </div>
      </div>

      {/* Saved Role Profiles + Import from Flow */}
      <div className="rule-card col g8" style={{ alignItems: "stretch" }}>
        <div className="row wrap g8" style={{ alignItems: "center", justifyContent: "space-between" }}>
          <div className="row wrap g8" style={{ alignItems: "center" }}>
            <strong className="fs12">Saved Role Profiles</strong>
            <span className="dim fs115">Extract credentials from any captured History flow</span>
          </div>
          <div className="row wrap g6" style={{ alignItems: "center" }}>
            <input
              className="mono"
              style={{ width: 88 }}
              placeholder="Flow #"
              value={importFlowId}
              onChange={(e) => setImportFlowId(e.target.value)}
            />
            <input
              style={{ width: 160 }}
              placeholder="Role name (e.g. User B)"
              value={importRoleName}
              onChange={(e) => setImportRoleName(e.target.value)}
            />
            <button
              type="button"
              onClick={() => {
                const fid = Number(importFlowId.trim());
                if (!Number.isInteger(fid) || fid <= 0) {
                  notify("Enter a valid numeric Flow ID to extract credentials from.", "warn");
                  return;
                }
                void runToast(async () => {
                  const role = await api.extractAuthRoleFromFlow(fid, importRoleName.trim() || `Role #${fid}`);
                  addRoleToMatrix({
                    name: role.name,
                    cookie: role.cookie || "",
                    authorization: role.authorization || "",
                    headers: role.headers,
                    unauthenticated: role.unauthenticated,
                  });
                  setImportFlowId("");
                  setImportRoleName("");
                  notify(`Extracted & saved role "${role.name}" from #${fid}.`, "ok");
                });
              }}
            >
              Import from Flow
            </button>
          </div>
        </div>
        {savedRoles.length > 0 && (
          <div className="row wrap g6">
            {savedRoles.map((sr) => (
              <div key={sr.id} className="pill row g6" style={{ alignItems: "center" }}>
                <button
                  type="button"
                  className="cp"
                  style={{ border: "none", background: "transparent", padding: 0, color: "inherit", height: "auto", minHeight: 0 }}
                  title={`Add "${sr.name}" (${sr.sourceHost || "saved"}) to active matrix`}
                  onClick={() =>
                    addRoleToMatrix({
                      name: sr.name,
                      cookie: sr.cookie || "",
                      authorization: sr.authorization || "",
                      headers: sr.headers,
                      unauthenticated: sr.unauthenticated,
                    })
                  }
                >
                  <Icon name="plus" size={11} /> {sr.name}{sr.sourceFlowId ? ` (#${sr.sourceFlowId})` : ""}
                </button>
                <button
                  type="button"
                  aria-label={`Delete saved role ${sr.name}`}
                  style={{ border: "none", background: "transparent", padding: "0 2px", color: "var(--text-dim)", cursor: "pointer", height: "auto", minHeight: 0 }}
                  onClick={() => void runToast(() => api.deleteAuthRole(sr.id), `Deleted role "${sr.name}".`)}
                >
                  <Icon name="x" size={11} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Manual Matrix Controls */}
      <div className="row wrap g8 ae">
        <label className="field grow" style={{ minWidth: 220 }}>
          Flow IDs to Test (comma-separated)
          <input
            className="mono"
            placeholder="e.g. 12, 15, 19"
            value={authFlowIds}
            onChange={(e) => setAuthFlowIds(e.target.value)}
          />
        </label>
        <button
          onClick={() =>
            void runToast(async () => {
              const res = await api.listHistoryPage({
                text: "", methods: [], searchBodies: false, hideStatus: [],
                scopeHosts, inScopeOnly: scopeHosts.length > 0,
                minStatus: 200, maxStatus: 299, minLength: 0, maxLength: 0, maxLengthSet: false,
                minDuration: 0, maxDuration: 0, maxDurationSet: false, mime: "", extension: "",
                hasParameters: false, annotated: false, edited: false, listener: "", query: "",
                offset: 0, limit: 10,
              });
              const ids = (res.entries || []).map((e) => e.id).join(", ");
              if (ids) setAuthFlowIds(ids);
              else notify("No 2xx flows captured yet to fill.", "info");
            })
          }
          title="Populate from latest 10 captured 2xx requests"
        >
          Load Recent Flows
        </button>
        <button
          onClick={() => {
            addRoleToMatrix({ name: "Unauthenticated", cookie: "", authorization: "", unauthenticated: true });
          }}
          title="Add role that strips all standard auth headers (Cookie, Authorization, X-API-Key, tokens)"
        >
          <Icon name="plus" size={12} /> Unauthenticated
        </button>
        <button
          onClick={() => {
            addRoleToMatrix({ name: `Role ${authRoles.length + 1}`, cookie: "", authorization: "" });
          }}
        >
          <Icon name="plus" size={12} /> Add Role
        </button>
        <button
          className="primary"
          disabled={authBusy || idorBusy || !authFlowIds.trim()}
          onClick={async () => {
            const ids = getIds();
            if (!ids.length) return;
            const preparedRoles = prepareRoles();
            setAuthBusy(true);
            setAuthInspect(null);
            await runToast(async () => {
              const res = await api.runAuthCompare(preparedRoles, ids);
              setAuthResults(res);
              notify(`Completed Auth Compare on ${res.length} flows.`, "ok");
            });
            setAuthBusy(false);
          }}
        >
          {authBusy ? "Comparing..." : "Run Auth Matrix"}
        </button>
        <button
          disabled={authBusy || idorBusy || !authFlowIds.trim()}
          onClick={async () => {
            const ids = getIds();
            if (!ids.length) return;
            setIdorBusy(true);
            setIdorMsg("");
            try {
              const n = await api.runIDORProbe(ids);
              const msg = n > 0 ? `${n} IDOR lead(s) added to Scanner Findings.` : "No IDOR leads detected.";
              setIdorMsg(msg);
              notify(msg, n > 0 ? "ok" : "info");
            } catch (e: any) {
              const msg = `IDOR probe error: ${e?.message ?? e}`;
              setIdorMsg(msg);
              notify(msg, "error");
            } finally {
              setIdorBusy(false);
            }
          }}
          title="Perturb numeric IDs to detect IDOR/BOLA"
        >
          {idorBusy ? "Probing…" : "Probe IDOR"}
        </button>
      </div>
      {idorMsg && <div className="dim fs115">{idorMsg}</div>}

      {/* Role Cards */}
      <div className="rule-list">
        {authRoles.map((role, idx) => {
          const hdrText = authRoleHeadersText[idx] || "";
          const hdrCount = countHeaderLines(hdrText);
          const headersExpanded = Boolean(openHeadersIdx[idx]);
          return (
            <div key={idx} className="rule-card col g8" style={{ alignItems: "stretch" }}>
              <div className="row wrap g8" style={{ alignItems: "center" }}>
                <input
                  style={{ width: 150, minWidth: 120 }}
                  value={role.name}
                  placeholder="Role name"
                  onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))}
                />
                <label className="row fs115 g5 sh0 cp">
                  <input
                    type="checkbox"
                    checked={Boolean(role.unauthenticated)}
                    onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, unauthenticated: e.target.checked } : r)))}
                  />
                  Strip all auth
                </label>
                <input
                  className="mono grow"
                  style={{ minWidth: 180 }}
                  disabled={Boolean(role.unauthenticated)}
                  value={role.cookie || ""}
                  placeholder="Cookie override (blank = strip Cookie)"
                  onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, cookie: e.target.value } : r)))}
                />
                <input
                  className="mono grow"
                  style={{ minWidth: 180 }}
                  disabled={Boolean(role.unauthenticated)}
                  value={role.authorization || ""}
                  placeholder="Authorization override (blank = strip)"
                  onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, authorization: e.target.value } : r)))}
                />
                {!role.unauthenticated && (
                  <button
                    type="button"
                    className={headersExpanded ? "primary" : ""}
                    onClick={() => setOpenHeadersIdx((prev) => ({ ...prev, [idx]: !prev[idx] }))}
                    title="Edit optional custom auth/CSRF headers for this role"
                  >
                    {hdrCount > 0 ? `Headers (${hdrCount})` : "Headers"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() =>
                    void runToast(async () => {
                      await api.saveAuthRole({
                        id: "",
                        name: role.name || `Role ${idx + 1}`,
                        cookie: role.cookie || "",
                        authorization: role.authorization || "",
                        headers: headersTextToMap(hdrText),
                        unauthenticated: Boolean(role.unauthenticated),
                      });
                    }, `Saved role "${role.name || `Role ${idx + 1}`}".`)
                  }
                >
                  Save
                </button>
                {authRoles.length > 1 && (
                  <button
                    type="button"
                    className="danger"
                    onClick={() => {
                      setAuthRoles((prev) => prev.filter((_, i) => i !== idx));
                      setAuthRoleHeadersText((prev) => prev.filter((_, i) => i !== idx));
                      setOpenHeadersIdx({});
                    }}
                  >
                    Remove
                  </button>
                )}
              </div>
              {!role.unauthenticated && headersExpanded && (
                <textarea
                  className="mono fs115 p8 w100"
                  style={{ width: "100%", minHeight: 72 }}
                  rows={3}
                  value={hdrText}
                  placeholder="Optional custom headers (one per line, e.g. X-API-Key: user2-key)"
                  onChange={(e) => setAuthRoleHeadersText((prev) => prev.map((txt, i) => (i === idx ? e.target.value : txt)))}
                />
              )}
            </div>
          );
        })}
      </div>

      {visibleResults.length > 0 && (() => {
        const allOutcomes = visibleResults.flatMap((r) => r.outcomes);
        const bypassCount = allOutcomes.filter((o) => o.verdict === "SAME_ACCESS").length;
        const diffCount = allOutcomes.filter((o) => o.verdict === "DIFF").length;
        const deniedCount = allOutcomes.filter((o) => o.verdict === "DENIED").length;
        return (
          <div className="row wrap">
            <span className="pill" style={{ color: "var(--err)", borderColor: "var(--err)" }}>{bypassCount} SAME_ACCESS (Bypass Lead)</span>
            <span className="pill" style={{ color: "var(--warn)", borderColor: "var(--warn)" }}>{diffCount} DIFF</span>
            <span className="pill" style={{ color: "var(--ok)", borderColor: "var(--ok)" }}>{deniedCount} DENIED</span>
          </div>
        );
      })()}

      {visibleResults.length > 0 && (
        <table className="race-table">
          <thead>
            <tr>
              <th>Flow</th>
              <th>Baseline</th>
              <th>Role Outcomes &amp; Length Delta</th>
              <th style={{ width: 90 }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {visibleResults.map((row, rIdx) => (
              <tr key={row.flowId}>
                <td className="mono">
                  <div>#{row.flowId} {row.method}</div>
                  <div className="dim fs11">{row.url}</div>
                </td>
                <td className="mono">{row.baselineStatus} ({row.baselineLen} B)</td>
                <td>
                  <div className="row wrap g6">
                    {row.outcomes.map((o, i) => (
                      <button
                        key={i}
                        type="button"
                        className="pill cp"
                        title={o.reason || "Click to inspect response preview"}
                        onClick={() => setAuthInspect({ rowIdx: rIdx, outIdx: i })}
                        style={{
                          color: o.verdict === "SAME_ACCESS" ? "var(--err)" : o.verdict === "DENIED" ? "var(--ok)" : "var(--warn)",
                          borderColor: authInspect?.rowIdx === rIdx && authInspect?.outIdx === i ? "var(--accent)" : undefined,
                        }}
                      >
                        {o.roleName}: {o.statusCode || "ERR"} · {o.length}B ({o.verdict})
                      </button>
                    ))}
                  </div>
                </td>
                <td>
                  <button onClick={() => onSendToRepeater(row.flowId)}>Repeater</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {authInspect && visibleResults[authInspect.rowIdx]?.outcomes[authInspect.outIdx] && (() => {
        const row = visibleResults[authInspect.rowIdx];
        const out = row.outcomes[authInspect.outIdx];
        return (
          <div className="callout col g8">
            <div className="row row-bet wrap g8">
              <strong>Inspecting Flow #{row.flowId} — Role: {out.roleName} ({out.verdict})</strong>
              <span className="dim fs12">{out.reason || out.error}</span>
              <button onClick={() => setAuthInspect(null)}>Close</button>
            </div>
            <div className="row wrap g8" style={{ alignItems: "stretch" }}>
              <div className="col grow g4" style={{ minWidth: 260 }}>
                <span className="dim fs11">Baseline ({row.baselineStatus}, {row.baselineLen} B)</span>
                <pre className="mono fs11 p8 bdr br4 ova" style={{ margin: 0, maxHeight: 220, background: "var(--bg)" }}>{row.baselinePreview || "(empty body)"}</pre>
              </div>
              <div className="col grow g4" style={{ minWidth: 260 }}>
                <span className="dim fs11">{out.roleName} ({out.statusCode}, {out.length} B)</span>
                <pre className="mono fs11 p8 bdr br4 ova" style={{ margin: 0, maxHeight: 220, background: "var(--bg)" }}>{out.responsePreview || out.error || "(empty body)"}</pre>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
