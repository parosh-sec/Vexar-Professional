import { useState } from "react";
import { api, AuthCompareRow, AuthRoleSpec } from "../../lib/api";
import { notify } from "../../lib/toast";

interface Props {
  scopeHosts: string[];
  onSendToRepeater: (flowId: number) => void;
}

export default function AuthComparePanel({ scopeHosts, onSendToRepeater }: Props) {
  const [authRoles, setAuthRoles] = useState<AuthRoleSpec[]>([
    { name: "Unauthenticated", cookie: "", authorization: "", unauthenticated: true },
    { name: "Low-Privilege", cookie: "", authorization: "" },
  ]);
  const [authRoleHeadersText, setAuthRoleHeadersText] = useState<string[]>(["", ""]);
  const [authFlowIds, setAuthFlowIds] = useState("");
  const [authResults, setAuthResults] = useState<AuthCompareRow[]>([]);
  const [authBusy, setAuthBusy] = useState(false);
  const [idorBusy, setIdorBusy] = useState(false);
  const [idorMsg, setIdorMsg] = useState("");
  const [authInspect, setAuthInspect] = useState<{ rowIdx: number; outIdx: number } | null>(null);
  const getIds = () => {
    const ids = authFlowIds.split(",").map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n > 0);
    if (!ids.length) notify("Enter valid numeric Flow IDs.", "warn");
    return ids;
  };

  return (
    <div className="discovery-scroll-view">
      <div className="row wrap g8 ae">
        <label className="field grow">
          Flow IDs to Test (comma-separated)
          <input
            className="mono"
            placeholder="e.g. 12, 15, 19"
            value={authFlowIds}
            onChange={(e) => setAuthFlowIds(e.target.value)}
          />
        </label>
        <button
          onClick={async () => {
            try {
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
            } catch (e: any) {
              notify(String(e?.message ?? e), "error");
            }
          }}
          title="Populate from latest 10 captured 2xx requests"
        >
          Load Recent Flows
        </button>
        <button
          onClick={() => {
            setAuthRoles((prev) => [...prev, { name: "Unauthenticated", cookie: "", authorization: "", unauthenticated: true }]);
            setAuthRoleHeadersText((prev) => [...prev, ""]);
          }}
          title="Add role that strips all standard auth headers (Cookie, Authorization, X-API-Key, tokens)"
        >
          + Unauthenticated
        </button>
        <button
          onClick={() => {
            setAuthRoles((prev) => [...prev, { name: `Role ${prev.length + 1}`, cookie: "", authorization: "" }]);
            setAuthRoleHeadersText((prev) => [...prev, ""]);
          }}
        >
          + Add Role
        </button>
        <button
          className="primary"
          disabled={authBusy || idorBusy || !authFlowIds.trim()}
          onClick={async () => {
            const ids = getIds();
            if (!ids.length) return;
            const preparedRoles: AuthRoleSpec[] = authRoles.map((r, i) => {
              const hdrMap: Record<string, string> = {};
              for (const line of (authRoleHeadersText[i] || "").split(/\r?\n/)) {
                const colon = line.indexOf(":");
                if (colon > 0) {
                  const k = line.slice(0, colon).trim();
                  const v = line.slice(colon + 1).trim();
                  if (k) hdrMap[k] = v;
                }
              }
              return { ...r, headers: Object.keys(hdrMap).length > 0 ? hdrMap : undefined };
            });
            setAuthBusy(true);
            setAuthInspect(null);
            try {
              const res = await api.runAuthCompare(preparedRoles, ids);
              setAuthResults(res);
              notify(`Completed Auth Compare on ${res.length} flows.`, "ok");
            } catch (e: any) {
              notify(`Auth Compare error: ${e?.message ?? e}`, "error");
            } finally {
              setAuthBusy(false);
            }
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
      <div className="rule-list">
        {authRoles.map((role, idx) => (
          <div key={idx} className="rule-card" style={{ alignItems: "flex-start" }}>
            <div className="col" style={{ gap: 4, width: 160 }}>
              <input
                value={role.name}
                placeholder="Role name"
                onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))}
              />
              <label className="row" style={{ gap: 5, fontSize: 11.5 }}>
                <input
                  type="checkbox"
                  checked={Boolean(role.unauthenticated)}
                  onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, unauthenticated: e.target.checked } : r)))}
                />
                Strip all auth
              </label>
            </div>
            <div className="col grow" style={{ gap: 6 }}>
              <div className="row g6">
                <input
                  className="mono grow"
                  disabled={Boolean(role.unauthenticated)}
                  value={role.cookie || ""}
                  placeholder="Cookie override (blank = strip Cookie)"
                  onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, cookie: e.target.value } : r)))}
                />
                <input
                  className="mono grow"
                  disabled={Boolean(role.unauthenticated)}
                  value={role.authorization || ""}
                  placeholder="Authorization override (blank = strip)"
                  onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, authorization: e.target.value } : r)))}
                />
              </div>
              {!role.unauthenticated && (
                <textarea
                  className="mono fs115 p6"
                  rows={2}
                  value={authRoleHeadersText[idx] || ""}
                  placeholder="Optional custom headers (one per line, e.g. X-API-Key: user2-key)"
                  onChange={(e) => setAuthRoleHeadersText((prev) => prev.map((txt, i) => (i === idx ? e.target.value : txt)))}
                />
              )}
            </div>
            {authRoles.length > 1 && (
              <button
                className="danger"
                onClick={() => {
                  setAuthRoles((prev) => prev.filter((_, i) => i !== idx));
                  setAuthRoleHeadersText((prev) => prev.filter((_, i) => i !== idx));
                }}
              >
                Remove
              </button>
            )}
          </div>
        ))}
      </div>
      {authResults.length > 0 && (() => {
        const allOutcomes = authResults.flatMap((r) => r.outcomes);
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
      {authResults.length > 0 && (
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
            {authResults.map((row, rIdx) => (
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
      {authInspect && authResults[authInspect.rowIdx]?.outcomes[authInspect.outIdx] && (() => {
        const row = authResults[authInspect.rowIdx];
        const out = row.outcomes[authInspect.outIdx];
        return (
          <div className="callout col g8">
            <div className="row row-bet">
              <strong>Inspecting Flow #{row.flowId} — Role: {out.roleName} ({out.verdict})</strong>
              <span className="dim fs12">{out.reason || out.error}</span>
              <button onClick={() => setAuthInspect(null)}>Close</button>
            </div>
            <div className="row wrap">
              <div className="col grow">
                <span className="dim fs11">Baseline ({row.baselineStatus}, {row.baselineLen} B)</span>
                <textarea className="mono fs11" rows={6} readOnly value={row.baselinePreview || "(empty body)"} />
              </div>
              <div className="col grow">
                <span className="dim fs11">{out.roleName} ({out.statusCode}, {out.length} B)</span>
                <textarea className="mono fs11" rows={6} readOnly value={out.responsePreview || out.error || "(empty body)"} />
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
