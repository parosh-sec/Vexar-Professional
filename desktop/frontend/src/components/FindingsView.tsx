import { useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  copyText,
  Finding,
  FindingStatus,
  hostOf,
  matchesTarget,
  on,
  ScopeConfig,
  Severity,
} from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { toCsv } from "../lib/httpEditorUtils";
import { parseRawHttp } from "../lib/httpMessage";
import { notify } from "../lib/toast";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import HttpExchangeSplit from "./HttpExchangeSplit";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";
import SortableTh from "./SortableTh";

const SEV_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const sevColor: Record<Severity, string> = {
  critical: "var(--err)",
  high: "var(--err)",
  medium: "var(--warn)",
  low: "var(--accent-2)",
  info: "var(--text-dim)",
};

const STATUS_LABEL: Record<string, string> = {
  new: "new",
  confirmed: "confirmed",
  resolved: "resolved",
  "false-positive": "false positive",
};

type FindingSortCol = "severity" | "title" | "confidence" | "host" | "status";
type EvidenceSource = "probe" | "seed";

interface Evidence {
  source: EvidenceSource;
  requestRaw: string;
  responseRaw?: string;
  error?: string;
  urlHint?: string;
  flowId?: number;
  txId?: number;
}

interface Props {
  onOpenFlow: (flowId: number) => void;
}

function statusOf(f: Finding): FindingStatus {
  return f.status ?? "new";
}

function isObservation(f: Finding) {
  return (
    f.kind === "observation" ||
    (!f.kind &&
      f.source !== "ai" &&
      (f.title.startsWith("Missing ") ||
        f.title.startsWith("Cookie without ") ||
        f.title.startsWith("Potential DOM-based XSS") ||
        f.title.startsWith("Permissive CORS") ||
        f.title.startsWith("Version disclosure")))
  );
}

function sourceBucket(f: Finding): "active" | "passive" | "ai" {
  if (f.source === "ai") return "ai";
  if (f.kind === "active" || f.ruleId?.startsWith("active-") || (f.scanTrafficId ?? 0) > 0) {
    return "active";
  }
  return "passive";
}

function extractParamHint(f: Finding): string {
  try {
    const keys = [...new URL(f.url).searchParams.keys()];
    if (keys.length === 1) return keys[0];
    if (keys.length > 1) return `${keys.length} params`;
  } catch {
    // non-URL or relative target
  }
  const detail = `${f.confidenceReason || ""} ${f.detail || ""}`;
  const match = detail.match(/(?:param(?:eter)?|point|header|cookie|field)\s+[`"']?([A-Za-z0-9_.\-\[\]]+)[`"']?/i);
  if (match?.[1]) return match[1];
  return "—";
}

/** Passive and active findings from proxy, scanner, crawler and MCP, with local triage. */
export default function FindingsView({ onOpenFlow }: Props) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [scopeErr, setScopeErr] = useState("");
  const [selectedFindingId, setSelectedFindingId] = useState<number | null>(null);
  const [evidenceMode, setEvidenceMode] = useState<EvidenceSource>("probe");
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [findingSearch, setFindingSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("open");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [showObservations, setShowObservations] = useState(false);
  const [findingSortCol, setFindingSortCol] = useState<FindingSortCol>("severity");
  const [findingSortDir, setFindingSortDir] = useState<"asc" | "desc">("asc");
  const [statusErr, setStatusErr] = useState("");
  const [exportBusy, setExportBusy] = useState(false);
  const [auditBusy, setAuditBusy] = useState(false);
  const [findingCtx, setFindingCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  const [stale, setStale] = useState(false);
  const sequence = useRef(0);

  const refresh = async () => {
    const request = ++sequence.current;
    try {
      const next = await api.getFindings();
      if (request !== sequence.current) return;
      setFindings(next);
      setStale(false);
    } catch {
      if (request === sequence.current) setStale(true);
    }
  };

  const loadScope = () => {
    api
      .getScope()
      .then((s) => {
        setScope(s);
        setScopeErr("");
      })
      .catch((e) => setScopeErr(e instanceof Error ? e.message : String(e)));
  };

  useEffect(() => {
    void refresh();
    loadScope();
    const offs = [
      on("scanner:finding", () => void refresh()),
      on("scanner:changed", () => void refresh()),
      on("project:loaded", () => {
        void refresh();
        loadScope();
      }),
      on("scope:changed", (s: ScopeConfig) => {
        setScope(s);
        setScopeErr("");
      }),
    ];
    return () => offs.forEach((off) => off());
  }, []);

  const targets = scope?.hosts ?? [];
  const shown =
    targets.length > 0 ? findings.filter((f) => matchesTarget(hostOf(f.host), targets)) : findings;
  const observationCount = shown.filter(isObservation).length;
  const displaySet = showObservations ? shown : shown.filter((f) => !isObservation(f));

  const visible = useMemo(() => {
    const q = findingSearch.trim().toLowerCase();
    const list = displaySet.filter((f) => {
      if (statusFilter === "open" && statusOf(f) !== "new" && statusOf(f) !== "confirmed") {
        return false;
      }
      if (statusFilter !== "all" && statusFilter !== "open" && statusOf(f) !== statusFilter) {
        return false;
      }
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (sourceFilter !== "all" && sourceBucket(f) !== sourceFilter) return false;
      if (
        q &&
        !`${f.title} ${f.ruleId ?? ""} ${f.host} ${f.url} ${f.detail} ${f.confidenceReason ?? ""}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    const mul = findingSortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      let cmp = 0;
      switch (findingSortCol) {
        case "severity":
          cmp = SEV_ORDER[a.severity] - SEV_ORDER[b.severity];
          break;
        case "title":
          cmp = a.title.localeCompare(b.title);
          break;
        case "confidence":
          cmp = (a.confidence || "").localeCompare(b.confidence || "");
          break;
        case "host":
          cmp = a.host.localeCompare(b.host);
          break;
        case "status":
          cmp = statusOf(a).localeCompare(statusOf(b));
          break;
      }
      return cmp * mul || SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.id - b.id;
    });
  }, [displaySet, statusFilter, severityFilter, sourceFilter, findingSearch, findingSortCol, findingSortDir]);

  const selectedFinding = visible.find((f) => f.id === selectedFindingId) ?? null;
  const hasProbeTx = Boolean(selectedFinding?.scanTaskId && (selectedFinding?.scanTrafficId ?? 0) > 0);
  const hasSeedFlow = Boolean((selectedFinding?.flowId ?? 0) > 0);

  useEffect(() => {
    setEvidenceMode(hasProbeTx ? "probe" : "seed");
  }, [selectedFinding?.id, hasProbeTx]);

  useEffect(() => {
    setEvidence(null);
    setEvidenceLoading(false);
    if (!selectedFinding) return;
    let alive = true;
    const wantProbe = evidenceMode === "probe" && hasProbeTx;

    const load = async () => {
      setEvidenceLoading(true);
      try {
        if (wantProbe && selectedFinding.scanTaskId && selectedFinding.scanTrafficId) {
          try {
            const tx = await api.getScanTransaction(
              selectedFinding.scanTaskId,
              selectedFinding.scanTrafficId,
              false
            );
            if (!alive) return;
            if (tx?.rawRequest) {
              setEvidence({
                source: "probe",
                requestRaw: tx.rawRequest,
                responseRaw: tx.rawResponse,
                error: tx.error,
                urlHint: tx.url || selectedFinding.url,
                flowId: selectedFinding.flowId > 0 ? selectedFinding.flowId : undefined,
                txId: tx.txId,
              });
              return;
            }
          } catch {
            // fall through to seed flow when available
          }
        }
        if (selectedFinding.flowId > 0) {
          const fl = await api.getFlow(selectedFinding.flowId);
          if (!alive) return;
          setEvidence({
            source: "seed",
            requestRaw: fl.requestRaw,
            responseRaw: fl.responseRaw,
            urlHint: fl.url,
            flowId: fl.id,
          });
        }
      } catch {
        if (alive) setEvidence(null);
      } finally {
        if (alive) setEvidenceLoading(false);
      }
    };

    void load();
    return () => {
      alive = false;
    };
  }, [selectedFinding?.id, selectedFinding?.flowId, selectedFinding?.scanTaskId, selectedFinding?.scanTrafficId, evidenceMode, hasProbeTx]);

  const counts = visible.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  const runStatus = async (
    prefix: string,
    setBusy: ((b: boolean) => void) | null,
    fn: () => Promise<void>
  ) => {
    setStatusErr("");
    setBusy?.(true);
    try {
      await fn();
    } catch (e: unknown) {
      setStatusErr(`${prefix}: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy?.(false);
    }
  };

  const setStatus = (f: Finding, status: FindingStatus) =>
    runStatus("Set status failed", null, async () => {
      await api.setFindingStatus(f.id, status);
      void refresh();
    });

  const toggleFindingSort = (col: FindingSortCol) => {
    if (findingSortCol === col) setFindingSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setFindingSortCol(col);
      setFindingSortDir("asc");
    }
  };

  const runPassiveAudit = () =>
    runStatus("Passive audit failed", setAuditBusy, async () => {
      const targetHost = targets.length === 1 ? targets[0] : "";
      const res = await api.runPassiveAudit(targetHost);
      setShowObservations(true);
      await refresh();
      notify(
        `Passive audit (${targetHost || "all hosts"}) inspected ${res.flowsInspected} flow(s), added ${res.newFindings} finding(s).`,
        "ok"
      );
    });

  const exportFindings = () => {
    if (exportBusy || !visible.length) return Promise.resolve();
    const cols = [
      "id",
      "ruleId",
      "severity",
      "confidence",
      "status",
      "kind",
      "occurrences",
      "title",
      "host",
      "url",
      "detail",
      "confidenceReason",
      "flowId",
      "scanTaskId",
      "scanTrafficId",
      "source",
    ];
    return runStatus("CSV export failed", setExportBusy, async () => {
      const path = await api.saveFindingsCSV(
        toCsv(
          cols,
          visible.map((f) => [
            f.id,
            f.ruleId ?? "",
            f.severity,
            f.confidence ?? "",
            statusOf(f),
            f.kind ?? "issue",
            f.occurrences ?? 1,
            f.title,
            f.host,
            f.url,
            f.detail,
            f.confidenceReason ?? "",
            f.flowId,
            f.scanTaskId ?? "",
            f.scanTrafficId ?? "",
            f.source ?? "",
          ])
        )
      );
      if (path) notify(`Saved Findings CSV to ${path}`, "ok");
    });
  };

  const copyMarkdownReport = (f: Finding) =>
    runStatus("Report export failed", null, async () => {
      const md = await api.exportFindingReportMarkdown(f.id);
      const ok = await copyText(md);
      notify(ok ? "Copied redacted Markdown report." : "Clipboard unavailable.", ok ? "ok" : "error");
    });

  const sendEvidenceToRepeater = (f: Finding, ev?: Evidence | null) =>
    runStatus("Send to Repeater failed", null, async () => {
      let raw = ev?.requestRaw || "";
      let urlHint = ev?.urlHint || f.url || "";
      if (!raw) {
        if (f.scanTaskId && (f.scanTrafficId ?? 0) > 0) {
          try {
            const tx = await api.getScanTransaction(f.scanTaskId, f.scanTrafficId!, false);
            raw = tx.rawRequest;
            urlHint = tx.url || urlHint;
          } catch {
            // fallback below
          }
        }
        if (!raw && f.flowId > 0) {
          const fl = await api.getFlow(f.flowId);
          raw = fl.requestRaw;
          urlHint = fl.url || urlHint;
        }
      }
      if (!raw) throw new Error("No captured request available for this finding.");
      const parsed = parseRawHttp(raw);
      const host = parsed.headers.find((h) => h.name.toLowerCase() === "host")?.value?.trim() || f.host;
      const scheme = urlHint.toLowerCase().startsWith("http://") ? "http" : "https";
      await api.repeaterNewTab(scheme, host, raw);
      notify("Sent finding evidence to Repeater.", "ok");
    });

  const hasFilters =
    Boolean(findingSearch) ||
    severityFilter !== "all" ||
    statusFilter !== "open" ||
    sourceFilter !== "all";

  const stepSelection = (dir: 1 | -1) => {
    if (!visible.length) return;
    const cur = visible.findIndex((f) => f.id === selectedFindingId);
    const next =
      dir > 0
        ? Math.min(visible.length - 1, cur < 0 ? 0 : cur + 1)
        : Math.max(0, cur < 0 ? 0 : cur - 1);
    setSelectedFindingId(visible[next].id);
  };

  return (
    <div className="split-v findings-view">
      <div className="toolbar wrap bb">
        <b>Findings</b>
        <span className="dim">
          {visible.length} shown · {displaySet.length} available
        </span>
        {(["critical", "high", "medium", "low", "info"] as Severity[]).map((s) =>
          counts[s] ? (
            <span key={s} className="pill" style={{ color: sevColor[s] }}>
              {counts[s]} {s}
            </span>
          ) : null
        )}
        {stale && (
          <span role="alert">
            Refresh failed. Showing last results.{" "}
            <button type="button" onClick={() => void refresh()}>
              Retry
            </button>
          </span>
        )}
        {scopeErr && (
          <span className="err-text" role="alert">
            Scope load failed ({scopeErr}); showing all hosts.{" "}
            <button type="button" onClick={loadScope}>
              Retry
            </button>
          </span>
        )}
        {statusErr && (
          <span className="err-text row g4" role="alert">
            <span>{statusErr}</span>
            <button type="button" className="btn-xs" onClick={() => setStatusErr("")}>
              Dismiss
            </button>
          </span>
        )}
        <span className="grow" />
        <input
          aria-label="Search findings"
          className="w180"
          placeholder="Search issue, host, rule…"
          value={findingSearch}
          onChange={(e) => setFindingSearch(e.target.value)}
        />
        <SelectMenu
          ariaLabel="Filter by severity"
          value={severityFilter}
          options={[
            { value: "all", label: "All Severities" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High" },
            { value: "medium", label: "Medium" },
            { value: "low", label: "Low" },
            { value: "info", label: "Info" },
          ]}
          onChange={setSeverityFilter}
        />
        <SelectMenu
          ariaLabel="Filter by triage status"
          value={statusFilter}
          options={[
            { value: "open", label: "Open" },
            { value: "all", label: "All Statuses" },
            { value: "new", label: "New" },
            { value: "confirmed", label: "Confirmed" },
            { value: "resolved", label: "Resolved" },
            { value: "false-positive", label: "False Positive" },
          ]}
          onChange={setStatusFilter}
        />
        <SelectMenu
          ariaLabel="Filter by source"
          value={sourceFilter}
          options={[
            { value: "all", label: "All Sources" },
            { value: "active", label: "Active Scan" },
            { value: "passive", label: "Passive" },
            { value: "ai", label: "AI / MCP" },
          ]}
          onChange={setSourceFilter}
        />
        {hasFilters && (
          <button
            type="button"
            onClick={() => {
              setFindingSearch("");
              setSeverityFilter("all");
              setStatusFilter("open");
              setSourceFilter("all");
            }}
          >
            Reset
          </button>
        )}
        <button
          type="button"
          onClick={() => setShowObservations((v) => !v)}
          aria-pressed={showObservations}
          title="Show passive headers, cookies, and informational observations"
        >
          Observations ({observationCount})
        </button>
        <button
          type="button"
          onClick={() => void runPassiveAudit()}
          disabled={auditBusy}
          title={
            targets.length === 1
              ? `Run passive audit against ${targets[0]}`
              : "Run passive audit across all captured hosts"
          }
        >
          {auditBusy ? "Auditing…" : "Run Passive Audit"}
        </button>
        <button
          type="button"
          onClick={() => void exportFindings()}
          disabled={stale || exportBusy || visible.length === 0}
        >
          {exportBusy ? "Exporting…" : "Export CSV"}
        </button>
        <button
          type="button"
          className="danger"
          disabled={findings.length === 0}
          onClick={async () => {
            if (
              await confirmDialog("Clear all findings and observations from this session?", {
                title: "Clear Findings",
                confirmLabel: "Clear",
                danger: true,
              })
            ) {
              api
                .clearFindings()
                .then(refresh)
                .catch((e) => setStatusErr(String(e?.message ?? e)));
            }
          }}
        >
          Clear
        </button>
      </div>

      <ResizableSplit
        direction="vertical"
        storageKey="findings.issueSplit"
        initialSize={54}
        minSize={25}
        maxSize={82}
        hideSecond={!selectedFinding}
        first={
          <div
            className="pane f1 h100"
            tabIndex={0}
            onKeyDown={(e) => {
              const tag = (e.target as HTMLElement | null)?.tagName;
              if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
              if (e.key === "ArrowDown") {
                e.preventDefault();
                stepSelection(1);
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                stepSelection(-1);
              }
            }}
          >
            <table className="hist-table mnw700">
              <colgroup>
                {[76, 0, 110, 100, 160, 84, 110, 120].map((w, i) => (
                  <col key={i} style={w ? { width: w } : undefined} />
                ))}
              </colgroup>
              <thead>
                <tr>
                  {(
                    [
                      ["severity", "Severity"],
                      ["title", "Issue"],
                    ] as const
                  ).map(([col, label]) => (
                    <SortableTh
                      key={col}
                      label={label}
                      active={findingSortCol === col}
                      sortDir={findingSortDir}
                      onClick={() => toggleFindingSort(col)}
                    />
                  ))}
                  <th>Parameter</th>
                  {(
                    [
                      ["confidence", "Confidence"],
                      ["host", "Host"],
                    ] as const
                  ).map(([col, label]) => (
                    <SortableTh
                      key={col}
                      label={label}
                      active={findingSortCol === col}
                      sortDir={findingSortDir}
                      onClick={() => toggleFindingSort(col)}
                    />
                  ))}
                  <th>Source</th>
                  <SortableTh
                    label="Status"
                    active={findingSortCol === "status"}
                    sortDir={findingSortDir}
                    onClick={() => toggleFindingSort("status")}
                  />
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((f) => (
                  <tr
                    key={f.id}
                    className={selectedFindingId === f.id ? "sel" : ""}
                    tabIndex={0}
                    aria-selected={selectedFindingId === f.id}
                    onKeyDown={(event) => {
                      if (event.target !== event.currentTarget || !["Enter", " "].includes(event.key)) {
                        return;
                      }
                      event.preventDefault();
                      setSelectedFindingId(selectedFindingId === f.id ? null : f.id);
                    }}
                    onClick={() => setSelectedFindingId(selectedFindingId === f.id ? null : f.id)}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      setSelectedFindingId(f.id);
                      setFindingCtx({
                        x: e.clientX,
                        y: e.clientY,
                        items: [
                          { label: "Mark New", onClick: () => void setStatus(f, "new") },
                          { label: "Mark Confirmed", icon: "check", onClick: () => void setStatus(f, "confirmed") },
                          { label: "Mark Resolved", onClick: () => void setStatus(f, "resolved") },
                          { label: "Mark False Positive", onClick: () => void setStatus(f, "false-positive") },
                          { separator: true },
                          { label: "Copy Report (MD)", icon: "copy", onClick: () => void copyMarkdownReport(f) },
                          {
                            label: "Send Evidence to Repeater",
                            icon: "repeat",
                            disabled: !(f.flowId > 0 || (f.scanTaskId && (f.scanTrafficId ?? 0) > 0)),
                            onClick: () => void sendEvidenceToRepeater(f),
                          },
                          {
                            label: "Copy Request URL",
                            icon: "copy",
                            onClick: () =>
                              void copyText(f.url || f.host).then((ok) =>
                                notify(ok ? "Request URL copied." : "Clipboard unavailable.", ok ? "ok" : "error")
                              ),
                          },
                          ...(f.flowId > 0
                            ? [{ label: `Open Flow #${f.flowId}`, onClick: () => onOpenFlow(f.flowId) }]
                            : []),
                        ],
                      });
                    }}
                  >
                    <td className="fw7" style={{ color: sevColor[f.severity] }}>
                      {f.severity.toUpperCase()}
                    </td>
                    <td title={f.detail}>
                      {f.source === "ai" && (
                        <span className="ai-tag" title="Reported via MCP">
                          MCP
                        </span>
                      )}
                      {isObservation(f) && (
                        <span className="ai-tag">{f.kind === "lead" ? "Lead" : "Obs"}</span>
                      )}
                      <span>{f.title}</span>
                      {f.ruleId && <span className="dim mono ml6 fs105">{f.ruleId}</span>}
                      {(f.occurrences ?? 1) > 1 && <span className="dim"> ×{f.occurrences}</span>}
                    </td>
                    <td className="mono dim">{extractParamHint(f)}</td>
                    <td className="dim" title={f.confidenceReason || ""}>
                      {f.confidence || "Unrated"}
                    </td>
                    <td className="mono">{f.host}</td>
                    <td className="dim">{f.source === "ai" ? "MCP" : f.kind || "—"}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <SelectMenu
                        ariaLabel={`Triage status for ${f.title}`}
                        value={statusOf(f)}
                        onChange={(val) => void setStatus(f, val as FindingStatus)}
                        className="w100"
                        options={(["new", "confirmed", "resolved", "false-positive"] as FindingStatus[]).map(
                          (s) => ({
                            value: s,
                            label: STATUS_LABEL[s][0].toUpperCase() + STATUS_LABEL[s].slice(1),
                          })
                        )}
                      />
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="row g4">
                        {f.scanTrafficId ? (
                          <span className="pill mono">Tx #{f.scanTrafficId}</span>
                        ) : null}
                        {f.flowId > 0 && (
                          <button type="button" onClick={() => onOpenFlow(f.flowId)}>
                            Flow
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!stale && visible.length === 0 && (
              <div className="table-empty-fill">
                <EmptyState icon="shield" title="No Findings">
                  {targets.length === 0
                    ? "Add a target in the Target tab, then browse through the proxy or run a passive audit."
                    : shown.length > 0
                      ? `No findings match the current filters (${shown.length} in scope, ${observationCount} hidden observations).`
                      : "No vulnerability findings match your current filters."}
                </EmptyState>
              </div>
            )}
          </div>
        }
        second={
          selectedFinding ? (
            <div className="split-v wh100">
              <div className="row wrap p6-12 bb bg-e g8">
                <strong style={{ color: sevColor[selectedFinding.severity] }}>
                  {selectedFinding.severity.toUpperCase()}
                </strong>
                <b>{selectedFinding.title}</b>
                {selectedFinding.confidence && (
                  <span className="pill">{selectedFinding.confidence}</span>
                )}
                <span className="mono dim trunc" style={{ maxWidth: 380 }}>
                  {selectedFinding.url || selectedFinding.host}
                </span>
                <span className="grow" />
                {hasProbeTx && hasSeedFlow && (
                  <div className="seg-control" role="group" aria-label="Evidence source">
                    <button
                      type="button"
                      className={evidenceMode === "probe" ? "active" : ""}
                      onClick={() => setEvidenceMode("probe")}
                    >
                      Mutated Probe
                    </button>
                    <button
                      type="button"
                      className={evidenceMode === "seed" ? "active" : ""}
                      onClick={() => setEvidenceMode("seed")}
                    >
                      Original Seed
                    </button>
                  </div>
                )}
                <button
                  type="button"
                  onClick={() => void sendEvidenceToRepeater(selectedFinding, evidence)}
                  disabled={!evidence}
                >
                  Repeater
                </button>
                <button type="button" onClick={() => void copyMarkdownReport(selectedFinding)}>
                  Copy Report (MD)
                </button>
                <button
                  type="button"
                  onClick={() => void setStatus(selectedFinding, "confirmed")}
                >
                  Confirm
                </button>
                <button
                  type="button"
                  onClick={() => void setStatus(selectedFinding, "false-positive")}
                >
                  False Positive
                </button>
                {selectedFinding.flowId > 0 && (
                  <button type="button" onClick={() => onOpenFlow(selectedFinding.flowId)}>
                    Open Flow #{selectedFinding.flowId}
                  </button>
                )}
                <button type="button" onClick={() => setSelectedFindingId(null)}>
                  Close
                </button>
              </div>
              <div className="p8-12 bb fs12" style={{ flexShrink: 0, maxHeight: 110, overflowY: "auto" }}>
                <div>{selectedFinding.detail || "No additional advisory detail."}</div>
                {selectedFinding.confidenceReason && (
                  <div className="mono dim fs11 mt4">
                    Evidence: {selectedFinding.confidenceReason}
                  </div>
                )}
              </div>
              <div className="f1" style={{ minHeight: 0 }}>
                {evidenceLoading ? (
                  <div className="p12 dim fs12">Loading request/response evidence…</div>
                ) : evidence ? (
                  <HttpExchangeSplit
                    requestRaw={evidence.requestRaw}
                    responseRaw={evidence.responseRaw}
                    error={evidence.error}
                    urlHint={evidence.urlHint}
                    flowId={evidence.flowId}
                    requestTitle={
                      evidence.source === "probe"
                        ? `Mutated Probe Request${evidence.txId ? ` (#${evidence.txId})` : ""}`
                        : "Original Seed Request"
                    }
                    responseTitle={
                      evidence.source === "probe"
                        ? `Mutated Probe Response${evidence.txId ? ` (#${evidence.txId})` : ""}`
                        : "Original Seed Response"
                    }
                    responsePlaceholder="No response captured"
                  />
                ) : (
                  <div className="p12 dim fs12">
                    No captured HTTP request/response attached to this finding.
                  </div>
                )}
              </div>
            </div>
          ) : null
        }
      />
      {findingCtx && (
        <ContextMenu
          x={findingCtx.x}
          y={findingCtx.y}
          items={findingCtx.items}
          onClose={() => setFindingCtx(null)}
        />
      )}
    </div>
  );
}
