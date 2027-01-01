import { ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  ActiveScanCheckMeta,
  ActiveScanConfig,
  ActiveScanPreset,
  ActiveScanTask,
  AuditItem,
  copyText,
  DiffResult,
  Finding,
  FlowView,
  LiveScanTarget,
  on,
  PointSelector,
  ResourcePoolSpec,
  SavedScanConfig,
  ScanTransaction,
  ScopeConfig,
  TaskSnapshot,
} from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { notify, runToast } from "../lib/toast";
import CheckPill from "./CheckPill";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import DiffLines from "./DiffLines";
import EmptyState from "./EmptyState";
import FindingsView from "./FindingsView";
import Icon from "./Icon";
import NumberStepper from "./NumberStepper";
import RawMessage from "./RawMessage";
import ResizableSplit from "./ResizableSplit";
import SelectMenu, { SelectOption } from "./SelectMenu";

interface Props {
  seedFlows?: FlowView[];
  clearSeeds?: () => void;
  focusFindingsTick?: number;
  onSendTxToRepeater?: (tx: ScanTransaction) => void;
  onOpenFlow?: (flowId: number) => void;
}

type Mode = "workspace" | "launcher" | "all_findings" | "live";
type LauncherTab = "target" | "config" | "points" | "pool";
type WorkspaceTab = "overview" | "items" | "logger" | "findings" | "events" | "audit";
type TxTab = "req" | "resp" | "diff" | "meta" | "exec";

interface TxFilterState {
  search: string;
  host: string;
  method: string;
  checkId: string;
  phase: string;
  state: string;
  code: string;
}

const EMPTY_TX_FILTER: TxFilterState = {
  search: "",
  host: "",
  method: "",
  checkId: "",
  phase: "",
  state: "",
  code: "",
};

const TX_PAGE_SIZE = 250;
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const severityTone = (s: string) =>
  s === "critical" || s === "high" ? "err" : s === "medium" ? "warn" : s === "low" ? "accent" : "dim";
const formatMs = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n}ms`);
const formatTime = (t: number) => (t ? new Date(t).toLocaleTimeString() : "—");
const POINT_TYPES = ["query", "form", "json", "cookie", "xml", "header", "path", "multipart", "body"];
const SCAN_PHASES: SelectOption[] = [
  { value: "", label: "All Phases" },
  { value: "baseline", label: "Baseline" },
  { value: "active", label: "Active Probe" },
  { value: "verify_control", label: "Verify Control" },
  { value: "verify_timing", label: "Verify Timing" },
];
const TX_STATES: SelectOption[] = [
  { value: "", label: "All States" },
  { value: "received", label: "Received" },
  { value: "timeout", label: "Timeouts" },
  { value: "failed", label: "Failures" },
];
const SCAN_TYPES: SelectOption[] = [
  { value: "audit_messages", label: "Audit selected messages" },
  { value: "crawl_and_audit", label: "Crawl & audit" },
  { value: "passive_analysis", label: "Passive analysis" },
];
const PRESET_FALLBACK_OPTIONS: SelectOption[] = [
  { value: "lightweight", label: "Lightweight (L1 Safe)" },
  { value: "fast", label: "Fast (L2 High/Crit)" },
  { value: "balanced", label: "Balanced (L2 Confirm)" },
  { value: "deep", label: "Deep (L3 Timing+OAST)" },
];

const INITIAL_FORM = {
  scanType: "audit_messages",
  preset: "balanced",
  poolId: "standard",
  concurrency: 10,
  requestsPerSec: 0,
  minDelayMs: 0,
  jitterMs: 0,
  name: "",
  raw: "",
  rawHost: "",
  rawScheme: "https",
  excludeParams: "",
  includeStateTokens: false,
  disableAutoRefreshCsrf: false,
  oastDomain: "",
  attackerHost: "",
  jwksUrl: "",
  jwtPublicKeyPem: "",
};

function normalizePresetId(id?: string): string {
  const norm = (id || "").trim().toLowerCase();
  if (norm === "thorough" || norm === "custom" || norm === "deep") return "deep";
  if (norm === "lightweight" || norm === "fast" || norm === "balanced") return norm;
  return "balanced";
}

function toggleSetItem(source: Set<string>, key: string): Set<string> {
  const next = new Set(source);
  if (next.has(key)) next.delete(key);
  else next.add(key);
  return next;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err || "Unknown error");
}

function hasActiveTxFilter(f: TxFilterState): boolean {
  return !!(f.search || f.host || f.method || f.checkId || f.phase || f.state || f.code);
}

function DataTable<T extends string | number>({
  headers,
  rows,
  empty,
}: {
  headers: string[];
  rows: {
    key: T;
    selected?: boolean;
    onSelect?: () => void;
    onContextMenu?: (e: React.MouseEvent<HTMLTableRowElement>) => void;
    cells: ReactNode[];
  }[];
  empty?: ReactNode;
}) {
  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!rows.length || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
    const tag = (e.target as HTMLElement | null)?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    e.preventDefault();
    const curIdx = rows.findIndex((r) => r.selected);
    const nextIdx =
      e.key === "ArrowDown"
        ? Math.min(rows.length - 1, curIdx < 0 ? 0 : curIdx + 1)
        : Math.max(0, curIdx < 0 ? 0 : curIdx - 1);
    rows[nextIdx]?.onSelect?.();
  };

  if (!rows.length && empty) return <>{empty}</>;

  return (
    <div className="f1 ovy" tabIndex={0} onKeyDown={handleKeyDown}>
      <table className="hist-table">
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr
              key={r.key}
              className={r.selected ? "sel" : ""}
              aria-selected={!!r.selected}
              onClick={r.onSelect}
              onContextMenu={r.onContextMenu}
            >
              {r.cells.map((cell, idx) => (
                <td key={idx}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FieldRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

function SegControl<T extends string>({
  value,
  onChange,
  items,
}: {
  value: T;
  onChange: (next: T) => void;
  items: { key: T; label: ReactNode }[];
}) {
  return (
    <div className="seg-control">
      {items.map((it) => (
        <button
          key={it.key}
          type="button"
          className={value === it.key ? "active" : ""}
          onClick={() => onChange(it.key)}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}

function OverviewCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="bdr p10 col g4">
      <strong>{title}</strong>
      {children}
    </div>
  );
}

function PointPill({ selected, children }: { selected: boolean; children: ReactNode }) {
  return <span className={`pill ${selected ? "sc-ok" : "dim"}`}>{children}</span>;
}

export default function ScannerView({
  seedFlows = [],
  clearSeeds,
  focusFindingsTick = 0,
  onSendTxToRepeater,
  onOpenFlow,
}: Props) {
  const [checks, setChecks] = useState<ActiveScanCheckMeta[]>([]);
  const [presets, setPresets] = useState<ActiveScanPreset[]>([]);
  const [pools, setPools] = useState<ResourcePoolSpec[]>([]);
  const [selectedChecks, setSelectedChecks] = useState<Set<string>>(new Set());
  const [form, setForm] = useState(INITIAL_FORM);
  const [checkQuery, setCheckQuery] = useState("");
  const [runs, setRuns] = useState<ActiveScanTask[]>([]);
  const [runsError, setRunsError] = useState("");
  const [starting, setStarting] = useState(false);
  const [liveTargets, setLiveTargets] = useState<LiveScanTarget[]>([]);
  const [liveHostInput, setLiveHostInput] = useState("");
  const [savedConfigs, setSavedConfigs] = useState<SavedScanConfig[]>([]);
  const [configName, setConfigName] = useState("");
  const [mode, setMode] = useState<Mode>("workspace");
  const [launcherTab, setLauncherTab] = useState<LauncherTab>("target");
  const [workspaceTab, setWorkspaceTab] = useState<WorkspaceTab>("logger");
  const [drafts, setDrafts] = useState<FlowView[]>([]);
  const [markIdx, setMarkIdx] = useState(0);
  const [addTaskId, setAddTaskId] = useState("");
  const [scopeCfg, setScopeCfg] = useState<ScopeConfig | null>(null);
  const [previewItems, setPreviewItems] = useState<AuditItem[]>([]);
  const [previewError, setPreviewError] = useState("");
  const [pointTypes, setPointTypes] = useState<Set<string>>(new Set(POINT_TYPES));
  const [marks, setMarks] = useState<PointSelector[]>([]);
  const rawTargetRef = useRef<HTMLTextAreaElement>(null);
  const rawMarkRef = useRef<HTMLTextAreaElement>(null);
  const previewSeqRef = useRef(0);

  const [activeTaskId, setActiveTaskId] = useState("");
  const [workspace, setWorkspace] = useState<{
    detail: TaskSnapshot | null;
    txs: ScanTransaction[];
    txTotal: number;
    findings: Finding[];
  }>({ detail: null, txs: [], txTotal: 0, findings: [] });
  const [workspaceError, setWorkspaceError] = useState("");
  const [selectedTx, setSelectedTx] = useState<ScanTransaction | null>(null);
  const [txTab, setTxTab] = useState<TxTab>("req");
  const [txDiff, setTxDiff] = useState<DiffResult | null>(null);
  const [unmask, setUnmask] = useState(false);
  const [txFilter, setTxFilter] = useState<TxFilterState>(EMPTY_TX_FILTER);
  const [txOffset, setTxOffset] = useState(0);
  const [selectedItem, setSelectedItem] = useState<AuditItem | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [findingTx, setFindingTx] = useState<ScanTransaction | null>(null);
  const [findingDiff, setFindingDiff] = useState<DiffResult | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const pollRef = useRef<number | null>(null);
  const wsSeqRef = useRef(0);

  const patchForm = (partial: Partial<typeof INITIAL_FORM>) =>
    setForm((cur) => ({ ...cur, ...partial }));

  const codeTrim = txFilter.code.trim();
  const codeInvalid = codeTrim !== "" && !/^\d{3}$/.test(codeTrim);
  const parsedStatusCode = codeInvalid || !codeTrim ? 0 : Number(codeTrim);

  const presetOptions = useMemo<SelectOption[]>(() => {
    if (!presets.length) return PRESET_FALLBACK_OPTIONS;
    return presets.map((p) => ({ value: p.id, label: `${p.label} (L${p.maxLevel})` }));
  }, [presets]);

  const poolOptions = useMemo<SelectOption[]>(
    () => [
      { value: "", label: "Custom" },
      ...pools.map((p) => ({ value: p.id, label: p.name || p.id })),
    ],
    [pools]
  );

  const loadRuns = useCallback(async () => {
    try {
      const list = await api.listActiveScans();
      setRuns(list);
      setRunsError("");
      setActiveTaskId((cur) => cur || list[0]?.id || "");
    } catch (err) {
      setRunsError(errorMessage(err));
    }
  }, []);

  const loadWorkspace = useCallback(
    async (id: string) => {
      if (!id) return;
      const seq = ++wsSeqRef.current;
      try {
        const [detail, page, findings] = await Promise.all([
          api.getActiveScanDetail(id),
          api.listScanTransactions(
            id,
            txFilter.search,
            txFilter.host,
            txFilter.method,
            txFilter.checkId,
            txFilter.phase,
            txFilter.state,
            parsedStatusCode,
            TX_PAGE_SIZE,
            txOffset
          ),
          api.getFindings(),
        ]);
        if (seq !== wsSeqRef.current) return;
        setWorkspace({
          detail,
          txs: page.items || [],
          txTotal: page.total || 0,
          findings: findings || [],
        });
        setWorkspaceError("");
      } catch (err) {
        if (seq !== wsSeqRef.current) return;
        setWorkspaceError(errorMessage(err));
      }
    },
    [txFilter, parsedStatusCode, txOffset]
  );

  const openTask = useCallback((id: string) => {
    setActiveTaskId(id);
    setSelectedTx(null);
    setSelectedItem(null);
    setSelectedFinding(null);
    setTxOffset(0);
    setMode("workspace");
  }, []);

  const updateTxFilter = (partial: Partial<TxFilterState>) => {
    setTxFilter((cur) => ({ ...cur, ...partial }));
    setTxOffset(0);
  };

  useEffect(() => {
    api.getActiveScanChecks()
      .then((c) => {
        setChecks(c);
        setSelectedChecks(new Set(c.map((x) => x.id)));
      })
      .catch((err) => notify(`Failed to load scanner checks: ${errorMessage(err)}`, "error"));
    api.getActiveScanPresets().then(setPresets).catch((err) => notify(`Failed to load presets: ${errorMessage(err)}`, "error"));
    api.getResourcePools().then(setPools).catch((err) => notify(`Failed to load resource pools: ${errorMessage(err)}`, "error"));
    api.listLiveScanTargets().then(setLiveTargets).catch((err) => notify(`Failed to load live scan targets: ${errorMessage(err)}`, "error"));
    api.listScanConfigs().then(setSavedConfigs).catch((err) => notify(`Failed to load saved configs: ${errorMessage(err)}`, "error"));
    api.getScope().then(setScopeCfg).catch((err) => notify(`Failed to load scope: ${errorMessage(err)}`, "error"));
  }, []);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  useEffect(() => {
    const offs = [
      on("scanner:progress", () => {
        void loadRuns();
        if (activeTaskId && mode === "workspace") void loadWorkspace(activeTaskId);
      }),
      on("scanner:tx", (id) => {
        if (id === activeTaskId && mode === "workspace") void loadWorkspace(activeTaskId);
      }),
      on("scanner:finding", () => {
        void loadRuns();
        if (activeTaskId && mode === "workspace") void loadWorkspace(activeTaskId);
      }),
    ];
    return () => {
      offs.forEach((off) => {
        try {
          off();
        } catch {
          // listener teardown
        }
      });
    };
  }, [loadRuns, loadWorkspace, activeTaskId, mode]);

  useEffect(() => {
    if (activeTaskId && mode === "workspace") void loadWorkspace(activeTaskId);
  }, [activeTaskId, mode, loadWorkspace]);

  useEffect(() => {
    if (focusFindingsTick > 0) setMode("all_findings");
  }, [focusFindingsTick]);

  useEffect(() => {
    if (seedFlows.length) {
      setDrafts(seedFlows);
      setMarkIdx(0);
      setMarks([]);
      setMode("launcher");
      setLauncherTab("target");
      clearSeeds?.();
    }
  }, [seedFlows, clearSeeds]);

  useEffect(() => {
    const hasActive = runs.some(
      (r) => r.status === "running" || r.status === "queued" || r.status === "paused"
    );
    if (!hasActive) {
      if (pollRef.current) clearInterval(pollRef.current);
      pollRef.current = null;
      return;
    }
    if (!pollRef.current) {
      pollRef.current = window.setInterval(() => {
        void loadRuns();
        if (activeTaskId && mode === "workspace") void loadWorkspace(activeTaskId);
      }, 1200);
    }
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
      pollRef.current = null;
    };
  }, [runs, activeTaskId, mode, loadRuns, loadWorkspace]);

  const openTx = useCallback(
    async (row: ScanTransaction, revealAuth = unmask) => {
      if (!activeTaskId) return;
      try {
        setSelectedTx(await api.getScanTransaction(activeTaskId, row.txId, revealAuth));
      } catch (err) {
        notify(`Failed to load transaction #${row.txId}: ${errorMessage(err)}`, "error");
        setSelectedTx(row);
      }
    },
    [activeTaskId, unmask]
  );

  const toggleUnmask = () => {
    const next = !unmask;
    setUnmask(next);
    if (selectedTx) void openTx(selectedTx, next);
  };

  useEffect(() => {
    if (!selectedTx) {
      setTxDiff(null);
      return;
    }
    const base =
      workspace.detail?.auditItems?.find((it) => it.id === selectedTx.auditItemId)?.rawRequest ||
      workspace.detail?.auditItems?.[0]?.rawRequest ||
      "";
    if (!base) {
      setTxDiff(null);
      return;
    }
    api.diffText(base, selectedTx.rawRequest).then(setTxDiff).catch(() => setTxDiff(null));
  }, [selectedTx, workspace.detail]);

  useEffect(() => {
    if (!selectedFinding?.scanTrafficId || !activeTaskId) {
      setFindingTx(null);
      setFindingDiff(null);
      return;
    }
    const lookupTaskId = selectedFinding.scanTaskId || activeTaskId;
    api
      .getScanTransaction(lookupTaskId, selectedFinding.scanTrafficId, unmask)
      .then((tx) => {
        setFindingTx(tx);
        const base =
          workspace.detail?.auditItems?.find(
            (it) => it.id === tx.auditItemId || it.flowId === selectedFinding.flowId
          )?.rawRequest || "";
        if (base && tx.rawRequest) {
          api.diffText(base, tx.rawRequest).then(setFindingDiff).catch(() => setFindingDiff(null));
        } else {
          setFindingDiff(null);
        }
      })
      .catch(() => {
        setFindingTx(null);
        setFindingDiff(null);
      });
  }, [selectedFinding, activeTaskId, unmask, workspace.detail]);

  const buildConfig = useCallback(
    (): ActiveScanConfig => ({
      scanType: form.scanType,
      preset: normalizePresetId(form.preset),
      name: form.name.trim() || undefined,
      poolId: form.poolId || undefined,
      concurrency: form.poolId ? undefined : form.concurrency,
      requestsPerSec: form.poolId ? undefined : form.requestsPerSec,
      minDelayMs: form.poolId ? undefined : form.minDelayMs,
      jitterMs: form.poolId ? undefined : form.jitterMs,
      checks: selectedChecks.size === checks.length ? [] : [...selectedChecks],
      includePointTypes: [...pointTypes],
      excludeParams: form.excludeParams
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      includeStateTokens: form.includeStateTokens || undefined,
      disableAutoRefreshCsrf: form.disableAutoRefreshCsrf || undefined,
      selectedPoints: marks.length ? marks : undefined,
      oastDomain: form.oastDomain.trim() || undefined,
      attackerHost: form.attackerHost.trim() || undefined,
      jwtPublicKeyPem: form.jwtPublicKeyPem.trim() || undefined,
      jwksUrl: form.jwksUrl.trim() || undefined,
    }),
    [form, selectedChecks, checks.length, pointTypes, marks]
  );

  const draftIds = useMemo(() => drafts.map((d) => d.id).filter((i) => i > 0), [drafts]);
  const draftIdsKey = draftIds.join(",");
  const marksKey = JSON.stringify(marks);
  const pointTypesKey = useMemo(() => [...pointTypes].sort().join(","), [pointTypes]);
  const selectedChecksKey = useMemo(
    () => (selectedChecks.size === checks.length ? "*" : [...selectedChecks].sort().join(",")),
    [selectedChecks, checks.length]
  );

  useEffect(() => {
    if (mode !== "launcher" || (launcherTab !== "points" && launcherTab !== "target")) return;
    if (!draftIds.length && !form.raw.trim()) {
      setPreviewItems([]);
      setPreviewError("");
      return;
    }
    const seq = ++previewSeqRef.current;
    const timer = window.setTimeout(() => {
      const cfg = buildConfig();
      if (!draftIds.length) {
        const hdr = form.raw
          .split(/\r?\n/)
          .find((l) => /^host:/i.test(l))
          ?.replace(/^host:\s*/i, "")
          .trim();
        cfg.scheme = form.rawScheme;
        cfg.host = form.rawHost.trim() || hdr || "";
      }
      api
        .previewScanPoints(draftIds.length ? "" : form.raw, draftIds, cfg)
        .then((items) => {
          if (seq !== previewSeqRef.current) return;
          setPreviewItems(items || []);
          setPreviewError("");
        })
        .catch((err) => {
          if (seq !== previewSeqRef.current) return;
          setPreviewError(errorMessage(err));
        });
    }, 180);
    return () => window.clearTimeout(timer);
  }, [
    mode,
    launcherTab,
    draftIdsKey,
    draftIds,
    form.raw,
    form.rawScheme,
    form.rawHost,
    pointTypesKey,
    form.excludeParams,
    marksKey,
    selectedChecksKey,
    buildConfig,
  ]);

  const markHighlighted = () => {
    const el = launcherTab === "points" ? rawMarkRef.current : rawTargetRef.current;
    if (!el) return notify("Select text inside the request box first.", "warn");
    const start = el.selectionStart ?? 0;
    const end = el.selectionEnd ?? 0;
    const snippet = el.value.slice(start, end);
    if (!snippet.trim()) return notify("Highlight text first.", "warn");
    const activeDraft = drafts.length > 0 ? drafts[markIdx] : undefined;
    setMarks((prev) => [
      ...prev,
      {
        flowId: activeDraft?.id,
        name: snippet.slice(0, 28),
        location: "forced",
        start,
        end,
      },
    ]);
  };

  const startScan = async () => {
    if (!selectedChecks.size) return notify("Select at least one check.", "error");
    const cfg = buildConfig();
    if (drafts.length) {
      cfg.flowIds = drafts.map((x) => x.id);
    } else if (form.raw.trim()) {
      const hdr = form.raw
        .split(/\r?\n/)
        .find((l) => /^host:/i.test(l))
        ?.replace(/^host:\s*/i, "")
        .trim();
      cfg.rawRequest = form.raw;
      cfg.scheme = form.rawScheme;
      cfg.host = form.rawHost.trim() || hdr || "";
      if (!cfg.host) return notify("Host required.", "error");
    } else {
      return notify("Select flow(s) or paste raw HTTP.", "error");
    }
    setStarting(true);
    await runToast(async () => {
      const id = await api.startActiveScan(cfg);
      openTask(id);
      setWorkspaceTab("logger");
      await loadRuns();
      await loadWorkspace(id);
      notify(`Scan #${id} started.`, "ok");
    });
    setStarting(false);
  };

  const cancelTask = async (task: ActiveScanTask, after: () => Promise<unknown>) => {
    const ok = await confirmDialog(`Cancel active scan "${task.name}"?`, {
      confirmLabel: "Cancel Scan",
      danger: true,
    });
    if (!ok) return;
    await runToast(() => api.stopActiveScan(task.id).then(after), "Scan cancelled.");
  };

  const disableLiveTarget = async (host: string) => {
    const ok = await confirmDialog(`Disable live automated auditing for "${host}"?`, {
      confirmLabel: "Disable",
      danger: true,
    });
    if (!ok) return;
    await runToast(async () => {
      await api.removeLiveScanTarget(host);
      setLiveTargets(await api.listLiveScanTargets());
    }, "Live target disabled.");
  };

  const deleteSavedConfig = async (name: string) => {
    const ok = await confirmDialog(`Delete saved scan config "${name}"?`, {
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    await runToast(async () => {
      await api.deleteScanConfig(name);
      setSavedConfigs(await api.listScanConfigs());
    }, "Config deleted.");
  };

  const copyMarkdownReport = (finding: Finding) =>
    void runToast(async () => {
      const md = await api.exportFindingReportMarkdown(finding.id);
      const ok = await copyText(md);
      notify(ok ? "Copied redacted Markdown report." : "Clipboard unavailable.", ok ? "ok" : "error");
    });

  const handleCopy = async (text: string, label = "Copied.") => {
    const ok = await copyText(text);
    notify(ok ? label : "Clipboard unavailable.", ok ? "ok" : "error");
  };

  const sortedChecks = useMemo(() => {
    const q = checkQuery.trim().toLowerCase();
    return [...checks]
      .filter((c) => !q || `${c.title} ${c.id} ${c.vulnClass}`.toLowerCase().includes(q))
      .sort((a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9));
  }, [checks, checkQuery]);

  const effectivePreset = normalizePresetId(form.preset);
  const maxLevel = presets.find((p) => p.id === effectivePreset)?.maxLevel ?? 2;
  const blockedCount = useMemo(
    () => checks.filter((c) => selectedChecks.has(c.id) && c.maxLevel > maxLevel).length,
    [checks, selectedChecks, maxLevel]
  );

  const { detail, txs, txTotal, findings } = workspace;
  const activeTask = detail?.task ?? runs.find((r) => r.id === activeTaskId) ?? null;

  const taskFindings = useMemo(() => {
    if (!activeTask) return [];
    const auditKeys = new Set(
      (detail?.auditLog || []).map(
        (al) => `${al.findingRuleId}|${al.title}|${al.txId || 0}`
      )
    );
    return findings.filter((fn) => {
      if (fn.scanTaskId) return fn.scanTaskId === activeTask.id;
      return (
        fn.host === activeTask.target &&
        auditKeys.has(`${fn.ruleId || ""}|${fn.title}|${fn.scanTrafficId || 0}`)
      );
    });
  }, [findings, activeTask, detail]);

  const selectedPool = pools.find((p) => p.id === form.poolId);
  const counters = activeTask?.counters;
  const txFiltered = hasActiveTxFilter(txFilter);
  const txRangeStart = txTotal === 0 ? 0 : txOffset + 1;
  const txRangeEnd = Math.min(txTotal, txOffset + txs.length);
  const txCountBadge = txFiltered
    ? `${txTotal} match`
    : String(counters?.requestsDispatched ?? txTotal);

  const renderTaskControls = (task: ActiveScanTask, after: () => Promise<unknown>) => (
    <>
      <button
        type="button"
        onClick={() =>
          void runToast(() => api.pauseActiveScan(task.id, task.status !== "paused").then(after))
        }
      >
        {task.status === "paused" ? "Resume" : "Pause"}
      </button>
      <button type="button" onClick={() => void cancelTask(task, after)}>
        Cancel
      </button>
    </>
  );

  const openTaskMenu = (e: React.MouseEvent, task: ActiveScanTask) => {
    e.preventDefault();
    const isActive = task.status === "running" || task.status === "queued" || task.status === "paused";
    const items: ContextMenuItem[] = [
      { label: "Open Workspace", icon: "external-link", onClick: () => openTask(task.id) },
      { label: "Copy Target", icon: "copy", disabled: !task.target, onClick: () => task.target && void handleCopy(task.target) },
    ];
    if (isActive) {
      items.push({ separator: true });
      items.push({
        label: task.status === "paused" ? "Resume Scan" : "Pause Scan",
        icon: task.status === "paused" ? "play" : "pause",
        onClick: () => void runToast(() => api.pauseActiveScan(task.id, task.status !== "paused").then(loadRuns)),
      });
      items.push({
        label: "Cancel Scan",
        icon: "stop",
        danger: true,
        onClick: () => void cancelTask(task, loadRuns),
      });
    }
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const openTxMenu = (e: React.MouseEvent, row: ScanTransaction) => {
    e.preventDefault();
    const items: ContextMenuItem[] = [
      { label: "Inspect Transaction", icon: "search", onClick: () => void openTx(row) },
      { label: "Copy URL", icon: "copy", onClick: () => void handleCopy(row.url) },
      {
        label: "Copy Raw Request",
        icon: "copy",
        onClick: () =>
          void api
            .getScanTransaction(activeTaskId, row.txId, unmask)
            .then((full) => handleCopy(full.rawRequest, "Copied request."))
            .catch((err) => notify(errorMessage(err), "error")),
      },
      {
        label: "Copy Raw Response",
        icon: "copy",
        onClick: () =>
          void api
            .getScanTransaction(activeTaskId, row.txId, unmask)
            .then((full) => handleCopy(full.rawResponse || full.error || "", "Copied response."))
            .catch((err) => notify(errorMessage(err), "error")),
      },
    ];
    if (onSendTxToRepeater) {
      items.push({ separator: true });
      items.push({
        label: "Send to Repeater",
        icon: "repeat",
        onClick: () =>
          void api
            .getScanTransaction(activeTaskId, row.txId, unmask)
            .then((full) => onSendTxToRepeater(full))
            .catch((err) => notify(errorMessage(err), "error")),
      });
    }
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const openItemMenu = (e: React.MouseEvent, it: AuditItem) => {
    e.preventDefault();
    const items: ContextMenuItem[] = [
      { label: "Copy URL", icon: "copy", onClick: () => void handleCopy(it.url) },
      { label: "Copy Raw Request", icon: "copy", onClick: () => void handleCopy(it.rawRequest) },
    ];
    if (it.flowId && onOpenFlow) {
      items.push({
        label: `Open History #${it.flowId}`,
        icon: "history",
        onClick: () => onOpenFlow(it.flowId!),
      });
    }
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const openFindingMenu = (e: React.MouseEvent, fn: Finding) => {
    e.preventDefault();
    const items: ContextMenuItem[] = [
      { label: "Copy Report (MD)", icon: "copy", onClick: () => copyMarkdownReport(fn) },
      { label: "Copy URL", icon: "copy", onClick: () => void handleCopy(fn.url) },
    ];
    if (fn.flowId > 0 && onOpenFlow) {
      items.push({
        label: `Open History #${fn.flowId}`,
        icon: "history",
        onClick: () => onOpenFlow(fn.flowId),
      });
    }
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const activeDraftForMark = drafts.length > 0 ? drafts[markIdx] : undefined;
  const markViewerText =
    drafts.length > 0 ? previewItems[markIdx]?.rawRequest || "" : form.raw;

  return (
    <div className="col-f1 oh">
      <div className="toolbar">
        <div className="row g8">
          <Icon name="shield" size={15} />
          <strong>Active Scanner</strong>
          <span className="pill">{checks.length} checks</span>
        </div>
        <SegControl
          value={mode}
          onChange={setMode}
          items={[
            { key: "workspace", label: "Workspace" },
            {
              key: "launcher",
              label: (
                <span className="row g4">
                  <Icon name="plus" size={12} />
                  <span>New Scan</span>
                </span>
              ),
            },
            { key: "all_findings", label: "Findings" },
            { key: "live", label: `Live (${liveTargets.length})` },
          ]}
        />
        <div className="grow" />
        <div className="row g8">
          <button
            type="button"
            title="Refresh scanner tasks and details"
            aria-label="Refresh scanner"
            onClick={() => {
              void loadRuns();
              if (activeTaskId) void loadWorkspace(activeTaskId);
            }}
          >
            <Icon name="replay" size={12} />
          </button>
        </div>
      </div>

      {runsError && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>Failed to load scan tasks: {runsError}</span>
          <button type="button" onClick={() => void loadRuns()}>
            Retry
          </button>
        </div>
      )}

      {mode === "all_findings" ? (
        <div className="f1 oh">
          <FindingsView onOpenFlow={onOpenFlow ?? (() => {})} />
        </div>
      ) : (
        <ResizableSplit
          direction="horizontal"
          initialSize={22}
          minSize={15}
          maxSize={36}
          storageKey="sc-split"
          className="f1"
          first={
            <div className="col h100 bg-e">
              <div className="row row-bet bb p10">
                <strong>Tasks ({runs.length})</strong>
                <button
                  type="button"
                  className="primary row g4"
                  onClick={() => setMode("launcher")}
                >
                  <Icon name="plus" size={12} />
                  <span>New</span>
                </button>
              </div>
              <div
                className="f1 ovy col g8 p8"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (!runs.length || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
                  e.preventDefault();
                  const curIdx = runs.findIndex((r) => r.id === activeTaskId);
                  const nextIdx =
                    e.key === "ArrowDown"
                      ? Math.min(runs.length - 1, curIdx < 0 ? 0 : curIdx + 1)
                      : Math.max(0, curIdx < 0 ? 0 : curIdx - 1);
                  openTask(runs[nextIdx].id);
                }}
              >
                {!runs.length ? (
                  <EmptyState title="No scans">Send from History or click New.</EmptyState>
                ) : (
                  runs.map((r) => {
                    const c = r.counters;
                    const isActive =
                      r.status === "running" || r.status === "queued" || r.status === "paused";
                    return (
                      <div
                        key={r.id}
                        onClick={() => openTask(r.id)}
                        onContextMenu={(e) => openTaskMenu(e, r)}
                        className={`col g6 bdr p8 sc-task ${
                          r.id === activeTaskId && mode === "workspace" ? "bdr-acc" : ""
                        }`}
                        style={{ cursor: "pointer" }}
                      >
                        <div className="row row-bet g6">
                          <div className="row g6 mw0">
                            <span className={`sc-dot sc-${r.status}`} />
                            <strong className="trunc">{r.name}</strong>
                          </div>
                          <span className="pill">{r.stage || r.status}</span>
                        </div>
                        <div className="row wrap row-bet fs11 dim mono">
                          <span>
                            {c
                              ? `${c.requestsDispatched} req · ${c.responsesReceived} ok`
                              : `${r.done}/${r.total}`}
                          </span>
                          <span>{r.findings} fnd</span>
                        </div>
                        {isActive && (
                          <div className="row g6" onClick={(e) => e.stopPropagation()}>
                            {renderTaskControls(r, loadRuns)}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          }
          second={
            mode === "live" ? (
              <div className="discovery-scroll-view">
                <section className="discovery-card">
                  <strong>Live Automated Audit (Opt-In)</strong>
                  <span className="dim fs115">
                    Uses profile: <b>{effectivePreset}</b> · {selectedChecks.size} selected check(s)
                  </span>
                  <div className="row wrap g8">
                    <input
                      className="grow"
                      value={liveHostInput}
                      onChange={(e) => setLiveHostInput(e.target.value)}
                      placeholder="target.example"
                    />
                    <button
                      type="button"
                      className="primary"
                      disabled={!liveHostInput.trim()}
                      onClick={() =>
                        void runToast(async () => {
                          await api.setLiveScanTarget({
                            host: liveHostInput.trim(),
                            preset: effectivePreset,
                            checks:
                              selectedChecks.size === checks.length ? [] : [...selectedChecks],
                            poolId: form.poolId || undefined,
                          });
                          setLiveTargets(await api.listLiveScanTargets());
                          setLiveHostInput("");
                        }, "Enabled.")
                      }
                    >
                      Enable
                    </button>
                  </div>
                  {liveTargets.map((t) => (
                    <div key={t.host} className="sc-row">
                      <strong>
                        {t.host} ({normalizePresetId(t.preset)})
                      </strong>
                      <button type="button" onClick={() => void disableLiveTarget(t.host)}>
                        Disable
                      </button>
                    </div>
                  ))}
                </section>
              </div>
            ) : mode === "launcher" ? (
              <div className="col h100 oh">
                <div className="row row-bet bb p10">
                  <SegControl
                    value={launcherTab}
                    onChange={setLauncherTab}
                    items={[
                      { key: "target", label: "1. Target" },
                      { key: "config", label: "2. Config" },
                      { key: "points", label: "3. Points" },
                      { key: "pool", label: "4. Pool & Start" },
                    ]}
                  />
                  <button
                    type="button"
                    className="primary row g4"
                    disabled={starting || !selectedChecks.size}
                    onClick={() => void startScan()}
                  >
                    <Icon name="play" size={12} />
                    <span>{starting ? "Starting…" : "Start Scan"}</span>
                  </button>
                </div>
                <div className="discovery-scroll-view f1">
                  {launcherTab === "target" && (
                    <section className="discovery-card">
                      <div className="sc-grid">
                        <FieldRow label="Scan Type">
                          <SelectMenu
                            value={form.scanType}
                            options={SCAN_TYPES}
                            onChange={(scanType) => patchForm({ scanType })}
                          />
                        </FieldRow>
                        <FieldRow label="Task Name">
                          <input
                            value={form.name}
                            onChange={(e) => patchForm({ name: e.target.value })}
                            placeholder="Auto-named"
                          />
                        </FieldRow>
                      </div>
                      {scopeCfg && (
                        <div className="bdr p8 col g4 fs115">
                          <strong>
                            Active Scope Rules {scopeCfg.enabled ? "(Enabled)" : "(Unrestricted)"}
                          </strong>
                          <span className="dim mono">
                            Include:{" "}
                            {scopeCfg.hosts?.length
                              ? scopeCfg.hosts.join(", ")
                              : scopeCfg.include?.length
                                ? scopeCfg.include.map((r) => `${r.host || "*"}${r.file || ""}`).join(", ")
                                : "(all hosts — set Target Scope to restrict)"}
                          </span>
                          {scopeCfg.exclude?.length ? (
                            <span className="dim mono">
                              Exclude:{" "}
                              {scopeCfg.exclude.map((r) => `${r.host || "*"}${r.file || ""}`).join(", ")}
                            </span>
                          ) : null}
                        </div>
                      )}
                      {drafts.length > 0 ? (
                        <div className="col g6">
                          <div className="row wrap row-bet g6">
                            <strong>Selected ({drafts.length})</strong>
                            <div className="row wrap g6">
                              {drafts.length > 1 && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void runToast(async () => {
                                      const keep = new Set(
                                        await api.consolidateScanFlows(drafts.map((d) => d.id))
                                      );
                                      setDrafts((prev) => prev.filter((d) => keep.has(d.id)));
                                    }, "Consolidated redundant flows.")
                                  }
                                >
                                  Consolidate Redundant
                                </button>
                              )}
                              {runs.length > 0 && (
                                <div className="row g6">
                                  <SelectMenu
                                    value={addTaskId}
                                    options={[
                                      { value: "", label: "Add to existing scan…" },
                                      ...runs.map((r) => ({ value: r.id, label: r.name })),
                                    ]}
                                    onChange={setAddTaskId}
                                    style={{ minWidth: 170 }}
                                  />
                                  <button
                                    type="button"
                                    disabled={!addTaskId}
                                    onClick={() =>
                                      void runToast(async () => {
                                        const newId = await api.addFlowsToScan(
                                          addTaskId,
                                          drafts.map((d) => d.id)
                                        );
                                        openTask(newId);
                                        setWorkspaceTab("logger");
                                        await loadRuns();
                                        await loadWorkspace(newId);
                                      }, "Added flows to scan.")
                                    }
                                  >
                                    Add
                                  </button>
                                </div>
                              )}
                              <button type="button" onClick={() => setDrafts([])}>
                                Use Raw
                              </button>
                            </div>
                          </div>
                          {drafts.map((fl) => (
                            <div key={fl.id} className="sc-row">
                              <span className="mono fs115">
                                #{fl.id} · {fl.method} {fl.scheme}://{fl.host}
                                {fl.path}
                              </span>
                              <span className="pill">
                                {previewItems.find((p) => p.flowId === fl.id)?.status || "in_scope"}
                              </span>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <>
                          <div className="row wrap g8">
                            <SelectMenu
                              value={form.rawScheme}
                              options={[
                                { value: "https", label: "HTTPS" },
                                { value: "http", label: "HTTP" },
                              ]}
                              onChange={(rawScheme) => patchForm({ rawScheme })}
                              style={{ width: 96 }}
                            />
                            <input
                              className="grow"
                              value={form.rawHost}
                              onChange={(e) => patchForm({ rawHost: e.target.value })}
                              placeholder="host[:port]"
                            />
                          </div>
                          <textarea
                            ref={rawTargetRef}
                            className="sc-mono-box"
                            value={form.raw}
                            onChange={(e) => patchForm({ raw: e.target.value })}
                            placeholder={"GET /search?q=1 HTTP/1.1\r\nHost: target.example\r\n\r\n"}
                            rows={9}
                          />
                        </>
                      )}
                    </section>
                  )}

                  {launcherTab === "config" && (
                    <section className="discovery-card">
                      <div className="sc-grid">
                        <FieldRow label="Profile">
                          <SelectMenu
                            value={effectivePreset}
                            options={presetOptions}
                            onChange={(preset) => patchForm({ preset })}
                          />
                        </FieldRow>
                        <FieldRow label="Save Config">
                          <div className="row g6">
                            <input
                              className="grow"
                              value={configName}
                              onChange={(e) => setConfigName(e.target.value)}
                              placeholder="Name…"
                            />
                            <button
                              type="button"
                              disabled={!configName.trim()}
                              onClick={() =>
                                void runToast(async () => {
                                  await api.saveScanConfig(configName.trim(), buildConfig());
                                  setSavedConfigs(await api.listScanConfigs());
                                  setConfigName("");
                                }, "Saved.")
                              }
                            >
                              Save
                            </button>
                          </div>
                        </FieldRow>
                      </div>
                      {blockedCount > 0 && (
                        <div className="sc-alert fs115">
                          <Icon name="alert" size={13} />
                          <span>
                            {blockedCount} check(s) require the Deep (L3) profile for timing/OAST
                            probes.
                          </span>
                        </div>
                      )}
                      {savedConfigs.length > 0 && (
                        <div className="row wrap g6">
                          {savedConfigs.map((sc) => (
                            <span key={sc.name} className="target-chip">
                              <button
                                type="button"
                                className="btn-xs"
                                onClick={() => {
                                  const c = sc.config;
                                  patchForm({
                                    preset: normalizePresetId(c.preset),
                                    poolId: c.poolId || "standard",
                                    concurrency: c.concurrency || 10,
                                    requestsPerSec: c.requestsPerSec ?? 0,
                                  });
                                  setSelectedChecks(
                                    c.checks?.length
                                      ? new Set(c.checks)
                                      : new Set(checks.map((x) => x.id))
                                  );
                                }}
                              >
                                {sc.name}
                              </button>
                              <button
                                type="button"
                                className="btn-xs"
                                title={`Delete ${sc.name}`}
                                aria-label={`Delete saved config ${sc.name}`}
                                onClick={() => void deleteSavedConfig(sc.name)}
                              >
                                <Icon name="x" size={11} />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                      <div className="row wrap g8 row-bet">
                        <strong>
                          Checks ({selectedChecks.size}/{checks.length})
                        </strong>
                        <div className="row g6">
                          <input
                            type="search"
                            value={checkQuery}
                            onChange={(e) => setCheckQuery(e.target.value)}
                            placeholder="Filter…"
                            style={{ width: 140 }}
                          />
                          <button
                            type="button"
                            onClick={() => setSelectedChecks(new Set(checks.map((c) => c.id)))}
                          >
                            All
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setSelectedChecks(
                                new Set(
                                  checks
                                    .filter((c) => c.severity === "high" || c.severity === "critical")
                                    .map((c) => c.id)
                                )
                              )
                            }
                          >
                            High+
                          </button>
                          <button type="button" onClick={() => setSelectedChecks(new Set())}>
                            None
                          </button>
                        </div>
                      </div>
                      <div className="sc-checks">
                        {sortedChecks.map((c) => (
                          <CheckPill
                            key={c.id}
                            checked={selectedChecks.has(c.id)}
                            onChange={() => setSelectedChecks((prev) => toggleSetItem(prev, c.id))}
                            className="sc-chk-pill"
                            label={
                              <span className="col mw0">
                                <span className="sc-chk-ttl">{c.title}</span>
                                <span className={`sc-sev sc-sev-${severityTone(c.severity)}`}>
                                  {c.severity} · L{c.maxLevel}
                                  {c.maxLevel > maxLevel ? " (Deep)" : ""}
                                  {c.requiresBrowser ? " · Browser" : ""}
                                  {c.requiresOast ? " · OAST" : ""}
                                  {c.intrusive ? " · Intrusive" : ""}
                                  {c.locations?.length ? ` · ${c.locations.join("/")}` : ""}
                                </span>
                              </span>
                            }
                          />
                        ))}
                      </div>
                    </section>
                  )}

                  {launcherTab === "points" && (
                    <section className="discovery-card">
                      <div className="row wrap row-bet g8">
                        <strong>Insertion Points</strong>
                        <button type="button" className="row g4" onClick={markHighlighted}>
                          <Icon name="plus" size={12} />
                          <span>Mark Highlighted</span>
                        </button>
                      </div>
                      <div className="row wrap g6">
                        {POINT_TYPES.map((t) => (
                          <CheckPill
                            key={t}
                            checked={pointTypes.has(t)}
                            onChange={() => setPointTypes((prev) => toggleSetItem(prev, t))}
                            label={t}
                          />
                        ))}
                      </div>
                      <FieldRow label="Exclude Parameters">
                        <input
                          value={form.excludeParams}
                          onChange={(e) => patchForm({ excludeParams: e.target.value })}
                          placeholder="csrf_token, _ga"
                        />
                      </FieldRow>
                      <div className="row wrap g6">
                        <CheckPill
                          checked={!form.includeStateTokens}
                          onChange={() => patchForm({ includeStateTokens: !form.includeStateTokens })}
                          label="Skip anti-CSRF & session tokens"
                        />
                        <CheckPill
                          checked={!form.disableAutoRefreshCsrf}
                          onChange={() => patchForm({ disableAutoRefreshCsrf: !form.disableAutoRefreshCsrf })}
                          label="Auto-refresh single-use CSRF"
                        />
                      </div>
                      {previewError && (
                        <div className="sc-alert fs115" role="alert">
                          <Icon name="alert" size={13} />
                          <span>Preview failed: {previewError}</span>
                        </div>
                      )}
                      {drafts.length > 0 || form.raw.trim() ? (
                        <div className="col g6">
                          {drafts.length > 1 && (
                            <SelectMenu
                              value={String(markIdx)}
                              options={drafts.map((d, i) => ({
                                value: String(i),
                                label: `#${d.id} ${d.method} ${d.host}${d.path}`,
                              }))}
                              onChange={(v) => setMarkIdx(Number(v) || 0)}
                            />
                          )}
                          <textarea
                            ref={rawMarkRef}
                            readOnly
                            className="sc-mono-box"
                            value={markViewerText}
                            rows={7}
                          />
                          {activeDraftForMark && (
                            <span className="dim fs11">
                              Marks added here are scoped to flow #{activeDraftForMark.id}.
                            </span>
                          )}
                        </div>
                      ) : null}
                      {marks.length > 0 && (
                        <div className="row wrap g6">
                          {marks.map((mp, i) => (
                            <span key={`${mp.flowId ?? 0}-${mp.start}-${mp.end}-${i}`} className="target-chip">
                              <span>
                                {mp.flowId ? `#${mp.flowId} ` : ""}
                                {mp.name} ({mp.start}..{mp.end})
                              </span>
                              <button
                                type="button"
                                className="btn-xs"
                                aria-label={`Remove mark ${mp.name}`}
                                onClick={() => setMarks((prev) => prev.filter((_, j) => j !== i))}
                              >
                                <Icon name="x" size={11} />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                      {previewItems.map((it) => (
                        <div key={it.id} className="col g4 bdr p8">
                          <strong className="mono fs115">
                            {it.method} {it.url || "(raw)"} (
                            {it.points.filter((p) => p.selected).length}/{it.points.length})
                          </strong>
                          <div className="row wrap g6">
                            {it.points.map((pt, i) => (
                              <PointPill key={i} selected={pt.selected}>
                                {pt.location}:{pt.name}
                              </PointPill>
                            ))}
                          </div>
                        </div>
                      ))}
                    </section>
                  )}

                  {launcherTab === "pool" && (
                    <section className="discovery-card">
                      <div className="sc-grid">
                        <FieldRow label="Pool">
                          <SelectMenu
                            value={form.poolId}
                            options={poolOptions}
                            onChange={(poolId) => patchForm({ poolId })}
                          />
                        </FieldRow>
                        <FieldRow label="Concurrency">
                          <NumberStepper
                            ariaLabel="Concurrency"
                            min={1}
                            max={200}
                            disabled={!!form.poolId}
                            value={form.poolId ? (selectedPool?.concurrency ?? 10) : form.concurrency}
                            onChange={(concurrency) => patchForm({ concurrency })}
                          />
                        </FieldRow>
                        <FieldRow label="Req/sec (0 = Unlimited)">
                          <NumberStepper
                            ariaLabel="Requests per second"
                            min={0}
                            max={5000}
                            disabled={!!form.poolId}
                            value={
                              form.poolId ? (selectedPool?.requestsPerSec ?? 0) : form.requestsPerSec
                            }
                            onChange={(requestsPerSec) => patchForm({ requestsPerSec })}
                          />
                        </FieldRow>
                        <FieldRow label="Delay (ms)">
                          <NumberStepper
                            ariaLabel="Delay ms"
                            min={0}
                            max={60000}
                            step={50}
                            disabled={!!form.poolId}
                            value={form.minDelayMs}
                            onChange={(minDelayMs) => patchForm({ minDelayMs })}
                          />
                        </FieldRow>
                        <FieldRow label="Jitter (ms)">
                          <NumberStepper
                            ariaLabel="Jitter ms"
                            min={0}
                            max={60000}
                            step={50}
                            disabled={!!form.poolId}
                            value={form.jitterMs}
                            onChange={(jitterMs) => patchForm({ jitterMs })}
                          />
                        </FieldRow>
                      </div>
                      <details className="sc-adv">
                        <summary>OAST &amp; JWT</summary>
                        <div className="sc-grid mt8">
                          <FieldRow label="OAST">
                            <input
                              value={form.oastDomain}
                              onChange={(e) => patchForm({ oastDomain: e.target.value })}
                            />
                          </FieldRow>
                          <FieldRow label="Attacker">
                            <input
                              value={form.attackerHost}
                              onChange={(e) => patchForm({ attackerHost: e.target.value })}
                            />
                          </FieldRow>
                          <FieldRow label="JWKS URL">
                            <input
                              value={form.jwksUrl}
                              onChange={(e) => patchForm({ jwksUrl: e.target.value })}
                            />
                          </FieldRow>
                          <FieldRow label="JWT PEM">
                            <textarea
                              className="sc-pts-box"
                              value={form.jwtPublicKeyPem}
                              onChange={(e) => patchForm({ jwtPublicKeyPem: e.target.value })}
                              rows={2}
                            />
                          </FieldRow>
                        </div>
                      </details>
                      <div className="bdr p10 col g4 fs115">
                        <strong>Summary</strong>
                        <span>
                          {drafts.length ? `${drafts.length} flow(s)` : form.rawHost || "Host header"}{" "}
                          · {selectedChecks.size} checks · {effectivePreset} · Conc{" "}
                          {form.poolId ? (selectedPool?.concurrency ?? 10) : form.concurrency} · RPS{" "}
                          {(form.poolId ? (selectedPool?.requestsPerSec ?? 0) : form.requestsPerSec) ||
                            "Unlimited"}
                        </span>
                      </div>
                    </section>
                  )}
                </div>
              </div>
            ) : !activeTask ? (
              <EmptyState title="Select or start a scan">
                Pick a scan task on the left or click New Scan.
              </EmptyState>
            ) : (
              <div className="col h100 oh">
                <div className="row wrap row-bet bb p8 g8">
                  <div className="row g8 mw0">
                    <span className={`sc-dot sc-${activeTask.status}`} />
                    <strong className="trunc">{activeTask.name}</strong>
                    <span className="pill">{activeTask.stage || activeTask.status}</span>
                  </div>
                  <SegControl
                    value={workspaceTab}
                    onChange={setWorkspaceTab}
                    items={[
                      { key: "overview", label: "Overview" },
                      { key: "items", label: `Items (${detail?.auditItems?.length ?? 0})` },
                      { key: "logger", label: `Logger (${txCountBadge})` },
                      { key: "findings", label: `Findings (${taskFindings.length})` },
                      { key: "events", label: `Events (${detail?.events?.length ?? 0})` },
                      { key: "audit", label: `Audit (${detail?.auditLog?.length ?? 0})` },
                    ]}
                  />
                </div>

                {workspaceError && (
                  <div className="sc-alert fs115" role="alert">
                    <Icon name="alert" size={13} />
                    <span>Workspace refresh failed: {workspaceError}</span>
                    <button type="button" onClick={() => void loadWorkspace(activeTask.id)}>
                      Retry
                    </button>
                  </div>
                )}

                {workspaceTab === "overview" && (
                  <div className="discovery-scroll-view f1">
                    <div className="sc-grid">
                      <OverviewCard title="Network">
                        <span className="mono fs115">
                          Sent {counters?.requestsDispatched ?? 0} · Resp{" "}
                          {counters?.responsesReceived ?? 0} · Err {counters?.networkFailures ?? 0}{" "}
                          · Timeout {counters?.timeouts ?? 0}
                        </span>
                        <span className="mono fs115">
                          In-Flight {counters?.inFlight ?? 0} · MaxConc{" "}
                          {counters?.maxObservedConcurrency ?? 0} · RPS{" "}
                          {(counters?.currentRps ?? 0).toFixed(1)} · Avg{" "}
                          {(counters?.avgResponseMs ?? 0).toFixed(0)}ms
                        </span>
                      </OverviewCard>
                      <OverviewCard title="Checks & Points">
                        <span className="mono fs115">
                          Checks {counters?.checksCompleted ?? 0}/{counters?.checksStarted ?? 0} (
                          {counters?.checksSelected ?? 0} sel)
                        </span>
                        <span className="mono fs115">
                          Points {counters?.pointsInScope ?? 0}/{counters?.pointsDiscovered ?? 0} in
                          scope · Items {counters?.auditItemsProcessed ?? 0}/
                          {counters?.auditItemsTotal ?? 0}
                        </span>
                      </OverviewCard>
                      <OverviewCard title="Pool & Control">
                        <span className="fs115">
                          {activeTask.poolName || activeTask.poolId || "Custom"} · Conc{" "}
                          {activeTask.maxConcurrency ?? "—"} · RPS{" "}
                          {activeTask.requestsPerSec || "Unlimited"}
                        </span>
                        {(activeTask.status === "running" || activeTask.status === "paused") && (
                          <div className="row g6 mt4">
                            <SelectMenu
                              value={activeTask.poolId || ""}
                              options={[
                                { value: "", label: "Switch Pool…" },
                                ...pools.map((p) => ({ value: p.id, label: p.name || p.id })),
                              ]}
                              onChange={(poolId) => {
                                if (!poolId) return;
                                void runToast(
                                  () =>
                                    api
                                      .setActiveScanPool(activeTask.id, poolId)
                                      .then(() => loadWorkspace(activeTask.id)),
                                  "Pool updated."
                                );
                              }}
                            />
                            {renderTaskControls(activeTask, () => loadWorkspace(activeTask.id))}
                          </div>
                        )}
                      </OverviewCard>
                    </div>
                    {activeTask.error && (
                      <div className="sc-alert" role="alert">
                        <Icon name="alert" size={14} />
                        <span>{activeTask.error}</span>
                      </div>
                    )}
                  </div>
                )}

                {workspaceTab === "items" && (
                  <ResizableSplit
                    direction="vertical"
                    initialSize={45}
                    minSize={20}
                    maxSize={80}
                    storageKey="sc-items"
                    className="f1"
                    first={
                      <DataTable
                        headers={["ID", "Method", "URL", "Base", "Points", "Status"]}
                        empty={<EmptyState title="No audit items">No requests queued yet.</EmptyState>}
                        rows={(detail?.auditItems || []).map((it) => ({
                          key: it.id,
                          selected: selectedItem?.id === it.id,
                          onSelect: () => setSelectedItem(it),
                          onContextMenu: (e) => openItemMenu(e, it),
                          cells: [
                            it.id,
                            it.method,
                            it.url,
                            it.baseStatus || "—",
                            `${it.points.filter((p) => p.selected).length}/${it.points.length}`,
                            it.status,
                          ],
                        }))}
                      />
                    }
                    second={
                      selectedItem ? (
                        <div className="discovery-scroll-view p10 col g8">
                          <strong>
                            {selectedItem.method} {selectedItem.url}
                          </strong>
                          <div className="row wrap g6">
                            {selectedItem.points.map((p, i) => (
                              <PointPill key={i} selected={p.selected}>
                                {p.location}:{p.name}={p.baseValue.slice(0, 24)}
                              </PointPill>
                            ))}
                          </div>
                          {selectedItem.skippedChecks?.length ? (
                            <div className="fs11 dim">
                              Skipped: {selectedItem.skippedChecks.map((s) => s.checkId).join(", ")}
                            </div>
                          ) : null}
                          <pre className="sc-mono-box">{selectedItem.rawRequest}</pre>
                        </div>
                      ) : (
                        <EmptyState title="Select an Audit Item">Click a row above.</EmptyState>
                      )
                    }
                  />
                )}

                {workspaceTab === "logger" && (
                  <div className="col h100 oh">
                    <div className="row wrap g6 bb p8">
                      {(
                        [
                          ["search", "Search URL, payload, check…", 170],
                          ["host", "Host", 110],
                          ["method", "Method", 65],
                          ["checkId", "Check ID", 100],
                          ["code", "Status", 62],
                        ] as const
                      ).map(([k, placeholder, width]) => (
                        <input
                          key={k}
                          value={txFilter[k]}
                          onChange={(e) => updateTxFilter({ [k]: e.target.value })}
                          placeholder={placeholder}
                          title={
                            k === "code" && codeInvalid
                              ? "Enter a 3-digit HTTP status code (e.g. 200, 500)"
                              : undefined
                          }
                          style={{
                            width,
                            borderColor: k === "code" && codeInvalid ? "var(--err)" : undefined,
                          }}
                        />
                      ))}
                      <SelectMenu
                        value={txFilter.phase}
                        options={SCAN_PHASES}
                        onChange={(phase) => updateTxFilter({ phase })}
                      />
                      <SelectMenu
                        value={txFilter.state}
                        options={TX_STATES}
                        onChange={(state) => updateTxFilter({ state })}
                      />
                      {txFiltered && (
                        <button
                          type="button"
                          onClick={() => {
                            setTxFilter(EMPTY_TX_FILTER);
                            setTxOffset(0);
                          }}
                        >
                          Reset
                        </button>
                      )}
                      <button type="button" onClick={toggleUnmask}>
                        {unmask ? "Mask Auth" : "Unmask Auth"}
                      </button>
                      <div className="grow" />
                      <div className="row g6 fs11 dim">
                        <span className="mono">
                          {txRangeStart}–{txRangeEnd} of {txTotal}
                        </span>
                        <button
                          type="button"
                          aria-label="Previous logger page"
                          disabled={txOffset <= 0}
                          onClick={() => setTxOffset((o) => Math.max(0, o - TX_PAGE_SIZE))}
                        >
                          <Icon name="chevron-left" size={12} />
                        </button>
                        <button
                          type="button"
                          aria-label="Next logger page"
                          disabled={txOffset + TX_PAGE_SIZE >= txTotal}
                          onClick={() => setTxOffset((o) => o + TX_PAGE_SIZE)}
                        >
                          <Icon name="chevron-right" size={12} />
                        </button>
                      </div>
                    </div>
                    <ResizableSplit
                      direction="vertical"
                      initialSize={52}
                      minSize={20}
                      maxSize={80}
                      storageKey="sc-log"
                      className="f1"
                      first={
                        <DataTable
                          headers={[
                            "#",
                            "Time",
                            "Method",
                            "URL",
                            "Status",
                            "Dur",
                            "Check",
                            "Point",
                            "State",
                          ]}
                          empty={
                            <EmptyState title="No logged transactions">
                              {txFiltered ? "Adjust filters or click Reset." : "Waiting for scan requests."}
                            </EmptyState>
                          }
                          rows={txs.map((r) => ({
                            key: r.txId,
                            selected: selectedTx?.txId === r.txId,
                            onSelect: () => void openTx(r),
                            onContextMenu: (e) => openTxMenu(e, r),
                            cells: [
                              r.txId,
                              formatTime(r.timestamp),
                              r.method,
                              r.url,
                              r.status || "—",
                              formatMs(r.durationMs),
                              r.checkTitle || r.phase,
                              r.pointName ? `${r.pointType}:${r.pointName}` : "—",
                              r.state,
                            ],
                          }))}
                        />
                      }
                      second={
                        selectedTx ? (
                          <div className="col h100 oh">
                            <div className="row wrap row-bet bb p6 g6">
                              <SegControl
                                value={txTab}
                                onChange={setTxTab}
                                items={[
                                  { key: "req", label: "Request" },
                                  { key: "resp", label: "Response" },
                                  { key: "diff", label: "Diff vs Base" },
                                  { key: "meta", label: "Metadata" },
                                  { key: "exec", label: "Execution" },
                                ]}
                              />
                              <div className="row wrap g6">
                                {selectedTx.payload && (
                                  <span className="pill mono">
                                    {selectedTx.pointType}:{selectedTx.pointName}=
                                    {selectedTx.payload.slice(0, 28)}
                                  </span>
                                )}
                                {onSendTxToRepeater && (
                                  <button
                                    type="button"
                                    onClick={() => onSendTxToRepeater(selectedTx)}
                                  >
                                    Repeater
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleCopy(
                                      txTab === "resp"
                                        ? selectedTx.rawResponse || ""
                                        : selectedTx.rawRequest
                                    )
                                  }
                                >
                                  Copy
                                </button>
                              </div>
                            </div>
                            <div className="f1 oh">
                              {txTab === "req" && (
                                <RawMessage
                                  title={`Request #${selectedTx.txId}`}
                                  value={selectedTx.rawRequest}
                                  messageKind="request"
                                />
                              )}
                              {txTab === "resp" && (
                                <RawMessage
                                  title={`Response #${selectedTx.txId}`}
                                  value={
                                    selectedTx.error
                                      ? `Error: ${selectedTx.error}`
                                      : selectedTx.rawResponse || "(empty)"
                                  }
                                  messageKind="response"
                                />
                              )}
                              {txTab === "diff" &&
                                (txDiff ? (
                                  <DiffLines
                                    diff={txDiff}
                                    caption={`Base AuditItem vs Tx #${selectedTx.txId}`}
                                  />
                                ) : (
                                  <EmptyState title="No base diff">
                                    Select a transaction with an audit item.
                                  </EmptyState>
                                ))}
                              {(txTab === "meta" || txTab === "exec") && (
                                <div className="f1 ovy p8">
                                  <pre className="sc-mono-box">
                                    {JSON.stringify(
                                      txTab === "meta"
                                        ? {
                                            txId: selectedTx.txId,
                                            checkId: selectedTx.checkId,
                                            checkTitle: selectedTx.checkTitle,
                                            pointId: selectedTx.pointId,
                                            point: `${selectedTx.pointType}:${selectedTx.pointName}`,
                                            payload: selectedTx.payload,
                                            phase: selectedTx.phase,
                                          }
                                        : {
                                            state: selectedTx.state,
                                            status: selectedTx.status,
                                            durationMs: selectedTx.durationMs,
                                            bytesSent: selectedTx.bytesSent,
                                            bytesRecv: selectedTx.bytesRecv,
                                            truncated: selectedTx.responseTruncated,
                                            error: selectedTx.error,
                                          },
                                      null,
                                      2
                                    )}
                                  </pre>
                                </div>
                              )}
                            </div>
                          </div>
                        ) : (
                          <EmptyState title="Select a Transaction">
                            Click any logged request above.
                          </EmptyState>
                        )
                      }
                    />
                  </div>
                )}

                {workspaceTab === "findings" && (
                  <ResizableSplit
                    direction="vertical"
                    initialSize={45}
                    minSize={20}
                    maxSize={80}
                    storageKey="sc-fnd"
                    className="f1"
                    first={
                      <DataTable
                        headers={["Severity", "Title", "Confidence", "URL", "Tx"]}
                        empty={
                          <EmptyState title="No findings for this task">
                            Findings created by this scan task will appear here.
                          </EmptyState>
                        }
                        rows={taskFindings.map((fn) => ({
                          key: fn.id,
                          selected: selectedFinding?.id === fn.id,
                          onSelect: () => setSelectedFinding(fn),
                          onContextMenu: (e) => openFindingMenu(e, fn),
                          cells: [
                            <span className={`pill sc-${severityTone(fn.severity)}`}>
                              {fn.severity}
                            </span>,
                            fn.title,
                            fn.confidence,
                            fn.url,
                            fn.scanTrafficId ? `#${fn.scanTrafficId}` : "—",
                          ],
                        }))}
                      />
                    }
                    second={
                      selectedFinding ? (
                        <div className="discovery-scroll-view p10 col g8">
                          <div className="row wrap row-bet g6">
                            <strong>
                              {selectedFinding.title} ({selectedFinding.confidence})
                            </strong>
                            <div className="row wrap g6">
                              <button
                                type="button"
                                className="row g4"
                                onClick={() => copyMarkdownReport(selectedFinding)}
                              >
                                <Icon name="copy" size={12} />
                                <span>Copy Report (MD)</span>
                              </button>
                              {findingTx && onSendTxToRepeater && (
                                <button
                                  type="button"
                                  onClick={() => onSendTxToRepeater(findingTx)}
                                >
                                  Repeater
                                </button>
                              )}
                              {selectedFinding.flowId > 0 && onOpenFlow && (
                                <button
                                  type="button"
                                  onClick={() => onOpenFlow(selectedFinding.flowId)}
                                >
                                  History #{selectedFinding.flowId}
                                </button>
                              )}
                            </div>
                          </div>
                          <p className="fs115">{selectedFinding.detail}</p>
                          {selectedFinding.confidenceReason && (
                            <div className="bdr p8 fs115">
                              <strong>Evidence / Reason: </strong>
                              {selectedFinding.confidenceReason}
                            </div>
                          )}
                          {findingDiff && (
                            <div className="bdr" style={{ maxHeight: 220, overflow: "auto" }}>
                              <DiffLines
                                diff={findingDiff}
                                caption="Original Request vs Mutated Request"
                              />
                            </div>
                          )}
                          {findingTx && (
                            <div className="sc-grid" style={{ minHeight: 240 }}>
                              <RawMessage
                                title="Mutated Request"
                                value={findingTx.rawRequest}
                                messageKind="request"
                              />
                              <RawMessage
                                title="Mutated Response"
                                value={findingTx.rawResponse || findingTx.error || "(empty)"}
                                messageKind="response"
                              />
                            </div>
                          )}
                        </div>
                      ) : (
                        <EmptyState title="Select a Finding">
                          Click a finding to inspect evidence.
                        </EmptyState>
                      )
                    }
                  />
                )}

                {workspaceTab === "events" && (
                  <DataTable
                    headers={["Time", "Level", "Kind", "Message", "Detail"]}
                    empty={<EmptyState title="No events">Task events will appear here.</EmptyState>}
                    rows={(detail?.events || []).map((ev) => ({
                      key: ev.id,
                      cells: [
                        formatTime(ev.timestamp),
                        ev.level,
                        ev.kind,
                        ev.message,
                        ev.detail,
                      ],
                    }))}
                  />
                )}

                {workspaceTab === "audit" && (
                  <DataTable
                    headers={["Time", "Action", "Severity", "Confidence", "Title", "Tx"]}
                    empty={
                      <EmptyState title="No audit log entries">
                        Finding lifecycle changes appear here.
                      </EmptyState>
                    }
                    rows={(detail?.auditLog || []).map((al) => ({
                      key: al.id,
                      cells: [
                        formatTime(al.timestamp),
                        al.action,
                        al.severity,
                        al.confidence,
                        al.title,
                        al.txId ? `#${al.txId}` : "—",
                      ],
                    }))}
                  />
                )}
              </div>
            )
          }
        />
      )}

      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          items={ctxMenu.items}
          onClose={() => setCtxMenu(null)}
        />
      )}
    </div>
  );
}
