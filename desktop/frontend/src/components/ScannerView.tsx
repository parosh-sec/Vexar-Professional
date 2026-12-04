import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActiveScanJob,
  api,
  BCheck,
  copyText,
  CrawlAuditState,
  CrawlProgress,
  CustomScanRule,
  downloadFile,
  Finding,
  FindingStatus,
  FlowView,
  hostOf,
  matchesTarget,
  on,
  ScanActivity,
  ScanProfile,
  ScanTraffic,
  ScanTrafficSummary,
  ScopeConfig,
  Severity,
  SingleScanOptions,
  SiteAuditItem,
  SiteScanJob,
  TaskFlowSummary,
} from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { buildHttpFlowMenu } from "../lib/flowMenu";
import { SCAN_RULES, toggleScanRule } from "../lib/scanRules";
import { notify } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import HttpExchangeSplit from "./HttpExchangeSplit";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import NumberStepper from "./NumberStepper";
import SelectMenu from "./SelectMenu";
import { ScanPlanPanel, ScanStatusBar } from "./SiteScan";
import SortableTh from "./SortableTh";
import TaskControlBar from "./TaskControlBar";
import TaskResultsViewer, { defaultTaskViewerState, TaskViewerState } from "./TaskResultsViewer";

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

function statusOf(f: Finding): FindingStatus {
  return f.status ?? "new";
}

function parseTargetInput(raw: string): { valid: boolean; normalized: string; host: string } {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return { valid: false, normalized: "", host: "" };
  try {
    const u = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    if (!u.hostname || u.hostname.length > 253) return { valid: false, normalized: "", host: "" };
    return { valid: true, normalized: u.toString(), host: u.host };
  } catch {
    // Allow wildcard targets like *.example.com
    if (/^\*\.[a-zA-Z0-9.-]+$/.test(trimmed)) {
      return { valid: true, normalized: `https://${trimmed.slice(2)}/`, host: trimmed };
    }
    return { valid: false, normalized: "", host: "" };
  }
}

interface Props {
  onOpenFlow: (flowId: number) => void;
  onOpenScope?: () => void;
  scanSeed: number | null;
  clearScanSeed: () => void;
}

const defaultScanOptions: SingleScanOptions = {
  aggressive: false,
  plus: false,
  skipQuery: false,
  skipBody: false,
  skipJson: false,
  maxParams: 20,
  maxRequests: 200,
  timeDelayMs: 3000,
  rateLimitMs: 0,
};

type FindingSortCol = "severity" | "title" | "confidence" | "host" | "status";

export default function ScannerView({ onOpenFlow, onOpenScope, scanSeed, clearScanSeed }: Props) {
  const actions = useWorkbenchActions();
  const [chipCtx, setChipCtx] = useState<{ x: number; y: number; host: string } | null>(null);
  const [trafficCtx, setTrafficCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [findingCtx, setFindingCtx] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  const [trafficColSort, setTrafficColSort] = useState<
    "id" | "check" | "method" | "url" | "statusCode" | "responseBytes" | "durationMs"
  >("id");
  const [trafficSortDir, setTrafficSortDir] = useState<"asc" | "desc">("desc");

  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<number | null>(null);
  const [findingSearch, setFindingSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [findingSortCol, setFindingSortCol] = useState<FindingSortCol>("severity");
  const [findingSortDir, setFindingSortDir] = useState<"asc" | "desc">("asc");

  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [newTarget, setNewTarget] = useState("");
  const [targetErr, setTargetErr] = useState("");
  const [planOpen, setPlanOpen] = useState(false);
  const [onlyTargets, setOnlyTargets] = useState(true);
  const [statusFilter, setStatusFilter] = useState<string>("open");
  const [showObservations, setShowObservations] = useState(false);
  const [statusErr, setStatusErr] = useState("");
  const [jobs, setJobs] = useState<ActiveScanJob[]>([]);
  const [siteJob, setSiteJob] = useState<SiteScanJob | null>(null);
  const [activity, setActivity] = useState<ScanActivity[]>([]);
  const [traffic, setTraffic] = useState<ScanTrafficSummary[]>([]);
  const [trafficDetail, setTrafficDetail] = useState<ScanTraffic | null>(null);
  const [trafficSource, setTrafficSource] = useState("all");
  const [trafficStatus, setTrafficStatus] = useState("all");
  const [trafficSort, setTrafficSort] = useState("newest");
  const [trafficFlow, setTrafficFlow] = useState<number | null>(null);
  const [trafficSearch, setTrafficSearch] = useState("");
  const [trafficError, setTrafficError] = useState("");
  const trafficPanel = useRef<HTMLElement>(null);

  const [scanFlow, setScanFlow] = useState<FlowView | null>(null);
  const [scanOptions, setScanOptions] = useState<SingleScanOptions>(defaultScanOptions);
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [profileName, setProfileName] = useState("");
  const [scanError, setScanError] = useState("");
  const [subTab, setSubTab] = useState<"workbench" | "findings" | "rules" | "events">("workbench");
  const [customRules, setCustomRules] = useState<CustomScanRule[]>([]);
  const [bchecks, setBchecks] = useState<BCheck[]>([]);

  const [launchMode, setLaunchMode] = useState<"passive" | "crawl" | "crawl_audit" | "audit">("crawl_audit");
  const [safetyPreset, setSafetyPreset] = useState<"safe" | "balanced" | "fast">("safe");
  const [crawlEngine, setCrawlEngine] = useState<"auto" | "http" | "browser">("auto");
  const [launcherOpen, setLauncherOpen] = useState(true);
  const [launchSeedUrl, setLaunchSeedUrl] = useState("");
  const [launchExcludes, setLaunchExcludes] = useState("/logout, /signout, /delete");
  const [crawlProg, setCrawlProg] = useState<CrawlProgress | null>(null);
  const [crawlAuditState, setCrawlAuditState] = useState<CrawlAuditState | null>(null);
  const [auditItems, setAuditItems] = useState<SiteAuditItem[]>([]);
  const [wafAlert, setWafAlert] = useState("");
  const [workflowTaskId, setWorkflowTaskId] = useState<"scanner" | "scanner-passive">("scanner");
  const [workflowEntries, setWorkflowEntries] = useState<TaskFlowSummary[]>([]);
  const [workflowViewer, setWorkflowViewer] = useState<TaskViewerState>(() => defaultTaskViewerState());
  const [workbenchFeed, setWorkbenchFeed] = useState<"queue" | "workflow" | "probes" | "log">("workflow");
  const [launchBusy, setLaunchBusy] = useState(false);

  const [bcheckYaml, setBcheckYaml] = useState(`id: custom-admin-check
name: Exposed Admin Debug Probe
enabled: true
severity: medium
method: GET
pathSuffix: actuator/env
matchStatus: 200
matchRegex: propertySources`);
  const targets = scope?.hosts ?? [];
  const hasAnyScopeRule = targets.length > 0 || (scope?.include ?? []).some((r) => r.enabled);

  const refresh = async () => {
    try {
      const list = await api.getFindings();
      setFindings(list);
    } catch {}
  };

  const reloadScanState = () => {
    api.getActiveScanJobs().then(setJobs).catch(() => {});
    api.getSiteScanJob().then(setSiteJob).catch(() => {});
    api.getSiteScanItems().then(setAuditItems).catch(() => {});
    api.getCrawlAuditState().then((st) => { if (st && st.phase !== "idle") setCrawlAuditState(st); }).catch(() => {});
    api.getScanActivity().then(setActivity).catch(() => {});
    api.getScanTraffic().then(setTraffic).catch(() => {});
    setTrafficDetail(null);
    setTrafficFlow(null);
  };

  useEffect(() => {
    void refresh();
    api.getCustomScanRules().then(setCustomRules).catch(() => {});
    api.getBChecks().then(setBchecks).catch(() => {});
    api.getScanDefaults().then(setScanOptions).catch(() => {});
    api.getScanProfiles().then(setProfiles).catch(() => {});
    api.getCrawlTaskProgress("scanner").then((p) => { if (p && p.status) setCrawlProg(p); }).catch(() => {});
    api.getCrawlTaskEntries("scanner").then((loaded) => {
      if (loaded.length > 0) setWorkflowEntries(loaded);
    }).catch(() => {});
    api.getScope().then(setScope).catch(() => {});
    api.getActiveScanJobs().then((loaded) =>
      setJobs((current) => {
        const byFlow = new Map([...loaded, ...current].map((job) => [job.flowId, job]));
        return [...byFlow.values()].sort((a, b) => b.startedAt - a.startedAt);
      })
    ).catch(() => {});
    api.getSiteScanJob().then(setSiteJob).catch(() => {});
    api.getSiteScanItems().then(setAuditItems).catch(() => {});
    api.getCrawlAuditState().then((st) => { if (st && st.phase !== "idle") setCrawlAuditState(st); }).catch(() => {});
    api.getScanActivity().then((loaded) =>
      setActivity((current) => {
        const byID = new Map([...loaded, ...current].map((entry) => [entry.id, entry]));
        return [...byID.values()].sort((a, b) => a.id - b.id).slice(-2000);
      })
    ).catch(() => {});
    api.getScanTraffic().then((loaded) =>
      setTraffic((current) => {
        const byID = new Map([...loaded, ...current].map((entry) => [entry.id, entry]));
        return [...byID.values()].sort((a, b) => b.id - a.id).slice(0, 10000);
      })
    ).catch(() => {});

    const offs = [
      on("scanner:finding", () => void refresh()),
      on("scanner:changed", () => void refresh()),
      on("project:loaded", () => {
        void refresh();
        reloadScanState();
        setCrawlProg(null);
        setCrawlAuditState(null);
        setAuditItems([]);
        setWafAlert("");
        setWorkflowEntries([]);
        setWorkflowViewer(defaultTaskViewerState());
        api.getScope().then(setScope).catch(() => {});
        api.getScanDefaults().then(setScanOptions).catch(() => {});
        api.getScanProfiles().then(setProfiles).catch(() => {});
      }),
      on("crawler:task:entry", (ev: { taskId: string; entry: TaskFlowSummary }) => {
        if (!ev?.entry || (ev.taskId !== "scanner" && ev.taskId !== "scanner-passive")) return;
        setWorkflowTaskId(ev.taskId);
        setWorkflowEntries((cur) => [...cur.filter((e) => e.id !== ev.entry.id), ev.entry].slice(-5000));
      }),
      on("crawler:task:progress", (ev: { taskId: string; progress: CrawlProgress }) => {
        if (!ev?.progress || (ev.taskId !== "scanner" && ev.taskId !== "scanner-passive")) return;
        setWorkflowTaskId(ev.taskId);
        setCrawlProg(ev.progress);
      }),
      on("scanner:crawl-audit", (st: CrawlAuditState) => {
        setCrawlAuditState(st);
        if (st.phase === "auditing") {
          setWafAlert("");
          setWorkbenchFeed("queue");
        } else if (st.phase === "completed" || st.phase === "error") {
          notify(st.message || `Crawl & Audit ${st.phase}.`, st.phase === "error" ? "error" : "ok");
        }
      }),
      on("sitescan:items", (items: SiteAuditItem[]) => {
        setAuditItems(items || []);
      }),
      on("sitescan:waf-paused", (info: { host?: string; blocks?: number; status?: number }) => {
        setWafAlert(
          `WAF / rate-limit protection (${info?.blocks ?? 6} consecutive HTTP ${info?.status ?? 403} responses on ${info?.host || "target"}) — scan paused. Refresh session cookies or raise Request Delay before resuming.`
        );
      }),
      on("scope:changed", (s: ScopeConfig) => setScope(s)),
      on("activescan:job", (job: ActiveScanJob) =>
        setJobs((current) => [job, ...current.filter((item) => item.flowId !== job.flowId)].sort((a, b) => b.startedAt - a.startedAt))
      ),
      on("sitescan:job", (job: SiteScanJob) => setSiteJob(job)),
      on("scan:activity", (entry: ScanActivity) => setActivity((current) => [...current, entry].slice(-2000))),
      on("scan:traffic", (entry: ScanTrafficSummary) =>
        setTraffic((current) => [entry, ...current.filter((item) => item.id !== entry.id)].slice(0, 10000))
      ),
    ];
    return () => {
      offs.forEach((off) => off());
    };
  }, []);

  useEffect(() => {
    if (scanSeed === null) {
      setScanFlow(null);
      return;
    }
    api.getFlow(scanSeed).then(setScanFlow).catch((e) => setScanError(String(e?.message ?? e)));
  }, [scanSeed]);

  const startConfiguredScan = async () => {
    if (scanSeed === null) return;
    setScanError("");
    try {
      await api.activeScanWithOptions(scanSeed, scanOptions);
      clearScanSeed();
      setJobs(await api.getActiveScanJobs());
    } catch (e: any) {
      setScanError(String(e?.message ?? e));
    }
  };

  const addTarget = async () => {
    const parsed = parseTargetInput(newTarget);
    if (!parsed.valid) {
      setTargetErr("Enter a valid domain, host:port, wildcard (*.site.com), or URL.");
      return;
    }
    setTargetErr("");
    try {
      const updated = await api.addTarget(newTarget.trim());
      setScope(updated);
      setNewTarget("");
      if (!launchSeedUrl.trim()) {
        setLaunchSeedUrl(parsed.normalized);
      }
    } catch (e: any) {
      setTargetErr(String(e?.message ?? e));
    }
  };

  const safetySettings = {
    safe: { delayMs: 600, maxPages: 80, concurrency: 2, maxRequests: 150, aggressive: false, plus: true },
    balanced: { delayMs: 150, maxPages: 150, concurrency: 3, maxRequests: 400, aggressive: false, plus: true },
    fast: { delayMs: 0, maxPages: 300, concurrency: 5, maxRequests: 1000, aggressive: true, plus: true },
  }[safetyPreset];

  const effectiveLaunchInput = launchSeedUrl.trim() || (targets[0] ? `https://${targets[0].replace(/^\*\./, "")}/` : "");

  const startUnifiedLauncher = async () => {
    setLaunchBusy(true);
    setScanError("");
    const excludePatterns = launchExcludes.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      if (launchMode === "passive") {
        setWorkflowTaskId("scanner-passive");
        setWorkflowEntries([]);
        setWorkflowViewer(defaultTaskViewerState());
        setSubTab("workbench");
        setWorkbenchFeed("workflow");
        setLauncherOpen(false);
        const res = await api.runPassiveAudit(effectiveLaunchInput);
        await api.extractTargetDiscovery().catch(() => {});
        await refresh();
        notify(
          `Passive audit inspected ${res.flowsInspected} captured flow(s): ${res.newFindings} new finding(s).`,
          res.newFindings > 0 ? "ok" : "info"
        );
        return;
      }

      if (launchMode === "audit") {
        if (!hasAnyScopeRule && effectiveLaunchInput) {
          const parsed = parseTargetInput(effectiveLaunchInput);
          if (!parsed.valid) {
            notify("Enter a valid target domain or URL first.", "warn");
            return;
          }
          await api.addTarget(parsed.host);
        }
        setPlanOpen(true);
        return;
      }

      const parsed = parseTargetInput(effectiveLaunchInput);
      if (!parsed.valid) {
        notify("Enter a valid target URL (e.g. https://target.local/) or add a scope target.", "warn");
        return;
      }

      const targetHost = parsed.host;
      if (launchMode === "crawl_audit" && !matchesTarget(hostOf(targetHost), targets)) {
        const ok = await confirmDialog(
          `Authorize "${hostOf(targetHost)}" as a scan target in Scope so active audit can run after crawling?`,
          { title: "Authorize Scan Target", confirmLabel: "Add Target & Scan" }
        );
        if (!ok) return;
        const updatedScope = await api.addTarget(targetHost);
        setScope(updatedScope);
      }

      setWorkflowTaskId("scanner");
      setWorkflowEntries([]);
      setWorkflowViewer(defaultTaskViewerState());
      setAuditItems([]);
      setWafAlert("");
      setSubTab("workbench");
      setWorkbenchFeed("workflow");
      setLauncherOpen(false);

      if (launchMode === "crawl_audit") {
        await api.startCrawlAudit({
          taskId: "scanner",
          seedUrl: parsed.normalized,
          maxDepth: 2,
          maxPages: safetySettings.maxPages,
          concurrency: safetySettings.concurrency,
          rateLimitMs: safetySettings.delayMs,
          useBrowser: crawlEngine === "browser",
          autoBrowser: crawlEngine === "auto",
          parseRobots: true,
          skipStatic: true,
          excludePatterns,
          siteOpts: {
            includeUnsafe: false,
            includeDelete: false,
            aggressive: safetySettings.aggressive,
            plus: safetySettings.plus,
            skipQuery: false,
            skipBody: false,
            skipJson: false,
            rateLimitMs: safetySettings.delayMs,
            maxRequests: safetySettings.maxRequests,
            excludePaths: excludePatterns,
          },
        });
        notify(`Crawl & Audit started on ${targetHost}. Phase 1 discovering endpoints...`, "ok");
      } else {
        setCrawlAuditState(null);
        await api.startCrawlTask("scanner", {
          seedUrl: parsed.normalized,
          maxDepth: 2,
          maxPages: safetySettings.maxPages,
          concurrency: safetySettings.concurrency,
          rateLimitMs: safetySettings.delayMs,
          autoThrottle: true,
          skipStatic: true,
          parseRobots: true,
          excludePatterns,
          useBrowser: crawlEngine === "browser",
          autoBrowser: crawlEngine === "auto",
        });
        notify(`Rate-limited crawl started on ${targetHost} (no attack probes).`, "ok");
      }
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    } finally {
      setLaunchBusy(false);
    }
  };

  const visibleTraffic = traffic
    .filter(
      (entry) =>
        (trafficSource === "all" || entry.source === trafficSource) &&
        (trafficFlow === null || entry.flowId === trafficFlow) &&
        (trafficStatus === "all" ||
          (trafficStatus === "error" ? !!entry.error : Math.floor(entry.statusCode / 100) === Number(trafficStatus))) &&
        (!trafficSearch ||
          `${entry.check} ${entry.method} ${entry.url} ${entry.statusCode} ${entry.error ?? ""}`
            .toLowerCase()
            .includes(trafficSearch.toLowerCase()))
    )
    .sort((a, b) => {
      if (trafficSort === "slowest") return b.durationMs - a.durationMs;
      if (trafficSort === "largest") return b.responseBytes - a.responseBytes;
      let cmp = 0;
      switch (trafficColSort) {
        case "check":
          cmp = a.check.localeCompare(b.check);
          break;
        case "method":
          cmp = a.method.localeCompare(b.method);
          break;
        case "url":
          cmp = a.url.localeCompare(b.url);
          break;
        case "statusCode":
          cmp = a.statusCode - b.statusCode;
          break;
        case "responseBytes":
          cmp = a.responseBytes - b.responseBytes;
          break;
        case "durationMs":
          cmp = a.durationMs - b.durationMs;
          break;
        default:
          cmp = a.id - b.id;
          break;
      }
      return (trafficSortDir === "asc" ? cmp : -cmp) || b.id - a.id;
    });

  const toggleTrafficSort = (col: typeof trafficColSort) => {
    if (trafficSort !== "newest") setTrafficSort("newest");
    if (trafficColSort === col) setTrafficSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setTrafficColSort(col);
      setTrafficSortDir(col === "id" ? "desc" : "asc");
    }
  };

  const selectTraffic = (id: number) => {
    setTrafficError("");
    api.getScanTrafficEntry(id).then(setTrafficDetail).catch((e) => setTrafficError(String(e?.message ?? e)));
  };

  const exportTraffic = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const fields: (keyof ScanTrafficSummary)[] = [
      "id",
      "time",
      "source",
      "flowId",
      "check",
      "method",
      "url",
      "statusCode",
      "durationMs",
      "requestBytes",
      "responseBytes",
      "error",
    ];
    downloadFile(
      `vexar-scan-traffic-${Date.now()}.csv`,
      [fields.join(","), ...visibleTraffic.map((item) => fields.map((key) => quote(item[key])).join(","))].join("\n"),
      "text/csv"
    );
  };

  const saveScope = async (cfg: ScopeConfig) => {
    await api.setScope(cfg);
    setScope(await api.getScope());
  };

  const shown =
    onlyTargets && targets.length > 0 ? findings.filter((f) => matchesTarget(hostOf(f.host), targets)) : findings;

  const isObservation = (f: Finding) =>
    f.kind === "observation" ||
    f.kind === "lead" ||
    (!f.kind &&
      f.source !== "ai" &&
      (f.title.startsWith("Missing ") ||
        f.title.startsWith("Cookie without ") ||
        f.title.startsWith("Potential DOM-based XSS") ||
        f.title.startsWith("Permissive CORS") ||
        f.title.startsWith("Version disclosure")));

  const observationCount = shown.filter(isObservation).length;
  const displaySet = showObservations ? shown : shown.filter((f) => !isObservation(f));

  const visible = useMemo(() => {
    const q = findingSearch.trim().toLowerCase();
    const list = displaySet.filter((f) => {
      if (statusFilter === "open" && statusOf(f) !== "new" && statusOf(f) !== "confirmed") return false;
      if (statusFilter !== "all" && statusFilter !== "open" && statusOf(f) !== statusFilter) return false;
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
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
  }, [displaySet, statusFilter, severityFilter, findingSearch, findingSortCol, findingSortDir]);

  const selectedFinding = visible.find((f) => f.id === selectedFindingId) ?? null;

  const counts = visible.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  const setStatus = async (f: Finding, status: FindingStatus) => {
    setStatusErr("");
    try {
      await api.setFindingStatus(f.id, status);
      void refresh();
    } catch (e: any) {
      setStatusErr("Set status failed: " + (e?.message ?? e));
    }
  };

  const toggleFindingSort = (col: FindingSortCol) => {
    if (findingSortCol === col) setFindingSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setFindingSortCol(col);
      setFindingSortDir("asc");
    }
  };

  const exportFindings = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const columns = [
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
      "flowId",
      "source",
    ];
    const csvLines = visible.map((f) =>
      [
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
        f.flowId,
        f.source ?? "",
      ]
        .map(quote)
        .join(",")
    );
    downloadFile(
      `vexar-findings-${Date.now()}.csv`,
      [columns.join(","), ...csvLines].join("\n"),
      "text/csv"
    );
    notify(`Exported ${visible.length} finding(s) to CSV.`, "ok");
  };

  const exportFormattedReport = async (format: "html" | "markdown" | "sarif") => {
    try {
      const content = await api.exportScanReport(format);
      const ext = format === "markdown" ? "md" : format === "sarif" ? "sarif.json" : "html";
      const mime = format === "html" ? "text/html" : format === "sarif" ? "application/json" : "text/markdown";
      downloadFile(`vexar-report-${Date.now()}.${ext}`, content, mime);
      notify(`Exported ${format.toUpperCase()} report.`, "ok");
    } catch (e: any) {
      setStatusErr(String(e?.message ?? e));
    }
  };

  const isWorkflowActive =
    crawlProg?.status === "running" ||
    crawlProg?.status === "paused" ||
    siteJob?.status === "running" ||
    siteJob?.status === "paused" ||
    crawlAuditState?.phase === "crawling" ||
    crawlAuditState?.phase === "paused" ||
    crawlAuditState?.phase === "auditing";

  return (
    <div className="split-v scanner-view">
      {/* Compact Top Scanner Control Strip */}
      <div className="toolbar" style={{ padding: "6px 14px", gap: 8, borderBottom: "1px solid var(--border)", flexShrink: 0, flexWrap: "wrap" }}>
        <button
          type="button"
          className={launcherOpen ? "" : "primary"}
          onClick={() => setLauncherOpen((v) => !v)}
          title={launcherOpen ? "Collapse New Scan configuration drawer" : "Configure and start a new crawl or audit"}
        >
          <Icon name={launcherOpen ? "chevron-down" : "play"} size={13} />
          {launcherOpen ? "Hide New Scan" : "New Scan"}
        </button>

        <span className="history-toolbar-divider" aria-hidden="true" />

        <span className="scanner-row-label" style={{ minWidth: "auto" }}>Scope</span>
        {targets.length > 0 ? (
          targets.map((h) => (
            <span
              key={h}
              className="target-chip"
              onContextMenu={(e) => {
                e.preventDefault();
                e.stopPropagation();
                setChipCtx({ x: e.clientX, y: e.clientY, host: h });
              }}
            >
              <span className="mono">{h}</span>
              <button title={`Remove ${h}`} onClick={() => api.removeTarget(h).then(setScope)}>×</button>
            </span>
          ))
        ) : (scope?.include ?? []).some((r) => r.enabled) ? (
          <span className="dim" style={{ fontSize: 12 }}>
            {(scope?.include ?? []).filter((r) => r.enabled).length} include rule(s)
          </span>
        ) : (
          <span className="dim" style={{ fontSize: 12 }}>No scope targets</span>
        )}

        <label className={`check-pill ${scope.enabled ? "checked" : ""}`} title="Record and keep only in-scope hosts in Proxy History">
          <input type="checkbox" checked={scope.enabled} onChange={(e) => void saveScope({ ...scope, enabled: e.target.checked })} />
          <span>In-scope log</span>
        </label>

        {crawlProg?.current && (crawlProg.status === "running" || crawlProg.status === "paused") && (
          <span className="pill mono" style={{ maxWidth: 380, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={crawlProg.current}>
            Visiting: {crawlProg.current}
          </span>
        )}

        <span className="grow" />
        {onOpenScope && (
          <button type="button" onClick={onOpenScope}>
            Manage Scope
          </button>
        )}
      </div>

      {/* Collapsible New Scan Configuration Drawer */}
      {launcherOpen && (
        <div className="scanner-config-section">
          <div className="scanner-row">
            <span className="scanner-row-label">Scope</span>
            <input
              style={{ width: 220 }}
              placeholder="Add domain, IP, or URL…"
              spellCheck={false}
              value={newTarget}
              onChange={(e) => {
                setNewTarget(e.target.value);
                if (targetErr) setTargetErr("");
              }}
              onKeyDown={(e) => e.key === "Enter" && void addTarget()}
            />
            <button disabled={!newTarget.trim()} onClick={() => void addTarget()}>
              Add Target
            </button>
            {targetErr && <span className="err-text" style={{ fontSize: 11.5 }}>{targetErr}</span>}
          </div>

          <div className="scanner-row">
            <span className="scanner-row-label">Workflow</span>
            <div className="seg-control" role="group" aria-label="Scan workflow mode">
              <button type="button" className={launchMode === "passive" ? "active" : ""} onClick={() => setLaunchMode("passive")} title="0 active probes sent — runs passive checks across captured traffic">
                Passive Only
              </button>
              <button type="button" className={launchMode === "crawl" ? "active" : ""} onClick={() => setLaunchMode("crawl")} title="Rate-limited spider without active attack payloads">
                Crawl Only
              </button>
              <button type="button" className={launchMode === "crawl_audit" ? "active" : ""} onClick={() => setLaunchMode("crawl_audit")} title="Crawl target first, then audit discovered live endpoints">
                Crawl &amp; Audit
              </button>
              <button type="button" className={launchMode === "audit" ? "active" : ""} onClick={() => setLaunchMode("audit")} title="Configure & audit previously captured requests in History">
                Audit Captured
              </button>
            </div>

            <div className="seg-control" role="group" aria-label="Rate-limit safety profile">
              <button type="button" className={safetyPreset === "safe" ? "active" : ""} onClick={() => setSafetyPreset("safe")} title="600ms delay · max 150 probes · auto-backoff on HTTP 429">
                Bug Bounty Safe
              </button>
              <button type="button" className={safetyPreset === "balanced" ? "active" : ""} onClick={() => setSafetyPreset("balanced")} title="150ms delay · max 400 probes · extended checks · auto-backoff on 429">
                Balanced
              </button>
              <button type="button" className={safetyPreset === "fast" ? "active" : ""} onClick={() => setSafetyPreset("fast")} title="0ms delay · aggressive checks · max 1000 probes">
                Fast Lab
              </button>
            </div>

            {(launchMode === "crawl" || launchMode === "crawl_audit") && (
              <div className="seg-control" role="group" aria-label="Crawler engine">
                <button type="button" className={crawlEngine === "auto" ? "active" : ""} onClick={() => setCrawlEngine("auto")} title="Starts with fast HTTP spider; escalates automatically to headless Chromium if Cloudflare/JS challenge or empty SPA shell is detected">
                  Auto (HTTP+CDP)
                </button>
                <button type="button" className={crawlEngine === "http" ? "active" : ""} onClick={() => setCrawlEngine("http")} title="Fast HTTP spider only">
                  HTTP
                </button>
                <button type="button" className={crawlEngine === "browser" ? "active" : ""} onClick={() => setCrawlEngine("browser")} title="Drive headless Chromium CDP + DOM taint hooks from start">
                  Browser CDP
                </button>
              </div>
            )}
          </div>

          <div className="scanner-row">
            <span className="scanner-row-label">Target</span>
            {launchMode === "audit" ? (
              <span className="dim" style={{ flex: 1 }}>
                Will audit captured History entries matching {hasAnyScopeRule ? "configured Scope targets" : "the target added above"}.
              </span>
            ) : (
              <input
                className="mono grow"
                style={{ minWidth: 220 }}
                value={launchSeedUrl}
                onChange={(e) => setLaunchSeedUrl(e.target.value)}
                placeholder={targets[0] ? `https://${targets[0].replace(/^\*\./, "")}/` : "https://target.example.com/"}
              />
            )}
            {(launchMode === "crawl" || launchMode === "crawl_audit") && (
              <input
                className="mono"
                style={{ width: 220 }}
                value={launchExcludes}
                onChange={(e) => setLaunchExcludes(e.target.value)}
                placeholder="Exclude paths (/logout, /delete)"
                title="Paths excluded from both crawling and active probes"
              />
            )}
            <button
              className="primary"
              disabled={launchBusy || isWorkflowActive}
              onClick={() => void startUnifiedLauncher()}
            >
              {launchMode === "audit" ? "Configure Audit…" : launchMode === "passive" ? "Run Passive Audit" : "Start Scan"}
            </button>
          </div>
        </div>
      )}

      {wafAlert && (
        <div className="row wrap" style={{ padding: "6px 14px", background: "rgba(245, 158, 11, 0.14)", borderBottom: "1px solid var(--warn)", color: "var(--text)", gap: 10 }}>
          <span className="mono" style={{ fontSize: 12 }}>⚠ {wafAlert}</span>
          <span className="grow" />
          <button onClick={() => { setWafAlert(""); void api.pauseSiteScan(false); }}>Resume Audit</button>
          <button onClick={() => setWafAlert("")}>Dismiss</button>
        </div>
      )}

      <ScanStatusBar />

      <div className="toolbar" style={{ padding: "5px 14px", borderBottom: "1px solid var(--border)", flexShrink: 0 }}>
        <div className="seg-control" role="tablist" aria-label="Scanner sections">
          <button type="button" role="tab" aria-selected={subTab === "workbench"} className={subTab === "workbench" ? "active" : ""} onClick={() => setSubTab("workbench")}>
            Workbench (Jobs &amp; Traffic)
          </button>
          <button type="button" role="tab" aria-selected={subTab === "findings"} className={subTab === "findings" ? "active" : ""} onClick={() => setSubTab("findings")}>
            Findings ({visible.length})
          </button>
          <button type="button" role="tab" aria-selected={subTab === "rules"} className={subTab === "rules" ? "active" : ""} onClick={() => setSubTab("rules")}>
            Rules &amp; BChecks ({customRules.filter((r) => r.enabled).length + bchecks.filter((b) => b.enabled).length})
          </button>
          <button type="button" role="tab" aria-selected={subTab === "events"} className={subTab === "events" ? "active" : ""} onClick={() => setSubTab("events")}>
            Scan Events ({activity.length})
          </button>
        </div>
      </div>

      {planOpen && <ScanPlanPanel host="" onClose={() => setPlanOpen(false)} />}

      {scanSeed !== null && (
        <section className="scan-work-panel">
          <div className="row wrap">
            <b>Configure Request Scan</b>
            <span className="dim mono">{scanFlow?.url ?? `Request #${scanSeed}`}</span>
          </div>
          <div className="row wrap scan-options">
            <SelectMenu
              ariaLabel="Apply scan profile"
              value=""
              placeholder="Apply profile…"
              options={profiles.map((p) => ({ value: p.name, label: p.name }))}
              onChange={(val) => {
                const p = profiles.find((item) => item.name === val);
                if (p) {
                  setScanOptions(p.options);
                  setProfileName(p.name);
                }
              }}
            />
            <input
              aria-label="Scan profile name"
              placeholder="Profile name"
              maxLength={60}
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
            />
            <button
              disabled={!profileName.trim()}
              onClick={() =>
                api
                  .saveScanProfile({ name: profileName.trim(), options: scanOptions })
                  .then(setProfiles)
                  .catch((e) => setScanError(String(e?.message ?? e)))
              }
            >
              Save profile
            </button>
            <button
              disabled={!profiles.some((p) => p.name === profileName)}
              onClick={() =>
                api
                  .deleteScanProfile(profileName)
                  .then(setProfiles)
                  .catch((e) => setScanError(String(e?.message ?? e)))
              }
            >
              Delete profile
            </button>
            <button
              onClick={() =>
                api
                  .setScanDefaults(scanOptions)
                  .then((d) => {
                    setScanOptions(d);
                    notify("Saved scan defaults.", "ok");
                  })
                  .catch((e) => setScanError(String(e?.message ?? e)))
              }
            >
              Make default
            </button>
          </div>
          <div className="row wrap scan-options">
            <div className="seg-control" role="group" aria-label="Scan mode">
              <button
                type="button"
                className={!scanOptions.aggressive ? "active" : ""}
                onClick={() => setScanOptions({ ...scanOptions, aggressive: false })}
              >
                Standard
              </button>
              <button
                type="button"
                className={scanOptions.aggressive ? "active seg-warn" : ""}
                onClick={() => setScanOptions({ ...scanOptions, aggressive: true })}
              >
                Aggressive
              </button>
            </div>
            <label className={`check-pill ${scanOptions.plus ? "checked" : ""}`}>
              <input type="checkbox" checked={scanOptions.plus} onChange={(e) => setScanOptions({ ...scanOptions, plus: e.target.checked })} />
              <span>Extended checks</span>
            </label>
            <label className={`check-pill ${!scanOptions.skipQuery ? "checked" : ""}`}>
              <input type="checkbox" checked={!scanOptions.skipQuery} onChange={(e) => setScanOptions({ ...scanOptions, skipQuery: !e.target.checked })} />
              <span>Query</span>
            </label>
            <label className={`check-pill ${!scanOptions.skipBody ? "checked" : ""}`}>
              <input type="checkbox" checked={!scanOptions.skipBody} onChange={(e) => setScanOptions({ ...scanOptions, skipBody: !e.target.checked })} />
              <span>Form body</span>
            </label>
            <label className={`check-pill ${!scanOptions.skipJson ? "checked" : ""}`}>
              <input type="checkbox" checked={!scanOptions.skipJson} onChange={(e) => setScanOptions({ ...scanOptions, skipJson: !e.target.checked })} />
              <span>JSON body</span>
            </label>
            <label className="field">Max params <NumberStepper ariaLabel="Max parameters" min={1} max={100} value={scanOptions.maxParams} onChange={(v) => setScanOptions({ ...scanOptions, maxParams: v })} /></label>
            <label className="field">Budget <NumberStepper ariaLabel="Request budget" min={1} max={1000} value={scanOptions.maxRequests} onChange={(v) => setScanOptions({ ...scanOptions, maxRequests: v })} /></label>
            <label className="field">Delay (ms) <NumberStepper ariaLabel="Delay between requests ms" min={0} max={5000} step={50} value={scanOptions.rateLimitMs} onChange={(v) => setScanOptions({ ...scanOptions, rateLimitMs: v })} /></label>
            {scanOptions.aggressive && (
              <label className="field">
                Timing (ms)
                <NumberStepper ariaLabel="Timing delay probe ms" min={500} max={10000} step={250} value={scanOptions.timeDelayMs} onChange={(v) => setScanOptions({ ...scanOptions, timeDelayMs: v })} />
              </label>
            )}
          </div>
          <details className="scan-rule-options">
            <summary>Checks {scanOptions.enabledChecks ? `(${scanOptions.enabledChecks.length} selected)` : "(all enabled)"}</summary>
            <div className="row wrap scan-options">
              {SCAN_RULES.filter(
                (rule) =>
                  rule.mode === "standard" ||
                  (rule.mode === "aggressive" && scanOptions.aggressive) ||
                  (rule.mode === "plus" && scanOptions.plus)
              ).map((rule) => (
                <label key={rule.key}>
                  <input
                    type="checkbox"
                    checked={scanOptions.enabledChecks === undefined || scanOptions.enabledChecks.includes(rule.key)}
                    onChange={() => setScanOptions({ ...scanOptions, enabledChecks: toggleScanRule(scanOptions.enabledChecks, rule.key) })}
                  />{" "}
                  {rule.label}
                </label>
              ))}
            </div>
          </details>
          <div className="row">
            <button className="primary" onClick={() => void startConfiguredScan()}>Start scan</button>
            <button onClick={clearScanSeed}>Cancel</button>
            {scanError && <span className="err-text">{scanError}</span>}
          </div>
        </section>
      )}

      {/* Keep-Alive Tab 1: Workbench */}
      <div style={{ display: subTab === "workbench" ? "flex" : "none", flex: 1, minHeight: 0, flexDirection: "column", gap: 8, padding: "8px 14px", overflow: "hidden" }}>
        {(crawlProg || siteJob || crawlAuditState) && (
          <section className="scan-work-panel" style={{ padding: "8px 12px", gap: 6, flexShrink: 0 }}>
            <div className="row wrap" style={{ gap: 8 }}>
              <b>
                {crawlAuditState?.phase === "crawling" || crawlAuditState?.phase === "paused"
                  ? "Crawl & Audit · Phase 1 Crawl"
                  : crawlAuditState?.phase === "auditing"
                  ? "Crawl & Audit · Phase 2 Active Audit"
                  : workflowTaskId === "scanner-passive"
                  ? "Passive Audit"
                  : siteJob && (!crawlProg || siteJob.startedAt >= (crawlProg.status === "running" ? Date.now() : 0))
                  ? `Site Audit · ${siteJob.host || "All targets"}`
                  : "Crawl Workflow"}
              </b>
              {crawlProg?.mode && <span className="pill mono">{crawlProg.mode}</span>}
              {crawlProg && (
                <span className={`scan-job-status ${crawlProg.status}`}>
                  Crawl {crawlProg.status} ({crawlProg.visited}/{crawlProg.found})
                </span>
              )}
              {siteJob && (
                <span className={`scan-job-status ${siteJob.status}`}>
                  Audit {siteJob.status} ({siteJob.done}/{siteJob.total} endpoints · {siteJob.requests} probes · {siteJob.found} findings)
                </span>
              )}
              <span className="grow" />
              {(crawlAuditState?.phase === "crawling" || crawlAuditState?.phase === "paused") && (
                <button
                  type="button"
                  onClick={() => void api.proceedCrawlToAudit()}
                  title="Stop crawling here and begin Phase 2 active auditing immediately on discovered URLs"
                >
                  Finish Crawl &amp; Start Audit
                </button>
              )}
              {isWorkflowActive && (
                <TaskControlBar
                  active
                  paused={crawlProg?.status === "paused" || siteJob?.status === "paused" || crawlAuditState?.phase === "paused"}
                  hideStart
                  onPauseToggle={() => {
                    const isPaused = crawlProg?.status === "paused" || siteJob?.status === "paused" || crawlAuditState?.phase === "paused";
                    if (crawlAuditState && (crawlAuditState.phase === "crawling" || crawlAuditState.phase === "paused" || crawlAuditState.phase === "auditing")) {
                      void api.pauseCrawlAudit(!isPaused);
                    } else if (crawlProg?.status === "running" || crawlProg?.status === "paused") {
                      void api.pauseCrawlTask("scanner", !isPaused);
                    } else if (siteJob?.status === "running" || siteJob?.status === "paused") {
                      void api.pauseSiteScan(!isPaused);
                    }
                  }}
                  onStop={() => {
                    if (crawlAuditState && (crawlAuditState.phase === "crawling" || crawlAuditState.phase === "paused" || crawlAuditState.phase === "auditing")) {
                      void api.stopCrawlAudit();
                    } else {
                      if (crawlProg?.status === "running" || crawlProg?.status === "paused") {
                        void api.stopCrawlTask("scanner");
                      }
                      if (siteJob?.status === "running" || siteJob?.status === "paused") {
                        void api.stopSiteScan();
                      }
                    }
                  }}
                />
              )}
            </div>
            <div className="row wrap dim" style={{ fontSize: 11.5, gap: 10 }}>
              <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: "70%" }} title={siteJob?.status === "running" ? siteJob.current : crawlProg?.current || crawlAuditState?.message}>
                {siteJob?.status === "running"
                  ? `Probing: ${siteJob.current}`
                  : crawlProg?.status === "running"
                  ? `Visiting: ${crawlProg.current || crawlProg.mode}`
                  : crawlAuditState?.message || crawlProg?.current || siteJob?.current || "Ready"}
              </span>
              <span className="grow" />
              {crawlProg?.queued ? <span>{crawlProg.queued} queued</span> : null}
              {crawlProg?.rateLimited ? <span>{crawlProg.rateLimited}× 429</span> : null}
              {siteJob?.errors ? <span>{siteJob.errors} err</span> : null}
            </div>
            {crawlProg?.status === "running" && crawlProg.found > 0 && (
              <progress value={Math.min(crawlProg.visited, crawlProg.found)} max={crawlProg.found} />
            )}
            {siteJob?.status === "running" && siteJob.total > 0 && (
              <progress value={siteJob.done} max={siteJob.total} />
            )}
          </section>
        )}

        {jobs.length > 0 && (
          <section className="scan-work-panel" style={{ padding: "8px 12px", maxHeight: 160, overflowY: "auto", flexShrink: 0 }}>
            <div className="row" style={{ marginBottom: 4 }}>
              <b>Request Scans</b>
              <span className="pill mono">{jobs.length}</span>
            </div>
            <div className="scan-job-list">
              {jobs.map((job) => (
                <div className="scan-job" key={`${job.flowId}-${job.startedAt}`}>
                  <div className="row wrap">
                    <strong className="mono scan-job-url" title={job.url}>{job.url}</strong>
                    <span className={`scan-job-status ${job.status}`}>{job.status}</span>
                    <span className="dim">{job.aggressive ? "Aggressive" : "Standard"}{job.plus ? " + Ext" : ""}</span>
                    <span className="grow" />
                    <button onClick={() => { setTrafficFlow(job.flowId); setWorkbenchFeed("probes"); }}>Traffic</button>
                    <button onClick={() => onOpenFlow(job.flowId)}>History</button>
                    {(job.status === "running" || job.status === "paused") && (
                      <button onClick={() => api.pauseActiveScan(job.flowId, job.status === "running")}>
                        {job.status === "paused" ? "Resume" : "Pause"}
                      </button>
                    )}
                    {(job.status === "running" || job.status === "paused" || job.status === "stopping") && (
                      <button className="danger" disabled={job.status === "stopping"} onClick={() => api.stopActiveScan(job.flowId)}>
                        Stop
                      </button>
                    )}
                  </div>
                  <div className="row wrap dim" style={{ fontSize: 11.5 }}>
                    <span>{job.current}</span>
                    <span className="grow" />
                    <span>{job.totalSteps ? `${job.step}/${job.totalSteps} checks` : "Preparing"}</span>
                    <span>{job.requests} requests</span>
                    <span>{job.found} findings</span>
                  </div>
                  {job.totalSteps > 0 && <progress value={job.step} max={job.totalSteps} />}
                  {job.error && <div className="err-text">{job.error}</div>}
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="scan-work-panel" ref={trafficPanel} style={{ flex: 1, minHeight: 280, display: "flex", flexDirection: "column" }}>
          <div className="row wrap" style={{ gap: 8 }}>
            <div className="seg-control" role="tablist" aria-label="Workbench live stream">
              <button
                type="button"
                role="tab"
                aria-selected={workbenchFeed === "queue"}
                className={workbenchFeed === "queue" ? "active" : ""}
                onClick={() => setWorkbenchFeed("queue")}
              >
                Audit Queue ({auditItems.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={workbenchFeed === "workflow"}
                className={workbenchFeed === "workflow" ? "active" : ""}
                onClick={() => setWorkbenchFeed("workflow")}
              >
                Crawl / Passive ({workflowEntries.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={workbenchFeed === "probes"}
                className={workbenchFeed === "probes" ? "active" : ""}
                onClick={() => setWorkbenchFeed("probes")}
              >
                Active Probes ({visibleTraffic.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={workbenchFeed === "log"}
                className={workbenchFeed === "log" ? "active" : ""}
                onClick={() => setWorkbenchFeed("log")}
              >
                Live Log ({activity.length})
              </button>
            </div>
            <span className="grow" />
            {workbenchFeed === "probes" && (
              <>
                <SelectMenu
                  ariaLabel="Scan traffic source"
                  value={trafficSource}
                  options={[
                    { value: "all", label: "All sources" },
                    { value: "request", label: "Request scans" },
                    { value: "site", label: "Site audits" },
                  ]}
                  onChange={setTrafficSource}
                />
                <SelectMenu
                  ariaLabel="Scan traffic status"
                  value={trafficStatus}
                  options={[
                    { value: "all", label: "All statuses" },
                    { value: "2", label: "2xx" },
                    { value: "3", label: "3xx" },
                    { value: "4", label: "4xx" },
                    { value: "5", label: "5xx" },
                    { value: "error", label: "Errors" },
                  ]}
                  onChange={setTrafficStatus}
                />
                <SelectMenu
                  ariaLabel="Sort scan traffic"
                  value={trafficSort}
                  options={[
                    { value: "newest", label: "Newest" },
                    { value: "slowest", label: "Slowest" },
                    { value: "largest", label: "Largest" },
                  ]}
                  onChange={setTrafficSort}
                />
                <input
                  aria-label="Search scan traffic"
                  style={{ width: 200 }}
                  placeholder="Filter check, URL, status…"
                  value={trafficSearch}
                  onChange={(e) => setTrafficSearch(e.target.value)}
                />
                {trafficFlow !== null && <button onClick={() => setTrafficFlow(null)}>Flow #{trafficFlow} ×</button>}
                <button disabled={visibleTraffic.length === 0} onClick={exportTraffic}>Export CSV</button>
              </>
            )}
          </div>
          {workbenchFeed === "queue" ? (
            <div className="table-scroll-container" style={{ flex: 1, minHeight: 180, border: "1px solid var(--border)", borderRadius: "var(--radius-sm)" }}>
              <table className="hist-table" style={{ minWidth: 640 }}>
                <colgroup>
                  <col style={{ width: 72 }} />
                  <col />
                  <col style={{ width: 74 }} />
                  <col style={{ width: 110 }} />
                  <col style={{ width: 74 }} />
                  <col style={{ width: 78 }} />
                  <col style={{ width: 84 }} />
                </colgroup>
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Endpoint URL</th>
                    <th>Code</th>
                    <th>Audit Status</th>
                    <th>Probes</th>
                    <th>Findings</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {auditItems.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="dim" style={{ textAlign: "center", padding: 20 }}>
                        No endpoints queued for active audit yet. Start a Crawl &amp; Audit or Audit Captured scan to inspect queued targets.
                      </td>
                    </tr>
                  ) : (
                    auditItems.map((it) => (
                      <tr key={it.flowId} title={it.reason || it.url}>
                        <td className="method">{it.method}</td>
                        <td className="mono">{it.url}</td>
                        <td className={it.statusCode >= 400 ? "status-4" : it.statusCode >= 300 ? "status-3" : "status-2"}>{it.statusCode || "—"}</td>
                        <td>
                          <span className={`scan-job-status ${it.status === "skipped-waf" ? "stopped" : it.status}`}>
                            {it.status}
                          </span>
                        </td>
                        <td className="mono dim">{it.requests}</td>
                        <td className="mono">{it.findings}</td>
                        <td>
                          {it.status === "queued" ? (
                            <button type="button" onClick={() => void api.skipSiteScanItem(it.flowId)}>Skip</button>
                          ) : it.flowId > 0 ? (
                            <button type="button" onClick={() => { setTrafficFlow(it.flowId); setWorkbenchFeed("probes"); }}>Probes</button>
                          ) : null}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          ) : workbenchFeed === "workflow" ? (
            <div style={{ flex: 1, minHeight: 240, display: "flex", flexDirection: "column" }}>
              <TaskResultsViewer
                title={workflowTaskId === "scanner-passive" ? "Passive Audit — Inspected Flows" : "Crawler — Live Requests & Extracted URLs"}
                mode="crawler"
                entries={workflowEntries}
                loadDetail={(id) => api.getCrawlTaskEntry(workflowTaskId, id)}
                viewState={workflowViewer}
                onViewStateChange={setWorkflowViewer}
                onClear={() => {
                  setWorkflowEntries([]);
                  setWorkflowViewer(defaultTaskViewerState());
                  void api.clearCrawlTaskLog(workflowTaskId);
                }}
              />
            </div>
          ) : workbenchFeed === "log" ? (
            <div className="scan-activity-log" style={{ flex: 1, minHeight: 200 }}>
              {activity.length === 0 ? (
                <div className="dim">No scanner activity logged yet.</div>
              ) : (
                [...activity].reverse().map((ev) => (
                  <div key={ev.id}>
                    <time className="mono">{new Date(ev.time).toLocaleTimeString()}</time>
                    <span className="scan-source">{ev.source}</span>
                    <span>{ev.message}</span>
                  </div>
                ))
              )}
            </div>
          ) : (
            <>
          {trafficError && <span className="err-text">{trafficError}</span>}
          <div className="table-scroll-container" style={{ flex: 1, minHeight: 160, border: "1px solid var(--border)", borderRadius: "var(--radius-sm)" }}>
            <table className="hist-table" style={{ minWidth: 640 }}>
              <colgroup>
                <col style={{ width: 62 }} />
                <col style={{ width: 96 }} />
                <col style={{ width: 124 }} />
                <col style={{ width: 76 }} />
                <col />
                <col style={{ width: 76 }} />
                <col style={{ width: 84 }} />
                <col style={{ width: 78 }} />
              </colgroup>
              <thead>
                <tr>
                  <SortableTh label="#" active={trafficColSort === "id"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("id")} />
                  <th>Source</th>
                  <SortableTh label="Check" active={trafficColSort === "check"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("check")} />
                  <SortableTh label="Method" active={trafficColSort === "method"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("method")} />
                  <SortableTh label="URL" active={trafficColSort === "url"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("url")} />
                  <SortableTh label="Status" active={trafficColSort === "statusCode"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("statusCode")} />
                  <SortableTh label="Bytes" active={trafficColSort === "responseBytes"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("responseBytes")} />
                  <SortableTh label="Time" active={trafficColSort === "durationMs"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("durationMs")} />
                </tr>
              </thead>
              <tbody>
                {visibleTraffic.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="dim" style={{ textAlign: "center", padding: 18 }}>
                      No scanner probes sent yet. Run an active audit or request scan to inspect sent probes and responses.
                    </td>
                  </tr>
                ) : (
                  visibleTraffic.map((entry) => (
                    <tr
                      key={entry.id}
                      className={trafficDetail?.id === entry.id ? "sel" : ""}
                      onClick={() => selectTraffic(entry.id)}
                      title={entry.error || entry.url}
                      onContextMenu={async (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const x = e.clientX;
                        const y = e.clientY;
                        try {
                          const d = trafficDetail?.id === entry.id ? trafficDetail : await api.getScanTrafficEntry(entry.id);
                          setTrafficDetail(d);
                          let scheme: string | undefined;
                          let host: string | undefined;
                          try { const u = new URL(d.url); scheme = u.protocol.replace(":", ""); host = u.host; } catch {}
                          setTrafficCtx({
                            x,
                            y,
                            items: buildHttpFlowMenu({
                              target: { flowId: d.flowId || undefined, url: d.url, scheme, host, method: d.method, requestRaw: d.requestRaw, responseRaw: d.responseRaw },
                              actions,
                            }),
                          });
                        } catch {}
                      }}
                    >
                      <td className="mono dim">{entry.id}</td>
                      <td><span className="scan-source" title={`Source flow #${entry.flowId}`}>{entry.source} #{entry.flowId}</span></td>
                      <td className="mono">{entry.check}</td>
                      <td className="method">{entry.method || "—"}</td>
                      <td className="mono">{entry.url || "Request failed"}</td>
                      <td className={entry.error ? "status-5" : entry.statusCode >= 500 ? "status-5" : entry.statusCode >= 400 ? "status-4" : entry.statusCode >= 300 ? "status-3" : entry.statusCode >= 200 ? "status-2" : "dim"}>{entry.error ? "ERR" : entry.statusCode || "—"}</td>
                      <td className="mono dim">{entry.responseBytes} B</td>
                      <td className="mono dim">{entry.durationMs} ms</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          {trafficDetail && (
            <div className="scan-traffic-detail">
              <div className="row wrap">
                <b>Probe #{trafficDetail.id}</b>
                <span className="dim mono">{trafficDetail.check}</span>
                <span className="grow" />
                {trafficDetail.error && <span className="err-text">{trafficDetail.error}</span>}
                <button onClick={() => setTrafficDetail(null)}>Close</button>
              </div>
              <div style={{ minHeight: 260, display: "flex" }}>
                <HttpExchangeSplit
                  requestRaw={trafficDetail.requestRaw}
                  responseRaw={trafficDetail.responseRaw}
                  error={trafficDetail.error}
                  urlHint={trafficDetail.url}
                  flowId={trafficDetail.flowId || undefined}
                  requestTitle="Sent request"
                  responseTitle="Received response"
                  responsePlaceholder="No response"
                />
              </div>
            </div>
          )}
          {trafficCtx && <ContextMenu x={trafficCtx.x} y={trafficCtx.y} items={trafficCtx.items} onClose={() => setTrafficCtx(null)} />}
            </>
          )}
        </section>
      </div>

      {/* Keep-Alive Tab 2: Findings */}
      <div style={{ display: subTab === "findings" ? "flex" : "none", flex: 1, minHeight: 0, flexDirection: "column" }}>
        <div className="toolbar" style={{ flexWrap: "wrap", gap: 7, padding: "7px 14px", borderBottom: "1px solid var(--border)" }}>
          <b>Findings</b>
          {(["critical", "high", "medium", "low", "info"] as Severity[]).map((s) =>
            counts[s] ? (
              <span key={s} className="pill" style={{ color: sevColor[s] }}>
                {counts[s]} {s}
              </span>
            ) : null
          )}
          {statusErr && <span className="err-text">{statusErr}</span>}
          <span className="grow" />
          <input
            aria-label="Search findings"
            style={{ width: 200 }}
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
              { value: "open", label: "Open (New + Confirmed)" },
              { value: "all", label: "All Statuses" },
              { value: "new", label: "New" },
              { value: "confirmed", label: "Confirmed" },
              { value: "resolved", label: "Resolved" },
              { value: "false-positive", label: "False Positive" },
            ]}
            onChange={setStatusFilter}
          />
          <button
            type="button"
            onClick={() => setShowObservations((v) => !v)}
            aria-pressed={showObservations}
            title="Show passive headers, cookies, and informational observations"
          >
            Observations ({observationCount})
          </button>
          {targets.length > 0 && (
            <label className={`check-pill ${onlyTargets ? "checked" : ""}`} title="Restrict findings list to configured Scope targets">
              <input type="checkbox" checked={onlyTargets} onChange={(e) => setOnlyTargets(e.target.checked)} />
              <span>Targets only</span>
            </label>
          )}
          <button onClick={exportFindings} disabled={visible.length === 0}>
            Export CSV
          </button>
          <SelectMenu
            ariaLabel="Export report format"
            value=""
            placeholder="Export Report…"
            disabled={findings.length === 0}
            options={[
              { value: "html", label: "HTML Report" },
              { value: "markdown", label: "Markdown Report" },
              { value: "sarif", label: "SARIF v2.1.0" },
            ]}
            onChange={(fmt) => {
              if (fmt) void exportFormattedReport(fmt as "html" | "markdown" | "sarif");
            }}
          />
          <button
            className="danger"
            disabled={findings.length === 0}
            onClick={async () => {
              if (await confirmDialog("Clear all findings and observations from this session?", { title: "Clear Findings", confirmLabel: "Clear", danger: true })) {
                api.clearFindings().then(refresh).catch((e) => setStatusErr(String(e?.message ?? e)));
              }
            }}
          >
            Clear
          </button>
        </div>

        <div className="pane" style={{ flex: 1, minHeight: 0 }}>
          <table className="hist-table" style={{ minWidth: 700 }}>
            <colgroup>
              <col style={{ width: 92 }} />
              <col />
              <col style={{ width: 96 }} />
              <col style={{ width: 185 }} />
              <col style={{ width: 138 }} />
              <col style={{ width: 120 }} />
            </colgroup>
            <thead>
              <tr>
                <SortableTh label="Severity" active={findingSortCol === "severity"} sortDir={findingSortDir} onClick={() => toggleFindingSort("severity")} />
                <SortableTh label="Issue" active={findingSortCol === "title"} sortDir={findingSortDir} onClick={() => toggleFindingSort("title")} />
                <SortableTh label="Confidence" active={findingSortCol === "confidence"} sortDir={findingSortDir} onClick={() => toggleFindingSort("confidence")} />
                <SortableTh label="Host" active={findingSortCol === "host"} sortDir={findingSortDir} onClick={() => toggleFindingSort("host")} />
                <SortableTh label="Status" active={findingSortCol === "status"} sortDir={findingSortDir} onClick={() => toggleFindingSort("status")} />
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((f) => (
                <tr
                  key={f.id}
                  className={selectedFindingId === f.id ? "sel" : ""}
                  onClick={() => setSelectedFindingId(selectedFindingId === f.id ? null : f.id)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setSelectedFindingId(f.id);
                    setFindingCtx({
                      x: e.clientX,
                      y: e.clientY,
                      items: [
                        { label: "Mark Confirmed", icon: "check", onClick: () => void setStatus(f, "confirmed") },
                        { label: "Mark Resolved", onClick: () => void setStatus(f, "resolved") },
                        { label: "Mark False Positive", onClick: () => void setStatus(f, "false-positive") },
                        { separator: true },
                        { label: "Copy URL", icon: "copy", onClick: () => void copyText(f.url || f.host).then(() => notify("URL copied.", "ok")) },
                        ...(f.flowId > 0 ? [{ label: `Open Flow #${f.flowId}`, onClick: () => onOpenFlow(f.flowId) }] : []),
                      ],
                    });
                  }}
                >
                  <td style={{ color: sevColor[f.severity], fontWeight: 700 }}>{f.severity.toUpperCase()}</td>
                  <td title={f.detail}>
                    {f.source === "ai" && <span className="ai-tag" title="Reported via MCP">MCP</span>}
                    {isObservation(f) && <span className="ai-tag">{f.kind === "lead" ? "Lead" : "Obs"}</span>}
                    <span>{f.title}</span>
                    {f.ruleId && <span className="dim mono" style={{ marginLeft: 6, fontSize: 10.5 }}>{f.ruleId}</span>}
                    {(f.occurrences ?? 1) > 1 && <span className="dim"> ×{f.occurrences}</span>}
                  </td>
                  <td className="dim" title={f.confidenceReason || ""}>{f.confidence || "Unrated"}</td>
                  <td className="mono">{f.host}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <select
                      aria-label={`Triage status for ${f.title}`}
                      value={statusOf(f)}
                      onChange={(e) => void setStatus(f, e.target.value as FindingStatus)}
                      style={{ width: "100%" }}
                    >
                      {(["new", "confirmed", "resolved", "false-positive"] as FindingStatus[]).map((s) => (
                        <option key={s} value={s}>{STATUS_LABEL[s]}</option>
                      ))}
                    </select>
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="row" style={{ gap: 4 }}>
                      {f.scanTrafficId ? (
                        <button onClick={() => { setSubTab("workbench"); selectTraffic(f.scanTrafficId!); }}>Probe</button>
                      ) : f.evidenceIds?.length ? (
                        <button onClick={() => { setSubTab("workbench"); selectTraffic(f.evidenceIds![0]); }}>Probe ({f.evidenceIds.length})</button>
                      ) : null}
                      {f.flowId > 0 && <button onClick={() => onOpenFlow(f.flowId)}>Flow</button>}
                    </div>
                  </td>
                </tr>
              ))}
              {visible.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    <EmptyState icon="shield" title="No Findings">
                      {!hasAnyScopeRule
                        ? "Add a target domain above and run Passive Audit, Crawl & Audit, or active probes from History."
                        : "No vulnerability findings match your current filters."}
                    </EmptyState>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {selectedFinding && (
          <div className="scan-traffic-detail" style={{ flexShrink: 0, padding: "10px 14px", borderTop: "1px solid var(--border)", background: "var(--bg-elev)" }}>
            <div className="row wrap" style={{ gap: 8 }}>
              <strong style={{ color: sevColor[selectedFinding.severity] }}>{selectedFinding.severity.toUpperCase()}</strong>
              <b>{selectedFinding.title}</b>
              <span className="mono dim">{selectedFinding.url || selectedFinding.host}</span>
              <span className="grow" />
              <button onClick={() => setSelectedFindingId(null)}>Close</button>
            </div>
            <div className="dim" style={{ fontSize: 12, marginTop: 4 }}>{selectedFinding.detail}</div>
            {selectedFinding.confidenceReason && (
              <div className="mono dim" style={{ fontSize: 11, marginTop: 4 }}>Evidence: {selectedFinding.confidenceReason}</div>
            )}
          </div>
        )}
        {findingCtx && <ContextMenu x={findingCtx.x} y={findingCtx.y} items={findingCtx.items} onClose={() => setFindingCtx(null)} />}
      </div>

      {/* Keep-Alive Tab 3: Custom Rules & BChecks */}
      <div className="pane pad" style={{ display: subTab === "rules" ? "flex" : "none", flex: 1, minHeight: 0, flexDirection: "column", gap: 14 }}>
        <section className="discovery-card">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <b>Custom Passive Matching Rules ({customRules.length})</b>
            <div className="row" style={{ gap: 6 }}>
              <button
                onClick={() =>
                  setCustomRules((prev) => [
                    ...prev,
                    { id: `custom-${Date.now()}`, name: "New rule", enabled: true, severity: "medium", bodyRegex: "SECRET_" },
                  ])
                }
              >
                + Add Rule
              </button>
              <button
                className="primary"
                onClick={async () => {
                  try {
                    await api.setCustomScanRules(customRules);
                    notify("Custom scan rules saved.", "ok");
                  } catch (e: any) {
                    setStatusErr(String(e?.message ?? e));
                  }
                }}
              >
                Save Rules
              </button>
            </div>
          </div>
          {customRules.length === 0 ? (
            <div className="dim" style={{ fontSize: 12 }}>No custom passive regex rules defined yet. Click + Add Rule to match secrets or headers automatically.</div>
          ) : (
            <div className="rule-list">
              {customRules.map((r, idx) => (
                <div key={r.id} className={`rule-card ${!r.enabled ? "disabled-rule" : ""}`}>
                  <input
                    type="checkbox"
                    checked={r.enabled}
                    onChange={(e) => setCustomRules((prev) => prev.map((x, i) => (i === idx ? { ...x, enabled: e.target.checked } : x)))}
                  />
                  <input
                    value={r.name}
                    placeholder="Rule title"
                    onChange={(e) => setCustomRules((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))}
                  />
                  <SelectMenu
                    ariaLabel="Rule severity"
                    value={r.severity}
                    options={[
                      { value: "info", label: "Info" },
                      { value: "low", label: "Low" },
                      { value: "medium", label: "Medium" },
                      { value: "high", label: "High" },
                    ]}
                    onChange={(val) => setCustomRules((prev) => prev.map((x, i) => (i === idx ? { ...x, severity: val as Severity } : x)))}
                  />
                  <input
                    className="mono grow"
                    value={r.bodyRegex}
                    placeholder="Response body or header regex"
                    onChange={(e) => setCustomRules((prev) => prev.map((x, i) => (i === idx ? { ...x, bodyRegex: e.target.value } : x)))}
                  />
                  <input
                    className="mono"
                    value={r.headerName || ""}
                    placeholder="Header (blank = body)"
                    style={{ width: 150 }}
                    onChange={(e) => setCustomRules((prev) => prev.map((x, i) => (i === idx ? { ...x, headerName: e.target.value } : x)))}
                  />
                  <button className="danger" onClick={() => setCustomRules((prev) => prev.filter((_, i) => i !== idx))}>
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="discovery-card">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <b>Active BChecks ({bchecks.length} installed · {bchecks.filter((b) => b.enabled).length} enabled)</b>
            <div className="row" style={{ gap: 6 }}>
              <button
                onClick={async () => {
                  try {
                    const parsed = await api.parseBCheckYAML(bcheckYaml);
                    const next = [...bchecks, ...parsed];
                    await api.setBChecks(next);
                    setBchecks(next);
                    notify(`Installed ${parsed.length} active BCheck rule(s).`, "ok");
                  } catch (e: any) {
                    notify(`BCheck parse error: ${e?.message ?? e}`, "error");
                  }
                }}
              >
                + Add YAML BCheck
              </button>
              {bchecks.length > 0 && (
                <button
                  className="danger"
                  onClick={async () => {
                    await api.setBChecks([]);
                    setBchecks([]);
                  }}
                >
                  Clear BChecks
                </button>
              )}
            </div>
          </div>

          {bchecks.length > 0 && (
            <div className="rule-list">
              {bchecks.map((bc, idx) => (
                <div key={`${bc.id}-${idx}`} className={`rule-card ${!bc.enabled ? "disabled-rule" : ""}`}>
                  <input
                    type="checkbox"
                    checked={bc.enabled}
                    onChange={async (e) => {
                      const next = bchecks.map((b, i) => (i === idx ? { ...b, enabled: e.target.checked } : b));
                      await api.setBChecks(next);
                      setBchecks(next);
                    }}
                  />
                  <span className="pill" style={{ color: sevColor[(bc.severity as Severity) || "info"] }}>{bc.severity.toUpperCase()}</span>
                  <b>{bc.name}</b>
                  <span className="mono dim">{bc.method || "GET"} /{bc.pathSuffix || ""}</span>
                  {bc.matchRegex && <span className="mono dim">regex: {bc.matchRegex}</span>}
                  <span className="grow" />
                  <button
                    className="danger"
                    onClick={async () => {
                      const next = bchecks.filter((_, i) => i !== idx);
                      await api.setBChecks(next);
                      setBchecks(next);
                    }}
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}

          <div style={{ height: 165, display: "flex", border: "1px solid var(--border)", borderRadius: 4, overflow: "hidden" }}>
            <LazyCodeEditor
              value={bcheckYaml}
              language="yaml"
              editLineEndings="lf"
              editable
              onChange={setBcheckYaml}
              ariaLabel="BCheck YAML definition"
              placeholder="id: my-bcheck\nname: Custom Probe\nseverity: medium"
            />
          </div>
        </section>
      </div>

      {/* Keep-Alive Tab 4: Scan Events */}
      <div style={{ display: subTab === "events" ? "flex" : "none", flex: 1, minHeight: 0, flexDirection: "column" }}>
        <section className="scan-work-panel" style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
          <div className="row">
            <b>Scan Events</b>
            <span className="pill mono">{activity.length}</span>
          </div>
          <div className="scan-activity-log" role="log" aria-live="polite" style={{ flex: 1, maxHeight: "none" }}>
            {activity.length === 0 ? (
              <span className="dim">No scan events recorded yet.</span>
            ) : (
              activity
                .slice()
                .reverse()
                .map((entry) => (
                  <div key={entry.id}>
                    <time>{new Date(entry.time).toLocaleTimeString()}</time>
                    <span className="scan-source">
                      {entry.source}
                      {entry.flowId ? ` #${entry.flowId}` : ""}
                    </span>
                    <span>{entry.message}</span>
                  </div>
                ))
            )}
          </div>
        </section>
      </div>

      {chipCtx && (
        <ContextMenu
          x={chipCtx.x}
          y={chipCtx.y}
          onClose={() => setChipCtx(null)}
          items={[
            { label: "Copy target", icon: "copy", onClick: () => { void copyText(chipCtx.host); notify(`Copied ${chipCtx.host}.`, "ok"); } },
            ...(onOpenScope ? [{ label: "Edit in Target Scope…", icon: "shield" as const, onClick: onOpenScope }] : []),
            { label: `Exclude ${chipCtx.host} from scope`, icon: "x", onClick: () => void api.addScopeRule(true, chipCtx.host).then(setScope) },
            { separator: true },
            { label: `Remove ${chipCtx.host}`, icon: "trash", danger: true, onClick: () => void api.removeTarget(chipCtx.host).then(setScope) },
          ]}
        />
      )}
    </div>
  );
}
