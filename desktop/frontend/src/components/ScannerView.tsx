import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import CheckPill from "./CheckPill";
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
  ResourcePoolSpec,
  hostOf,
  LiveAuditItem,
  LiveAuditTask,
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
import { statusClass, toCsv } from "../lib/httpEditorUtils";
import { SCAN_RULES, toggleScanRule } from "../lib/scanRules";
import { notify } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import HttpExchangeSplit from "./HttpExchangeSplit";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import NumberStepper from "./NumberStepper";
import ResizableSplit from "./ResizableSplit";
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
  const [trafficSortDir, setTrafficSortDir] = useState<"asc" | "desc">("asc");

  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<number | null>(null);
  const [findingEvidence, setFindingEvidence] = useState<ScanTraffic | null>(null);
  const [findingEvidenceLoading, setFindingEvidenceLoading] = useState(false);
  const [findingSearch, setFindingSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [findingSortCol, setFindingSortCol] = useState<FindingSortCol>("severity");
  const [findingSortDir, setFindingSortDir] = useState<"asc" | "desc">("asc");

  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [newTarget, setNewTarget] = useState("");
  const [targetErr, setTargetErr] = useState("");
  const [planOpen, setPlanOpen] = useState(false);
  const onlyTargets = true;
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
  const [trafficJob, setTrafficJob] = useState<string>("");
  const [trafficSearch, setTrafficSearch] = useState("");
  const [trafficError, setTrafficError] = useState("");
  const trafficPanel = useRef<HTMLElement>(null);

  const [scanFlow, setScanFlow] = useState<FlowView | null>(null);
  const [scanOptions, setScanOptions] = useState<SingleScanOptions>(defaultScanOptions);
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [profileName, setProfileName] = useState("");
  const [scanError, setScanError] = useState("");
  const [subTab, setSubTab] = useState<"overview" | "issues" | "setup" | "rules" | "detail">("overview");
  const [detail, setDetail] = useState<{ kind: "request" | "site" | "crawl" | "live"; jobId?: string } | null>(null);
  const [detailSub, setDetailSub] = useState<"summary" | "issues" | "traffic" | "events" | "queue" | "surface">("summary");
  const [findingHost, setFindingHost] = useState<string>("");
  const [eventCat, setEventCat] = useState<"all" | "lifecycle" | "findings" | "errors">("all");
  const [customRules, setCustomRules] = useState<CustomScanRule[]>([]);
  const [bchecks, setBchecks] = useState<BCheck[]>([]);

  const [launchMode, setLaunchMode] = useState<"passive" | "crawl" | "crawl_audit" | "audit">("crawl_audit");
  const [safetyPreset, setSafetyPreset] = useState<"safe" | "balanced" | "fast">("safe");
  const [crawlEngine, setCrawlEngine] = useState<"auto" | "http" | "browser">("auto");
  const [launchSeedUrl, setLaunchSeedUrl] = useState("");
  const [launchExcludes, setLaunchExcludes] = useState("/logout, /signout, /delete");
  const [crawlProg, setCrawlProg] = useState<CrawlProgress | null>(null);
  const [crawlAuditState, setCrawlAuditState] = useState<CrawlAuditState | null>(null);
  const [auditItems, setAuditItems] = useState<SiteAuditItem[]>([]);
  const [liveTasks, setLiveTasks] = useState<LiveAuditTask[]>([]);
  const [liveItemsByTask, setLiveItemsByTask] = useState<Record<string, LiveAuditItem[]>>({});
  const [showWizard, setShowWizard] = useState(false);
  const [wizStep, setWizStep] = useState(0);
  const [wizName, setWizName] = useState("");
  const [wizType, setWizType] = useState<"crawl_audit" | "crawl" | "passive" | "audit" | "live">("crawl_audit");
  const [wizSeed, setWizSeed] = useState("");
  const [wizPreset, setWizPreset] = useState<"lightweight" | "balanced" | "thorough" | "custom">("balanced");
  const [wizChecks, setWizChecks] = useState<string[] | undefined>(undefined);
  const [wizAggressive, setWizAggressive] = useState(false);
  const [wizPlus, setWizPlus] = useState(true);
  const [wizSkipQuery, setWizSkipQuery] = useState(false);
  const [wizSkipBody, setWizSkipBody] = useState(false);
  const [wizSkipJSON, setWizSkipJSON] = useState(false);
  const [wizMaxRequests, setWizMaxRequests] = useState(400);
  const [wizDelayMs, setWizDelayMs] = useState(150);
  const [wizTools, setWizTools] = useState({ proxy: true, repeater: false, intruder: false });
  const [wizURLScope, setWizURLScope] = useState<"scope" | "everything" | "custom">("scope");
  const [wizCustomHosts, setWizCustomHosts] = useState("");
  const [wizDedup, setWizDedup] = useState(true);
  const [pools, setPools] = useState<ResourcePoolSpec[]>([]);
  const [wizPoolId, setWizPoolId] = useState("");
  const [wizPoolName, setWizPoolName] = useState("");
  const [wizPoolConcurrency, setWizPoolConcurrency] = useState(10);
  const [wizPoolDelay, setWizPoolDelay] = useState(0);
  const [wizPoolThrottle, setWizPoolThrottle] = useState(true);
  const [wizCats, setWizCats] = useState({ Passive: true, Light: true, Medium: true, Intrusive: true });
  const [wizCheckSearch, setWizCheckSearch] = useState("");
  const [wafAlert, setWafAlert] = useState("");
  const [workflowTaskId, setWorkflowTaskId] = useState<"scanner" | "scanner-passive">("scanner");
  const [workflowEntries, setWorkflowEntries] = useState<TaskFlowSummary[]>([]);
  const [workflowViewer, setWorkflowViewer] = useState<TaskViewerState>(() => defaultTaskViewerState());
  const [findingFlow, setFindingFlow] = useState<number | null>(null);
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
    api.getActiveScanJobs().then((loaded) => {
      setJobs(loaded);
      if (loaded[0]?.id) setTrafficJob(loaded[0].id);
    }).catch(() => {});
    api.getSiteScanJob().then(setSiteJob).catch(() => {});
    api.getSiteScanItems().then(setAuditItems).catch(() => {});
    api.getCrawlAuditState().then((st) => { if (st && st.stage !== "idle") setCrawlAuditState(st); }).catch(() => {});
    api.getScanActivity().then(setActivity).catch(() => {});
    api.getScanTraffic().then(setTraffic).catch(() => {});
    setTrafficDetail(null);
    setTrafficFlow(null);
    setTrafficJob("");
  };

  const loadLiveTasks = async () => {
    try {
      const tasks = await api.getLiveAuditTasks();
      setLiveTasks(tasks);
      const items: Record<string, LiveAuditItem[]> = {};
      await Promise.all(
        tasks.map(async (t) => {
          items[t.id] = await api.getLiveAuditItems(t.id).catch(() => []);
        })
      );
      setLiveItemsByTask(items);
    } catch {}
  };

  const pendingTrafficRef = useRef<ScanTrafficSummary[]>([]);
  const pendingJobsRef = useRef(new Map<string, ActiveScanJob>());
  const flushTimerRef = useRef<number | null>(null);
  const scheduleFlush = () => {
    if (flushTimerRef.current !== null) return;
    flushTimerRef.current = window.setTimeout(() => {
      flushTimerRef.current = null;
      const entries = pendingTrafficRef.current;
      pendingTrafficRef.current = [];
      if (entries.length > 0) {
        setTraffic((current) => {
          const byID = new Map([...current, ...entries].map((e) => [e.id, e]));
          return [...byID.values()].sort((a, b) => b.id - a.id).slice(0, 10000);
        });
      }
      const jobUpdates = pendingJobsRef.current;
      pendingJobsRef.current = new Map();
      if (jobUpdates.size > 0) {
        setJobs((current) => {
          const byID = new Map(current.map((j) => [j.id || `flow-${j.flowId}`, j]));
          jobUpdates.forEach((job, key) => byID.set(key, job));
          return [...byID.values()].sort((a, b) => b.startedAt - a.startedAt);
        });
      }
    }, 80);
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
    void loadLiveTasks();
    api.getResourcePools().then(setPools).catch(() => {});
    api.getActiveScanJobs().then((loaded) => {
      setJobs((current) => {
        const byID = new Map([...loaded, ...current].map((job) => [job.id || `flow-${job.flowId}`, job]));
        return [...byID.values()].sort((a, b) => b.startedAt - a.startedAt);
      });
      if (loaded[0]?.id) {
        setTrafficJob((current) => current || loaded[0].id!);
      }
    }).catch(() => {});
    api.getSiteScanJob().then(setSiteJob).catch(() => {});
    api.getSiteScanItems().then(setAuditItems).catch(() => {});
    api.getCrawlAuditState().then((st) => { if (st && st.stage !== "idle") setCrawlAuditState(st); }).catch(() => {});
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
        if (st.stage === "auditing") {
          setWafAlert("");
        } else if (st.stage === "completed" || st.stage === "error") {
          notify(st.message || `Crawl & Audit ${st.stage}.`, st.stage === "error" ? "error" : "ok");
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
      on("liveaudit:task", () => void loadLiveTasks()),
      on("liveaudit:items", () => void loadLiveTasks()),
      on("activescan:job", (job: ActiveScanJob) => {
        if (job.id) setTrafficJob(job.id);
        pendingJobsRef.current.set(job.id || `flow-${job.flowId}`, job);
        scheduleFlush();
      }),
      on("sitescan:job", (job: SiteScanJob) => setSiteJob(job)),
      on("scan:activity", (entry: ScanActivity) => setActivity((current) => [...current, entry].slice(-2000))),
      on("scan:traffic", (entry: ScanTrafficSummary) => {
        pendingTrafficRef.current.push(entry);
        scheduleFlush();
      }),
    ];
    return () => {
      offs.forEach((off) => off());
      if (flushTimerRef.current !== null) window.clearTimeout(flushTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (scanSeed === null) {
      setScanFlow(null);
      return;
    }
    setSubTab("setup");
    api.getFlow(scanSeed).then(setScanFlow).catch((e) => setScanError(String(e?.message ?? e)));
  }, [scanSeed]);

  const selectedJob = detail?.kind === "request" ? jobs.find((j) => j.id === detail.jobId) ?? null : null;

  const openRequestDetail = (job: ActiveScanJob, sub: typeof detailSub = "summary") => {
    setDetail({ kind: "request", jobId: job.id });
    setTrafficJob(job.id ?? "");
    setTrafficFlow(job.flowId);
    setFindingFlow(job.flowId);
    setFindingHost("");
    setDetailSub(sub);
    setSubTab("detail");
  };

  const openSiteDetail = (sub: typeof detailSub = "summary") => {
    setDetail({ kind: "site" });
    setTrafficJob(siteJob?.id ?? "");
    setTrafficFlow(null);
    setFindingFlow(null);
    setFindingHost(siteJob?.host ? hostOf(siteJob.host) : "");
    setDetailSub(sub);
    setSubTab("detail");
  };

  const openCrawlDetail = (sub: typeof detailSub = "surface") => {
    setDetail({ kind: "crawl" });
    setTrafficJob("");
    setTrafficFlow(null);
    setFindingFlow(null);
    setFindingHost("");
    setDetailSub(sub);
    setSubTab("detail");
  };

  const openLiveDetail = (task: LiveAuditTask, sub: typeof detailSub = "summary") => {
    setDetail({ kind: "live", jobId: task.id });
    setTrafficJob(task.id);
    setTrafficFlow(null);
    setFindingFlow(null);
    setFindingHost("");
    setDetailSub(sub);
    setSubTab("detail");
    void loadLiveTasks();
  };

  const WIZ_EXTRA_RULES: { key: string; label: string; mode: string }[] = [
    { key: "client_side", label: "CSP & DOM-XSS sink patterns", mode: "standard" },
    { key: "nosqli", label: "NoSQL injection", mode: "standard" },
    { key: "ldap_xpath", label: "LDAP/XPath injection", mode: "standard" },
    { key: "deserialize", label: "Deserialization markers", mode: "standard" },
    { key: "upload", label: "File-upload handling", mode: "standard" },
    { key: "mass_assign", label: "Mass assignment", mode: "standard" },
    { key: "bypass_403", label: "Access-control bypasses (401/403)", mode: "standard" },
    { key: "cache_deception", label: "Cache deception", mode: "standard" },
    { key: "xxe", label: "XXE handling", mode: "standard" },
    { key: "ws_cswsh", label: "WebSocket CSWSH", mode: "standard" },
    { key: "sspp", label: "Prototype pollution", mode: "standard" },
    { key: "takeover", label: "Subdomain takeover fingerprints", mode: "standard" },
  ];
  const wizAllRules = [...SCAN_RULES, ...WIZ_EXTRA_RULES];
  const wizCategoryOf = (key: string, mode: string): "Passive" | "Light" | "Medium" | "Intrusive" => {
    if (key === "client_side") return "Passive";
    if (mode === "aggressive") return "Intrusive";
    if (mode === "plus") return "Medium";
    return "Light";
  };
  const applyWizPreset = (preset: typeof wizPreset) => {
    setWizPreset(preset);
    const std = wizAllRules.filter((r) => r.mode === "standard").map((r) => r.key);
    const plus = wizAllRules.filter((r) => r.mode === "plus").map((r) => r.key);
    if (preset === "lightweight") {
      setWizAggressive(false); setWizPlus(false); setWizChecks(std);
      setWizMaxRequests(150); setWizDelayMs(600);
    } else if (preset === "balanced") {
      setWizAggressive(false); setWizPlus(true); setWizChecks([...std, ...plus]);
      setWizMaxRequests(400); setWizDelayMs(150);
    } else if (preset === "thorough") {
      setWizAggressive(true); setWizPlus(true); setWizChecks(undefined);
      setWizMaxRequests(1000); setWizDelayMs(0);
    }
  };
  const openWizard = () => {
    api.getResourcePools().then((loaded) => {
      setPools(loaded);
      setWizPoolId((cur) => cur || loaded[0]?.id || "");
    }).catch(() => {});
    if (!wizSeed && launchSeedUrl) setWizSeed(launchSeedUrl);
    applyWizPreset(wizPreset);
    setWizStep(0);
    setShowWizard(true);
  };
  const startWizardScan = async () => {
    const seed = wizSeed.trim() || effectiveLaunchInput;
    const excludes = launchExcludes.split(",").map((x) => x.trim()).filter(Boolean);
    const pool = pools.find((x) => x.id === wizPoolId);
    const delayMs = wizDelayMs || (pool && pool.requestsPerSec > 0 ? Math.round(1000 / pool.requestsPerSec) : 0);
    const siteOpts = {
      includeUnsafe: false,
      includeDelete: false,
      aggressive: wizAggressive,
      plus: wizPlus,
      skipQuery: wizSkipQuery,
      skipBody: wizSkipBody,
      skipJson: wizSkipJSON,
      rateLimitMs: wizDelayMs,
      maxRequests: wizMaxRequests,
      enabledChecks: wizChecks,
      excludePaths: excludes,
      poolId: wizPoolId || undefined,
    };
    try {
      if (wizType === "passive") {
        const res = await api.runPassiveAudit(seed);
        await api.extractTargetDiscovery().catch(() => {});
        await refresh();
        notify(`Passive audit inspected ${res.flowsInspected} captured flow(s): ${res.newFindings} new finding(s).`, res.newFindings > 0 ? "ok" : "info");
        setShowWizard(false);
        openCrawlDetail("surface");
        return;
      }
      if (wizType === "audit") {
        setShowWizard(false);
        setPlanOpen(true);
        return;
      }
      if (wizType === "live") {
        const task = await api.createLiveAuditTask({
          name: wizName.trim() || "Live audit",
          toolsScope: Object.entries(wizTools).filter(([, v]) => v).map(([k]) => k),
          urlScopeMode: wizURLScope,
          customHosts: wizCustomHosts.split(",").map((x) => x.trim()).filter(Boolean),
          dedup: wizDedup,
          options: siteOpts,
          poolId: wizPoolId || undefined,
        });
        setShowWizard(false);
        await loadLiveTasks();
        openLiveDetail(task, "summary");
        notify(`Live audit task "${task.name}" is capturing. Browse the target through the proxy.`, "ok");
        return;
      }
      const parsed = parseTargetInput(seed);
      if (!parsed.valid) {
        notify("Enter a valid target URL (e.g. https://target.local/) or add a scope target.", "warn");
        return;
      }
      if (wizType === "crawl_audit" && !matchesTarget(hostOf(parsed.host), targets)) {
        const ok = await confirmDialog(
          `Authorize "${hostOf(parsed.host)}" as a scan target in Scope so active audit can run after crawling?`,
          { title: "Authorize Scan Target", confirmLabel: "Add target & Scan" }
        );
        if (!ok) return;
        setScope(await api.addTarget(parsed.host));
      }
      setWorkflowTaskId("scanner");
      setWorkflowEntries([]);
      setWorkflowViewer(defaultTaskViewerState());
      setAuditItems([]);
      setWizDelayMs(delayMs);
      if (wizType === "crawl_audit") {
        await api.startCrawlAudit({
          taskId: "scanner",
          seedUrl: parsed.normalized,
          maxDepth: 2,
          maxPages: safetySettings.maxPages,
          concurrency: pool?.concurrency ?? safetySettings.concurrency,
          rateLimitMs: wizDelayMs,
          skipStatic: true,
          parseRobots: true,
          excludePatterns: excludes,
          useBrowser: crawlEngine === "browser",
          autoBrowser: crawlEngine === "auto",
          siteOpts,
        });
        notify(`Crawl & Audit started on ${parsed.host}.`, "ok");
      } else {
        setCrawlAuditState(null);
        await api.startCrawlTask("scanner", {
          seedUrl: parsed.normalized,
          maxDepth: 2,
          maxPages: safetySettings.maxPages,
          concurrency: pool?.concurrency ?? safetySettings.concurrency,
          rateLimitMs: wizDelayMs,
          autoThrottle: true,
          skipStatic: true,
          parseRobots: true,
          excludePatterns: excludes,
          useBrowser: crawlEngine === "browser",
          autoBrowser: crawlEngine === "auto",
        });
        notify(`Crawl started on ${parsed.host} (no attack probes).`, "ok");
      }
      setShowWizard(false);
      setSubTab("overview");
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
  };

  const startConfiguredScan = async () => {
    if (scanSeed === null) return;
    setScanError("");
    try {
      await api.activeScanWithOptions(scanSeed, scanOptions);
      clearScanSeed();
      const loaded = await api.getActiveScanJobs();
      setJobs(loaded);
      if (loaded[0]) openRequestDetail(loaded[0], "summary");
      else setSubTab("overview");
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
        const res = await api.runPassiveAudit(effectiveLaunchInput);
        openCrawlDetail("surface");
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
          { title: "Authorize Scan Target", confirmLabel: "Add target & Scan" }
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
      setSubTab("overview");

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
        notify(`Crawl & Audit started on ${targetHost}. Discovering endpoints...`, "ok");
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

  const trafficScrollRef = useRef<HTMLDivElement>(null);

  // Traffic/events scoped to the selected job+flow (before status/search
  // filters). Tab counts use these so they agree with the lists below them.
  const trafficScopedCount = useMemo(
    () =>
      traffic.filter(
        (entry) =>
          (trafficSource === "all" || entry.source === trafficSource) &&
          (trafficFlow === null || entry.flowId === trafficFlow) &&
          (!trafficJob || entry.jobId === trafficJob)
      ).length,
    [traffic, trafficSource, trafficFlow, trafficJob]
  );

  const scopedActivity = useMemo(
    () =>
      activity.filter(
        (entry) =>
          (!trafficJob || entry.jobId === trafficJob) &&
          (trafficFlow === null || entry.flowId === trafficFlow)
      ),
    [activity, trafficJob, trafficFlow]
  );

  const eventsScrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = eventsScrollRef.current;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    if (distance < 96) el.scrollTop = el.scrollHeight;
  }, [scopedActivity.length]);

  const visibleEvents = useMemo(() => {
    if (eventCat === "all") return scopedActivity;
    const isFinding = (m: string) => m.startsWith("Finding:");
    const isError = (m: string) => /failed|error|blocked|timeout|unavailable/i.test(m);
    const isLifecycle = (m: string) =>
      /^(Started|Finished|Paused|Resumed|Stop|Live audit|Audit |Crawl|Passive|Endpoint|Probing|Skipped|Request failed)/.test(m);
    return scopedActivity.filter((e) =>
      eventCat === "findings" ? isFinding(e.message) : eventCat === "errors" ? isError(e.message) : isLifecycle(e.message) && !isFinding(e.message)
    );
  }, [scopedActivity, eventCat]);

  const visibleTraffic = useMemo(
    () =>
      traffic
        .filter(
          (entry) =>
            (trafficSource === "all" || entry.source === trafficSource) &&
            (trafficFlow === null || entry.flowId === trafficFlow) &&
            (!trafficJob || entry.jobId === trafficJob) &&
            (trafficStatus === "all" ||
              (trafficStatus === "error" ? !!entry.error : Math.floor(entry.statusCode / 100) === Number(trafficStatus))) &&
            (!trafficSearch ||
              `${entry.check} ${entry.method} ${entry.url} ${entry.statusCode} ${entry.outcome ?? ""} ${entry.error ?? ""}`
                .toLowerCase()
                .includes(trafficSearch.toLowerCase()))
        )
        .sort((a, b) => {
          if (trafficSort === "slowest") return b.durationMs - a.durationMs;
          if (trafficSort === "largest") return b.responseBytes - a.responseBytes;
          const av = a[trafficColSort], bv = b[trafficColSort];
          const cmp = typeof av === "string" ? av.localeCompare(String(bv)) : Number(av) - Number(bv);
          return (trafficSortDir === "asc" ? cmp : -cmp) || b.id - a.id;
        }),
    [traffic, trafficSource, trafficFlow, trafficJob, trafficStatus, trafficSearch, trafficSort, trafficColSort, trafficSortDir]
  );

  const trafficVirtualizer = useVirtualizer({
    count: visibleTraffic.length,
    getScrollElement: () => trafficScrollRef.current,
    estimateSize: () => 28,
    overscan: 16,
  });
  const trafficVirtualRows = trafficVirtualizer.getVirtualItems();
  const trafficPaddingTop = trafficVirtualRows.length > 0 ? trafficVirtualRows[0].start : 0;
  const trafficPaddingBottom =
    trafficVirtualRows.length > 0
      ? trafficVirtualizer.getTotalSize() - trafficVirtualRows[trafficVirtualRows.length - 1].end
      : 0;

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
      toCsv(fields as string[], visibleTraffic.map((item) => fields.map((key) => item[key]))),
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
      if (findingFlow !== null && f.flowId !== findingFlow) return false;
      if (findingHost && hostOf(f.host) !== findingHost) return false;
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
  }, [displaySet, statusFilter, severityFilter, findingSearch, findingSortCol, findingSortDir, findingFlow, findingHost]);

  const selectedFinding = visible.find((f) => f.id === selectedFindingId) ?? null;

  useEffect(() => {
    if (!selectedFinding) {
      setFindingEvidence(null);
      setFindingEvidenceLoading(false);
      return;
    }
    let alive = true;
    const trafficId = selectedFinding.scanTrafficId || selectedFinding.evidenceIds?.[0];
    setFindingEvidenceLoading(true);
    if (trafficId) {
      api
        .getScanTrafficEntry(trafficId)
        .then((d) => {
          if (alive) setFindingEvidence(d);
        })
        .catch(() => {
          if (alive) setFindingEvidence(null);
        })
        .finally(() => {
          if (alive) setFindingEvidenceLoading(false);
        });
    } else if (selectedFinding.flowId > 0) {
      api
        .getFlow(selectedFinding.flowId)
        .then((fl) => {
          if (!alive) return;
          setFindingEvidence({
            id: fl.id,
            source: "request",
            flowId: fl.id,
            check: selectedFinding.ruleId || "issue",
            method: fl.method,
            url: fl.url,
            statusCode: fl.statusCode,
            durationMs: fl.durationMs,
            requestBytes: fl.requestRaw.length,
            responseBytes: fl.responseRaw.length,
            requestTruncated: false,
            responseTruncated: false,
            time: 0,
            requestRaw: fl.requestRaw,
            responseRaw: fl.responseRaw,
          });
        })
        .catch(() => {
          if (alive) setFindingEvidence(null);
        })
        .finally(() => {
          if (alive) setFindingEvidenceLoading(false);
        });
    } else {
      setFindingEvidence(null);
      setFindingEvidenceLoading(false);
    }
    return () => {
      alive = false;
    };
  }, [selectedFinding?.id]);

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
    const cols = ["id", "ruleId", "severity", "confidence", "status", "kind", "occurrences", "title", "host", "url", "detail", "flowId", "source"];
    downloadFile(
      `vexar-findings-${Date.now()}.csv`,
      toCsv(cols, visible.map((f) => [f.id, f.ruleId ?? "", f.severity, f.confidence ?? "", statusOf(f), f.kind ?? "issue", f.occurrences ?? 1, f.title, f.host, f.url, f.detail, f.flowId, f.source ?? ""])),
      "text/csv"
    );
    notify(`Exported ${visible.length} finding(s) to CSV.`, "ok");
  };

  const exportFormattedReport = async (format: "html" | "markdown" | "sarif") => {
    try {
      const [ext, mime] = { html: ["html", "text/html"], sarif: ["sarif.json", "application/json"], markdown: ["md", "text/markdown"] }[format];
      downloadFile(`vexar-report-${Date.now()}.${ext}`, await api.exportScanReport(format), mime);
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
    crawlAuditState?.stage === "crawling" ||
    crawlAuditState?.stage === "paused" ||
    crawlAuditState?.stage === "auditing";

  return (
    <div className="split-v scanner-view">
      {/* Compact Top Scanner Control Strip */}
      <div className="toolbar p6-14 g8 bb sh0 wrap">
        <button
          type="button"
          className={subTab === "setup" ? "" : "primary"}
          onClick={openWizard}
          aria-pressed={subTab === "setup"}
        >
          <Icon name="play" size={13} />
          New scan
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
          <span className="dim fs12">
            {(scope?.include ?? []).filter((r) => r.enabled).length} include rule(s)
          </span>
        ) : (
          <span className="dim fs12">No scope targets</span>
        )}

        <CheckPill
          label="In-scope log"
          title="Record and keep only in-scope hosts in Proxy History"
          checked={scope.enabled}
          onChange={(v) => void saveScope({ ...scope, enabled: v })}
        />

        {crawlProg?.current && (crawlProg.status === "running" || crawlProg.status === "paused") && (
          <span className="pill mono trunc" style={{ maxWidth: 380 }} title={crawlProg.current}>
            Visiting: {crawlProg.current}
          </span>
        )}

        <span className="grow" />
        {onOpenScope && (
          <button type="button" onClick={onOpenScope}>
            Manage scope
          </button>
        )}
      </div>

      {/* Collapsible New Scan Configuration Drawer */}
      {subTab === "setup" && (
        <div className="scanner-config-section" id="scan-setup">
          <div className="scanner-row">
            <span className="scanner-row-label">Scope</span>
            <input
              className="w220"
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
              Add target
            </button>
            {targetErr && <span className="err-text fs115">{targetErr}</span>}
          </div>

          <div className="scanner-setup-fields">
            {([
              ["Workflow", "Scan workflow", launchMode, (v: string) => setLaunchMode(v as typeof launchMode), [["passive", "Passive only"], ["crawl", "Crawl only"], ["crawl_audit", "Crawl and audit"], ["audit", "Audit captured traffic"]]],
              ["Rate profile", "Rate profile", safetyPreset, (v: string) => setSafetyPreset(v as typeof safetyPreset), [["safe", "Bug bounty safe"], ["balanced", "Balanced"], ["fast", "Fast lab"]]],
              ...(launchMode === "crawl" || launchMode === "crawl_audit" ? [["Crawler engine", "Crawler engine", crawlEngine, (v: string) => setCrawlEngine(v as typeof crawlEngine), [["auto", "Automatic (HTTP and browser)"], ["http", "HTTP"], ["browser", "Browser (CDP)"]]]] : []),
            ] as [string, string, string, (v: string) => void, [string, string][]][]).map(([label, aria, val, onChg, opts]) => (
              <label key={aria} className="field">{label}
                <SelectMenu ariaLabel={aria} value={val} options={opts.map(([value, l]) => ({ value, label: l }))} onChange={onChg} />
              </label>
            ))}
          </div>

          <div className="scanner-row">
            <span className="scanner-row-label">Target</span>
            {launchMode === "audit" ? (
              <span className="dim f1">
                Will audit captured History entries matching {hasAnyScopeRule ? "configured Scope targets" : "the target added above"}.
              </span>
            ) : (
              <input
                className="mono grow"
                aria-label="Target URL"
                style={{ flexBasis: 220 }}
                value={launchSeedUrl}
                onChange={(e) => setLaunchSeedUrl(e.target.value)}
                placeholder={targets[0] ? `https://${targets[0].replace(/^\*\./, "")}/` : "https://target.example.com/"}
              />
            )}
            {(launchMode === "crawl" || launchMode === "crawl_audit") && (
              <input
                className="mono"
                aria-label="Excluded paths"
                style={{ flex: "0 1 270px" }}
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
              {launchMode === "audit" ? "Configure audit…" : launchMode === "passive" ? "Run passive audit" : "Start scan"}
            </button>
          </div>
        </div>
      )}

      {wafAlert && (
        <div className="row wrap warn-banner">
          <span className="mono fs12">⚠ {wafAlert}</span>
          <span className="grow" />
          <button onClick={() => { setWafAlert(""); void api.pauseSiteScan(false); }}>Resume Audit</button>
          <button onClick={() => setWafAlert("")}>Dismiss</button>
        </div>
      )}

      <ScanStatusBar />

      <div className="toolbar bb sh0 p5-14">
        <div className="workspace-line-tabs" role="tablist" aria-label="Scanner sections">
          {([
            ["overview", `Scans (${jobs.length + (siteJob ? 1 : 0)})`],
            ["issues", `Issues (${visible.length})`],
            ["rules", `Rules & BChecks (${customRules.filter((r) => r.enabled).length + bchecks.filter((b) => b.enabled).length})`],
          ] as const).map(([id, label]) => (
            <button key={id} type="button" role="tab" aria-selected={subTab === id} className={subTab === id ? "active" : ""} onClick={() => setSubTab(id)}>
              {label}
            </button>
          ))}
        </div>
      </div>

      {subTab === "detail" && detail && (
        <div className="toolbar bb sh0 p5-14 wrap" role="tablist" aria-label="Scan detail sections">
          <button type="button" onClick={() => setSubTab("overview")}>
            ← All scans
          </button>
          <strong className="mono trunc" style={{ maxWidth: 420 }} title={selectedJob?.url || siteJob?.host || ""}>
            {detail.kind === "request"
              ? selectedJob?.url ?? `Request scan ${detail.jobId ?? ""}`
              : detail.kind === "site"
              ? `Site audit · ${siteJob?.host || "all targets"}`
              : detail.kind === "live"
              ? liveTasks.find((t) => t.id === detail.jobId)?.name ?? "Live audit"
              : "Crawl & Audit"}
          </strong>
          {detail.kind === "request" && selectedJob && <span className={`scan-job-status ${selectedJob.status}`}>{selectedJob.status}</span>}
          {detail.kind === "site" && siteJob && <span className={`scan-job-status ${siteJob.status}`}>{siteJob.status}</span>}
          <span className="grow" />
          {([
            ["summary", "Summary"],
            ...(detail.kind === "site" ? [["queue", "Audit Queue"]] : []),
            ...(detail.kind === "live" ? [["queue", "Audit items"]] : []),
            ...(detail.kind === "crawl" ? [["surface", "Attack Surface"]] : []),
            ["issues", `Issues (${visible.length})`],
            ["traffic", `Traffic (${trafficScopedCount})`],
            ["events", `Events (${visibleEvents.length})`],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={detailSub === id}
              className={detailSub === id ? "active" : ""}
              onClick={() => setDetailSub(id as typeof detailSub)}
            >
              {label}
            </button>
          ))}
        </div>
      )}

      {planOpen && <ScanPlanPanel host="" onClose={() => setPlanOpen(false)} />}

      {scanSeed !== null && subTab === "setup" && (
        <section className="scan-work-panel">
          <div className="row wrap">
            <b>Request scan settings</b>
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
            {([
              ["plus", "Extended checks", false],
              ["skipQuery", "Query", true],
              ["skipBody", "Form body", true],
              ["skipJson", "JSON body", true],
            ] as const).map(([key, label, inv]) => (
              <CheckPill
                key={key}
                label={label}
                checked={inv ? !scanOptions[key] : Boolean(scanOptions[key])}
                onChange={(v) => setScanOptions({ ...scanOptions, [key]: inv ? !v : v })}
              />
            ))}
            {([
              ["maxParams", "Max params", "Max parameters", 1, 100, 1],
              ["maxRequests", "Budget", "Request budget", 1, 1000, 1],
              ["rateLimitMs", "Delay (ms)", "Delay between requests ms", 0, 5000, 50],
              ...(scanOptions.aggressive ? [["timeDelayMs", "Timing (ms)", "Timing delay probe ms", 500, 10000, 250] as const] : []),
            ] as const).map(([key, label, aria, min, max, step]) => (
              <label key={key} className="field">
                {label} <NumberStepper ariaLabel={aria} min={min} max={max} step={step} value={Number(scanOptions[key])} onChange={(v) => setScanOptions({ ...scanOptions, [key]: v })} />
              </label>
            ))}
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
      <div
        className="scanner-workbench"
        hidden={!(subTab === "overview" || (subTab === "detail" && ["summary", "queue", "surface", "traffic"].includes(detailSub)))}
      >
        <section
          className="scan-work-panel"
          hidden={!(subTab === "detail" && detailSub === "summary")}
          style={{ padding: "8px 12px", gap: 6, flexShrink: 0 }}
        >
          <div className="row wrap">
            <b>Summary</b>
            <span className="dim">{detail?.kind === "request" ? "Request scan" : detail?.kind === "site" ? "Site audit" : "Crawl & Audit"}</span>
            <span className="grow" />
            {selectedJob && (
              <>
                <span>{selectedJob.requests} requests</span>
                <span>{selectedJob.found} findings</span>
                <span>{selectedJob.responses ?? 0} responses</span>
                {selectedJob.timeouts ? <span>{selectedJob.timeouts} timeouts</span> : null}
                {selectedJob.connectionErrors ? <span>{selectedJob.connectionErrors} conn</span> : null}
                {selectedJob.tlsErrors ? <span>{selectedJob.tlsErrors} tls</span> : null}
                {selectedJob.transportErrors ? <span>{selectedJob.transportErrors} transport</span> : null}
                {selectedJob.inconclusiveChecks ? <span>{selectedJob.inconclusiveChecks} inconclusive</span> : null}
                {selectedJob.skippedChecks ? <span>{selectedJob.skippedChecks} skipped</span> : null}
                {selectedJob.circuitOpen ? <span>circuit open</span> : null}
              </>
            )}
            {detail?.kind === "site" && siteJob && (
              <>
                <span>{siteJob.done}/{siteJob.total} endpoints</span>
                <span>{siteJob.requests} requests</span>
                <span>{siteJob.found} findings</span>
                {siteJob.timeouts ? <span>{siteJob.timeouts} timeouts</span> : null}
                {siteJob.inconclusiveChecks ? <span>{siteJob.inconclusiveChecks} inconclusive</span> : null}
              </>
            )}
            {detail?.kind === "live" && (
              <>
                {(() => {
                  const task = liveTasks.find((t) => t.id === detail.jobId);
                  if (!task) return <span className="dim">Task not found.</span>;
                  return (
                    <>
                      <span>Tools: {(task.toolsScope ?? ["proxy"]).join(", ")}</span>
                      <span>Scope: {task.urlScopeMode ?? "scope"}</span>
                      <span>{task.dedup ? "dedup on" : "dedup off"}</span>
                      {task.poolId ? <span>pool: {task.poolId}</span> : null}
                      <span>{task.total} items · {task.pending} queued · {task.inProgress} running · {task.completed} done</span>
                      <span>{task.requests} requests</span>
                      <span>{task.networkErrors} network errors</span>
                    </>
                  );
                })()}
              </>
            )}
            {detail?.kind === "crawl" && crawlProg && (
              <>
                <span>{crawlProg.visited}/{crawlProg.found} URLs</span>
                <span>{workflowEntries.length} discovered</span>
                {crawlProg.rateLimited ? <span>{crawlProg.rateLimited}× 429</span> : null}
              </>
            )}
          </div>
          {selectedJob && (
            <div className="row wrap dim fs115 g10">
              <span className="mono">{selectedJob.id}</span>
              <span>flow #{selectedJob.flowId}</span>
              <span>{selectedJob.step}/{selectedJob.totalSteps} checks</span>
              <span>{selectedJob.current}</span>
              {selectedJob.baselineOutcome ? <span>baseline: {selectedJob.baselineOutcome}</span> : null}
              {(() => {
                const end = selectedJob.finishedAt ?? Date.now();
                const secs = Math.max(1, Math.round((end - selectedJob.startedAt) / 1000));
                const denom = (selectedJob.responses ?? 0) + (selectedJob.timeouts ?? 0);
                return (
                  <>
                    <span>{(selectedJob.requests / secs).toFixed(1)} req/s</span>
                    <span>timeout rate {denom > 0 ? Math.round(((selectedJob.timeouts ?? 0) / denom) * 100) : 0}%</span>
                  </>
                );
              })()}
              <span>started {new Date(selectedJob.startedAt).toLocaleTimeString()}</span>
              {selectedJob.finishedAt ? (
                <span>
                  finished {new Date(selectedJob.finishedAt).toLocaleTimeString()} · {Math.max(0, Math.round((selectedJob.finishedAt - selectedJob.startedAt) / 1000))}s
                </span>
              ) : (
                <span>running</span>
              )}
              {selectedJob.error ? <span className="err-text">{selectedJob.error}</span> : null}
            </div>
          )}
        </section>

        <section className="scan-work-panel" hidden={subTab !== "overview"} style={{ padding: "8px 12px", gap: 6, flexShrink: 0 }}>
          <div className="row wrap">
            <span><b>{jobs.length + (siteJob ? 1 : 0) + (crawlProg ? 1 : 0)}</b> scans</span>
            <span>{jobs.filter((j) => j.status === "running" || j.status === "paused").length} running</span>
            <span>{jobs.filter((j) => j.status === "completed").length} completed</span>
            <span>{visible.length} findings shown</span>
            <span>{trafficScopedCount} requests</span>
            <span>{traffic.filter((e) => e.error).length} errors</span>
            <span className="grow" />
            <span className="dim">Click a scan to open it.</span>
          </div>
        </section>

        {(crawlProg || siteJob || crawlAuditState) && (
          <section
            className="scan-work-panel"
            hidden={!(subTab === "overview" || (subTab === "detail" && detailSub === "summary"))}
            style={{ padding: "8px 12px", gap: 6, flexShrink: 0 }}
          >
            <div className="row wrap">
              <b>
                {crawlAuditState?.stage === "crawling" || crawlAuditState?.stage === "paused"
                  ? "Crawl & Audit · Crawl"
                  : crawlAuditState?.stage === "auditing"
                  ? "Crawl & Audit · Active Audit"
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
              {siteJob && (
                <button type="button" onClick={() => openSiteDetail("summary")}>
                  Open audit
                </button>
              )}
              {crawlProg && (
                <button type="button" onClick={() => openCrawlDetail("surface")}>
                  Open crawl
                </button>
              )}
              {(crawlAuditState?.stage === "crawling" || crawlAuditState?.stage === "paused") && (
                <button
                  type="button"
                  onClick={() => void api.proceedCrawlToAudit()}
                  title="Stop crawling here and begin active auditing immediately on discovered URLs"
                >
                  Finish Crawl &amp; Start Audit
                </button>
              )}
              {isWorkflowActive && (
                <TaskControlBar
                  active
                  paused={crawlProg?.status === "paused" || siteJob?.status === "paused" || crawlAuditState?.stage === "paused"}
                  hideStart
                  onPauseToggle={() => {
                    const isPaused = crawlProg?.status === "paused" || siteJob?.status === "paused" || crawlAuditState?.stage === "paused";
                    if (crawlAuditState && (crawlAuditState.stage === "crawling" || crawlAuditState.stage === "paused" || crawlAuditState.stage === "auditing")) {
                      void api.pauseCrawlAudit(!isPaused);
                    } else if (crawlProg?.status === "running" || crawlProg?.status === "paused") {
                      void api.pauseCrawlTask("scanner", !isPaused);
                    } else if (siteJob?.status === "running" || siteJob?.status === "paused") {
                      void api.pauseSiteScan(!isPaused);
                    }
                  }}
                  onStop={() => {
                    if (crawlAuditState && (crawlAuditState.stage === "crawling" || crawlAuditState.stage === "paused" || crawlAuditState.stage === "auditing")) {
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
            <div className="row wrap dim fs115 g10">
              <span className="mono trunc" style={{ maxWidth: "70%" }} title={siteJob?.status === "running" ? siteJob.current : crawlProg?.current || crawlAuditState?.message}>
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
              {siteJob?.timeouts ? <span>{siteJob.timeouts} timeout</span> : null}
              {siteJob?.inconclusiveChecks ? <span>{siteJob.inconclusiveChecks} inconclusive</span> : null}
            </div>
            {crawlProg?.status === "running" && crawlProg.found > 0 && (
              <progress value={Math.min(crawlProg.visited, crawlProg.found)} max={crawlProg.found} />
            )}
            {siteJob?.status === "running" && siteJob.total > 0 && (
              <progress value={siteJob.done} max={siteJob.total} />
            )}
          </section>
        )}

        {liveTasks.length > 0 && (
          <section className="scan-work-panel p8-12" hidden={subTab !== "overview"}>
            <div className="row mb4">
              <b>Live audit tasks</b>
              <span className="pill mono">{liveTasks.length}</span>
            </div>
            <div className="scan-job-list">
              {liveTasks.map((task) => {
                const itemFlowIds = new Set((liveItemsByTask[task.id] ?? []).map((it) => it.flowId));
                const sevCounts = findings.reduce<Record<string, number>>((acc, f) => {
                  if (itemFlowIds.has(f.flowId)) acc[f.severity] = (acc[f.severity] ?? 0) + 1;
                  return acc;
                }, {});
                return (
                  <div className="scan-job" key={task.id} onClick={() => openLiveDetail(task, "summary")} title="Open live task" style={{ cursor: "pointer" }}>
                    <div className="row wrap">
                      <strong className="mono scan-job-url" title={task.name}>{task.name}</strong>
                      <span className={`scan-job-status ${task.status}`}>{task.status}</span>
                      <span className="pill mono">{task.id}</span>
                      <span className="dim">{(task.toolsScope ?? ["proxy"]).join(", ")} · {(task.urlScopeMode ?? "scope")}</span>
                      <span className="grow" />
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          void api.pauseLiveAuditTask(task.id, task.capturing).then(loadLiveTasks);
                        }}
                        title={task.capturing ? "Pause capturing" : "Resume capturing"}
                      >
                        {task.capturing ? "Pause capture" : "Resume capture"}
                      </button>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          void api.stopLiveAuditTask(task.id).then(loadLiveTasks);
                        }}
                      >
                        Stop
                      </button>
                      <button
                        className="danger"
                        onClick={(e) => {
                          e.stopPropagation();
                          void api.deleteLiveAuditTask(task.id).then(loadLiveTasks);
                        }}
                      >
                        Delete
                      </button>
                    </div>
                    <div className="row wrap dim fs115">
                      <span>{task.completed} completed · {task.inProgress} running · {task.pending} queued</span>
                      <span>{task.requests} requests</span>
                      <span>{task.found} findings</span>
                      {task.networkErrors ? <span>{task.networkErrors} network errors</span> : null}
                      {(["critical", "high", "medium", "low", "info"] as Severity[]).map((sev) =>
                        sevCounts[sev] ? (
                          <span key={sev} className="pill" style={{ color: sevColor[sev] }}>
                            {sevCounts[sev]} {sev}
                          </span>
                        ) : null
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {jobs.length > 0 && (
          <section className="scan-work-panel p8-12 ovy sh0" hidden={subTab !== "overview"}>
            <div className="row mb4">
              <b>Request Scans</b>
              <span className="pill mono">{jobs.length}</span>
            </div>
            <div className="scan-job-list">
              {jobs.map((job) => (
                <div
                  className="scan-job"
                  key={job.id || `${job.flowId}-${job.startedAt}`}
                  onClick={() => openRequestDetail(job, "traffic")}
                  title="Open scan detail"
                  style={{ cursor: "pointer" }}
                >
                  <div className="row wrap">
                    <strong className="mono scan-job-url" title={job.url}>{job.url}</strong>
                    <span className={`scan-job-status ${job.status}`}>{job.status}</span>
                    <span className="dim">{job.aggressive ? "Aggressive" : "Standard"}{job.plus ? " + Ext" : ""}</span>
                    <span className="grow" />
                    <button onClick={(e) => { e.stopPropagation(); onOpenFlow(job.flowId); }}>History</button>
                    {(job.status === "running" || job.status === "paused") && (
                      <button onClick={(e) => { e.stopPropagation(); void (job.id ? api.pauseActiveScanJob(job.id, job.status === "running") : api.pauseActiveScan(job.flowId, job.status === "running")); }}>
                        {job.status === "paused" ? "Resume" : "Pause"}
                      </button>
                    )}
                    {(job.status === "running" || job.status === "paused" || job.status === "stopping") && (
                      <button className="danger" disabled={job.status === "stopping"} onClick={(e) => { e.stopPropagation(); void (job.id ? api.stopActiveScanJob(job.id) : api.stopActiveScan(job.flowId)); }}>
                        Stop
                      </button>
                    )}
                  </div>
                  <div className="row wrap dim fs115">
                    <span>{job.current}</span>
                    <span className="grow" />
                    <span>{job.totalSteps ? `${job.step}/${job.totalSteps} checks` : "Preparing"}</span>
                    <span>{job.requests} requests</span>
                    <span>{job.found} findings</span>
                    {job.timeouts ? <span>{job.timeouts} timeout</span> : null}
                    {job.connectionErrors ? <span>{job.connectionErrors} conn</span> : null}
                    {job.tlsErrors ? <span>{job.tlsErrors} tls</span> : null}
                    {job.transportErrors ? <span>{job.transportErrors} transport</span> : null}
                    {job.inconclusiveChecks ? <span>{job.inconclusiveChecks} inconclusive</span> : null}
                    {job.circuitOpen ? <span>circuit open</span> : null}
                    {job.resumedChecks ? <span>resumed −{job.resumedChecks} checks</span> : null}
                  </div>
                  {job.totalSteps > 0 && <progress value={job.step} max={job.totalSteps} />}
                  {job.error && <div className="err-text">{job.error}</div>}
                </div>
              ))}
            </div>
          </section>
        )}

        <section
          className="scan-work-panel col-f1 scan-feed-panel"
          ref={trafficPanel}
          hidden={!(subTab === "detail" && ["queue", "surface", "traffic"].includes(detailSub))}
          style={{ minHeight: 280 }}
        >
          <div className="row wrap">
            <b>{detailSub === "queue" ? "Audit Queue" : detailSub === "surface" ? "Attack Surface" : "Traffic"}</b>
            {trafficJob && <span className="pill mono">{trafficJob}</span>}
            <span className="grow" />
            {detailSub === "traffic" && (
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
                  className="w200"
                  placeholder="Filter check, URL, status…"
                  value={trafficSearch}
                  onChange={(e) => setTrafficSearch(e.target.value)}
                />
                {trafficFlow !== null && <button onClick={() => setTrafficFlow(null)}>Flow #{trafficFlow} ×</button>}
                {trafficJob && <button onClick={() => setTrafficJob("")}>Job {trafficJob} ×</button>}
                <button disabled={visibleTraffic.length === 0} onClick={exportTraffic}>Export CSV</button>
              </>
            )}
          </div>
          {detailSub === "queue" && detail?.kind === "live" ? (
            <div className="table-scroll-container f1 bdr br4 mh180">
              <table className="hist-table mnw640">
                <thead>
                  <tr><th>Method</th><th>Endpoint URL</th><th>Status</th><th>Probes</th><th>Findings</th><th></th></tr>
                </thead>
                <tbody>
                  {(liveItemsByTask[detail.jobId ?? ""] ?? []).length === 0 ? (
                    <tr><td colSpan={6} className="dim tac p20">No audit items yet. Browse the target through the proxy while capturing is on.</td></tr>
                  ) : (
                    (liveItemsByTask[detail.jobId ?? ""] ?? []).map((it, idx) => (
                      <tr key={`${it.flowId}-${idx}`} title={it.reason || it.url}>
                        <td className="method">{it.method}</td>
                        <td className="mono">{it.url}</td>
                        <td><span className={`scan-job-status ${it.status}`}>{it.status}</span>{it.reason ? <span className="dim"> · {it.reason}</span> : null}</td>
                        <td className="mono dim">{it.requests}</td>
                        <td className="mono">{it.findings}</td>
                        <td>
                          <button type="button" onClick={() => { setTrafficFlow(it.flowId); setTrafficJob(detail.jobId ?? ""); setDetailSub("traffic"); }}>Probes</button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          ) : detailSub === "queue" ? (
            <div className="table-scroll-container f1 bdr br4 mh180">
              <table className="hist-table mnw640">
                <colgroup>{[72, 0, 74, 110, 74, 78, 84].map((w, i) => <col key={i} style={w ? { width: w } : undefined} />)}</colgroup>
                <thead>
                  <tr>
                    {["Method", "Endpoint URL", "Code", "Audit Status", "Probes", "Findings", "Action"].map((h) => <th key={h}>{h}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {auditItems.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="dim tac p20">
                        {jobs.length > 0
                          ? "No site-audit queue: request scans audit one captured flow at a time and their probes appear under Traffic. Start Crawl & Audit or Audit Captured to queue endpoints here."
                          : "No endpoints queued for active audit yet. Start a Crawl & Audit or Audit Captured scan to inspect queued targets."}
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
                            <>
                              <button type="button" onClick={() => void api.prioritizeSiteScanItem(it.flowId)}>Priority</button>{" "}
                              <button type="button" onClick={() => void api.skipSiteScanItem(it.flowId)}>Skip</button>
                            </>
                          ) : (it.status === "error" || it.status === "partial") && it.flowId > 0 ? (
                            <button
                              type="button"
                              onClick={async () => {
                                await api.activeScanWithOptions(it.flowId, scanOptions);
                                const loaded = await api.getActiveScanJobs();
                                setJobs(loaded);
                                const job = loaded.find((j) => j.flowId === it.flowId);
                                if (job) openRequestDetail(job, "summary");
                              }}
                            >
                              Retry
                            </button>
                          ) : it.flowId > 0 ? (
                            <button type="button" onClick={() => { setTrafficFlow(it.flowId); setTrafficJob(siteJob?.id ?? ""); setDetailSub("traffic"); }}>Probes</button>
                          ) : null}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          ) : detailSub === "surface" ? (
            <div className="col-f1 mnh240">
              <div className="row wrap" style={{ padding: "6px 2px" }}>
                {(() => {
                  const hosts = new Map<string, number>();
                  let apis = 0, scripts = 0, forms = 0, paramd = 0;
                  for (const e of workflowEntries) {
                    try {
                      const u = new URL(e.url);
                      hosts.set(u.hostname, (hosts.get(u.hostname) ?? 0) + 1);
                      if (u.pathname.startsWith("/api/") || (e.contentType ?? "").includes("json")) apis++;
                      if ((e.contentType ?? "").includes("javascript") || u.pathname.endsWith(".js")) scripts++;
                      if (e.kind === "form") forms++;
                      if (u.search) paramd++;
                    } catch {}
                  }
                  const hostList = [...hosts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
                  return (
                    <>
                      <span>{workflowEntries.length} endpoints</span>
                      <span>{hosts.size} host(s){hostList.length ? `: ${hostList.map(([h, n]) => `${h} (${n})`).join(", ")}` : ""}</span>
                      <span>{apis} API</span>
                      <span>{scripts} JavaScript</span>
                      <span>{forms} form submissions</span>
                      <span>{paramd} parameterised</span>
                    </>
                  );
                })()}
              </div>
              <TaskResultsViewer
                title={workflowTaskId === "scanner-passive" ? "Inspected traffic" : "Crawl traffic and discovered URLs"}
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
          ) : (
            <>
          {trafficError && <span className="err-text">{trafficError}</span>}
          <ResizableSplit
            direction="vertical"
            storageKey="scanner.trafficSplit"
            initialSize={56}
            minSize={25}
            maxSize={82}
            hideSecond={!trafficDetail}
            first={
              <div ref={trafficScrollRef} className="table-scroll-container f1 bdr br4" style={{ flex: 1, minWidth: 0, height: "100%" }}>
                <table className="hist-table mnw700 traffic-table">
                  <colgroup>{[60, 116, 220, 72, 0, 76, 84, 78].map((w, i) => <col key={i} style={w ? { width: w } : undefined} />)}</colgroup>
                  <thead>
                    <tr>
                      <SortableTh label="#" active={trafficColSort === "id"} sortDir={trafficSortDir} onClick={() => toggleTrafficSort("id")} />
                      <th>Source</th>
                      {([
                        ["check", "Check"],
                        ["method", "Method"],
                        ["url", "URL"],
                        ["statusCode", "Status"],
                        ["responseBytes", "Bytes"],
                        ["durationMs", "Time"],
                      ] as const).map(([col, label]) => (
                        <SortableTh key={col} label={label} active={trafficColSort === col} sortDir={trafficSortDir} onClick={() => toggleTrafficSort(col)} />
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {visibleTraffic.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="dim tac p18">
                          No scanner probes match the current job/flow scope. Run an active audit or request scan, or clear the job filter above.
                        </td>
                      </tr>
                    ) : (
                      <>
                        {trafficPaddingTop > 0 && (
                          <tr className="virtual-spacer-row">
                            <td colSpan={8} style={{ height: trafficPaddingTop, padding: 0, border: 0 }} />
                          </tr>
                        )}
                        {trafficVirtualRows.map((vRow) => {
                          const entry = visibleTraffic[vRow.index];
                          return (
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
                              <td className="mono trunc" title={entry.check}>{entry.check}</td>
                              <td className="method">{entry.method || "—"}</td>
                              <td className="mono trunc" title={entry.url}>{entry.url || "Request failed"}</td>
                              <td className={statusClass(entry.statusCode, entry.error)} title={entry.outcome ? `${entry.outcome}${entry.error ? `: ${entry.error}` : ""}` : entry.error || entry.url}>{entry.error ? (entry.outcome === "timeout" ? "TIMEOUT" : entry.outcome === "tls-error" ? "TLS" : entry.outcome === "connection-error" ? "CONN" : entry.outcome === "skipped" ? "SKIP" : "ERR") : entry.statusCode || "—"}</td>
                              <td className="mono dim">{entry.responseBytes} B</td>
                              <td className="mono dim">{entry.durationMs} ms</td>
                            </tr>
                          );
                        })}
                        {trafficPaddingBottom > 0 && (
                          <tr className="virtual-spacer-row">
                            <td colSpan={8} style={{ height: trafficPaddingBottom, padding: 0, border: 0 }} />
                          </tr>
                        )}
                      </>
                    )}
                  </tbody>
                </table>
              </div>
            }
            second={
              trafficDetail ? (
                <div className="split-v wh100">
                  <div className="row wrap p6-12 bb bg-e g8">
                    <b>Probe #{trafficDetail.id}</b>
                    <span className="dim mono">{trafficDetail.check}</span>
                    <span className="mono dim trunc" style={{ maxWidth: 420 }}>{trafficDetail.url}</span>
                    <span className="grow" />
                    {trafficDetail.outcome && <span className="pill mono">{trafficDetail.outcome}</span>}
                    {trafficDetail.error && <span className="err-text">{trafficDetail.error}</span>}
                    <button type="button" onClick={() => setTrafficDetail(null)}>Close</button>
                  </div>
                  <div className="f1" style={{ minHeight: 0 }}>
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
              ) : null
            }
          />
          {trafficCtx && <ContextMenu x={trafficCtx.x} y={trafficCtx.y} items={trafficCtx.items} onClose={() => setTrafficCtx(null)} />}
            </>
          )}
        </section>
      </div>

      {/* Keep-Alive Tab 2: Findings */}
      <div className={`tab-panel${subTab === "issues" || (subTab === "detail" && detailSub === "issues") ? " active" : ""}`}>
        <div className="toolbar wrap bb" style={{ gap: 7, padding: "7px 14px" }}>
          <b>Issues</b>
          <span className="dim">
            {visible.length} shown · {displaySet.length} actionable
          </span>
          {findingFlow !== null && <button onClick={() => setFindingFlow(null)}>Flow #{findingFlow} ×</button>}
          {findingHost && <button onClick={() => setFindingHost("")}>Host {findingHost} ×</button>}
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
          <button
            type="button"
            onClick={() => setShowObservations((v) => !v)}
            aria-pressed={showObservations}
            title="Show passive headers, cookies, and informational observations"
          >
            Obs ({observationCount})
          </button>
          <SelectMenu
            ariaLabel="Export findings or report"
            value=""
            placeholder="Export…"
            disabled={findings.length === 0 && visible.length === 0}
            options={[
              { value: "csv", label: "Export CSV" },
              { value: "html", label: "HTML Report" },
              { value: "markdown", label: "Markdown Report" },
              { value: "sarif", label: "SARIF v2.1.0" },
            ]}
            onChange={(fmt) => {
              if (fmt === "csv") exportFindings();
              else if (fmt) void exportFormattedReport(fmt as "html" | "markdown" | "sarif");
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

        <ResizableSplit
          direction="vertical"
          storageKey="scanner.issueSplit"
          initialSize={54}
          minSize={25}
          maxSize={82}
          hideSecond={!selectedFinding}
          first={
            <div className="pane f1 h100">
              <table className="hist-table mnw700">
                <colgroup>{[76, 0, 110, 100, 160, 84, 110, 120].map((w, i) => <col key={i} style={w ? { width: w } : undefined} />)}</colgroup>
                <thead>
                  <tr>
                    {([
                      ["severity", "Severity"],
                      ["title", "Issue"],
                    ] as const).map(([col, label]) => (
                      <SortableTh key={col} label={label} active={findingSortCol === col} sortDir={findingSortDir} onClick={() => toggleFindingSort(col)} />
                    ))}
                    <th>Parameter</th>
                    {([
                      ["confidence", "Confidence"],
                      ["host", "Host"],
                    ] as const).map(([col, label]) => (
                      <SortableTh key={col} label={label} active={findingSortCol === col} sortDir={findingSortDir} onClick={() => toggleFindingSort(col)} />
                    ))}
                    <th>Source</th>
                    {([
                      ["status", "Status"],
                    ] as const).map(([col, label]) => (
                      <SortableTh key={col} label={label} active={findingSortCol === col} sortDir={findingSortDir} onClick={() => toggleFindingSort(col)} />
                    ))}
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
                            { label: "Copy Request URL", icon: "copy", onClick: () => void copyText(f.url || f.host).then(ok => notify(ok ? "Request URL copied." : "Clipboard unavailable.", ok ? "ok" : "error")) },
                            ...(f.flowId > 0 ? [{ label: `Open Flow #${f.flowId}`, onClick: () => onOpenFlow(f.flowId) }] : []),
                          ],
                        });
                      }}
                    >
                      <td className="fw7" style={{ color: sevColor[f.severity] }}>{f.severity.toUpperCase()}</td>
                      <td title={f.detail}>
                        {f.source === "ai" && <span className="ai-tag" title="Reported via MCP">MCP</span>}
                        {isObservation(f) && <span className="ai-tag">{f.kind === "lead" ? "Lead" : "Obs"}</span>}
                        <span>{f.title}</span>
                        {f.ruleId && <span className="dim mono ml6 fs105">{f.ruleId}</span>}
                        {(f.occurrences ?? 1) > 1 && <span className="dim"> ×{f.occurrences}</span>}
                      </td>
                      <td className="mono dim">
                        {(() => {
                          try {
                            const keys = [...new URL(f.url).searchParams.keys()];
                            return keys.length === 1 ? keys[0] : keys.length > 1 ? `${keys.length} params` : "—";
                          } catch {
                            return "—";
                          }
                        })()}
                      </td>
                      <td className="dim" title={f.confidenceReason || ""}>{f.confidence || "Unrated"}</td>
                      <td className="mono">{f.host}</td>
                      <td className="dim">{f.source === "ai" ? "MCP" : f.kind || "—"}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <SelectMenu
                          ariaLabel={`Triage status for ${f.title}`}
                          value={statusOf(f)}
                          onChange={(val) => void setStatus(f, val as FindingStatus)}
                          className="w100"
                          options={(["new", "confirmed", "resolved", "false-positive"] as FindingStatus[]).map((s) => ({
                            value: s,
                            label: STATUS_LABEL[s],
                          }))}
                        />
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <div className="row g4">
                          {f.scanTrafficId ? (
                            <button onClick={() => { setTrafficJob(""); setTrafficFlow(null); setDetailSub("traffic"); setSubTab("detail"); selectTraffic(f.scanTrafficId!); }}>Probe</button>
                          ) : f.evidenceIds?.length ? (
                            <button onClick={() => { setTrafficJob(""); setTrafficFlow(null); setDetailSub("traffic"); setSubTab("detail"); selectTraffic(f.evidenceIds![0]); }}>Probe ({f.evidenceIds.length})</button>
                          ) : null}
                          {f.flowId > 0 && <button onClick={() => onOpenFlow(f.flowId)}>Flow</button>}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {visible.length === 0 && (
                <div className="table-empty-fill">
                  <EmptyState icon="shield" title="No Findings">
                    {!hasAnyScopeRule
                      ? "Add a target domain above and run Passive Audit, Crawl & Audit, or active probes from History."
                      : visible.length === 0 && shown.length > 0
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
                  <strong style={{ color: sevColor[selectedFinding.severity] }}>{selectedFinding.severity.toUpperCase()}</strong>
                  <b>{selectedFinding.title}</b>
                  {selectedFinding.confidence && <span className="pill">{selectedFinding.confidence}</span>}
                  <span className="mono dim trunc" style={{ maxWidth: 420 }}>{selectedFinding.url || selectedFinding.host}</span>
                  <span className="grow" />
                  <button type="button" onClick={() => void setStatus(selectedFinding, "confirmed")}>Confirm</button>
                  <button type="button" onClick={() => void setStatus(selectedFinding, "false-positive")}>False Positive</button>
                  {selectedFinding.flowId > 0 && (
                    <button type="button" onClick={() => onOpenFlow(selectedFinding.flowId)}>Open Flow #{selectedFinding.flowId}</button>
                  )}
                  <button type="button" onClick={() => setSelectedFindingId(null)}>Close</button>
                </div>
                <div className="p8-12 bb fs12" style={{ flexShrink: 0, maxHeight: 110, overflowY: "auto" }}>
                  <div>{selectedFinding.detail || "No additional advisory detail."}</div>
                  {selectedFinding.confidenceReason && (
                    <div className="mono dim fs11 mt4">Evidence: {selectedFinding.confidenceReason}</div>
                  )}
                </div>
                <div className="f1" style={{ minHeight: 0 }}>
                  {findingEvidenceLoading ? (
                    <div className="p12 dim fs12">Loading request/response evidence…</div>
                  ) : findingEvidence ? (
                    <HttpExchangeSplit
                      requestRaw={findingEvidence.requestRaw}
                      responseRaw={findingEvidence.responseRaw}
                      error={findingEvidence.error}
                      urlHint={findingEvidence.url}
                      flowId={findingEvidence.flowId || undefined}
                      requestTitle="Evidence Request"
                      responseTitle="Evidence Response"
                      responsePlaceholder="No response captured"
                    />
                  ) : (
                    <div className="p12 dim fs12">No captured HTTP request/response attached to this finding.</div>
                  )}
                </div>
              </div>
            ) : null
          }
        />
        {findingCtx && <ContextMenu x={findingCtx.x} y={findingCtx.y} items={findingCtx.items} onClose={() => setFindingCtx(null)} />}
      </div>

      {/* Keep-Alive Tab 3: Custom Rules & BChecks */}
      <div className={subTab === "rules" ? "pane pad col-f1" : "tab-panel"} style={subTab === "rules" ? { gap: 14 } : undefined}>
        <section className="discovery-card">
          <div className="row row-bet">
            <b>Custom Passive Matching Rules ({customRules.length})</b>
            <div className="row g6">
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
            <div className="dim fs12">No custom passive regex rules defined yet. Click + Add Rule to match secrets or headers automatically.</div>
          ) : (
            <div className="rule-list">
              {customRules.map((r, idx) => {
                const patchRule = (patch: Partial<CustomScanRule>) =>
                  setCustomRules((prev) => prev.map((x, i) => (i === idx ? { ...x, ...patch } : x)));
                return (
                <div key={r.id} className={`rule-card ${!r.enabled ? "disabled-rule" : ""}`}>
                  <input type="checkbox" checked={r.enabled} onChange={(e) => patchRule({ enabled: e.target.checked })} />
                  <input value={r.name} placeholder="Rule title" onChange={(e) => patchRule({ name: e.target.value })} />
                  <SelectMenu
                    ariaLabel="Rule severity"
                    value={r.severity}
                    options={[
                      { value: "info", label: "Info" },
                      { value: "low", label: "Low" },
                      { value: "medium", label: "Medium" },
                      { value: "high", label: "High" },
                    ]}
                    onChange={(val) => patchRule({ severity: val as Severity })}
                  />
                  <input className="mono grow" value={r.bodyRegex} placeholder="Response body or header regex" onChange={(e) => patchRule({ bodyRegex: e.target.value })} />
                  <input className="mono w150" value={r.headerName || ""} placeholder="Header (blank = body)" onChange={(e) => patchRule({ headerName: e.target.value })} />
                  <button className="danger" onClick={() => setCustomRules((prev) => prev.filter((_, i) => i !== idx))}>
                    Remove
                  </button>
                </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="discovery-card">
          <div className="row row-bet">
            <b>Active BChecks ({bchecks.length} installed · {bchecks.filter((b) => b.enabled).length} enabled)</b>
            <div className="row g6">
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

          <div className="oh bdr br4 df" style={{ height: 165 }}>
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

      {/* Keep-Alive Tab: Scan Events (scoped to the selected job/flow) */}
      <div className={`tab-panel${subTab === "detail" && detailSub === "events" ? " active" : ""}`}>
        <section className="scan-work-panel col-f1">
          <div className="row wrap">
            <b>Events</b>
            <span className="pill mono">{visibleEvents.length}</span>
            <SelectMenu
              ariaLabel="Filter events by category"
              value={eventCat}
              options={[
                { value: "all", label: "All categories" },
                { value: "lifecycle", label: "Lifecycle" },
                { value: "findings", label: "Findings" },
                { value: "errors", label: "Errors" },
              ]}
              onChange={(v) => setEventCat(v as typeof eventCat)}
            />
            {trafficJob ? (
              <span className="pill mono">
                {trafficJob}{" "}
                <button onClick={() => setTrafficJob("")} title="Show events for all jobs">×</button>
              </span>
            ) : (
              <span className="dim">All jobs</span>
            )}
            {trafficFlow !== null && (
              <button onClick={() => setTrafficFlow(null)}>Flow #{trafficFlow} ×</button>
            )}
            <span className="grow" />
            <span className="dim">Scoped by the job selected in Jobs/Traffic. Clear the job chip to see every scan.</span>
          </div>
          <div ref={eventsScrollRef} className="scan-activity-log f1" role="log" aria-live="polite" style={{ maxHeight: "none", minHeight: 0 }}>
            {visibleEvents.length === 0 ? (
              <span className="dim">
                {activity.length === 0
                  ? "No scan events recorded yet."
                  : "No events for the selected job/flow. Clear the job filter above to see all scans."}
              </span>
            ) : (
              visibleEvents
                .slice()
                .reverse()
                .map((entry) => (
                  <div
                    key={entry.id}
                    onClick={() => {
                      if (!entry.message.startsWith("Finding: ")) return;
                      const title = entry.message.slice("Finding: ".length);
                      const found = findings.find((f) => f.title === title);
                      if (found) {
                        setSelectedFindingId(found.id);
                        setDetailSub("issues");
                      }
                    }}
                    style={{
                      ...(entry.message.startsWith("Finding: ") ? { cursor: "pointer", color: "var(--accent-2)" } : {}),
                      ...(entry.message.startsWith("Request failed") || /failed|blocked by/i.test(entry.message) ? { color: "var(--err)" } : {}),
                    }}
                    title={entry.message.startsWith("Finding: ") ? "Open this finding" : undefined}
                  >
                    <time>{new Date(entry.time).toLocaleTimeString()}</time>
                    <span className="scan-source">
                      {entry.source}
                      {entry.jobId ? ` ${entry.jobId}` : ""}
                      {entry.flowId ? ` #${entry.flowId}` : ""}
                    </span>
                    <span>{entry.message}</span>
                  </div>
                ))
            )}
          </div>
        </section>
      </div>


      {showWizard && (
        <div
          style={{
            position: "fixed", inset: 0, zIndex: 60, display: "flex", alignItems: "center",
            justifyContent: "center", background: "rgba(0,0,0,0.55)",
          }}
          onClick={() => setShowWizard(false)}
        >
          <div
            className="scan-work-panel scan-wizard-panel"
            style={{ width: "min(960px, 94vw)", height: "min(660px, 92vh)", display: "flex", flexDirection: "column", border: "1px solid var(--border)", borderRadius: 6 }}
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="New scan"
          >
            <div className="row" style={{ padding: "10px 14px", borderBottom: "1px solid var(--border)" }}>
              <b>{wizType === "live" ? "New live audit task" : "New scan"}</b>
              <span className="dim">Scan details → Scan configuration → Resource pool</span>
              <span className="grow" />
              <button type="button" onClick={() => setShowWizard(false)}>×</button>
            </div>
            <div style={{ display: "flex", flex: 1, minHeight: 0 }}>
              <div style={{ width: 170, borderRight: "1px solid var(--border)", padding: "10px 6px", display: "flex", flexDirection: "column", gap: 4, flexShrink: 0 }}>
                {([["Scan details", 0], ["Scan configuration", 1], ["Resource pool", 2]] as const).map(([label, step]) => (
                  <button
                    key={label}
                    type="button"
                    className={wizStep === step ? "primary" : ""}
                    style={{ textAlign: "left" }}
                    onClick={() => setWizStep(step)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <div style={{ flex: 1, minWidth: 0, overflowY: "auto", padding: "12px 16px" }}>
                {wizStep === 0 && (
                  <>
                    <label className="field">Task name
                      <input className="w220" value={wizName} placeholder={wizType === "live" ? "Live audit" : "Optional"} onChange={(e) => setWizName(e.target.value)} />
                    </label>
                    <div className="mt8"><label className="field">Task type</label>
                      {([
                        ["crawl_audit", "Crawl and audit", "Crawl a seed URL, then actively audit discovered endpoints."],
                        ["crawl", "Crawl only", "Discover endpoints without attack probes."],
                        ["passive", "Passive analysis", "Inspect already-captured traffic. No requests sent."],
                        ["audit", "Audit captured traffic", "Plan and audit requests already in Proxy History."],
                        ["live", "Live audit", "Continuously audit captured traffic as you browse."],
                      ] as const).map(([value, label, desc]) => (
                        <label key={value} className="row" style={{ gap: 8, padding: "3px 0" }}>
                          <input type="radio" name="wiztype" checked={wizType === value} onChange={() => setWizType(value)} />
                          <span><b>{label}</b> <span className="dim">— {desc}</span></span>
                        </label>
                      ))}
                    </div>
                    {wizType !== "live" && wizType !== "audit" && (
                      <label className="field mt8">Seed URL
                        <input className="mono grow" style={{ minWidth: 320 }} value={wizSeed} placeholder={targets[0] ? `https://${targets[0].replace(/^\*\./, "")}/` : "https://target.example.com/"} onChange={(e) => setWizSeed(e.target.value)} />
                      </label>
                    )}
                    {wizType === "live" && (
                      <>
                        <div className="mt8"><label className="field">Tools scope — traffic sources this task audits</label>
                          {(["proxy", "repeater", "intruder"] as const).map((t) => (
                            <label key={t} className="row" style={{ gap: 8, padding: "2px 0" }}>
                              <input type="checkbox" checked={wizTools[t]} onChange={(e) => setWizTools({ ...wizTools, [t]: e.target.checked })} />
                              <span style={{ textTransform: "capitalize" }}>{t}</span>
                            </label>
                          ))}
                          <div className="dim fs12">Proxy history always applies; Repeater applies to edited/sent flows recorded in History.</div>
                        </div>
                        <div className="mt8"><label className="field">URL scope</label>
                          {([["scope", "Suite scope (configured targets)"], ["everything", "Everything"], ["custom", "Custom hosts"]] as const).map(([value, label]) => (
                            <label key={value} className="row" style={{ gap: 8, padding: "2px 0" }}>
                              <input type="radio" name="wizscope" checked={wizURLScope === value} onChange={() => setWizURLScope(value)} />
                              <span>{label}</span>
                            </label>
                          ))}
                          {wizURLScope === "custom" && (
                            <input className="mono w220" placeholder="host, *.example.com, …" value={wizCustomHosts} onChange={(e) => setWizCustomHosts(e.target.value)} />
                          )}
                        </div>
                        <label className="row mt8" style={{ gap: 8 }}>
                          <input type="checkbox" checked={wizDedup} onChange={(e) => setWizDedup(e.target.checked)} />
                          <span>Ignore duplicate items by URL and parameter names</span>
                        </label>
                      </>
                    )}
                  </>
                )}
                {wizStep === 1 && (
                  <>
                    <label className="field">Configuration preset
                      <SelectMenu
                        ariaLabel="Scan configuration preset"
                        value={wizPreset}
                        options={[
                          { value: "lightweight", label: "Lightweight (standard checks, slow)" },
                          { value: "balanced", label: "Balanced (standard + extended)" },
                          { value: "thorough", label: "Thorough (all checks incl. aggressive)" },
                          { value: "custom", label: "Custom" },
                        ]}
                        onChange={(v) => applyWizPreset(v as typeof wizPreset)}
                      />
                    </label>
                    <div className="row wrap mt8">
                      <CheckPill label="Aggressive (timing/OAST)" checked={wizAggressive} onChange={(v) => { setWizAggressive(v); setWizPreset("custom"); }} />
                      <CheckPill label="Extended checks" checked={wizPlus} onChange={(v) => { setWizPlus(v); setWizPreset("custom"); }} />
                      <CheckPill label="Skip query points" checked={wizSkipQuery} onChange={(v) => setWizSkipQuery(v)} />
                      <CheckPill label="Skip body points" checked={wizSkipBody} onChange={(v) => setWizSkipBody(v)} />
                      <CheckPill label="Skip JSON points" checked={wizSkipJSON} onChange={(v) => setWizSkipJSON(v)} />
                    </div>
                    <div className="row wrap mt8">
                      {(["Passive", "Light", "Medium", "Intrusive"] as const).map((cat) => (
                        <CheckPill key={cat} label={cat} checked={wizCats[cat]} onChange={(v) => setWizCats({ ...wizCats, [cat]: v })} />
                      ))}
                      <input aria-label="Search checks" className="w200" placeholder="Search checks…" value={wizCheckSearch} onChange={(e) => setWizCheckSearch(e.target.value)} />
                    </div>
                    <div className="row wrap mt8">
                      <span className="dim">
                        {wizChecks === undefined ? wizAllRules.length : wizChecks.length} of {wizAllRules.length} checks selected
                      </span>
                      <button
                        type="button"
                        onClick={() => { setWizPreset("custom"); setWizChecks(wizAllRules.map((r) => r.key)); }}
                      >
                        Select all
                      </button>
                      <button
                        type="button"
                        onClick={() => { setWizPreset("custom"); setWizChecks([]); }}
                      >
                        Clear
                      </button>
                    </div>
                    <div className="mt8" style={{ maxHeight: 300, overflowY: "auto", overflowX: "auto" }}>
                      <table className="hist-table mnw560">
                        <thead><tr><th></th><th>Check</th><th>Type</th></tr></thead>
                        <tbody>
                          {wizAllRules
                            .filter((r) => wizCats[wizCategoryOf(r.key, r.mode)])
                            .filter((r) => !wizCheckSearch || r.label.toLowerCase().includes(wizCheckSearch.toLowerCase()))
                            .map((r) => {
                              const cat = wizCategoryOf(r.key, r.mode);
                              const checked = wizChecks === undefined ? true : wizChecks.includes(r.key);
                              return (
                                <tr key={r.key}>
                                  <td>
                                    <input
                                      type="checkbox"
                                      checked={checked}
                                      onChange={() => {
                                        setWizPreset("custom");
                                        setWizChecks((cur) => {
                                          const next = new Set(cur ?? wizAllRules.map((x) => x.key));
                                          if (next.has(r.key)) next.delete(r.key); else next.add(r.key);
                                          return wizAllRules.map((x) => x.key).filter((k) => next.has(k));
                                        });
                                      }}
                                    />
                                  </td>
                                  <td>{r.label}</td>
                                  <td className="dim">{cat}</td>
                                </tr>
                              );
                            })}
                        </tbody>
                      </table>
                    </div>
                    <div className="row wrap mt8">
                      <label className="field">Max requests per item
                        <NumberStepper ariaLabel="Max requests per item" min={10} max={5000} step={10} value={wizMaxRequests} onChange={setWizMaxRequests} />
                      </label>
                    </div>
                  </>
                )}
                {wizStep === 2 && (
                  <>
                    <div className="dim">Resource pools bound concurrency and pacing across tasks. Delay below applies per host on top of the pool.</div>
                    <table className="hist-table mnw560 mt8">
                      <thead><tr><th>Selected</th><th>Resource pool</th><th>Concurrent requests</th><th>Requests/sec</th></tr></thead>
                      <tbody>
                        {pools.map((p) => (
                          <tr key={p.id}>
                            <td><input type="radio" name="wizpool" checked={wizPoolId === p.id} onChange={() => setWizPoolId(p.id)} /></td>
                            <td>{p.name}</td>
                            <td className="mono dim">{p.concurrency}</td>
                            <td className="mono dim">{p.requestsPerSec || "—"}</td>
                          </tr>
                        ))}
                        {pools.length === 0 && (
                          <tr><td colSpan={4} className="dim tac p12">No pools loaded.</td></tr>
                        )}
                      </tbody>
                    </table>
                    <label className="field mt8">Delay between requests (ms)
                      <NumberStepper ariaLabel="Delay between requests ms" min={0} max={5000} step={50} value={wizDelayMs} onChange={setWizDelayMs} />
                    </label>
                    <div className="mt12"><b>Create new resource pool</b></div>
                    <div className="row wrap mt8">
                      <input className="w220" placeholder="Pool name" value={wizPoolName} onChange={(e) => setWizPoolName(e.target.value)} />
                      <label className="field">Max concurrent
                        <NumberStepper ariaLabel="Max concurrent requests" min={1} max={64} step={1} value={wizPoolConcurrency} onChange={setWizPoolConcurrency} />
                      </label>
                      <label className="field">Delay (ms)
                        <NumberStepper ariaLabel="Pool delay ms" min={0} max={5000} step={50} value={wizPoolDelay} onChange={setWizPoolDelay} />
                      </label>
                      <button
                        type="button"
                        disabled={!wizPoolName.trim()}
                        onClick={async () => {
                          const id = wizPoolName.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-");
                          const spec = { id, name: wizPoolName.trim(), concurrency: wizPoolConcurrency, requestsPerSec: wizPoolDelay > 0 ? Math.round(1000 / wizPoolDelay) : 0 };
                          const next = [...pools.filter((x) => x.id !== id), spec];
                          await api.setResourcePools(next);
                          setPools(next);
                          setWizPoolId(id);
                          setWizPoolName("");
                          notify(`Resource pool "${spec.name}" created.`, "ok");
                        }}
                      >
                        Create pool
                      </button>
                    </div>
                    <label className="row mt8" style={{ gap: 8 }}>
                      <input type="checkbox" checked={wizPoolThrottle} onChange={(e) => setWizPoolThrottle(e.target.checked)} />
                      <span>Automatic throttling on 429/503 (built into the audit engine)</span>
                    </label>
                  </>
                )}
              </div>
            </div>
            <div className="row" style={{ padding: "10px 14px", borderTop: "1px solid var(--border)" }}>
              <span className="grow" />
              <button type="button" onClick={() => setShowWizard(false)}>Cancel</button>
              <button type="button" disabled={wizStep === 0} onClick={() => setWizStep(wizStep - 1)}>← Previous</button>
              {wizStep < 2 ? (
                <button type="button" className="primary" onClick={() => setWizStep(wizStep + 1)}>Next →</button>
              ) : (
                <button type="button" className="primary" onClick={() => void startWizardScan()}>Save & start</button>
              )}
            </div>
          </div>
        </div>
      )}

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
