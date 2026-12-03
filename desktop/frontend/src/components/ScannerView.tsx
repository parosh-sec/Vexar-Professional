import { useEffect, useRef, useState } from "react";
import { api, BCheck, copyText, CustomScanRule, downloadFile, hostOf, matchesTarget, on, ActiveScanJob, ScanActivity, ScanTraffic, ScanTrafficSummary, SingleScanOptions, ScanProfile, SiteScanJob, FlowView, Finding, FindingStatus, ScopeConfig, Severity } from "../lib/api";
import { ScanPlanPanel, ScanStatusBar, useSiteScan } from "./SiteScan";
import EmptyState from "./EmptyState";
import RawMessage from "./RawMessage";
import LazyCodeEditor from "./LazyCodeEditor";
import ContextMenu from "./ContextMenu";
import SelectMenu from "./SelectMenu";
import NumberStepper from "./NumberStepper";
import { CrawlProgress } from "../lib/api";
import { notify } from "../lib/toast";
import { confirmDialog } from "../lib/dialogs";
import { SCAN_RULES, toggleScanRule } from "../lib/scanRules";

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

interface Props {
  onOpenFlow: (flowId: number) => void;
  onOpenScope?: () => void;
  scanSeed: number | null;
  clearScanSeed: () => void;
}

const defaultScanOptions: SingleScanOptions = { aggressive: false, plus: false, skipQuery: false, skipBody: false, skipJson: false, maxParams: 20, maxRequests: 200, timeDelayMs: 3000, rateLimitMs: 0 };

export default function ScannerView({ onOpenFlow, onOpenScope, scanSeed, clearScanSeed }: Props) {
  const [chipCtx, setChipCtx] = useState<{ x: number; y: number; host: string } | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [newTarget, setNewTarget] = useState("");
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
  const [customRulesOpen, setCustomRulesOpen] = useState(false);
  const [subTab, setSubTab] = useState<"workbench" | "findings" | "rules" | "events">("workbench");
  const [customRules, setCustomRules] = useState<CustomScanRule[]>([]);
  const [bchecks, setBchecks] = useState<BCheck[]>([]);
  const [launchMode, setLaunchMode] = useState<"passive" | "crawl" | "crawl_audit" | "audit">("crawl_audit");
  const [safetyPreset, setSafetyPreset] = useState<"safe" | "balanced" | "fast">("safe");
  const [launchSeedUrl, setLaunchSeedUrl] = useState("");
  const [launchExcludes, setLaunchExcludes] = useState("/logout, /signout, /delete");
  const [crawlProg, setCrawlProg] = useState<CrawlProgress | null>(null);
  const [launchBusy, setLaunchBusy] = useState(false);
  const [bcheckYaml, setBcheckYaml] = useState(`id: custom-admin-check
name: Exposed Admin Debug Probe
enabled: true
severity: medium
method: GET
pathSuffix: actuator/env
matchStatus: 200
matchRegex: propertySources`);
  const { progress } = useSiteScan();
  const targets = scope?.hosts ?? [];

  const refresh = async () => {
    const list = await api.getFindings();
    list.sort(
      (a, b) =>
        SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.host.localeCompare(b.host)
    );
    setFindings(list);
  };

  const reloadScanState = () => {
    api.getActiveScanJobs().then(setJobs).catch(() => {});
    api.getSiteScanJob().then(setSiteJob).catch(() => {});
    api.getScanActivity().then(setActivity).catch(() => {});
    api.getScanTraffic().then(setTraffic).catch(() => {});
    setTrafficDetail(null);
    setTrafficFlow(null);
  };

  useEffect(() => {
    refresh();
    api.getCustomScanRules().then(setCustomRules).catch(() => {});
    api.getBChecks().then(setBchecks).catch(() => {});
    api.getScanDefaults().then(setScanOptions).catch(() => {});
    api.getScanProfiles().then(setProfiles).catch(() => {});
    api.getCrawlProgress().then((p) => { if (p && p.status) setCrawlProg(p); }).catch(() => {});
    api.getScope().then(setScope).catch(() => {});
    api.getActiveScanJobs().then((loaded) => setJobs((current) => {
      const byFlow = new Map([...loaded, ...current].map((job) => [job.flowId, job]));
      return [...byFlow.values()].sort((a, b) => b.startedAt - a.startedAt);
    })).catch(() => {});
    api.getSiteScanJob().then(setSiteJob).catch(() => {});
    api.getScanActivity().then((loaded) => setActivity((current) => {
      const byID = new Map([...loaded, ...current].map((entry) => [entry.id, entry]));
      return [...byID.values()].sort((a, b) => a.id - b.id).slice(-2000);
    })).catch(() => {});
    api.getScanTraffic().then((loaded) => setTraffic((current) => {
      const byID = new Map([...loaded, ...current].map((entry) => [entry.id, entry]));
      return [...byID.values()].sort((a, b) => b.id - a.id).slice(0, 10000);
    })).catch(() => {});
    const offs = [
      on("scanner:finding", () => refresh()),
      on("scanner:changed", () => refresh()),
      on("project:loaded", () => { refresh(); reloadScanState(); api.getScope().then(setScope).catch(() => {}); api.getScanDefaults().then(setScanOptions).catch(() => {}); api.getScanProfiles().then(setProfiles).catch(() => {}); }),
      // Targets added from the site map or history show up here too.
      on("scope:changed", (s: ScopeConfig) => setScope(s)),
      on("activescan:job", (job: ActiveScanJob) => setJobs((current) => [job, ...current.filter((item) => item.flowId !== job.flowId)].sort((a, b) => b.startedAt - a.startedAt))),
      on("sitescan:job", (job: SiteScanJob) => setSiteJob(job)),
      on("scan:activity", (entry: ScanActivity) => setActivity((current) => [...current, entry].slice(-2000))),
      on("scan:traffic", (entry: ScanTrafficSummary) => setTraffic((current) => [entry, ...current.filter((item) => item.id !== entry.id)].slice(0, 10000))),
    ];
    return () => offs.forEach((off) => off());
  }, []);

  useEffect(() => {
    if (scanSeed === null) { setScanFlow(null); return; }
    api.getFlow(scanSeed).then(setScanFlow).catch((e) => setScanError(String(e?.message ?? e)));
  }, [scanSeed]);

  const startConfiguredScan = async () => {
    if (scanSeed === null) return;
    setScanError("");
    try {
      await api.activeScanWithOptions(scanSeed, scanOptions);
      clearScanSeed();
      setJobs(await api.getActiveScanJobs());
    } catch (e: any) { setScanError(String(e?.message ?? e)); }
  };

  const addTarget = async () => {
    const t = newTarget.trim();
    if (!t) return;
    setScope(await api.addTarget(t));
    setNewTarget("");
  };

  const safetySettings = {
    safe: { delayMs: 600, maxPages: 80, concurrency: 2, maxRequests: 150, aggressive: false, plus: false },
    balanced: { delayMs: 150, maxPages: 150, concurrency: 3, maxRequests: 400, aggressive: false, plus: true },
    fast: { delayMs: 0, maxPages: 300, concurrency: 5, maxRequests: 1000, aggressive: true, plus: true },
  }[safetyPreset];

  const effectiveLaunchUrl = launchSeedUrl.trim() || (targets[0] ? (targets[0].startsWith("http") ? targets[0] : `https://${targets[0].replace(/^\*\./, "")}/`) : "");

  const startUnifiedLauncher = async () => {
    setLaunchBusy(true);
    setScanError("");
    const excludePatterns = launchExcludes.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      if (launchMode === "passive") {
        if (effectiveLaunchUrl) {
          await api.startCrawl({
            seedUrl: effectiveLaunchUrl,
            maxDepth: 2,
            maxPages: 200,
            concurrency: 1,
            passiveOnly: true,
            skipStatic: true,
            excludePatterns,
            useBrowser: false,
          });
        }
        await api.extractTargetDiscovery();
        await refresh();
        notify("Passive audit & endpoint extraction completed (0 active requests sent).", "ok");
        setSubTab("findings");
        return;
      }

      if (launchMode === "audit") {
        setPlanOpen(true);
        return;
      }

      if (!effectiveLaunchUrl) {
        notify("Enter a target URL or add a scope target first.", "warn");
        return;
      }

      await api.startCrawl({
        seedUrl: effectiveLaunchUrl,
        maxDepth: 2,
        maxPages: safetySettings.maxPages,
        concurrency: safetySettings.concurrency,
        rateLimitMs: safetySettings.delayMs,
        autoThrottle: true,
        skipStatic: true,
        parseRobots: true,
        excludePatterns,
        useBrowser: false,
      });
      notify(launchMode === "crawl" ? "Rate-limited crawl started (no attack probes)." : "Rate-limited crawl started; audit will begin when crawl finishes.", "ok");
      const timer = window.setInterval(async () => {
        try {
          const p = await api.getCrawlProgress();
          setCrawlProg(p);
          if (p.status !== "running") {
            window.clearInterval(timer);
            if (launchMode === "crawl_audit" && p.status === "completed") {
              try {
                await api.scanSite("", {
                  includeUnsafe: false,
                  includeDelete: false,
                  aggressive: safetySettings.aggressive,
                  plus: safetySettings.plus,
                  skipQuery: false,
                  skipBody: false,
                  skipJson: false,
                  rateLimitMs: safetySettings.delayMs,
                  maxRequests: safetySettings.maxRequests,
                });
                notify("Crawl complete — rate-limited active audit launched.", "ok");
              } catch (auditErr: any) {
                notify(`Crawl finished; audit skipped: ${auditErr?.message ?? auditErr}`, "info");
              }
            }
          }
        } catch {
          window.clearInterval(timer);
        }
      }, 450);
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    } finally {
      setLaunchBusy(false);
    }
  };

  const visibleTraffic = traffic.filter((entry) =>
    (trafficSource === "all" || entry.source === trafficSource) &&
    (trafficFlow === null || entry.flowId === trafficFlow) &&
    (trafficStatus === "all" || (trafficStatus === "error" ? !!entry.error : Math.floor(entry.statusCode / 100) === Number(trafficStatus))) &&
    (!trafficSearch || `${entry.check} ${entry.method} ${entry.url} ${entry.statusCode} ${entry.error ?? ""}`.toLowerCase().includes(trafficSearch.toLowerCase()))
  ).sort((a, b) => trafficSort === "slowest" ? b.durationMs - a.durationMs : trafficSort === "largest" ? b.responseBytes - a.responseBytes : b.id - a.id);

  const selectTraffic = (id: number) => { setTrafficError(""); api.getScanTrafficEntry(id).then(setTrafficDetail).catch((e) => setTrafficError(String(e?.message ?? e))); };

  const exportTraffic = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const fields: (keyof ScanTrafficSummary)[] = ["id", "time", "source", "flowId", "check", "method", "url", "statusCode", "durationMs", "requestBytes", "responseBytes", "error"];
    downloadFile(`vexar-scan-traffic-${Date.now()}.csv`, [fields.join(","), ...visibleTraffic.map((item) => fields.map((key) => quote(item[key])).join(","))].join("\n"), "text/csv");
  };

  const saveScope = async (cfg: ScopeConfig) => {
    await api.setScope(cfg);
    setScope(await api.getScope());
  };

  const shown =
    onlyTargets && targets.length > 0
      ? findings.filter((f) => matchesTarget(hostOf(f.host), targets))
      : findings;
  const isObservation = (f: Finding) => f.kind === "observation" || f.kind === "lead" ||
    (!f.kind && f.source !== "ai" && (f.title.startsWith("Missing ") ||
      f.title.startsWith("Cookie without ") || f.title.startsWith("Potential DOM-based XSS") ||
      f.title.startsWith("Permissive CORS") || f.title.startsWith("Version disclosure")));
  const observationCount = shown.filter(isObservation).length;
  const displaySet = showObservations ? shown : shown.filter((f) => !isObservation(f));
  const visible =
    statusFilter === "all"
      ? displaySet
      : statusFilter === "open"
        ? displaySet.filter((f) => statusOf(f) === "new" || statusOf(f) === "confirmed")
        : displaySet.filter((f) => statusOf(f) === statusFilter);
  const counts = visible.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  const setStatus = async (f: Finding, status: FindingStatus) => {
    setStatusErr("");
    try {
      await api.setFindingStatus(f.id, status);
      refresh();
    } catch (e: any) {
      setStatusErr("Set status failed: " + (e?.message ?? e));
    }
  };

  const exportFindings = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const columns = ["id", "ruleId", "severity", "confidence", "status", "kind", "occurrences", "title", "host", "url", "detail", "flowId", "source"];
    const csvLines = findings.map((f) => [f.id, f.ruleId ?? "", f.severity, f.confidence ?? "", statusOf(f), f.kind ?? "issue",
      f.occurrences ?? 1, f.title, f.host, f.url, f.detail, f.flowId, f.source ?? ""].map(quote).join(","));
    downloadFile(`vexar-findings-${Date.now()}.csv`, [columns.join(","), ...csvLines].join("\n"), "text/csv");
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

  return (
    <div className="split-v scanner-view">
      <div className="scanner-launcher">
        <div className="scanner-launcher-grid">
          <b>Scope</b>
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
            <span className="dim">
              {(scope?.include ?? []).filter((r) => r.enabled).length} Target &gt; Scope rule{(scope?.include ?? []).filter((r) => r.enabled).length === 1 ? "" : "s"} active
            </span>
          ) : (
            <span className="dim">No targets added yet</span>
          )}
          <input
            style={{ width: 220 }}
            placeholder="Add target domain or URL…"
            spellCheck={false}
            value={newTarget}
            onChange={(e) => setNewTarget(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && addTarget()}
          />
          <button disabled={!newTarget.trim()} onClick={addTarget}>Add Target</button>
          <label className={`check-pill ${scope.enabled ? "checked" : ""}`} title="Drop out-of-scope hosts from History logging">
            <input type="checkbox" checked={scope.enabled} onChange={(e) => saveScope({ ...scope, enabled: e.target.checked })} />
            <span>Log in-scope only</span>
          </label>
          <span className="grow" />
          {onOpenScope && (
            <button style={{ fontSize: 11.5 }} onClick={onOpenScope}>Manage Scope</button>
          )}
        </div>

        <div className="scanner-launcher-grid">
          <b>New Scan</b>
          <div className="seg-control" role="group" aria-label="Scan workflow mode">
            <button type="button" className={launchMode === "passive" ? "active" : ""} onClick={() => setLaunchMode("passive")} title="0 requests sent — passive checks and JS/HTML link analysis only">
              Passive Only
            </button>
            <button type="button" className={launchMode === "crawl" ? "active" : ""} onClick={() => setLaunchMode("crawl")} title="Rate-limited crawl without sending attack payloads">
              Crawl Only
            </button>
            <button type="button" className={launchMode === "crawl_audit" ? "active" : ""} onClick={() => setLaunchMode("crawl_audit")} title="Rate-limited crawl followed by safe audit">
              Crawl &amp; Audit
            </button>
            <button type="button" className={launchMode === "audit" ? "active" : ""} onClick={() => setLaunchMode("audit")} title="Configure & run active checks on captured requests">
              Audit Captured
            </button>
          </div>

          <div className="seg-control" role="group" aria-label="Rate-limit safety profile">
            <button type="button" className={safetyPreset === "safe" ? "active" : ""} onClick={() => setSafetyPreset("safe")} title="600ms delay · auto-backoff on 429 · max 150 probes">
              Bug Bounty Safe
            </button>
            <button type="button" className={safetyPreset === "balanced" ? "active" : ""} onClick={() => setSafetyPreset("balanced")} title="150ms delay · auto-backoff on 429 · max 400 probes">
              Balanced
            </button>
            <button type="button" className={safetyPreset === "fast" ? "active" : ""} onClick={() => setSafetyPreset("fast")} title="0ms delay · aggressive checks · max 1000 probes">
              Fast Lab
            </button>
          </div>

          {(launchMode === "crawl" || launchMode === "crawl_audit" || launchMode === "passive") && (
            <input
              className="mono grow"
              style={{ minWidth: 200 }}
              value={launchSeedUrl}
              onChange={(e) => setLaunchSeedUrl(e.target.value)}
              placeholder={targets[0] ? `Seed URL (default: https://${targets[0].replace(/^\*\./, "")}/)` : "https://target.example.com/"}
            />
          )}

          {launchMode !== "passive" && launchMode !== "audit" && (
            <input
              className="mono"
              style={{ width: 210 }}
              value={launchExcludes}
              onChange={(e) => setLaunchExcludes(e.target.value)}
              placeholder="Exclude paths (/logout, /delete)"
              title="Paths or keywords the crawler will never visit"
            />
          )}

          <button
            className="primary"
            disabled={launchBusy || ((launchMode === "audit" || launchMode === "crawl_audit") && !!progress) || (launchMode === "audit" && targets.length === 0 && !(scope?.include ?? []).some((r) => r.enabled))}
            onClick={() => void startUnifiedLauncher()}
          >
            {launchMode === "audit" ? "Configure Audit…" : launchMode === "passive" ? "Run Passive Audit" : "Start Scan"}
          </button>

          {crawlProg?.status === "running" && (
            <button className="danger" onClick={() => void api.stopCrawl()}>Stop Crawl</button>
          )}
        </div>

        <div className="row wrap dim" style={{ fontSize: 11.5, gap: 10 }}>
          <span>
            Profile: <b>{safetyPreset === "safe" ? "Bug Bounty Safe" : safetyPreset === "balanced" ? "Balanced" : "Fast Lab"}</b>{" "}
            ({safetySettings.delayMs}ms delay · max {safetySettings.maxRequests} probes · auto-backoff on HTTP 429)
          </span>
          {crawlProg?.status && (
            <span className="pill">
              Crawl {crawlProg.status}: {crawlProg.visited} visited · {crawlProg.found} URLs ({crawlProg.mode})
              {crawlProg.rateLimited ? ` · ${crawlProg.rateLimited}× 429 throttled` : ""}
            </span>
          )}
        </div>
      </div>

      <ScanStatusBar />
      <div className="toolbar" style={{ padding: "5px 12px", borderBottom: "1px solid var(--border)" }}>
        <div className="seg-control" role="tablist" aria-label="Scanner sections">
          <button type="button" role="tab" aria-selected={subTab === "workbench"} className={subTab === "workbench" ? "active" : ""} onClick={() => setSubTab("workbench")}>Workbench (Jobs &amp; Traffic)</button>
          <button type="button" role="tab" aria-selected={subTab === "findings"} className={subTab === "findings" ? "active" : ""} onClick={() => setSubTab("findings")}>Findings ({visible.length})</button>
          <button type="button" role="tab" aria-selected={subTab === "rules"} className={subTab === "rules" ? "active" : ""} onClick={() => { setSubTab("rules"); setCustomRulesOpen(true); }}>Custom Rules &amp; BChecks ({customRules.filter((r) => r.enabled).length + bchecks.filter((b) => b.enabled).length})</button>
          <button type="button" role="tab" aria-selected={subTab === "events"} className={subTab === "events" ? "active" : ""} onClick={() => setSubTab("events")}>Scan Events ({activity.length})</button>
        </div>
      </div>
      {planOpen && <ScanPlanPanel host="" onClose={() => setPlanOpen(false)} />}

      {scanSeed !== null && <section className="scan-work-panel">
        <div className="row wrap"><b>Configure request scan</b><span className="dim mono">{scanFlow?.url ?? `Request #${scanSeed}`}</span></div>
        <div className="row wrap scan-options">
          <SelectMenu
            ariaLabel="Apply scan profile"
            value=""
            placeholder="Apply profile…"
            options={profiles.map((p) => ({ value: p.name, label: p.name }))}
            onChange={(val) => { const p = profiles.find((item) => item.name === val); if (p) { setScanOptions(p.options); setProfileName(p.name); } }}
          />
          <input aria-label="Scan profile name" placeholder="Profile name" maxLength={60} value={profileName} onChange={(e) => setProfileName(e.target.value)} />
          <button disabled={!profileName.trim()} onClick={() => api.saveScanProfile({ name: profileName.trim(), options: scanOptions }).then(setProfiles).catch((e) => setScanError(String(e?.message ?? e)))}>Save profile</button>
          <button disabled={!profiles.some((p) => p.name === profileName)} onClick={() => api.deleteScanProfile(profileName).then(setProfiles).catch((e) => setScanError(String(e?.message ?? e)))}>Delete profile</button>
          <button onClick={() => api.setScanDefaults(scanOptions).then(setScanOptions).catch((e) => setScanError(String(e?.message ?? e)))}>Make default</button>
        </div>
        <div className="row wrap scan-options">
          <div className="seg-control" role="group" aria-label="Scan mode">
            <button type="button" className={!scanOptions.aggressive ? "active" : ""} onClick={() => setScanOptions({ ...scanOptions, aggressive: false })}>Standard</button>
            <button type="button" className={scanOptions.aggressive ? "active seg-warn" : ""} onClick={() => setScanOptions({ ...scanOptions, aggressive: true })}>Aggressive</button>
          </div>
          <label className={`check-pill ${scanOptions.plus ? "checked" : ""}`}><input type="checkbox" checked={scanOptions.plus} onChange={(e) => setScanOptions({ ...scanOptions, plus: e.target.checked })} /> Extended checks</label>
          <label className={`check-pill ${!scanOptions.skipQuery ? "checked" : ""}`}><input type="checkbox" checked={!scanOptions.skipQuery} onChange={(e) => setScanOptions({ ...scanOptions, skipQuery: !e.target.checked })} /> Query</label>
          <label className={`check-pill ${!scanOptions.skipBody ? "checked" : ""}`}><input type="checkbox" checked={!scanOptions.skipBody} onChange={(e) => setScanOptions({ ...scanOptions, skipBody: !e.target.checked })} /> Form body</label>
          <label className={`check-pill ${!scanOptions.skipJson ? "checked" : ""}`}><input type="checkbox" checked={!scanOptions.skipJson} onChange={(e) => setScanOptions({ ...scanOptions, skipJson: !e.target.checked })} /> JSON body</label>
          <label className="field">Max parameters <NumberStepper ariaLabel="Max parameters" min={1} max={100} value={scanOptions.maxParams} onChange={(v) => setScanOptions({ ...scanOptions, maxParams: v })} /></label>
          <label className="field">Request budget <NumberStepper ariaLabel="Request budget" min={1} max={1000} value={scanOptions.maxRequests} onChange={(v) => setScanOptions({ ...scanOptions, maxRequests: v })} /></label>
          <label className="field">Delay (ms) <NumberStepper ariaLabel="Delay between requests ms" min={0} max={5000} step={50} value={scanOptions.rateLimitMs} onChange={(v) => setScanOptions({ ...scanOptions, rateLimitMs: v })} /></label>
          {scanOptions.aggressive && <label className="field">Delay probe (ms) <NumberStepper ariaLabel="Timing delay probe ms" min={500} max={10000} step={250} value={scanOptions.timeDelayMs} onChange={(v) => setScanOptions({ ...scanOptions, timeDelayMs: v })} /></label>}
        </div>
        <details className="scan-rule-options"><summary>Checks {scanOptions.enabledChecks ? `(${scanOptions.enabledChecks.length} selected)` : "(all enabled)"}</summary><div className="row wrap scan-options">{SCAN_RULES.filter((rule) => rule.mode === "standard" || (rule.mode === "aggressive" && scanOptions.aggressive) || (rule.mode === "plus" && scanOptions.plus)).map((rule) => <label key={rule.key}><input type="checkbox" checked={scanOptions.enabledChecks === undefined || scanOptions.enabledChecks.includes(rule.key)} onChange={() => setScanOptions({ ...scanOptions, enabledChecks: toggleScanRule(scanOptions.enabledChecks, rule.key) })} /> {rule.label}</label>)}</div></details>
        <div className="row"><button className="primary" onClick={startConfiguredScan}>Start scan</button><button onClick={clearScanSeed}>Cancel</button>{scanError && <span className="err-text">{scanError}</span>}</div>
      </section>}

      {subTab === "workbench" && siteJob && <section className="scan-work-panel">
        <div className="row wrap"><b>Site audit</b><span className="mono" title={siteJob.host}>{siteJob.host || "All targets"}</span><span className={`scan-job-status ${siteJob.status}`}>{siteJob.status}</span><span className="grow" /><button onClick={() => { setTrafficSource("site"); setTrafficFlow(null); trafficPanel.current?.scrollIntoView({ behavior: "smooth", block: "start" }); }}>Traffic</button>{(siteJob.status === "running" || siteJob.status === "paused") && <button onClick={() => api.pauseSiteScan(siteJob.status === "running")}>{siteJob.status === "paused" ? "Resume" : "Pause"}</button>}{(siteJob.status === "running" || siteJob.status === "paused") && <button onClick={() => api.stopSiteScan()}>Stop</button>}</div>
        <div className="row wrap dim"><span>{siteJob.current}</span><span className="grow" /><span>{siteJob.done}/{siteJob.total} captured requests</span><span>{siteJob.requests} probes</span><span>{siteJob.found} findings</span><span>{siteJob.errors} errors</span></div>
        {siteJob.total > 0 && <progress value={siteJob.done} max={siteJob.total} />}
      </section>}

      {subTab === "workbench" && <section className="scan-work-panel">
        <div className="row"><b>Request scans</b><span className="dim">Progress and controls for scans started from History</span></div>
        {jobs.length === 0 ? <p className="dim">No request scans started in this session.</p> : <div className="scan-job-list">{jobs.map((job) => <div className="scan-job" key={`${job.flowId}-${job.startedAt}`}>
          <div className="row wrap"><strong className="mono scan-job-url" title={job.url}>{job.url}</strong><span className={`scan-job-status ${job.status}`}>{job.status}</span><span className="dim">{job.aggressive ? "Aggressive" : "Standard"}{job.plus ? " + extended" : ""}</span><span className="grow" /><button onClick={() => setTrafficFlow(job.flowId)}>Traffic</button><button onClick={() => onOpenFlow(job.flowId)}>Request</button>{(job.status === "running" || job.status === "paused") && <button onClick={() => api.pauseActiveScan(job.flowId, job.status === "running")}>{job.status === "paused" ? "Resume" : "Pause"}</button>}{(job.status === "running" || job.status === "paused" || job.status === "stopping") && <button disabled={job.status === "stopping"} onClick={() => api.stopActiveScan(job.flowId)}>Stop</button>}</div>
          <div className="row wrap dim"><span>{job.current}</span><span className="grow" /><span>{job.totalSteps ? `${job.step}/${job.totalSteps} checks` : "Preparing"}</span><span>{job.requests} requests</span><span>{job.found} findings</span></div>
          {job.totalSteps > 0 && <progress value={job.step} max={job.totalSteps} />}
          {job.error && <div className="err-text">{job.error}</div>}
        </div>)}</div>}
      </section>}

      {subTab === "workbench" && <section className="scan-work-panel" ref={trafficPanel}>
        <div className="row wrap"><b>Scan traffic</b><span className="dim">Each sent probe and response; bounded history saved with the project</span><span className="grow" />
          <SelectMenu
            ariaLabel="Scan traffic source"
            value={trafficSource}
            options={[
              { value: "all", label: "All scans" },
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
          <input aria-label="Search scan traffic" placeholder="Search check, URL, status…" value={trafficSearch} onChange={(e) => setTrafficSearch(e.target.value)} />
          {trafficFlow !== null && <button onClick={() => setTrafficFlow(null)}>Request #{trafficFlow} ×</button>}
          <button disabled={visibleTraffic.length === 0} onClick={exportTraffic}>Export CSV</button>
        </div>
        {trafficError && <span className="err-text">{trafficError}</span>}
        <div className="scan-traffic-list" role="table" aria-label="Scanner requests">
          {visibleTraffic.length === 0 ? <span className="dim">No matching scanner requests yet.</span> : visibleTraffic.map((entry) => <button key={entry.id} className={trafficDetail?.id === entry.id ? "sel" : ""} onClick={() => selectTraffic(entry.id)} title={entry.error || entry.url}>
            <time>{new Date(entry.time).toLocaleTimeString()}</time><span className="scan-source" title={`Source flow #${entry.flowId}`}>{entry.source} #{entry.flowId}</span><span className="mono scan-traffic-check">{entry.check}</span><span className="method">{entry.method || "—"}</span><span className="mono scan-traffic-url">{entry.url || "Request failed"}</span><span>{entry.error ? "ERR" : entry.statusCode || "—"}</span><span>{entry.responseBytes} B</span><span>{entry.durationMs} ms</span>
          </button>)}
        </div>
        {trafficDetail && <div className="scan-traffic-detail">
          <div className="row wrap"><b>Probe #{trafficDetail.id}</b><span className="dim">{trafficDetail.check}</span><span className="grow" />{trafficDetail.error && <span className="err-text">{trafficDetail.error}</span>}<button onClick={() => setTrafficDetail(null)}>Close</button></div>
          {(trafficDetail.requestTruncated || trafficDetail.responseTruncated) && <div className="dim">Large message preview capped at 128 KiB per side. Sizes above show the original byte counts.</div>}
          <div className="scan-traffic-messages">
            <RawMessage
              title="Sent request"
              messageKind="request"
              allowHeadersMode
              urlHint={trafficDetail.url}
              flowId={trafficDetail.flowId || undefined}
              value={trafficDetail.requestRaw}
            />
            <RawMessage
              title="Received response"
              messageKind="response"
              allowHeadersMode
              allowPreviewMode
              urlHint={trafficDetail.url}
              flowId={trafficDetail.flowId || undefined}
              value={trafficDetail.responseRaw || trafficDetail.error || "No response"}
            />
          </div>
        </div>}
      </section>}

      {subTab === "events" && <section className="scan-work-panel">
        <div className="row"><b>Scan events</b><span className="dim">Checks, findings, errors, and stop state</span></div>
        <div className="scan-activity-log" role="log" aria-live="polite">{activity.length === 0 ? <span className="dim">No scan activity yet.</span> : activity.slice().reverse().map((entry) => <div key={entry.id}><time>{new Date(entry.time).toLocaleTimeString()}</time><span className="scan-source">{entry.source}{entry.flowId ? ` #${entry.flowId}` : ""}</span><span>{entry.message}</span></div>)}</div>
      </section>}

      {subTab === "findings" && <div className="toolbar">
        <b>Findings</b>
        {(["high", "medium", "low", "info"] as Severity[]).map((s) =>
          counts[s] ? (
            <span key={s} className="pill" style={{ color: sevColor[s] }}>
              {counts[s]} {s}
            </span>
          ) : null
        )}
        <span className="dim">Passive checks are grouped as observations.</span>
        <span className="grow" />
        {statusErr && <span className="err-text">{statusErr}</span>}
        <button onClick={() => setShowObservations((value) => !value)}
          aria-pressed={showObservations} title="Show passive observations and unverified leads">
          {showObservations ? "Hide" : "Show"} leads & observations ({observationCount})
        </button>
        <SelectMenu
          ariaLabel="Filter by triage status"
          title="Filter by triage status"
          value={statusFilter}
          options={[
            { value: "open", label: "open (new + confirmed)" },
            { value: "all", label: "all statuses" },
            { value: "new", label: "new" },
            { value: "confirmed", label: "confirmed" },
            { value: "resolved", label: "resolved" },
            { value: "false-positive", label: "false positive" },
          ]}
          onChange={setStatusFilter}
        />
        {targets.length > 0 && (
          <label className={`check-pill ${onlyTargets ? "checked" : ""}`} title="Hide findings for sites that aren't targets">
            <input
              type="checkbox"
              checked={onlyTargets}
              onChange={(e) => setOnlyTargets(e.target.checked)}
            />
            <span>only targets</span>
          </label>
        )}
        <button onClick={() => setCustomRulesOpen((v) => !v)} className={customRulesOpen ? "primary" : ""}>
          Custom Rules ({customRules.filter((r) => r.enabled).length + bchecks.filter((b) => b.enabled).length})
        </button>
        <button onClick={exportFindings} disabled={findings.length === 0}>Export CSV</button>
        <SelectMenu
          ariaLabel="Export report format"
          value=""
          placeholder="Export Report..."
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
        <button onClick={async () => {
          if (await confirmDialog("Clear all findings and observations from this session?", { title: "Clear Findings", confirmLabel: "Clear", danger: true })) {
            api.clearFindings().then(refresh).catch((e) => setStatusErr(String(e?.message ?? e)));
          }
        }}>Clear</button>
      </div>}
      {(subTab === "rules" || (subTab === "findings" && customRulesOpen)) && (
        <div className="pane pad" style={{ borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)", gap: 8, display: "flex", flexDirection: "column" }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <strong style={{ fontSize: 12 }}>Custom Passive Matching Rules</strong>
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
          <div className="split-v" style={{ gap: 6, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
            <div className="row" style={{ justifyContent: "space-between" }}>
              <strong style={{ fontSize: 12 }}>Active BChecks (Declarative YAML / JSON Probes) — {bchecks.filter((b) => b.enabled).length} enabled</strong>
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
                      setStatusErr(String(e?.message ?? e));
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
            <div style={{ height: 150, display: "flex", border: "1px solid var(--border)", borderRadius: 4, overflow: "hidden" }}>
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
          </div>
        </div>
      )}
      {subTab === "findings" && <div className="pane">
        <table className="results-table">
          <thead>
            <tr>
              <th style={{ width: 90 }}>Severity</th>
              <th style={{ width: 240 }}>Issue</th>
              <th style={{ width: 90 }}>Confidence</th>
              <th style={{ width: 200 }}>Host</th>
              <th>Detail</th>
              <th style={{ width: 130 }}>Status</th>
              <th style={{ width: 90 }} />
            </tr>
          </thead>
          <tbody>
            {visible.map((f) => (
              <tr key={f.id}>
                <td style={{ color: sevColor[f.severity], fontWeight: 700 }}>
                  {f.severity.toUpperCase()}
                </td>
                <td>
                  {f.source === "ai" && (
                    <span className="ai-tag" title="Reported through MCP">
                      MCP
                    </span>
                  )}
                  {isObservation(f) && <span className="ai-tag" title="Passive, unverified observation">{f.kind === "lead" ? "Lead" : "Observation"}</span>}
                  {f.title}
                  {f.ruleId && <div className="dim mono" style={{ fontSize: 10.5 }}>{f.ruleId}</div>}
                  {(f.occurrences ?? 1) > 1 && <span className="dim"> ×{f.occurrences}</span>}
                </td>
                <td className="dim" title={f.confidenceReason || ""}>{f.confidence || "Unrated"}</td>
                <td className="mono">{f.host}</td>
                <td className="dim">{f.detail}{f.confidenceReason && <div className="mono" style={{ marginTop: 4, fontSize: 11 }}>Confidence: {f.confidenceReason}</div>}</td>
                <td>
                  <select
                    title="Triage status"
                    value={statusOf(f)}
                    onChange={(e) => setStatus(f, e.target.value as FindingStatus)}
                  >
                    {(["new", "confirmed", "resolved", "false-positive"] as FindingStatus[]).map(
                      (s) => (
                        <option key={s} value={s}>
                          {STATUS_LABEL[s]}
                        </option>
                      )
                    )}
                  </select>
                </td>
                <td>
                  {!!f.evidenceIds?.length ? <details><summary>Evidence ({f.evidenceIds.length})</summary>{f.evidenceIds.map((id) => <button key={id} title={`Open scan exchange #${id}`} onClick={() => { setSubTab("workbench"); selectTraffic(id); setTimeout(() => trafficPanel.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 20); }}>#{id}</button>)}</details> : !!f.scanTrafficId && <button title="Open the related scanner request and response" onClick={() => { setSubTab("workbench"); selectTraffic(f.scanTrafficId!); setTimeout(() => trafficPanel.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 20); }}>Probe</button>}
                  {f.flowId > 0 && <button onClick={() => onOpenFlow(f.flowId)}>View</button>}
                </td>
              </tr>
            ))}
            {visible.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  <EmptyState icon="shield" title="No Findings Yet">
                    {targets.length === 0 && !(scope?.include ?? []).some((r) => r.enabled)
                      ? "Add target hosts above and browse through VEXAR to run passive audits and trigger active scans."
                      : "No vulnerability findings recorded for configured targets yet. Run active site scans or navigate through target endpoints."}
                  </EmptyState>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>}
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
