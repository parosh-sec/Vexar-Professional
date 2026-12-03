import { useEffect, useState } from "react";
import {
  api,
  hostOf,
  isNotTarget,
  on,
  SiteScanDone,
  SiteScanPlan,
  SiteScanProgress,
} from "../lib/api";
import { SCAN_RULES, toggleScanRule } from "../lib/scanRules";

function errText(e: unknown): string {
  return String((e as any)?.message ?? e);
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** What a scan covers: one site, or every target when host is "". */
function scanLabel(host: string): string {
  return host ? hostOf(host) : "your targets";
}

interface PanelProps {
  /** host:port as the site map shows it, or "" for every target. */
  host: string;
  onClose: () => void;
}

/** ScanPlanPanel shows what a scan would probe and starts it. */
export function ScanPlanPanel({ host, onClose }: PanelProps) {
  const [plan, setPlan] = useState<SiteScanPlan | null>(null);
  const [err, setErr] = useState("");
  const [includeUnsafe, setIncludeUnsafe] = useState(false);
  const [includeDelete, setIncludeDelete] = useState(false);
  const [aggressive, setAggressive] = useState(false);
  const [plus, setPlus] = useState(false);
  const [skipQuery, setSkipQuery] = useState(false);
  const [skipBody, setSkipBody] = useState(false);
  const [skipJson, setSkipJson] = useState(false);
  const [rateLimitMs, setRateLimitMs] = useState(0);
  const [maxRequests, setMaxRequests] = useState(200);
  const [enabledChecks, setEnabledChecks] = useState<string[] | undefined>(undefined);

  useEffect(() => {
    api.getScanDefaults().then((defaults) => {
      setAggressive(defaults.aggressive);
      setPlus(defaults.plus);
      setSkipQuery(defaults.skipQuery);
      setSkipBody(defaults.skipBody);
      setSkipJson(defaults.skipJson);
      setRateLimitMs(defaults.rateLimitMs);
      setMaxRequests(defaults.maxRequests);
      setEnabledChecks(defaults.enabledChecks);
    }).catch(() => {});
  }, []);

  const opts = {
    includeUnsafe,
    includeDelete,
    aggressive,
    plus,
    skipQuery,
    skipBody,
    skipJson,
    rateLimitMs,
    maxRequests,
    enabledChecks,
  };

  const load = async () => {
    setPlan(null);
    setErr("");
    try {
      setPlan(await api.planSiteScan(host, opts));
    } catch (e) {
      setErr(errText(e));
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [host, includeDelete, plus, skipQuery, skipBody, skipJson]);

  const addTarget = async () => {
    await api.addTarget(host);
    load();
  };

  const start = async () => {
    try {
      await api.scanSite(host, opts);
      onClose();
    } catch (e) {
      setErr(errText(e));
    }
  };

  const toScan = plan ? plan.safe + (includeUnsafe ? plan.unsafe : 0) : 0;

  return (
    <div className="scan-panel">
      <b>Audit captured requests for {scanLabel(host)}</b>
      {err && host && isNotTarget(err) ? (
        <>
          <p>
            <span className="mono">{hostOf(host)}</span> isn't one of your targets
            yet. VEXAR only scans targets; add it if you're allowed to test this
            site.
          </p>
          <div className="row">
            <button className="primary" onClick={addTarget}>
              Add as target
            </button>
            <button onClick={onClose}>Cancel</button>
          </div>
        </>
      ) : err ? (
        <>
          <p className="err-text">{err}</p>
          <div className="row">
            <button onClick={onClose}>Close</button>
          </div>
        </>
      ) : !plan ? (
        <p className="dim">Looking at the captured requests…</p>
      ) : plan.safe + plan.unsafe === 0 ? (
        <>
          <p>
            VEXAR hasn't captured any requests with parameters on{" "}
            {scanLabel(host)} yet, so there is nothing to probe. Browse the site
            through VEXAR first: search, filters, links with{" "}
            <span className="mono">?id=</span>, forms. VEXAR's passive checks
            (below) still run on everything you browse.
          </p>
          <div className="row">
            <button onClick={onClose}>Close</button>
          </div>
        </>
      ) : (
        <>
          <p>
            VEXAR will probe <b>{plural(plan.safe, "captured GET request")}</b>
            {plus ? "" : " with parameters"} for reflected XSS, SQL injection, path
            traversal, open redirect, template injection and CRLF injection
            {plus && <>, plus the ActiveScan++ checks</>}, one at a time.
          </p>
          {plan.unsafe > 0 && (
            <label className="ai-option">
              <input
                type="checkbox"
                checked={includeUnsafe}
                onChange={(e) => setIncludeUnsafe(e.target.checked)}
              />
              <span>
                Also scan {plural(plan.unsafe, "form or API submission")} (POST, PUT,
                PATCH{includeDelete ? ", DELETE" : ""}){" "}
                <span className="dim">
                  — every probe submits it again, e.g. sends a contact form dozens
                  of times.
                </span>
              </span>
            </label>
          )}
          <label className="ai-option">
            <input
              type="checkbox"
              checked={includeDelete}
              onChange={(e) => setIncludeDelete(e.target.checked)}
            />
            <span>
              Include DELETE requests{" "}
              <span className="dim">— probes never delete without this opt-in.</span>
            </span>
          </label>
          <div className="row dim" style={{ gap: 12 }}>
            <span>Probe:</span>
            <label className="row">
              <input
                type="checkbox"
                checked={!skipQuery}
                onChange={(e) => setSkipQuery(!e.target.checked)}
              />
              <span>query</span>
            </label>
            <label className="row">
              <input
                type="checkbox"
                checked={!skipBody}
                onChange={(e) => setSkipBody(!e.target.checked)}
              />
              <span>form body</span>
            </label>
            <label className="row">
              <input
                type="checkbox"
                checked={!skipJson}
                onChange={(e) => setSkipJson(!e.target.checked)}
              />
              <span>JSON body</span>
            </label>
          </div>
          <label className="ai-option">
            <input
              type="checkbox"
              checked={aggressive}
              onChange={(e) => setAggressive(e.target.checked)}
            />
            <span>
              Aggressive checks{" "}
              <span className="dim">
                — boolean/time-based SQL injection, command injection and SSRF, which make
                the server do real work (e.g. deliberate delays).
              </span>
            </span>
          </label>
          <label className="ai-option">
            <input
              type="checkbox"
              checked={plus}
              onChange={(e) => setPlus(e.target.checked)}
            />
            <span>
              ActiveScan++ checks{" "}
              <span className="dim">
                — Host header poisoning, Edge Side Includes, suspicious input
                transformations, XML and SAML handling, exposed files and known CVEs
                (Rails, Next.js, PHP, GitLab). Requests without parameters are scanned too.
              </span>
            </span>
          </label>
          <div className="row wrap" style={{ gap: 8 }}>
            <span className="dim">Rate preset:</span>
            <button type="button" onClick={() => { setRateLimitMs(600); setMaxRequests(150); setAggressive(false); }}>Bug Bounty Safe (600ms / 150 req)</button>
            <button type="button" onClick={() => { setRateLimitMs(150); setMaxRequests(400); setAggressive(false); }}>Balanced (150ms / 400 req)</button>
            <button type="button" onClick={() => { setRateLimitMs(0); setMaxRequests(1000); }}>Fast Lab (0ms / 1000 req)</button>
          </div>
          <label className="row dim">
            <span>Delay between requests (ms, auto-backs off on HTTP 429)</span>
            <input type="number" min="0" max="5000" step="50" value={rateLimitMs} onChange={(e) => setRateLimitMs(Number(e.target.value))} />
          </label>
          <label className="row dim"><span>Request budget</span><input type="number" min="1" max="20000" value={maxRequests} onChange={(e) => setMaxRequests(Number(e.target.value))} /></label>
          <details className="scan-rule-options"><summary>Checks {enabledChecks ? `(${enabledChecks.length} selected)` : "(all enabled)"}</summary><div className="row wrap scan-options">{SCAN_RULES.filter((rule) => rule.mode === "standard" || (rule.mode === "aggressive" && aggressive) || (rule.mode === "plus" && plus)).map((rule) => <label key={rule.key}><input type="checkbox" checked={enabledChecks === undefined || enabledChecks.includes(rule.key)} onChange={() => setEnabledChecks(toggleScanRule(enabledChecks, rule.key))} /> {rule.label}</label>)}</div></details>
          <div className="row">
            <button className="primary" disabled={toScan === 0} onClick={start}>
              Scan {plural(toScan, "request")}
            </button>
            <button onClick={onClose}>Cancel</button>
          </div>
        </>
      )}
    </div>
  );
}

interface StatusProps {
  /** Shown after a scan finishes when the findings live elsewhere. */
  onOpenFindings?: () => void;
}

/** useSiteScan follows the running site scan, if any. */
export function useSiteScan() {
  const [progress, setProgress] = useState<SiteScanProgress | null>(null);
  const [done, setDone] = useState<SiteScanDone | null>(null);
  useEffect(() => {
    // A scan started earlier keeps running while other tabs are open.
    api.siteScanStatus().then((p) => p && setProgress(p)).catch(() => {});
    const offs = [
      on("sitescan:progress", (p: SiteScanProgress) => {
        setDone(null);
        setProgress(p);
      }),
      on("sitescan:done", (d: SiteScanDone) => {
        setProgress(null);
        setDone(d);
      }),
    ];
    return () => offs.forEach((off) => off());
  }, []);
  return { progress, done, clearDone: () => setDone(null) };
}

/** ScanStatusBar shows a running scan's progress, then its result. */
export function ScanStatusBar({ onOpenFindings }: StatusProps) {
  const { progress, done, clearDone } = useSiteScan();
  if (progress) {
    return (
      <div className="scan-status">
        <span>
          {progress.paused ? "Paused" : "Scanning"} <b>{scanLabel(progress.host)}</b>: {progress.done} of {progress.total}
          {progress.found > 0 && <>, {progress.found} found</>}
        </span>
        <span className="scan-bar">
          <span style={{ width: `${(100 * progress.done) / Math.max(progress.total, 1)}%` }} />
        </span>
        <span className="dim mono grow scan-current" title={progress.current}>
          {progress.current}
        </span>
        <button onClick={() => api.pauseSiteScan(!progress.paused)}>{progress.paused ? "Resume" : "Pause"}</button>
        <button onClick={() => api.stopSiteScan()}>Stop</button>
      </div>
    );
  }
  if (!done) return null;
  return (
    <div className="scan-status">
      <span className="grow">
        {done.stopped ? "Stopped" : done.limited ? "Reached request budget while" : "Finished"} scanning <b>{scanLabel(done.host)}</b>:{" "}
        {plural(done.scanned, "request")} probed,{" "}
        {done.found === 0 ? "nothing new found." : <b>{plural(done.found, "new finding")}.</b>}
        {done.errors > 0 && (
          <span className="err-text" title={done.errorSample}>
            {" "}{plural(done.errors, "request")} failed to probe.
          </span>
        )}
      </span>
      {onOpenFindings && (
        <button className="primary" onClick={onOpenFindings}>
          Open Scanner
        </button>
      )}
      <button onClick={clearDone}>Dismiss</button>
    </div>
  );
}
