import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api, ActiveScanCheckMeta, ActiveScanConfig, ActiveScanPreset, ActiveScanTask,
  AuditItem, DiffResult, Finding, FlowView, LiveScanTarget, on, PointSelector,
  ResourcePoolSpec, SavedScanConfig, ScanTransaction, ScopeConfig, TaskSnapshot,
} from "../lib/api";
import { notify, runToast } from "../lib/toast";
import CheckPill from "./CheckPill";
import DiffLines from "./DiffLines";
import EmptyState from "./EmptyState";
import FindingsView from "./FindingsView";
import Icon from "./Icon";
import RawMessage from "./RawMessage";
import ResizableSplit from "./ResizableSplit";

interface Props {
  seedFlows?: FlowView[];
  clearSeeds?: () => void;
  focusFindingsTick?: number;
  onSendTxToRepeater?: (tx: ScanTransaction) => void;
  onOpenFlow?: (flowId: number) => void;
}

const SEV: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const tone = (s: string) => (s === "critical" || s === "high" ? "err" : s === "medium" ? "warn" : s === "low" ? "accent" : "dim");
const ms = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n}ms`);
const tm = (t: number) => (t ? new Date(t).toLocaleTimeString() : "—");
const PTS = ["query", "form", "json", "cookie", "xml", "header", "path", "multipart", "body"];
const INIT = { scanType: "audit_messages", preset: "balanced", poolId: "standard", conc: 10, rps: 0, minDelay: 0, jitter: 0, name: "", raw: "", rawHost: "", rawScheme: "https", ex: "", oast: "", att: "", jwks: "", pem: "" };

const Tbl = ({ h, r }: { h: string[]; r: { k: any; s?: boolean; c?: () => void; v: any[] }[] }) => (
  <div className="f1 ovy"><table className="tbl"><thead><tr>{h.map((x) => <th key={x}>{x}</th>)}</tr></thead><tbody>
    {r.map((x) => <tr key={x.k} className={x.s ? "sel" : ""} onClick={x.c}>{x.v.map((d, i) => <td key={i}>{d}</td>)}</tr>)}
  </tbody></table></div>
);
const F = ({ l, c }: any) => <label className="field"><span>{l}</span>{c}</label>;
const B = ({ c, ...p }: any) => <button type="button" className={c} {...p} />;
const Seg = ({ v, s, i }: { v: string; s: (x: any) => void; i: [string, string][] }) => (
  <div className="seg-control">{i.map(([k, l]) => <B key={k} c={v === k ? "active" : ""} onClick={() => s(k)}>{l}</B>)}</div>
);
const In = ({ v, s, ...p }: any) => <input value={v} onChange={(e) => s(e.target.value)} {...p} />;
const Sel = ({ v, s, o, ...p }: any) => <select value={v} onChange={(e) => s(e.target.value)} {...p}>{o.map(([k, l]: any) => <option key={k} value={k}>{l}</option>)}</select>;
const Card = ({ t, children }: any) => <div className="bdr p10 col g4"><strong>{t}</strong>{children}</div>;
const Pill = ({ ok, children }: any) => <span className={`pill ${ok ? "sc-ok" : "dim"}`}>{children}</span>;

export default function ScannerView({ seedFlows = [], clearSeeds, focusFindingsTick = 0, onSendTxToRepeater, onOpenFlow }: Props) {
  const [checks, setChecks] = useState<ActiveScanCheckMeta[]>([]);
  const [presets, setPresets] = useState<ActiveScanPreset[]>([]);
  const [pools, setPools] = useState<ResourcePoolSpec[]>([]);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [f, setF] = useState(INIT);
  const [q, setQ] = useState("");
  const [runs, setRuns] = useState<ActiveScanTask[]>([]);
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState<LiveScanTarget[]>([]);
  const [lh, setLh] = useState("");
  const [cfgs, setCfgs] = useState<SavedScanConfig[]>([]);
  const [cn, setCn] = useState("");
  const [mode, setMode] = useState("workspace");
  const [ltab, setLtab] = useState("target");
  const [wtab, setWtab] = useState("logger");
  const [drafts, setDrafts] = useState<FlowView[]>([]);
  const [markIdx, setMarkIdx] = useState(0);
  const [addTaskId, setAddTaskId] = useState("");
  const [scopeCfg, setScopeCfg] = useState<ScopeConfig | null>(null);
  const [prev, setPrev] = useState<AuditItem[]>([]);
  const [ptT, setPtT] = useState<Set<string>>(new Set(PTS));
  const [marks, setMarks] = useState<PointSelector[]>([]);
  const rawRef = useRef<HTMLTextAreaElement>(null);
  const [aid, setAid] = useState("");
  const [ws, setWs] = useState<{ det: TaskSnapshot | null; txs: ScanTransaction[]; tot: number; fnds: Finding[] }>({ det: null, txs: [], tot: 0, fnds: [] });
  const [tx, setTx] = useState<ScanTransaction | null>(null);
  const [txTab, setTxTab] = useState("req");
  const [txDiff, setTxDiff] = useState<DiffResult | null>(null);
  const [unmask, setUnmask] = useState(false);
  const [txF, setTxF] = useState({ q: "", h: "", m: "", ck: "", ph: "", st: "", code: "" });
  const [item, setItem] = useState<AuditItem | null>(null);
  const [fnd, setFnd] = useState<Finding | null>(null);
  const [fndTx, setFndTx] = useState<ScanTransaction | null>(null);
  const [fndDiff, setFndDiff] = useState<DiffResult | null>(null);
  const pollRef = useRef<number | null>(null);
  const patch = (p: Partial<typeof INIT>) => setF((c) => ({ ...c, ...p }));
  const act = (fn: () => Promise<unknown>, ok?: string) => void runToast(fn, ok);
  const tog = (s: Set<string>, k: string) => { const n = new Set(s); n.has(k) ? n.delete(k) : n.add(k); return n; };

  const loadRuns = useCallback(async () => { try { const l = await api.listActiveScans(); setRuns(l); setAid((c) => c || l[0]?.id || ""); } catch {} }, []);
  const loadWs = useCallback(async (id: string) => {
    if (!id) return;
    try {
      const [det, pg, fnds] = await Promise.all([api.getActiveScanDetail(id), api.listScanTransactions(id, txF.q, txF.h, txF.m, txF.ck, txF.ph, txF.st, +txF.code || 0, 250, 0), api.getFindings()]);
      setWs({ det, txs: pg.items || [], tot: pg.total || 0, fnds: fnds || [] });
    } catch {}
  }, [txF]);

  useEffect(() => {
    api.getActiveScanChecks().then((c) => { setChecks(c); setSel(new Set(c.map((x) => x.id))); }).catch(() => {});
    api.getActiveScanPresets().then(setPresets).catch(() => {});
    api.getResourcePools().then(setPools).catch(() => {});
    api.listLiveScanTargets().then(setLive).catch(() => {});
    api.listScanConfigs().then(setCfgs).catch(() => {});
    api.getScope().then(setScopeCfg).catch(() => {});
    void loadRuns();
    const offs = [on("scanner:progress", () => { void loadRuns(); if (aid) void loadWs(aid); }), on("scanner:tx", (id) => { if (id === aid) void loadWs(aid); }), on("scanner:finding", () => { void loadRuns(); if (aid) void loadWs(aid); })];
    return () => offs.forEach((o) => { try { o(); } catch {} });
  }, [loadRuns, loadWs, aid]);

  useEffect(() => { if (aid && mode === "workspace") void loadWs(aid); }, [aid, mode, loadWs]);
  useEffect(() => { if (focusFindingsTick > 0) setMode("all_findings"); }, [focusFindingsTick]);
  useEffect(() => { if (seedFlows.length) { setDrafts(seedFlows); setMarkIdx(0); setMarks([]); setMode("launcher"); setLtab("target"); clearSeeds?.(); } }, [seedFlows, clearSeeds]);
  useEffect(() => {
    if (!runs.some((r) => r.status === "running" || r.status === "queued" || r.status === "paused")) { if (pollRef.current) clearInterval(pollRef.current); pollRef.current = null; return; }
    if (!pollRef.current) pollRef.current = window.setInterval(() => { void loadRuns(); if (aid && mode === "workspace") void loadWs(aid); }, 1200);
    return () => { if (pollRef.current) clearInterval(pollRef.current); pollRef.current = null; };
  }, [runs, aid, mode, loadRuns, loadWs]);

  const openTx = async (row: ScanTransaction, u = unmask) => { if (!aid) return; try { setTx(await api.getScanTransaction(aid, row.txId, u)); } catch { setTx(row); } };
  useEffect(() => { if (tx) void openTx(tx, unmask); }, [unmask]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!tx) return setTxDiff(null);
    const base = ws.det?.auditItems?.find((it) => it.id === tx.auditItemId)?.rawRequest || ws.det?.auditItems?.[0]?.rawRequest || "";
    if (!base) return setTxDiff(null);
    api.diffText(base, tx.rawRequest).then(setTxDiff).catch(() => setTxDiff(null));
  }, [tx, ws.det]);
  useEffect(() => {
    if (!fnd?.scanTrafficId || !aid) { setFndTx(null); setFndDiff(null); return; }
    api.getScanTransaction(aid, fnd.scanTrafficId, unmask).then((t) => {
      setFndTx(t);
      const base = ws.det?.auditItems?.find((it) => it.id === t.auditItemId || it.flowId === fnd.flowId)?.rawRequest || "";
      if (base && t.rawRequest) api.diffText(base, t.rawRequest).then(setFndDiff).catch(() => setFndDiff(null));
      else setFndDiff(null);
    }).catch(() => { setFndTx(null); setFndDiff(null); });
  }, [fnd, aid, unmask, ws.det]);

  const cfg = (): ActiveScanConfig => ({
    scanType: f.scanType, preset: f.preset === "custom" ? "deep" : f.preset, name: f.name.trim() || undefined, poolId: f.poolId || undefined,
    concurrency: f.poolId ? undefined : f.conc, requestsPerSec: f.poolId ? undefined : f.rps, minDelayMs: f.poolId ? undefined : f.minDelay, jitterMs: f.poolId ? undefined : f.jitter,
    checks: sel.size === checks.length ? [] : [...sel], includePointTypes: [...ptT], excludeParams: f.ex.split(",").map((s) => s.trim()).filter(Boolean),
    selectedPoints: marks.length ? marks : undefined, oastDomain: f.oast.trim() || undefined, attackerHost: f.att.trim() || undefined, jwtPublicKeyPem: f.pem.trim() || undefined, jwksUrl: f.jwks.trim() || undefined,
  });

  useEffect(() => {
    if (mode !== "launcher" || (ltab !== "points" && ltab !== "target")) return;
    const ids = drafts.map((x) => x.id).filter((i) => i > 0);
    if (ids.length || f.raw.trim()) api.previewScanPoints(ids.length ? "" : f.raw, ids, cfg()).then((p) => setPrev(p || [])).catch(() => {});
  }, [mode, ltab, drafts.length, ptT.size, f.ex]); // eslint-disable-line react-hooks/exhaustive-deps

  const mark = () => {
    const el = rawRef.current; if (!el) return;
    const s = el.selectionStart ?? 0, e = el.selectionEnd ?? 0, sn = el.value.slice(s, e);
    if (!sn.trim()) return notify("Highlight text first.", "warn");
    setMarks((p) => [...p, { name: sn.slice(0, 28), location: "forced", start: s, end: e }]);
  };

  const start = async () => {
    if (!sel.size) return notify("Select at least one check.", "error");
    const c = cfg();
    if (drafts.length) c.flowIds = drafts.map((x) => x.id);
    else if (f.raw.trim()) {
      const hdr = f.raw.split(/\r?\n/).find((l) => /^host:/i.test(l))?.replace(/^host:\s*/i, "").trim();
      c.rawRequest = f.raw; c.scheme = f.rawScheme; c.host = f.rawHost.trim() || hdr || "";
      if (!c.host) return notify("Host required.", "error");
    } else return notify("Select flow(s) or paste raw HTTP.", "error");
    setBusy(true);
    await runToast(async () => {
      const id = await api.startActiveScan(c);
      setAid(id); setMode("workspace"); setWtab("logger");
      await loadRuns(); await loadWs(id);
      notify(`Scan #${id} started.`, "ok");
    });
    setBusy(false);
  };

  const sorted = useMemo(() => {
    const s = q.trim().toLowerCase();
    return [...checks].filter((c) => !s || `${c.title} ${c.id} ${c.vulnClass}`.toLowerCase().includes(s)).sort((a, b) => (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9));
  }, [checks, q]);
  const maxL = presets.find((p) => p.id === (f.preset === "custom" ? "deep" : f.preset))?.maxLevel ?? 2;
  const blk = useMemo(() => checks.filter((c) => sel.has(c.id) && c.maxLevel > maxL).length, [checks, sel, maxL]);
  const { det, txs, tot, fnds } = ws;
  const task = det?.task ?? runs.find((r) => r.id === aid) ?? null;
  const taskFnds = useMemo(() => {
    if (!task) return [];
    const fs = new Set((det?.auditItems || []).map((a) => a.flowId).filter(Boolean));
    return fnds.filter((fn) => (fn.ruleId?.startsWith("active-") || (fn.scanTrafficId ?? 0) > 0) && (fn.host === task.target || (fn.flowId && fs.has(fn.flowId))));
  }, [fnds, task, det]);
  const pool = pools.find((p) => p.id === f.poolId);
  const ct = task?.counters;
  const num = (k: keyof typeof INIT, min: number, dis?: boolean, val?: number) => <input type="number" min={min} disabled={dis} value={val ?? f[k]} onChange={(e) => patch({ [k]: Math.max(min, +e.target.value || min) } as any)} />;
  const ctl = (r: ActiveScanTask, after: () => Promise<unknown>) => (
    <>
      <B onClick={() => act(() => api.pauseActiveScan(r.id, r.status !== "paused").then(after))}>{r.status === "paused" ? "Resume" : "Pause"}</B>
      <B onClick={() => act(() => api.stopActiveScan(r.id).then(after))}>Cancel</B>
    </>
  );

  return (
    <div className="col-f1 oh">
      <div className="toolbar">
        <div className="row g8"><Icon name="shield" size={15} /><strong>Active Scanner</strong><span className="pill">{checks.length} checks</span></div>
        <Seg v={mode} s={setMode} i={[["workspace", "Workspace"], ["launcher", "+ New Scan"], ["all_findings", "Findings"], ["live", `Live (${live.length})`]]} />
        <div className="grow" />
        <div className="row g8"><B onClick={() => { void loadRuns(); if (aid) void loadWs(aid); }}><Icon name="replay" size={12} /></B></div>
      </div>

      {mode === "all_findings" ? (
        <div className="f1 oh"><FindingsView onOpenFlow={onOpenFlow ?? (() => {})} /></div>
      ) : (
      <ResizableSplit direction="horizontal" initialSize={22} minSize={15} maxSize={36} storageKey="sc-split" className="f1"
        first={
          <div className="col h100 bg-e">
            <div className="row row-bet bb p10"><strong>Tasks ({runs.length})</strong><B c="primary" onClick={() => setMode("launcher")}>+ New</B></div>
            <div className="f1 ovy col g8 p8">
              {!runs.length ? <EmptyState title="No scans">Send from History or + New.</EmptyState> : runs.map((r) => {
                const c = r.counters, up = r.status === "running" || r.status === "queued" || r.status === "paused";
                return (
                  <div key={r.id} onClick={() => { setAid(r.id); setMode("workspace"); }} className={`col g6 bdr p8 sc-task ${r.id === aid && mode === "workspace" ? "bdr-acc" : ""}`} style={{ cursor: "pointer" }}>
                    <div className="row row-bet g6"><div className="row g6 mw0"><span className={`sc-dot sc-${r.status}`} /><strong className="trunc">{r.name}</strong></div><span className="pill">{r.stage || r.status}</span></div>
                    <div className="row wrap row-bet fs11 dim mono"><span>{c ? `${c.requestsDispatched} req · ${c.responsesReceived} ok` : `${r.done}/${r.total}`}</span><span>{r.findings} fnd</span></div>
                    {up && <div className="row g6" onClick={(e) => e.stopPropagation()}>{ctl(r, loadRuns)}</div>}
                  </div>
                );
              })}
            </div>
          </div>
        }
        second={mode === "live" ? (
          <div className="discovery-scroll-view"><section className="discovery-card">
            <strong>Live Automated Audit (Opt-In)</strong>
            <div className="row wrap g8"><In className="grow" v={lh} s={setLh} placeholder="target.example" /><B c="primary" disabled={!lh.trim()} onClick={() => act(async () => { await api.setLiveScanTarget({ host: lh.trim(), preset: f.preset, checks: sel.size === checks.length ? [] : [...sel], poolId: f.poolId || undefined }); setLive(await api.listLiveScanTargets()); setLh(""); }, "Enabled.")}>Enable</B></div>
            {live.map((t) => <div key={t.host} className="sc-row"><strong>{t.host} ({t.preset || "balanced"})</strong><B onClick={() => act(() => api.removeLiveScanTarget(t.host).then(() => api.listLiveScanTargets().then(setLive)))}>Disable</B></div>)}
          </section></div>
        ) : mode === "launcher" ? (
          <div className="col h100 oh">
            <div className="row row-bet bb p10">
              <Seg v={ltab} s={setLtab} i={[["target", "1. Target"], ["config", "2. Config"], ["points", "3. Points"], ["pool", "4. Pool & Start"]]} />
              <B c="primary" disabled={busy || !sel.size} onClick={() => void start()}><Icon name="play" size={12} /> {busy ? "Starting…" : "Start Scan"}</B>
            </div>
            <div className="discovery-scroll-view f1">
              {ltab === "target" && <section className="discovery-card">
                <div className="sc-grid">
                  <F l="Scan Type" c={<Sel v={f.scanType} s={(scanType: string) => patch({ scanType })} o={[["audit_messages", "Audit selected messages"], ["crawl_and_audit", "Crawl & audit"], ["passive_analysis", "Passive analysis"]]} />} />
                  <F l="Task Name" c={<In v={f.name} s={(name: string) => patch({ name })} placeholder="Auto-named" />} />
                </div>
                {scopeCfg && (
                  <div className="bdr p8 col g4 fs115">
                    <strong>Active Scope Rules {scopeCfg.enabled ? "(Enabled)" : "(Unrestricted)"}</strong>
                    <span className="dim mono">Include: {scopeCfg.hosts?.length ? scopeCfg.hosts.join(", ") : scopeCfg.include?.length ? scopeCfg.include.map((r) => `${r.host || "*"}${r.file || ""}`).join(", ") : "(all hosts — set Target Scope to restrict)"}</span>
                    {scopeCfg.exclude?.length ? <span className="dim mono">Exclude: {scopeCfg.exclude.map((r) => `${r.host || "*"}${r.file || ""}`).join(", ")}</span> : null}
                  </div>
                )}
                {drafts.length > 0 ? <div className="col g6">
                  <div className="row wrap row-bet g6">
                    <strong>Selected ({drafts.length})</strong>
                    <div className="row wrap g6">
                      {drafts.length > 1 && <B onClick={() => act(async () => {
                        const keep = new Set(await api.consolidateScanFlows(drafts.map((d) => d.id)));
                        setDrafts((p) => p.filter((d) => keep.has(d.id)));
                      }, "Consolidated redundant flows.")}>Consolidate Redundant</B>}
                      {runs.length > 0 && <div className="row g6">
                        <Sel v={addTaskId} s={setAddTaskId} o={[["", "Add to existing scan…"], ...runs.map((r) => [r.id, r.name])]} />
                        <B disabled={!addTaskId} onClick={() => act(async () => {
                          const newId = await api.addFlowsToScan(addTaskId, drafts.map((d) => d.id));
                          setAid(newId); setMode("workspace"); setWtab("logger"); await loadRuns(); await loadWs(newId);
                        }, "Added flows to scan.")}>Add</B>
                      </div>}
                      <B onClick={() => setDrafts([])}>Use Raw</B>
                    </div>
                  </div>
                  {drafts.map((fl) => <div key={fl.id} className="sc-row"><span className="mono fs115">#{fl.id} · {fl.method} {fl.scheme}://{fl.host}{fl.path}</span><span className="pill">{prev.find((p) => p.flowId === fl.id)?.status || "in_scope"}</span></div>)}
                </div> : <>
                  <div className="row wrap g8"><Sel v={f.rawScheme} s={(rawScheme: string) => patch({ rawScheme })} o={[["https", "HTTPS"], ["http", "HTTP"]]} style={{ width: 90 }} /><In className="grow" v={f.rawHost} s={(rawHost: string) => patch({ rawHost })} placeholder="host[:port]" /></div>
                  <textarea ref={rawRef} className="sc-mono-box" value={f.raw} onChange={(e) => patch({ raw: e.target.value })} placeholder={"GET /search?q=1 HTTP/1.1\r\nHost: target.example\r\n\r\n"} rows={9} />
                </>}
              </section>}
              {ltab === "config" && <section className="discovery-card">
                <div className="sc-grid">
                  <F l="Profile" c={<Sel v={f.preset} s={(preset: string) => patch({ preset })} o={[["lightweight", "Lightweight (Safe)"], ["balanced", "Balanced (Confirm)"], ["thorough", "Thorough (Timing+OAST)"], ["custom", "Custom"]]} />} />
                  <F l="Save Config" c={<div className="row g6"><In className="grow" v={cn} s={setCn} placeholder="Name…" /><B disabled={!cn.trim()} onClick={() => act(async () => { await api.saveScanConfig(cn.trim(), cfg()); setCfgs(await api.listScanConfigs()); }, "Saved.")}>Save</B></div>} />
                </div>
                {blk > 0 && <div className="sc-alert fs115"><Icon name="alert" size={13} /><span>{blk} check(s) require Thorough profile for timing/OAST probes.</span></div>}
                {cfgs.length > 0 && <div className="row wrap g6">{cfgs.map((sc) => <B key={sc.name} onClick={() => { const c = sc.config; patch({ preset: c.preset || "balanced", poolId: c.poolId || "standard", conc: c.concurrency || 10, rps: c.requestsPerSec ?? 0 }); setSel(c.checks?.length ? new Set(c.checks) : new Set(checks.map((x) => x.id))); }}>{sc.name}</B>)}</div>}
                <div className="row wrap g8 row-bet"><strong>Checks ({sel.size}/{checks.length})</strong><div className="row g6"><In type="search" v={q} s={setQ} placeholder="Filter…" style={{ width: 140 }} /><B onClick={() => setSel(new Set(checks.map((c) => c.id)))}>All</B><B onClick={() => setSel(new Set(checks.filter((c) => c.severity === "high" || c.severity === "critical").map((c) => c.id)))}>High+</B><B onClick={() => setSel(new Set())}>None</B></div></div>
                <div className="sc-checks">{sorted.map((c) => <CheckPill key={c.id} checked={sel.has(c.id)} onChange={() => setSel((p) => tog(p, c.id))} className="sc-chk-pill" label={<span className="col mw0"><span className="sc-chk-ttl">{c.title}</span><span className={`sc-sev sc-sev-${tone(c.severity)}`}>{c.severity} · L{c.maxLevel}{c.maxLevel > maxL ? " (Thorough)" : ""}{c.requiresBrowser ? " · Browser" : ""}{c.requiresOast ? " · OAST" : ""}{c.intrusive ? " · Intrusive" : ""}{c.locations?.length ? ` · ${c.locations.join("/")}` : ""}</span></span>} />)}</div>
              </section>}
              {ltab === "points" && <section className="discovery-card">
                <div className="row wrap row-bet g8"><strong>Insertion Points</strong><B onClick={mark}>+ Mark Highlighted</B></div>
                <div className="row wrap g6">{PTS.map((t) => <CheckPill key={t} checked={ptT.has(t)} onChange={() => setPtT((p) => tog(p, t))} label={t} />)}</div>
                <F l="Exclude Parameters" c={<In v={f.ex} s={(ex: string) => patch({ ex })} placeholder="csrf_token, _ga" />} />
                {drafts.length > 0 && <div className="col g6">
                  {drafts.length > 1 && <Sel v={String(markIdx)} s={(v: string) => setMarkIdx(+v || 0)} o={drafts.map((d, i) => [String(i), `#${d.id} ${d.method} ${d.host}${d.path}`])} />}
                  <textarea ref={rawRef} readOnly className="sc-mono-box" value={prev[markIdx]?.rawRequest || ""} rows={7} />
                </div>}
                {marks.length > 0 && <div className="row wrap g6">{marks.map((mp, i) => <span key={i} className="target-chip">{mp.name} ({mp.start}..{mp.end}) <B onClick={() => setMarks((p) => p.filter((_, j) => j !== i))}>×</B></span>)}</div>}
                {prev.map((it) => <div key={it.id} className="col g4 bdr p8"><strong className="mono fs115">{it.method} {it.url || "(raw)"} ({it.points.filter((p) => p.selected).length}/{it.points.length})</strong><div className="row wrap g6">{it.points.map((pt, i) => <Pill key={i} ok={pt.selected}>{pt.location}:{pt.name}</Pill>)}</div></div>)}
              </section>}
              {ltab === "pool" && <section className="discovery-card">
                <div className="sc-grid">
                  <F l="Pool" c={<select value={f.poolId} onChange={(e) => patch({ poolId: e.target.value })}><option value="">Custom</option>{pools.map((p) => <option key={p.id} value={p.id}>{p.name || p.id}</option>)}</select>} />
                  <F l="Concurrency" c={num("conc", 1, !!f.poolId, f.poolId ? (pool?.concurrency ?? 10) : f.conc)} />
                  <F l="Req/sec (0=Unlimited)" c={num("rps", 0, !!f.poolId, f.poolId ? (pool?.requestsPerSec ?? 0) : f.rps)} />
                  <F l="Delay (ms)" c={num("minDelay", 0, !!f.poolId)} />
                  <F l="Jitter (ms)" c={num("jitter", 0, !!f.poolId)} />
                </div>
                <details className="sc-adv"><summary>OAST &amp; JWT</summary><div className="sc-grid mt8"><F l="OAST" c={<In v={f.oast} s={(oast: string) => patch({ oast })} />} /><F l="Attacker" c={<In v={f.att} s={(att: string) => patch({ att })} />} /><F l="JWKS URL" c={<In v={f.jwks} s={(jwks: string) => patch({ jwks })} />} /><F l="JWT PEM" c={<textarea className="sc-pts-box" value={f.pem} onChange={(e) => patch({ pem: e.target.value })} rows={2} />} /></div></details>
                <div className="bdr p10 col g4 fs115"><strong>Summary</strong><span>{drafts.length ? `${drafts.length} flow(s)` : (f.rawHost || "Host header")} · {sel.size} checks · {f.preset} · Conc {f.poolId ? (pool?.concurrency ?? 10) : f.conc}</span></div>
              </section>}
            </div>
          </div>
        ) : !task ? (
          <EmptyState title="Select or start a scan">Pick a scan task on the left or click + New Scan.</EmptyState>
        ) : (
          <div className="col h100 oh">
            <div className="row wrap row-bet bb p8 g8">
              <div className="row g8 mw0"><span className={`sc-dot sc-${task.status}`} /><strong className="trunc">{task.name}</strong><span className="pill">{task.stage || task.status}</span></div>
              <Seg v={wtab} s={setWtab} i={[["overview", "Overview"], ["items", `Items (${det?.auditItems?.length ?? 0})`], ["logger", `Logger (${tot})`], ["findings", `Findings (${taskFnds.length})`], ["events", `Events (${det?.events?.length ?? 0})`], ["audit", `Audit (${det?.auditLog?.length ?? 0})`]]} />
            </div>

            {wtab === "overview" && <div className="discovery-scroll-view f1">
              <div className="sc-grid">
                <Card t="Network"><span className="mono fs115">Sent {ct?.requestsDispatched ?? 0} · Resp {ct?.responsesReceived ?? 0} · Err {ct?.networkFailures ?? 0} · Timeout {ct?.timeouts ?? 0}</span><span className="mono fs115">In-Flight {ct?.inFlight ?? 0} · MaxConc {ct?.maxObservedConcurrency ?? 0} · RPS {(ct?.currentRps ?? 0).toFixed(1)} · Avg {(ct?.avgResponseMs ?? 0).toFixed(0)}ms</span></Card>
                <Card t="Checks &amp; Points"><span className="mono fs115">Checks {ct?.checksCompleted ?? 0}/{ct?.checksStarted ?? 0} ({ct?.checksSelected ?? 0} sel)</span><span className="mono fs115">Points {ct?.pointsInScope ?? 0}/{ct?.pointsDiscovered ?? 0} in scope · Items {ct?.auditItemsProcessed ?? 0}/{ct?.auditItemsTotal ?? 0}</span></Card>
                <Card t="Pool &amp; Control"><span className="fs115">{task.poolName || task.poolId || "Custom"} · Conc {task.maxConcurrency ?? "—"} · RPS {task.requestsPerSec || "Unlimited"}</span>{(task.status === "running" || task.status === "paused") && <div className="row g6 mt4"><Sel v={task.poolId || ""} s={(id: string) => id && act(() => api.setActiveScanPool(task.id, id).then(() => loadWs(task.id)), "Pool updated.")} o={[["", "Switch Pool…"], ...pools.map((p) => [p.id, p.name || p.id])]} />{ctl(task, () => loadWs(task.id))}</div>}</Card>
              </div>
              {task.error && <div className="sc-alert" role="alert"><Icon name="alert" size={14} /><span>{task.error}</span></div>}
            </div>}

            {wtab === "items" && <ResizableSplit direction="vertical" initialSize={45} minSize={20} maxSize={80} storageKey="sc-items" className="f1"
              first={<Tbl h={["ID", "Method", "URL", "Base", "Points", "Status"]} r={(det?.auditItems || []).map((it) => ({ k: it.id, s: item?.id === it.id, c: () => setItem(it), v: [it.id, it.method, it.url, it.baseStatus || "—", `${it.points.filter((p) => p.selected).length}/${it.points.length}`, it.status] }))} />}
              second={item ? <div className="discovery-scroll-view p10 col g8"><strong>{item.method} {item.url}</strong><div className="row wrap g6">{item.points.map((p, i) => <Pill key={i} ok={p.selected}>{p.location}:{p.name}={p.baseValue.slice(0, 24)}</Pill>)}</div>{item.skippedChecks?.length ? <div className="fs11 dim">Skipped: {item.skippedChecks.map((s) => s.checkId).join(", ")}</div> : null}<pre className="sc-mono-box">{item.rawRequest}</pre></div> : <EmptyState title="Select an Audit Item">Click a row above.</EmptyState>}
            />}

            {wtab === "logger" && <div className="col h100 oh">
              <div className="row wrap g6 bb p8">
                {([["q", "Search URL, payload, check…", 170], ["h", "Host", 110], ["m", "Method", 65], ["ck", "Check ID", 100], ["code", "Status", 60]] as const).map(([k, ph, w]) => (
                  <In key={k} v={txF[k]} s={(val: string) => setTxF((p) => ({ ...p, [k]: val }))} placeholder={ph} style={{ width: w }} />
                ))}
                <Sel v={txF.ph} s={(ph: string) => setTxF((p) => ({ ...p, ph }))} o={[["", "All Phases"], ["baseline", "Baseline"], ["probe", "Probe"], ["confirm", "Confirm"], ["oast", "OAST"]]} />
                <Sel v={txF.st} s={(st: string) => setTxF((p) => ({ ...p, st }))} o={[["", "All States"], ["received", "Received"], ["timeout", "Timeouts"], ["failed", "Failures"]]} />
                <B onClick={() => setUnmask((u) => !u)}>{unmask ? "Mask Auth" : "Unmask Auth"}</B>
              </div>
              <ResizableSplit direction="vertical" initialSize={52} minSize={20} maxSize={80} storageKey="sc-log" className="f1"
                first={<Tbl h={["#", "Time", "Method", "URL", "Status", "Dur", "Check", "Point", "State"]} r={txs.map((r) => ({ k: r.txId, s: tx?.txId === r.txId, c: () => void openTx(r), v: [r.txId, tm(r.timestamp), r.method, r.url, r.status || "—", ms(r.durationMs), r.checkTitle || r.phase, r.pointName ? `${r.pointType}:${r.pointName}` : "—", r.state] }))} />}
                second={tx ? <div className="col h100 oh">
                  <div className="row wrap row-bet bb p6 g6">
                    <Seg v={txTab} s={setTxTab} i={[["req", "Request"], ["resp", "Response"], ["diff", "Diff vs Base"], ["meta", "Metadata"], ["exec", "Execution"]]} />
                    <div className="row wrap g6">{tx.payload && <span className="pill mono">{tx.pointType}:{tx.pointName}={tx.payload.slice(0, 28)}</span>}{onSendTxToRepeater && <B onClick={() => onSendTxToRepeater(tx)}>Repeater</B>}<B onClick={() => { navigator.clipboard.writeText(txTab === "resp" ? (tx.rawResponse || "") : tx.rawRequest); notify("Copied.", "ok"); }}>Copy</B></div>
                  </div>
                  <div className="f1 oh">
                    {txTab === "req" && <RawMessage title={`Request #${tx.txId}`} value={tx.rawRequest} messageKind="request" />}
                    {txTab === "resp" && <RawMessage title={`Response #${tx.txId}`} value={tx.error ? `Error: ${tx.error}` : (tx.rawResponse || "(empty)")} messageKind="response" />}
                    {txTab === "diff" && (txDiff ? <DiffLines diff={txDiff} caption={`Base AuditItem vs Tx #${tx.txId}`} /> : <EmptyState title="No base diff">Select a transaction with an audit item.</EmptyState>)}
                    {(txTab === "meta" || txTab === "exec") && <div className="f1 ovy p8"><pre className="sc-mono-box">{JSON.stringify(txTab === "meta" ? { txId: tx.txId, checkId: tx.checkId, checkTitle: tx.checkTitle, pointId: tx.pointId, point: `${tx.pointType}:${tx.pointName}`, payload: tx.payload, phase: tx.phase } : { state: tx.state, status: tx.status, durationMs: tx.durationMs, bytesSent: tx.bytesSent, bytesRecv: tx.bytesRecv, truncated: tx.responseTruncated, error: tx.error }, null, 2)}</pre></div>}
                  </div>
                </div> : <EmptyState title="Select a Transaction">Click any logged request above.</EmptyState>}
              />
            </div>}

            {wtab === "findings" && <ResizableSplit direction="vertical" initialSize={45} minSize={20} maxSize={80} storageKey="sc-fnd" className="f1"
              first={<Tbl h={["Severity", "Title", "Confidence", "URL", "Tx"]} r={taskFnds.map((fn) => ({ k: fn.id, s: fnd?.id === fn.id, c: () => setFnd(fn), v: [<span className={`pill sc-${tone(fn.severity)}`}>{fn.severity}</span>, fn.title, fn.confidence, fn.url, fn.scanTrafficId ? `#${fn.scanTrafficId}` : "—"] }))} />}
              second={fnd ? <div className="discovery-scroll-view p10 col g8">
                <div className="row wrap row-bet g6"><strong>{fnd.title} ({fnd.confidence})</strong><div className="row wrap g6">{fndTx && onSendTxToRepeater && <B onClick={() => onSendTxToRepeater(fndTx)}>Repeater</B>}{fnd.flowId > 0 && onOpenFlow && <B onClick={() => onOpenFlow(fnd.flowId)}>History #{fnd.flowId}</B>}</div></div>
                <p className="fs115">{fnd.detail}</p>
                {fnd.confidenceReason && <div className="bdr p8 fs115"><strong>Evidence / Reason: </strong>{fnd.confidenceReason}</div>}
                {fndDiff && <div className="bdr" style={{ maxHeight: 220, overflow: "auto" }}><DiffLines diff={fndDiff} caption="Original Request vs Mutated Request" /></div>}
                {fndTx && <div className="sc-grid" style={{ minHeight: 240 }}><RawMessage title="Mutated Request" value={fndTx.rawRequest} messageKind="request" /><RawMessage title="Mutated Response" value={fndTx.rawResponse || fndTx.error || "(empty)"} messageKind="response" /></div>}
              </div> : <EmptyState title="Select a Finding">Click a finding to inspect evidence.</EmptyState>}
            />}

            {wtab === "events" && <Tbl h={["Time", "Level", "Kind", "Message", "Detail"]} r={(det?.events || []).map((ev) => ({ k: ev.id, v: [tm(ev.timestamp), ev.level, ev.kind, ev.message, ev.detail] }))} />}
            {wtab === "audit" && <Tbl h={["Time", "Action", "Severity", "Confidence", "Title", "Tx"]} r={(det?.auditLog || []).map((al) => ({ k: al.id, v: [tm(al.timestamp), al.action, al.severity, al.confidence, al.title, al.txId ? `#${al.txId}` : "—"] }))} />}
          </div>
        )}
      />
      )}
    </div>
  );
}
