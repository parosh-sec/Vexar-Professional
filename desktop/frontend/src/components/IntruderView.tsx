import { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit from "./ResizableSplit";
import RawMessage from "./RawMessage";
import Icon from "./Icon";
import { ContextMenuItem } from "./ContextMenu";
import SelectMenu from "./SelectMenu";
import NumberStepper from "./NumberStepper";
import SecListsPicker from "./SecListsPicker";
import FloatingToolWindow, { getDefaultFloatingRect } from "./FloatingToolWindow";
import WorkspaceTabStrip, { WorkspaceTabItem } from "./WorkspaceTabStrip";
import IntruderResultsView from "./IntruderResultsView";
import { confirmDialog, promptDialog } from "../lib/dialogs";
import {
  resolveIntruderRequest,
  stripIntruderMarkersWithSelection,
} from "../lib/intruderRequest.js";
import { specToPSet } from "../lib/intruderSpec.js";
import {
  applyResourcePreset,
  cleanPayloadLines,
  createIntruderSession,
  duplicateIntruderSession,
  IntruderTabSession,
  newPayloadSet,
  PSet,
  ResourceMode,
} from "../lib/intruderSessions";
import { setRequestHttpVersion } from "../lib/httpMessage";
import { notify } from "../lib/toast";
import {
  api,
  on,
  AttackType,
  ResourcePoolSpec,
  ExtractRule,
  FlowView,
  IntruderConfig,
  IntruderResult,
  IntruderRunMeta,
  RedirectPolicy,
  PayloadSpec,
  Processor,
  ProcessorStep,
  copyText,
} from "../lib/api";

interface Props {
  seed: FlowView | null;
  clearSeed: () => void;
}

interface AttackRunState {
  meta: IntruderRunMeta;
  results: IntruderResult[];
  persistedTotal: number;
  loadingMore: boolean;
  viewMode: "popout" | "docked";
  maximized: boolean;
  z: number;
  rect: { x: number; y: number; w: number; h: number };
}

const ALL_PROCESSORS: Processor[] = [
  "url",
  "urldecode",
  "base64",
  "base64decode",
  "hex",
  "hexdecode",
  "lower",
  "upper",
  "reverse",
  "md5",
  "sha1",
  "sha256",
];

const ATTACKS: { value: AttackType; label: string; hint: string }[] = [
  { value: "sniper", label: "Sniper", hint: "one set, one position at a time" },
  { value: "battering_ram", label: "Battering ram", hint: "same payload in all positions" },
  { value: "pitchfork", label: "Pitchfork", hint: "sets advance in lockstep" },
  { value: "cluster_bomb", label: "Cluster bomb", hint: "every combination" },
];

const PAYLOAD_MODE_OPTIONS = [
  { value: "list", label: "Text List (Custom & Presets)" },
  { value: "numbers", label: "Number Range" },
  { value: "null_payloads", label: "Null Payloads (Repeat)" },
  { value: "char_blocks", label: "Character Blocks (Overflow)" },
  { value: "bruteforce", label: "Brute Forcer (Permutations)" },
  { value: "dates", label: "Dates Sequence" },
  { value: "custom_iterator", label: "Custom Iterator" },
  { value: "char_frobber", label: "Character Frobber" },
  { value: "username_gen", label: "Username Generator" },
];

const PRESET_OPTIONS = [
  { value: "sqli_auth_bypass", label: "SQL Injection — Auth Bypass" },
  { value: "sqli_polyglots", label: "SQLi — Polyglots & Time/Union" },
  { value: "xss_basic", label: "XSS — Basic Probes" },
  { value: "xss_polyglots", label: "XSS — Polyglots & Breakouts" },
  { value: "ssti_polyglots", label: "SSTI — Jinja2/Twig/SpEL" },
  { value: "cmd_injection", label: "Command Injection" },
  { value: "nosqli_payloads", label: "NoSQL Injection (Mongo Operators)" },
  { value: "path_traversal", label: "Path Traversal (Linux & Win)" },
  { value: "lfi_wrapper_traversal", label: "LFI — Wrappers & /proc" },
  { value: "ssrf_internal", label: "SSRF — Localhost & Internal" },
  { value: "ssrf_cloud_metadata", label: "SSRF — Cloud Metadata Bypasses" },
  { value: "open_redirect_bypasses", label: "Open Redirect Bypasses" },
  { value: "crlf_header_injection", label: "CRLF / Header Injection" },
  { value: "common_usernames", label: "Top Usernames" },
  { value: "common_passwords", label: "Top Passwords" },
  { value: "api_fuzz_params", label: "API / IDOR Parameter Names" },
  { value: "json_fuzz", label: "JSON Boundary & Type Fuzz" },
];

function toSpec(p: PSet): PayloadSpec {
  const processors = p.processors.length ? p.processors : undefined;
  const processorSteps = p.processorSteps.length ? p.processorSteps : undefined;
  if (p.mode === "numbers") {
    return { list: [], numbers: { from: p.from, to: p.to, step: p.step, pad: p.pad }, processors, processorSteps };
  }
  if (p.mode === "custom_iterator") {
    return {
      list: [],
      iterator: {
        separator: p.iterSeparator,
        sets: [p.iterSet1.split("\n").filter(Boolean), p.iterSet2.split("\n").filter(Boolean)],
      },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "char_frobber") return { list: [], frobberSource: p.frobberSource, processors, processorSteps };
  if (p.mode === "username_gen") {
    return { list: [], usernameGen: { first: p.userFirst, last: p.userLast }, processors, processorSteps };
  }
  if (p.mode === "null_payloads") {
    return { list: [], nullCount: Math.max(1, p.nullCount || 1), processors, processorSteps };
  }
  if (p.mode === "char_blocks") {
    return {
      list: [],
      charBlocks: { char: p.charBase || "A", start: p.charFrom, end: p.charTo, step: p.charStep },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "bruteforce") {
    return {
      list: [],
      bruteForce: { charset: p.bruteCharset, minLen: p.bruteMin, maxLen: p.bruteMax },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "dates") {
    return {
      list: [],
      dates: {
        from: p.dateFrom,
        to: p.dateTo,
        format: p.dateFormat,
        stepDays: Math.max(1, p.dateStepDays || 1),
      },
      processors,
      processorSteps,
    };
  }
  return { list: p.list.split("\n").filter(Boolean), processors, processorSteps };
}

function estimatePayloadCount(p: PSet): string {
  switch (p.mode) {
    case "list":
      return `${p.list.split("\n").filter(Boolean).length} items`;
    case "numbers": {
      const step = Math.max(1, Math.abs(p.step) || 1);
      const count = p.to >= p.from ? Math.floor((p.to - p.from) / step) + 1 : 0;
      return `${Math.max(0, count)} numbers`;
    }
    case "null_payloads":
      return `${Math.max(1, p.nullCount)} repeats`;
    case "char_blocks": {
      const step = Math.max(1, p.charStep || 1);
      return p.charTo >= p.charFrom ? `${Math.floor((p.charTo - p.charFrom) / step) + 1} blocks` : "0";
    }
    case "bruteforce":
      return `len ${p.bruteMin}–${p.bruteMax}`;
    case "custom_iterator":
      return `${p.iterSet1.split("\n").filter(Boolean).length * p.iterSet2.split("\n").filter(Boolean).length} pairs`;
    default:
      return "generated";
  }
}

type Layout = "stacked" | "side-by-side";
const LAYOUT_KEY = "vexar.intruder.layout";
const WIDE_WINDOW = "(min-width: 900px)";

function savedLayout(): Layout {
  try {
    if (localStorage.getItem(LAYOUT_KEY) === "stacked") return "stacked";
  } catch {}
  return "side-by-side";
}

function deriveTabNameFromFlow(seq: number, flow: FlowView): string {
  try {
    const path = flow.path ? flow.path.split("?")[0] : "/";
    return `Attack ${seq} · ${flow.method} ${path.slice(0, 18)}`;
  } catch {
    return `Attack ${seq}`;
  }
}

function sessionFromConfig(seq: number, saved: IntruderConfig, runId?: number): IntruderTabSession {
  const redirectPolicy: RedirectPolicy = saved.redirectPolicy || (saved.followRedirects ? "always" : "never");
  let resourceMode: ResourceMode = "manual";
  if (saved.poolId) resourceMode = "pool";
  else if (saved.threads === 2 && saved.delayMs === 500 && saved.retryOnRateLimit) resourceMode = "low-noise";
  else if (saved.threads === 10 && saved.delayMs === 0) resourceMode = "standard";
  else if (saved.threads >= 25 && saved.delayMs === 0) resourceMode = "burst";

  return createIntruderSession(seq, {
    name: `Attack ${seq}`,
    scheme: saved.scheme || "https",
    template: saved.template,
    marker: saved.marker || "§",
    type: saved.type || "sniper",
    resourceMode,
    threads: saved.threads || 10,
    delayMs: saved.delayMs || 0,
    poolId: saved.poolId || "",
    retryRateLimit: Boolean(saved.retryOnRateLimit),
    protocol: saved.protocol || "auto",
    redirectPolicy,
    maxRedirects: saved.maxRedirects || 10,
    includeBaseline: saved.includeBaseline !== false,
    maxRequests: saved.maxRequests ?? 0,
    grep: saved.grepMatch || "",
    extract: (saved.extractGreps || []).join("\n") || saved.extractGrep || "",
    chainEnabled: Boolean(saved.chaining?.enabled),
    chainTargetPos: saved.chaining?.targetPos || 0,
    chainExtractIdx: saved.chaining?.extractIndex || 0,
    chainInitialVal: saved.chaining?.initialValue || "",
    payloadSets: saved.specs?.length
      ? saved.specs.map((spec) => specToPSet(spec, newPayloadSet) as PSet)
      : undefined,
    runId,
    subView: runId ? "results" : "setup",
  });
}

export default function IntruderView({ seed, clearSeed }: Props) {
  const [layout, setLayout] = useState<Layout>(savedLayout);
  const [wide, setWide] = useState(() => window.matchMedia(WIDE_WINDOW).matches);
  const [rightTab, setRightTab] = useState<"payloads" | "settings">("payloads");
  const [secListsOpen, setSecListsOpen] = useState(false);
  const [pools, setPools] = useState<ResourcePoolSpec[]>([]);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const sideBySide = layout === "side-by-side" && wide;

  const seqRef = useRef(2);
  const [sessions, setSessions] = useState<IntruderTabSession[]>(() => [createIntruderSession(1)]);
  const [activeSessionId, setActiveSessionId] = useState<string>(() => sessions[0]?.id || "");
  const [runs, setRuns] = useState<AttackRunState[]>([]);
  const topZRef = useRef(120);
  const runBufRef = useRef<Map<number, IntruderResult[]>>(new Map());
  const templateRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const nextZ = () => ++topZRef.current;

  const activeSession = useMemo(
    () => sessions.find((s) => s.id === activeSessionId) ?? sessions[0],
    [sessions, activeSessionId]
  );

  const updateSession = (sessionId: string, updater: (cur: IntruderTabSession) => IntruderTabSession) => {
    setSessions((prev) => prev.map((s) => (s.id === sessionId ? updater(s) : s)));
  };

  const patchActive = (patch: Partial<IntruderTabSession>) => {
    if (!activeSession) return;
    updateSession(activeSession.id, (cur) => ({ ...cur, ...patch }));
  };

  useEffect(() => {
    const query = window.matchMedia(WIDE_WINDOW);
    const update = () => setWide(query.matches);
    query.addEventListener("change", update);
    update();
    return () => query.removeEventListener("change", update);
  }, []);

  const chooseLayout = (next: Layout) => {
    setLayout(next);
    try {
      localStorage.setItem(LAYOUT_KEY, next);
    } catch {}
  };

  const bringRunToFront = (runId: number) => {
    const z = nextZ();
    setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, z } : r)));
  };

  // Seed a new independent attack tab (or populate untouched default tab 1).
  useEffect(() => {
    if (!seed) return;
    setSessions((prev) => {
      const onlyDefault =
        prev.length === 1 &&
        !prev[0].runId &&
        prev[0].template === "GET /?q=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n";
      if (onlyDefault) {
        const updated = {
          ...prev[0],
          name: deriveTabNameFromFlow(1, seed),
          scheme: seed.scheme,
          template: seed.requestRaw,
          subView: "setup" as const,
        };
        setActiveSessionId(updated.id);
        return [updated];
      }
      const nextSeq = seqRef.current++;
      const created = createIntruderSession(nextSeq, {
        name: deriveTabNameFromFlow(nextSeq, seed),
        scheme: seed.scheme,
        template: seed.requestRaw,
      });
      setActiveSessionId(created.id);
      return [...prev, created];
    });
    clearSeed();
  }, [seed, clearSeed]);

  // Hydrate runs and saved session from backend
  useEffect(() => {
    let live = true;
    const hydrate = async (restoreTabs: boolean) => {
      try {
        const [session, backendRuns] = await Promise.all([
          api.getIntruderSession(),
          api.listIntruderRuns().catch(() => [] as IntruderRunMeta[]),
        ]);
        if (!live) return;

        if (backendRuns.length > 0) {
          const loadedRuns: AttackRunState[] = await Promise.all(
            backendRuns.map(async (meta, idx) => {
              let loaded: IntruderResult[] = [];
              if (meta.total > 0) {
                const page = await api.getIntruderRunResultsPage(meta.id, 0, 500).catch(() => ({
                  results: [],
                  total: meta.total,
                }));
                loaded = page.results || [];
              }
              return {
                meta,
                results: loaded,
                persistedTotal: meta.total || loaded.length,
                loadingMore: false,
                viewMode: "docked",
                maximized: false,
                z: nextZ(),
                rect: getDefaultFloatingRect(idx),
              };
            })
          );
          if (!live) return;
          setRuns(loadedRuns);
          if (restoreTabs) {
            const restoredTabs = loadedRuns.map((r, i) => sessionFromConfig(i + 1, r.meta.config, r.meta.id));
            seqRef.current = restoredTabs.length + 1;
            setSessions(restoredTabs);
            setActiveSessionId(restoredTabs[restoredTabs.length - 1].id);
          }
        } else if (restoreTabs && session.config?.template) {
          const restored = sessionFromConfig(1, session.config);
          seqRef.current = 2;
          setSessions([restored]);
          setActiveSessionId(restored.id);
          if (session.total > 0) {
            const page = await api.getIntruderResultsPage(0, 500).catch(() => ({ results: [], total: session.total }));
            if (!live) return;
            const legacyMeta: IntruderRunMeta = {
              id: 0,
              seq: 1,
              name: "Attack 1 — Saved Session",
              status: session.status || "completed",
              total: session.total,
              planned: session.total,
              startedAt: Date.now(),
              config: session.config,
            };
            restored.runId = 0;
            restored.subView = "results";
            setRuns([
              {
                meta: legacyMeta,
                results: page.results || [],
                persistedTotal: session.total,
                loadingMore: false,
                viewMode: "docked",
                maximized: false,
                z: nextZ(),
                rect: getDefaultFloatingRect(0),
              },
            ]);
          }
        } else if (restoreTabs) {
          setRuns([]);
        }
      } catch (e: any) {
        if (live) setError(String(e?.message ?? e));
      }
    };

    void hydrate(!seed);
    api.getResourcePools().then(setPools).catch(() => {});

    const offProj = on("project:loaded", () => {
      runBufRef.current.clear();
      setRuns([]);
      void hydrate(true);
    });

    const offMcp = on("intruder:external-start", async () => {
      try {
        const backendRuns = await api.listIntruderRuns().catch(() => [] as IntruderRunMeta[]);
        const latest = backendRuns[backendRuns.length - 1];
        if (!latest) return;
        setRuns((prev) => {
          if (prev.some((r) => r.meta.id === latest.id)) return prev;
          return [
            ...prev,
            {
              meta: latest,
              results: [],
              persistedTotal: 0,
              loadingMore: false,
              viewMode: "popout",
              maximized: false,
              z: nextZ(),
              rect: getDefaultFloatingRect(prev.length),
            },
          ];
        });
        const nextSeq = seqRef.current++;
        const tab = sessionFromConfig(nextSeq, latest.config, latest.id);
        setSessions((prev) => [...prev, { ...tab, name: `MCP ${latest.name}` }]);
        setActiveSessionId(tab.id);
      } catch {}
    });

    return () => {
      live = false;
      offProj();
      offMcp();
    };
  }, []);

  // Stream incremental attack results and pause/stop state transitions
  useEffect(() => {
    const offR = on("intruder:run:result", (ev: { runId: number; result: IntruderResult }) => {
      if (!ev || !ev.result) return;
      const list = runBufRef.current.get(ev.runId) || [];
      list.push(ev.result);
      runBufRef.current.set(ev.runId, list);
    });

    const flushBuffers = () => {
      if (runBufRef.current.size === 0) return;
      const snapshot = new Map(runBufRef.current);
      runBufRef.current.clear();
      setRuns((prev) =>
        prev.map((run) => {
          const batch = snapshot.get(run.meta.id);
          if (!batch || batch.length === 0) return run;
          const byIndex = new Map([...run.results, ...batch].map((item) => [item.index, item]));
          const merged = [...byIndex.values()].sort((a, b) => a.index - b.index);
          return {
            ...run,
            results: merged,
            persistedTotal: Math.max(run.persistedTotal, merged.length),
            meta: { ...run.meta, total: Math.max(run.meta.total, merged.length) },
          };
        })
      );
    };

    const offD = on("intruder:run:done", (ev: { runId: number; total: number; status: string }) => {
      flushBuffers();
      if (!ev) return;
      setRuns((prev) =>
        prev.map((run) =>
          run.meta.id === ev.runId
            ? {
                ...run,
                persistedTotal: Math.max(run.persistedTotal, ev.total),
                meta: { ...run.meta, status: ev.status || "completed", total: Math.max(run.meta.total, ev.total) },
              }
            : run
        )
      );
    });

    const offS = on("intruder:run:status", (ev: { runId: number; status: string }) => {
      if (!ev || !ev.status) return;
      setRuns((prev) =>
        prev.map((run) => (run.meta.id === ev.runId ? { ...run, meta: { ...run.meta, status: ev.status } } : run))
      );
    });

    const timer = setInterval(flushBuffers, 200);
    return () => {
      offR();
      offD();
      offS();
      clearInterval(timer);
    };
  }, []);

  const requestTarget = useMemo(
    () => resolveIntruderRequest(activeSession.template, activeSession.marker || "§"),
    [activeSession.template, activeSession.marker]
  );

  const legacy =
    activeSession.marker === "FUZZ" ||
    (activeSession.marker === "§" && !activeSession.template.includes("§") && activeSession.template.includes("FUZZ"));
  const activeMarker = legacy ? "FUZZ" : activeSession.marker;
  const markerHits = activeMarker ? activeSession.template.split(activeMarker).length - 1 : 0;
  const markerCount = legacy ? markerHits : Math.floor(markerHits / 2);
  const markerUnbalanced = !legacy && markerHits % 2 === 1;

  const multiSet = activeSession.type === "pitchfork" || activeSession.type === "cluster_bomb";
  const activeSetIndex = multiSet ? Math.min(activeSession.payloadSetIndex, activeSession.payloadSets.length - 1) : 0;
  const activeSet = activeSession.payloadSets[activeSetIndex] ?? activeSession.payloadSets[0];

  const patchSet = (i: number, p: Partial<PSet>) =>
    patchActive({
      payloadSets: activeSession.payloadSets.map((s, j) => (j === i ? { ...s, ...p } : s)),
    });

  const toggleProc = (i: number, proc: Processor) =>
    patchActive({
      payloadSets: activeSession.payloadSets.map((s, j) => {
        if (j !== i) return s;
        const has = s.processors.includes(proc);
        return {
          ...s,
          processors: has ? s.processors.filter((p) => p !== proc) : [...s.processors, proc],
        };
      }),
    });

  const markSelection = (selection?: { start: number; end: number }) => {
    const el = templateRef.current;
    if (!el || !activeSession.marker) return;
    const { value } = el;
    const s = selection?.start ?? el.selectionStart;
    const e = selection?.end ?? el.selectionEnd;
    if (s == null || e == null) return;
    if (s === e) {
      el.setRangeText(activeSession.marker + activeSession.marker, s, e, "end");
      el.setSelectionRange(s + activeSession.marker.length, s + activeSession.marker.length);
    } else {
      el.setRangeText(activeSession.marker + value.slice(s, e) + activeSession.marker, s, e, "end");
    }
    el.focus({ preventScroll: true });
    patchActive({ template: el.value });
  };

  const clearMarkers = () => {
    if (!activeMarker) return;
    const el = templateRef.current;
    if (el) {
      const cur = el.value;
      const res = stripIntruderMarkersWithSelection(cur, activeMarker, el.selectionStart, el.selectionEnd);
      if (res.text !== cur) el.setRangeText(res.text, 0, cur.length, "end");
      el.setSelectionRange(res.start, res.end);
      el.focus({ preventScroll: true });
      patchActive({ template: res.text });
      return;
    }
    patchActive({ template: activeSession.template.split(activeMarker).join("") });
  };

  const editRequestFromClipboard = async (action: "copy" | "cut" | "paste", start: number, end: number) => {
    const editor = templateRef.current;
    if (!editor) return;
    const text = editor.value;
    try {
      let replacement = "";
      if (action === "paste") {
        replacement = await (window.runtime?.ClipboardGetText?.() ?? navigator.clipboard.readText());
      } else {
        const selected = text.slice(start, end);
        const copied = await window.runtime?.ClipboardSetText?.(selected);
        if (!copied && !(await copyText(selected))) throw new Error("Unable to copy.");
        if (action === "copy") return;
      }
      if (templateRef.current !== editor || editor.value !== text) return;
      editor.setRangeText(replacement, start, end, "end");
      patchActive({ template: editor.value });
    } catch {
      notify(action === "paste" ? "Clipboard paste unavailable." : "Clipboard copy failed.", "error");
    }
  };

  const buildIntruderContextItems = (): ContextMenuItem[] => {
    const editor = templateRef.current;
    const start = editor?.selectionStart ?? 0;
    const end = editor?.selectionEnd ?? 0;
    return [
      { label: "Cut", disabled: start === end, onClick: () => void editRequestFromClipboard("cut", start, end) },
      { label: "Copy", icon: "copy", disabled: start === end, onClick: () => void editRequestFromClipboard("copy", start, end) },
      { label: "Paste", onClick: () => void editRequestFromClipboard("paste", start, end) },
      { label: "Select All", onClick: () => templateRef.current?.select() },
      { separator: true },
      {
        label: start === end ? `Insert Marker Pair (${activeSession.marker}${activeSession.marker})` : "Mark Selection",
        disabled: !activeSession.marker,
        onClick: () => markSelection({ start, end }),
      },
      { label: "Clear Markers", disabled: markerHits === 0, onClick: clearMarkers },
      { separator: true },
      { label: "Use HTTP", icon: activeSession.scheme === "http" ? "check" : "globe", disabled: activeSession.scheme === "http", onClick: () => patchActive({ scheme: "http" }) },
      { label: "Use HTTPS", icon: activeSession.scheme === "https" ? "check" : "globe", disabled: activeSession.scheme === "https", onClick: () => patchActive({ scheme: "https" }) },
    ];
  };

  const buildConfigFromSession = (s: IntruderTabSession): IntruderConfig | null => {
    const req = resolveIntruderRequest(s.template, s.marker || "§");
    if (req.error !== undefined) return null;
    const sets = s.type === "pitchfork" || s.type === "cluster_bomb" ? s.payloadSets : s.payloadSets.slice(0, 1);
    const rawLines = s.extract.split("\n").map((line) => line.trim()).filter(Boolean);
    const extractRules: ExtractRule[] = rawLines.map((line, idx) => {
      if (line.startsWith("delim:")) {
        const parts = line.slice(6).split("||");
        return { name: `Extract ${idx + 1}`, type: "delim", startDelim: parts[0] || "", endDelim: parts[1] || "" };
      }
      return { name: `Extract ${idx + 1}`, type: "regex", regex: line };
    });

    return {
      type: s.type,
      scheme: s.scheme,
      host: req.host,
      template: req.raw,
      marker: s.marker,
      grepMatch: s.grep,
      extractGrep: s.extract,
      extractGreps: rawLines,
      extractRules,
      chaining: s.chainEnabled
        ? {
            enabled: true,
            extractIndex: s.chainExtractIdx,
            targetPos: s.chainTargetPos,
            initialValue: s.chainInitialVal,
          }
        : undefined,
      threads: s.chainEnabled ? 1 : s.threads,
      delayMs: s.delayMs,
      protocol: s.protocol,
      followRedirects: s.redirectPolicy !== "never",
      redirectPolicy: s.redirectPolicy,
      maxRedirects: s.maxRedirects,
      retryOnRateLimit: s.retryRateLimit,
      includeBaseline: s.includeBaseline,
      maxRequests: s.maxRequests,
      poolId: s.resourceMode === "pool" && s.poolId ? s.poolId : undefined,
      payloads: [],
      specs: sets.map(toSpec),
    };
  };

  const start = async () => {
    const config = buildConfigFromSession(activeSession);
    if (!config) return;
    setStarting(true);
    setError("");
    const targetTabId = activeSession.id;
    try {
      const meta = await api.startIntruderAttack(config);
      setRuns((prev) => [
        ...prev,
        {
          meta,
          results: [],
          persistedTotal: 0,
          loadingMore: false,
          viewMode: "docked",
          maximized: false,
          z: nextZ(),
          rect: getDefaultFloatingRect(prev.length),
        },
      ]);
      updateSession(targetTabId, (cur) => ({ ...cur, runId: meta.id, subView: "results" }));
    } catch (e: any) {
      setError(String(e?.message ?? e));
    } finally {
      setStarting(false);
    }
  };

  const pauseRun = async (runId: number, paused: boolean) => {
    try {
      if (runId > 0) await api.pauseIntruderRun(runId, paused);
      else await api.pauseIntruder(paused);
      setRuns((prev) =>
        prev.map((r) => (r.meta.id === runId ? { ...r, meta: { ...r.meta, status: paused ? "paused" : "running" } } : r))
      );
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const stopRun = async (runId: number) => {
    try {
      if (runId > 0) await api.stopIntruderRun(runId);
      else await api.stopIntruder();
      setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, meta: { ...r.meta, status: "stopped" } } : r)));
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const closeRun = async (runId: number) => {
    const target = runs.find((r) => r.meta.id === runId);
    const active = target && (target.meta.status === "running" || target.meta.status === "paused");
    if (active) {
      const ok = await confirmDialog(`${target.meta.name} is currently ${target.meta.status}. Stop and close results?`, {
        title: "Stop & Close Attack",
        confirmLabel: "Stop & Close",
        danger: true,
      });
      if (!ok) return;
    }
    try {
      if (runId > 0) await api.closeIntruderRun(runId);
    } catch {}
    runBufRef.current.delete(runId);
    setRuns((prev) => prev.filter((r) => r.meta.id !== runId));
    setSessions((prev) => prev.map((s) => (s.runId === runId ? { ...s, runId: undefined, subView: "setup" } : s)));
  };

  const loadMoreRunResults = async (runId: number) => {
    const target = runs.find((r) => r.meta.id === runId);
    if (!target || target.loadingMore || target.results.length >= target.persistedTotal) return;
    setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, loadingMore: true } : r)));
    try {
      const page =
        runId > 0
          ? await api.getIntruderRunResultsPage(runId, target.results.length, 500)
          : await api.getIntruderResultsPage(target.results.length, 500);
      const nextRows = page.results || [];
      setRuns((prev) =>
        prev.map((r) => {
          if (r.meta.id !== runId) return r;
          const byIndex = new Map([...r.results, ...nextRows].map((item) => [item.index, item]));
          return {
            ...r,
            loadingMore: false,
            persistedTotal: typeof page.total === "number" ? page.total : r.persistedTotal,
            results: [...byIndex.values()].sort((a, b) => a.index - b.index),
          };
        })
      );
    } catch (e: any) {
      setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, loadingMore: false } : r)));
      setError(String(e?.message ?? e));
    }
  };

  const handleLoadFile = async () => {
    try {
      const lines = await api.loadIntruderWordlistFile();
      if (lines && lines.length > 0) {
        patchSet(activeSetIndex, { list: lines.join("\n") });
        notify(`Loaded ${lines.length} payloads from file`, "ok");
        return;
      }
    } catch {}
    fileInputRef.current?.click();
  };

  const onFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (evt) => {
      const content = String(evt.target?.result || "");
      const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
      patchSet(activeSetIndex, { list: lines.join("\n") });
      notify(`Loaded ${lines.length} payloads from ${file.name}`, "ok");
    };
    reader.readAsText(file);
    e.target.value = "";
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        const cur = activeSet.list ? activeSet.list + "\n" + text : text;
        patchSet(activeSetIndex, { list: cur });
        notify("Pasted payloads from clipboard", "ok");
      }
    } catch (e: any) {
      notify("Clipboard read failed: " + String(e?.message ?? e), "error");
    }
  };

  const handlePresetSelect = async (presetKey: string) => {
    if (!presetKey) return;
    try {
      const presets = await api.getIntruderWordlistPresets();
      if (presets[presetKey]) {
        patchSet(activeSetIndex, { list: presets[presetKey].join("\n") });
        notify(`Loaded ${presets[presetKey].length} ${presetKey.replace(/_/g, " ")} payloads`, "ok");
      }
    } catch (e: any) {
      notify("Failed to load preset: " + String(e?.message ?? e), "error");
    }
  };

  const createCustomResourcePool = async () => {
    const name = await promptDialog("Resource Pool Name:", `Pool ${pools.length + 1}`, {
      title: "New Resource Pool",
      confirmLabel: "Create Pool",
    });
    if (!name || !name.trim()) return;
    const nextPool: ResourcePoolSpec = {
      id: `pool-${Date.now()}`,
      name: name.trim(),
      concurrency: activeSession.threads,
      requestsPerSec: 0,
    };
    const nextList = [...pools, nextPool];
    try {
      await api.setResourcePools(nextList);
      setPools(nextList);
      patchActive({ resourceMode: "pool", poolId: nextPool.id });
      notify(`Created resource pool "${nextPool.name}".`, "ok");
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
  };

  const updateSelectedPool = async (patch: Partial<ResourcePoolSpec>) => {
    const curPool = pools.find((p) => p.id === activeSession.poolId);
    if (!curPool) return;
    const nextList = pools.map((p) => (p.id === curPool.id ? { ...p, ...patch } : p));
    setPools(nextList);
    try {
      await api.setResourcePools(nextList);
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
  };

  const tabItems: WorkspaceTabItem[] = sessions.map((s) => {
    const linkedRun = s.runId !== undefined ? runs.find((r) => r.meta.id === s.runId) : undefined;
    const st = linkedRun?.meta.status;
    const dot =
      st === "running" || st === "paused"
        ? "live"
        : st === "completed"
          ? "completed"
          : st === "stopped"
            ? "stopped"
            : undefined;
    const badge = linkedRun ? `${linkedRun.results.length}/${linkedRun.meta.planned || "?"}` : undefined;
    return {
      id: s.id,
      name: s.name,
      group: s.group || undefined,
      badge,
      dot,
      canClose: sessions.length > 1,
      title: linkedRun ? `${s.name} (${linkedRun.meta.status})` : s.name,
    };
  });

  const handleCloseTab = async (tabId: string) => {
    if (sessions.length <= 1) return;
    const target = sessions.find((s) => s.id === tabId);
    const linkedRun = target?.runId !== undefined ? runs.find((r) => r.meta.id === target.runId) : undefined;
    if (linkedRun && (linkedRun.meta.status === "running" || linkedRun.meta.status === "paused")) {
      const ok = await confirmDialog(`${target?.name} is ${linkedRun.meta.status}. Stop and close tab?`, {
        title: "Close Attack Tab",
        confirmLabel: "Stop & Close",
        danger: true,
      });
      if (!ok) return;
      try {
        if (linkedRun.meta.id > 0) await api.closeIntruderRun(linkedRun.meta.id);
      } catch {}
    }
    setSessions((prev) => {
      const remaining = prev.filter((s) => s.id !== tabId);
      if (activeSessionId === tabId && remaining[0]) {
        setActiveSessionId(remaining[0].id);
      }
      return remaining;
    });
    if (linkedRun) {
      setRuns((prev) => prev.filter((r) => r.meta.id !== linkedRun.meta.id));
    }
  };

  const activeLinkedRun = activeSession.runId !== undefined ? runs.find((r) => r.meta.id === activeSession.runId) : undefined;
  const activePool = pools.find((p) => p.id === activeSession.poolId);
  const popoutRuns = runs.filter((r) => r.viewMode === "popout");
  const activeRunningCount = runs.filter((r) => r.meta.status === "running" || r.meta.status === "paused").length;

  const requestPane = (
    <section className="split-v intruder-setup-panel" aria-label="Request template">
      {requestTarget.error && (
        <div className="workbench-feedback err-text" id="intruder-request-error" role="status">
          {requestTarget.error}
        </div>
      )}
      <RawMessage
        title="Request Template"
        messageKind="request"
        allowHeadersMode
        hostHint={requestTarget.host}
        schemeHint={activeSession.scheme}
        value={activeSession.template}
        editable
        editorRef={templateRef}
        editLineEndings="lf"
        payloadMarkers={{ text: activeMarker, paired: !legacy }}
        onChange={(v) => patchActive({ template: v })}
        extraContextItems={buildIntruderContextItems}
        editorAttributes={{ "aria-describedby": requestTarget.error ? "intruder-request-error" : undefined }}
        toolbarPrefix={
          <div className="row workbench-bar">
            <span className="pill mono" title="Right-click the request editor to toggle HTTP / HTTPS">
              {activeSession.scheme.toUpperCase()}
            </span>
            <button
              type="button"
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => markSelection()}
              title="Wrap selection in payload markers, or insert marker pair at cursor"
              disabled={!activeSession.marker}
            >
              Add §
            </button>
            <button
              type="button"
              onMouseDown={(e) => e.preventDefault()}
              onClick={clearMarkers}
              title="Clear all payload markers from this template"
              disabled={!activeSession.marker || markerHits === 0}
            >
              Clear markers
            </button>
            <span className={markerUnbalanced ? "pill err-text" : "pill"}>
              {!activeSession.marker
                ? "No marker"
                : markerUnbalanced
                  ? "Unbalanced"
                  : `${markerCount} pos`}
            </span>
          </div>
        }
      />
    </section>
  );

  const samplePayloads = useMemo(() => {
    if (activeSet.mode !== "list") return [];
    return activeSet.list
      .split("\n")
      .filter(Boolean)
      .slice(0, 5);
  }, [activeSet.mode, activeSet.list]);

  const payloadsContent = (
    <div className="pane intruder-configuration intruder-setup-panel" tabIndex={0}>
      <section className="intruder-section col" aria-label="Payload sets">
        <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
          <h3>Payload sets</h3>
          {multiSet && (
            <div className="seg-control" role="tablist" aria-label="Payload set index">
              {activeSession.payloadSets.map((_, idx) => (
                <button
                  key={idx}
                  type="button"
                  role="tab"
                  className={idx === activeSetIndex ? "active" : ""}
                  onClick={() => patchActive({ payloadSetIndex: idx })}
                >
                  Set {idx + 1}
                </button>
              ))}
            </div>
          )}
          <span className="grow" />
          <span className="pill mono">{estimatePayloadCount(activeSet)}</span>
          {multiSet && (
            <button
              type="button"
              onClick={() => {
                const nextIdx = activeSession.payloadSets.length;
                patchActive({
                  payloadSets: [...activeSession.payloadSets, newPayloadSet()],
                  payloadSetIndex: nextIdx,
                });
              }}
            >
              + Add Set
            </button>
          )}
          {multiSet && activeSession.payloadSets.length > 1 && (
            <button
              type="button"
              className="danger"
              onClick={() =>
                patchActive({
                  payloadSets: activeSession.payloadSets.filter((_, idx) => idx !== activeSetIndex),
                  payloadSetIndex: Math.min(activeSetIndex, activeSession.payloadSets.length - 2),
                })
              }
            >
              Remove Set
            </button>
          )}
        </div>

        <div className="intruder-form-grid" style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
          <label className="field">
            Payload Source Type
            <SelectMenu
              ariaLabel={`Payload source for set ${activeSetIndex + 1}`}
              value={activeSet.mode}
              options={PAYLOAD_MODE_OPTIONS}
              onChange={(val) => patchSet(activeSetIndex, { mode: val as PSet["mode"] })}
            />
          </label>
          {activeSet.mode === "list" && (
            <label className="field">
              Quick Built-in Preset
              <SelectMenu
                ariaLabel="Load wordlist preset"
                value=""
                placeholder="Choose built-in payload list…"
                options={PRESET_OPTIONS}
                onChange={(val) => void handlePresetSelect(val)}
              />
            </label>
          )}
        </div>

        {activeSet.mode === "list" ? (
          <div className="col" style={{ gap: 8 }}>
            <div className="row wrap" style={{ gap: 6, alignItems: "center" }}>
              <button type="button" onClick={handleLoadFile} title="Import local .txt/.lst/.dic/.csv file">
                Load File…
              </button>
              <button
                type="button"
                className={secListsOpen ? "active" : ""}
                onClick={() => setSecListsOpen((v) => !v)}
                title="Browse local SecLists & built-in attack packs"
              >
                SecLists Library…
              </button>
              <input
                type="file"
                ref={fileInputRef}
                style={{ display: "none" }}
                accept=".txt,.lst,.dic,.csv"
                onChange={onFileInputChange}
              />
              <button type="button" onClick={handlePasteClipboard} title="Append payloads from clipboard">
                Paste
              </button>
              <button
                type="button"
                disabled={!activeSet.list}
                onClick={() => patchSet(activeSetIndex, { list: cleanPayloadLines(activeSet.list, { trim: true, dedupe: true }) })}
                title="Trim whitespace and remove duplicate lines"
              >
                Dedupe
              </button>
              <button
                type="button"
                disabled={!activeSet.list}
                onClick={() => patchSet(activeSetIndex, { list: cleanPayloadLines(activeSet.list, { trim: true, dedupe: true, sort: true }) })}
                title="Sort and deduplicate lines alphabetically"
              >
                Sort
              </button>
              <span className="grow" />
              <button
                type="button"
                className="danger"
                onClick={() => patchSet(activeSetIndex, { list: "" })}
                disabled={!activeSet.list}
              >
                Clear
              </button>
            </div>

            {secListsOpen && (
              <SecListsPicker
                mode="load-lines"
                defaultFilter="Fuzzing"
                onLoadLines={(lines, label) => {
                  patchSet(activeSetIndex, { list: lines.join("\n") });
                  setSecListsOpen(false);
                  notify(`Loaded ${lines.length} payloads from ${label}`, "ok");
                }}
                onClose={() => setSecListsOpen(false)}
              />
            )}

            <textarea
              className="intruder-payload-list"
              aria-label={`Text list for set ${activeSetIndex + 1}`}
              spellCheck={false}
              placeholder="One payload per line, or load a SecLists pack / preset / file above"
              value={activeSet.list}
              onChange={(e) => patchSet(activeSetIndex, { list: e.target.value })}
            />

            {samplePayloads.length > 0 && (
              <div className="row wrap dim" style={{ gap: 6, fontSize: 11 }}>
                <span>Preview:</span>
                {samplePayloads.map((val, i) => (
                  <span key={i} className="pill mono" style={{ maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis" }}>
                    {val}
                  </span>
                ))}
              </div>
            )}
          </div>
        ) : activeSet.mode === "numbers" ? (
          <div className="row wrap" style={{ gap: 10 }}>
            <label className="field">From <NumberStepper ariaLabel="Range from" value={activeSet.from} onChange={(v) => patchSet(activeSetIndex, { from: v })} /></label>
            <label className="field">To <NumberStepper ariaLabel="Range to" value={activeSet.to} onChange={(v) => patchSet(activeSetIndex, { to: v })} /></label>
            <label className="field">Step <NumberStepper ariaLabel="Range step" min={1} value={activeSet.step} onChange={(v) => patchSet(activeSetIndex, { step: v })} /></label>
            <label className="field">Pad <NumberStepper ariaLabel="Zero pad width" min={0} max={20} value={activeSet.pad} onChange={(v) => patchSet(activeSetIndex, { pad: v })} /></label>
          </div>
        ) : activeSet.mode === "null_payloads" ? (
          <div className="row wrap" style={{ gap: 12 }}>
            <label className="field">
              Repeat Count
              <NumberStepper ariaLabel="Null payloads count" min={1} max={10000} value={activeSet.nullCount} onChange={(v) => patchSet(activeSetIndex, { nullCount: v })} />
            </label>
          </div>
        ) : activeSet.mode === "char_blocks" ? (
          <div className="row wrap" style={{ gap: 10 }}>
            <label className="field" style={{ width: 95 }}>Base Char<input type="text" value={activeSet.charBase} onChange={(e) => patchSet(activeSetIndex, { charBase: e.target.value })} /></label>
            <label className="field">From Len <NumberStepper ariaLabel="Block min length" min={1} value={activeSet.charFrom} onChange={(v) => patchSet(activeSetIndex, { charFrom: v })} /></label>
            <label className="field">To Len <NumberStepper ariaLabel="Block max length" min={1} value={activeSet.charTo} onChange={(v) => patchSet(activeSetIndex, { charTo: v })} /></label>
            <label className="field">Step <NumberStepper ariaLabel="Block step" min={1} value={activeSet.charStep} onChange={(v) => patchSet(activeSetIndex, { charStep: v })} /></label>
          </div>
        ) : activeSet.mode === "bruteforce" ? (
          <div className="row wrap" style={{ gap: 10 }}>
            <label className="field grow">Charset<input type="text" className="mono" value={activeSet.bruteCharset} onChange={(e) => patchSet(activeSetIndex, { bruteCharset: e.target.value })} /></label>
            <label className="field">Min <NumberStepper ariaLabel="Min length" min={1} max={5} value={activeSet.bruteMin} onChange={(v) => patchSet(activeSetIndex, { bruteMin: v })} /></label>
            <label className="field">Max <NumberStepper ariaLabel="Max length" min={1} max={5} value={activeSet.bruteMax} onChange={(v) => patchSet(activeSetIndex, { bruteMax: v })} /></label>
          </div>
        ) : activeSet.mode === "custom_iterator" ? (
          <div className="split-v" style={{ gap: 8 }}>
            <label className="field" style={{ width: 120 }}>Separator<input className="mono" value={activeSet.iterSeparator} onChange={(e) => patchSet(activeSetIndex, { iterSeparator: e.target.value })} /></label>
            <div className="intruder-form-grid">
              <label className="field">Position A<textarea rows={3} className="mono pane" value={activeSet.iterSet1} onChange={(e) => patchSet(activeSetIndex, { iterSet1: e.target.value })} /></label>
              <label className="field">Position B<textarea rows={3} className="mono pane" value={activeSet.iterSet2} onChange={(e) => patchSet(activeSetIndex, { iterSet2: e.target.value })} /></label>
            </div>
          </div>
        ) : activeSet.mode === "char_frobber" ? (
          <label className="field">Base Value<input className="mono" value={activeSet.frobberSource} onChange={(e) => patchSet(activeSetIndex, { frobberSource: e.target.value })} /></label>
        ) : activeSet.mode === "username_gen" ? (
          <div className="intruder-form-grid">
            <label className="field">First Name<input value={activeSet.userFirst} onChange={(e) => patchSet(activeSetIndex, { userFirst: e.target.value })} /></label>
            <label className="field">Last Name<input value={activeSet.userLast} onChange={(e) => patchSet(activeSetIndex, { userLast: e.target.value })} /></label>
          </div>
        ) : (
          <div className="intruder-form-grid">
            <label className="field">From Date<input type="date" value={activeSet.dateFrom} onChange={(e) => patchSet(activeSetIndex, { dateFrom: e.target.value })} /></label>
            <label className="field">To Date<input type="date" value={activeSet.dateTo} onChange={(e) => patchSet(activeSetIndex, { dateTo: e.target.value })} /></label>
            <label className="field">
              Format
              <SelectMenu
                ariaLabel="Date format"
                value={activeSet.dateFormat}
                options={[
                  { value: "YYYY-MM-DD", label: "YYYY-MM-DD" },
                  { value: "DD/MM/YYYY", label: "DD/MM/YYYY" },
                  { value: "MM/DD/YYYY", label: "MM/DD/YYYY" },
                ]}
                onChange={(val) => patchSet(activeSetIndex, { dateFormat: val })}
              />
            </label>
            <label className="field">Step Days<NumberStepper ariaLabel="Date step days" min={1} value={activeSet.dateStepDays} onChange={(v) => patchSet(activeSetIndex, { dateStepDays: v })} /></label>
          </div>
        )}

        <details className="compact-options">
          <summary>Quick Encoders / Hashes <span className="dim">({activeSet.processors.length} selected)</span></summary>
          <div className="row wrap" style={{ gap: 6 }}>
            {ALL_PROCESSORS.map((proc) => (
              <label key={proc} className={`check-pill ${activeSet.processors.includes(proc) ? "checked" : ""}`} style={{ minHeight: "var(--ui-compact-control-h)", padding: "0 8px" }}>
                <input type="checkbox" checked={activeSet.processors.includes(proc)} onChange={() => toggleProc(activeSetIndex, proc)} />
                <span>{proc}</span>
              </label>
            ))}
          </div>
        </details>

        <div className="col" style={{ gap: 6, paddingTop: 8, borderTop: "1px solid var(--border)" }}>
          <div className="row wrap" style={{ justifyContent: "space-between" }}>
            <span className="dim" style={{ fontSize: 11.5 }}>Ordered Processing Rules ({activeSet.processorSteps.length})</span>
            <button
              type="button"
              onClick={() =>
                patchSet(activeSetIndex, {
                  processorSteps: [...activeSet.processorSteps, { op: "prefix", arg1: "", arg2: "" }],
                })
              }
            >
              + Add Rule
            </button>
          </div>
          {activeSet.processorSteps.map((st, sIdx) => (
            <div key={sIdx} className="row wrap" style={{ gap: 6, alignItems: "center" }}>
              <SelectMenu
                ariaLabel="Processing rule operation"
                value={st.op}
                options={[
                  { value: "prefix", label: "Add Prefix" },
                  { value: "suffix", label: "Add Suffix" },
                  { value: "replace", label: "Match & Replace" },
                  { value: "regex_replace", label: "Regex Replace" },
                  { value: "hmac_sha256", label: "HMAC-SHA256" },
                  { value: "skip_regex", label: "Skip if Regex Matches" },
                  { value: "url_key", label: "URL Encode Key Chars" },
                  { value: "url_all", label: "URL Encode All Bytes" },
                  { value: "base64", label: "Base64 Encode" },
                  { value: "sha256", label: "SHA-256" },
                ]}
                onChange={(val) => {
                  const next = activeSet.processorSteps.map((x, i) =>
                    i === sIdx ? { ...x, op: val as ProcessorStep["op"] } : x
                  );
                  patchSet(activeSetIndex, { processorSteps: next });
                }}
              />
              {["prefix", "suffix", "replace", "regex_replace", "hmac_sha256", "skip_regex"].includes(st.op) && (
                <input
                  className="mono grow"
                  style={{ minWidth: 120 }}
                  placeholder={st.op === "hmac_sha256" ? "HMAC secret" : st.op === "skip_regex" ? "Regex" : "Pattern / text"}
                  value={st.arg1 || ""}
                  onChange={(e) => {
                    const next = activeSet.processorSteps.map((x, i) => (i === sIdx ? { ...x, arg1: e.target.value } : x));
                    patchSet(activeSetIndex, { processorSteps: next });
                  }}
                />
              )}
              {["replace", "regex_replace"].includes(st.op) && (
                <input
                  className="mono grow"
                  style={{ minWidth: 110 }}
                  placeholder="Replacement"
                  value={st.arg2 || ""}
                  onChange={(e) => {
                    const next = activeSet.processorSteps.map((x, i) => (i === sIdx ? { ...x, arg2: e.target.value } : x));
                    patchSet(activeSetIndex, { processorSteps: next });
                  }}
                />
              )}
              <button
                type="button"
                disabled={sIdx === 0}
                onClick={() => {
                  const cp = [...activeSet.processorSteps];
                  [cp[sIdx - 1], cp[sIdx]] = [cp[sIdx], cp[sIdx - 1]];
                  patchSet(activeSetIndex, { processorSteps: cp });
                }}
              >
                ↑
              </button>
              <button
                type="button"
                disabled={sIdx === activeSet.processorSteps.length - 1}
                onClick={() => {
                  const cp = [...activeSet.processorSteps];
                  [cp[sIdx + 1], cp[sIdx]] = [cp[sIdx], cp[sIdx + 1]];
                  patchSet(activeSetIndex, { processorSteps: cp });
                }}
              >
                ↓
              </button>
              <button
                type="button"
                className="danger"
                onClick={() => patchSet(activeSetIndex, { processorSteps: activeSet.processorSteps.filter((_, i) => i !== sIdx) })}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      </section>
    </div>
  );

  const settingsContent = (
    <div className="pane intruder-configuration intruder-settings-grid" tabIndex={0}>
      <section className="intruder-section col" aria-label="Execution">
        <h3>Execution</h3>
        <div className="intruder-form-grid">
          <label className="field">
            Attack Mode
            <SelectMenu
              ariaLabel="Attack type"
              value={activeSession.type}
              options={ATTACKS.map((a) => ({ value: a.value, label: `${a.label} — ${a.hint}` }))}
              onChange={(val) => patchActive({ type: val as AttackType })}
            />
          </label>
          <label className="field intruder-marker-field">
            Payload Marker
            <input
              style={{ maxWidth: 84, textAlign: "center" }}
              value={activeSession.marker}
              onChange={(e) => patchActive({ marker: e.target.value })}
              onBlur={() => {
                if (!activeSession.marker) patchActive({ marker: "§" });
              }}
              spellCheck={false}
            />
          </label>
          <label className="field">
            Request Cap
            <SelectMenu
              ariaLabel="Request cap"
              value={String(activeSession.maxRequests)}
              options={[
                { value: "0", label: "Default (20,000)" },
                { value: "100000", label: "100,000" },
                { value: "-1", label: "Unlimited Streaming" },
              ]}
              onChange={(val) => patchActive({ maxRequests: Number(val) })}
            />
          </label>
        </div>
        <div className="row wrap" style={{ gap: 8 }}>
          <label className={`check-pill ${activeSession.includeBaseline ? "checked" : ""}`} title="Include un-payloaded baseline request #0 for byte delta comparison">
            <input
              type="checkbox"
              checked={activeSession.includeBaseline}
              onChange={(e) => patchActive({ includeBaseline: e.target.checked })}
            />
            <span>Baseline #0 Delta</span>
          </label>
        </div>
      </section>

      <section className="intruder-section col" aria-label="Resource Management and Traffic Control">
        <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
          <h3>Resource limits</h3>
          <div className="seg-control" role="group" aria-label="Resource management profile">
            {([
              ["low-noise", "Low-Noise", "2 threads · 500ms delay · retry 429"],
              ["standard", "Standard", "10 threads · 0ms delay"],
              ["burst", "Burst", "30 threads · 0ms delay"],
              ["manual", "Manual", "Custom thread count & inter-request delay"],
              ["pool", "Pool", "Shared RPS/Concurrency Resource Pool"],
            ] as const).map(([mode, label, hint]) => (
              <button
                key={mode}
                type="button"
                className={activeSession.resourceMode === mode ? "active" : ""}
                title={hint}
                onClick={() => updateSession(activeSession.id, (cur) => applyResourcePreset(cur, mode))}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {activeSession.resourceMode === "pool" ? (
          <div className="col" style={{ gap: 10 }}>
            <div className="intruder-form-grid">
              <label className="field">
                Assigned Resource Pool
                <SelectMenu
                  ariaLabel="Resource pool"
                  value={activeSession.poolId}
                  placeholder="Select a pool…"
                  options={pools.map((p) => ({
                    value: p.id,
                    label: `${p.name} (${p.concurrency}T${p.requestsPerSec > 0 ? ` · ${p.requestsPerSec} req/s` : ""})`,
                  }))}
                  onChange={(val) => patchActive({ poolId: val })}
                />
              </label>
              <div className="row" style={{ alignItems: "flex-end" }}>
                <button type="button" onClick={() => void createCustomResourcePool()}>+ New Resource Pool</button>
              </div>
            </div>
            {activePool && (
              <div className="row wrap" style={{ gap: 12 }}>
                <label className="field">
                  Pool Concurrency
                  <NumberStepper
                    ariaLabel="Pool concurrency"
                    min={1}
                    max={100}
                    value={activePool.concurrency}
                    onChange={(v) => void updateSelectedPool({ concurrency: v })}
                  />
                </label>
                <label className="field" title="Maximum requests per second (0 = unlimited)">
                  Max Requests / Sec
                  <NumberStepper
                    ariaLabel="Pool RPS limit"
                    min={0}
                    max={2000}
                    step={5}
                    value={activePool.requestsPerSec}
                    onChange={(v) => void updateSelectedPool({ requestsPerSec: v })}
                  />
                </label>
              </div>
            )}
          </div>
        ) : (
          <div className="row wrap" style={{ gap: 12, alignItems: "flex-end" }}>
            <label className="field">
              Threads
              <NumberStepper
                ariaLabel="Threads"
                min={1}
                max={100}
                value={activeSession.threads}
                onChange={(v) => patchActive({ threads: v, resourceMode: "manual" })}
              />
            </label>
            <label className="field" title="Milliseconds pause between dispatches">
              Delay (ms)
              <NumberStepper
                ariaLabel="Delay ms"
                min={0}
                max={60000}
                step={25}
                value={activeSession.delayMs}
                onChange={(v) => patchActive({ delayMs: v, resourceMode: "manual" })}
              />
            </label>
          </div>
        )}

        <div className="intruder-form-grid">
          <label className="field">
            Wire Protocol
            <SelectMenu
              ariaLabel="Wire protocol"
              value={activeSession.protocol}
              options={[
                { value: "auto", label: "Auto" },
                { value: "http1", label: "HTTP/1.1" },
                { value: "http2", label: "HTTP/2" },
                { value: "raw", label: "Raw Wire" },
                { value: "single_packet", label: "H2 Single-Packet Attack" },
              ]}
              onChange={(val) => {
                let nextTpl = activeSession.template;
                if (val === "http2" || val === "single_packet") nextTpl = setRequestHttpVersion(nextTpl, "HTTP/2");
                else if (val === "http1" || val === "auto") nextTpl = setRequestHttpVersion(nextTpl, "HTTP/1.1");
                patchActive({ protocol: val, template: nextTpl });
              }}
            />
          </label>
          <label className="field">
            Redirect Policy
            <SelectMenu
              ariaLabel="Redirect policy"
              value={activeSession.redirectPolicy}
              options={[
                { value: "never", label: "Manual / Off" },
                { value: "same-site", label: "Same-Site" },
                { value: "in-scope", label: "In-Scope" },
                { value: "always", label: "Always" },
              ]}
              onChange={(val) => patchActive({ redirectPolicy: val as RedirectPolicy })}
            />
          </label>
          {activeSession.redirectPolicy !== "never" && (
            <label className="field">
              Max Redirects
              <NumberStepper
                ariaLabel="Max redirects"
                min={1}
                max={20}
                value={activeSession.maxRedirects}
                onChange={(v) => patchActive({ maxRedirects: v })}
              />
            </label>
          )}
        </div>

        <div className="row wrap" style={{ gap: 8 }}>
          <label className={`check-pill ${activeSession.retryRateLimit ? "checked" : ""}`} title="Automatically back off and retry HTTP 429 / 503 responses">
            <input
              type="checkbox"
              checked={activeSession.retryRateLimit}
              onChange={(e) => patchActive({ retryRateLimit: e.target.checked })}
            />
            <span>Retry on 429 / 503</span>
          </label>
        </div>
      </section>

      <section className="intruder-section col" aria-label="Response Analysis and Recursive Chaining">
        <h3>Response analysis and chaining</h3>
        <label className="field">
          Grep Match (regular expression)
          <input value={activeSession.grep} onChange={(e) => patchActive({ grep: e.target.value })} placeholder="e.g. Welcome back|root:x:0:0" />
        </label>
        <label className="field" title="First match or capture group populates the Extract column">
          Grep Extract (one expression per line: regex or delim:start||end)
          <textarea
            rows={3}
            value={activeSession.extract}
            onChange={(e) => patchActive({ extract: e.target.value })}
            placeholder="Regex: csrf=([A-Za-z0-9]+) or Delimiter: delim:token=||&"
          />
        </label>
        <label className={`check-pill ${activeSession.chainEnabled ? "checked" : ""}`} style={{ alignSelf: "flex-start" }}>
          <input
            type="checkbox"
            checked={activeSession.chainEnabled}
            onChange={(e) => patchActive({ chainEnabled: e.target.checked })}
          />
          <span>Recursive payload chaining (feeds extracted token from N into N+1)</span>
        </label>
        {activeSession.chainEnabled && (
          <div className="row wrap" style={{ gap: 10 }}>
            <label className="field">Target Pos (0-based)<NumberStepper ariaLabel="Target position" min={0} value={activeSession.chainTargetPos} onChange={(v) => patchActive({ chainTargetPos: v })} /></label>
            <label className="field">Extract Rule (0-based)<NumberStepper ariaLabel="Extract rule index" min={0} value={activeSession.chainExtractIdx} onChange={(v) => patchActive({ chainExtractIdx: v })} /></label>
            <label className="field grow">Initial Seed Token<input type="text" placeholder="Optional initial token" value={activeSession.chainInitialVal} onChange={(e) => patchActive({ chainInitialVal: e.target.value })} /></label>
          </div>
        )}
      </section>
    </div>
  );

  const rightConfigPane = (
    <section className="split-v intruder-right-panel" aria-label="Payload sets and settings">
      <div className="msg-head row" style={{ gap: 8 }}>
        <div className="workbench-views" role="tablist" aria-label="Attack configuration">
          <button type="button" role="tab" aria-selected={rightTab === "payloads"} onClick={() => setRightTab("payloads")}>
            Payload sets
          </button>
          <button type="button" role="tab" aria-selected={rightTab === "settings"} onClick={() => setRightTab("settings")}>
            Settings and resources
          </button>
        </div>
        <span className="grow" />
        <span className="dim mono" style={{ fontSize: 11 }}>
          {markerCount} pos · {activeSession.threads}T
        </span>
      </div>
      <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
        <div style={{ display: rightTab === "payloads" ? "flex" : "none", flex: 1, minHeight: 0, flexDirection: "column" }}>
          {payloadsContent}
        </div>
        <div style={{ display: rightTab === "settings" ? "flex" : "none", flex: 1, minHeight: 0, flexDirection: "column" }}>
          {settingsContent}
        </div>
      </div>
    </section>
  );

  return (
    <div className="split-v intruder-workspace" data-layout={sideBySide ? "columns" : "rows"}>
      <div className="toolbar workbench-bar" style={{ gap: 8 }}>
        <WorkspaceTabStrip
          tabs={tabItems}
          activeId={activeSession.id}
          onSelect={(id) => setActiveSessionId(id)}
          addLabel="+ New Attack"
          addTitle="Create a new independent Attack tab"
          onAdd={() => {
            const nextSeq = seqRef.current++;
            const created = createIntruderSession(nextSeq);
            setSessions((prev) => [...prev, created]);
            setActiveSessionId(created.id);
          }}
          onDuplicate={(id) => {
            const src = sessions.find((s) => s.id === id);
            if (!src) return;
            const copy = duplicateIntruderSession(src, seqRef.current++);
            setSessions((prev) => [...prev, copy]);
            setActiveSessionId(copy.id);
          }}
          onRename={(id, name) => updateSession(id, (cur) => ({ ...cur, name }))}
          onSetGroup={(id, group) => updateSession(id, (cur) => ({ ...cur, group }))}
          onClose={(id) => void handleCloseTab(id)}
        />

        <span className="grow" />

        {activeRunningCount > 0 && <span className="pill" style={{ color: "var(--accent)" }}>{activeRunningCount} active</span>}

        {activeLinkedRun && activeLinkedRun.viewMode === "docked" && (
          <div className="seg-control" role="group" aria-label="Attack view">
            <button
              type="button"
              className={activeSession.subView === "setup" ? "active" : ""}
              onClick={() => patchActive({ subView: "setup" })}
            >
              Configure
            </button>
            <button
              type="button"
              className={activeSession.subView === "results" ? "active" : ""}
              onClick={() => patchActive({ subView: "results" })}
            >
              Results ({activeLinkedRun.results.length})
            </button>
          </div>
        )}

        {activeLinkedRun && activeLinkedRun.viewMode === "popout" && (
          <button type="button" onClick={() => bringRunToFront(activeLinkedRun.meta.id)}>
            Focus Popout
          </button>
        )}

        <button
          disabled={starting || !!requestTarget.error}
          title={requestTarget.error || "Launch Intruder attack for active tab"}
          className="primary"
          onClick={start}
        >
          {starting ? "Starting…" : "Start attack"}
        </button>

        {activeSession.subView === "setup" && (
          <button
            className="intruder-layout-toggle"
            disabled={!wide}
            onClick={() => chooseLayout(sideBySide ? "stacked" : "side-by-side")}
            title={!wide ? "Side by Side requires wider window" : sideBySide ? "Stack vertically" : "Arrange side by side"}
          >
            <Icon name={sideBySide ? "layout" : "columns"} size={15} />
            {sideBySide ? "Top / Bottom" : "Side by Side"}
          </button>
        )}
      </div>

      {error && <div className="workbench-feedback err-text" role="alert">{error}</div>}

      <div
        style={{
          display: activeSession.subView === "setup" || !activeLinkedRun || activeLinkedRun.viewMode === "popout" ? "flex" : "none",
          flex: 1,
          minHeight: 0,
          flexDirection: "column",
        }}
      >
        <ResizableSplit
          direction={sideBySide ? "horizontal" : "vertical"}
          storageKey={sideBySide ? "intruder.setup.columns" : "intruder.setup.rows"}
          initialSize={sideBySide ? 50 : 48}
          minSize={28}
          maxSize={72}
          separatorLabel="Resize request template and configuration"
          first={requestPane}
          second={rightConfigPane}
        />
      </div>

      {runs
        .filter((r) => r.viewMode === "docked")
        .map((run) => {
          const isVisibleHere = activeSession.runId === run.meta.id && activeSession.subView === "results";
          return (
            <div
              key={run.meta.id}
              style={{
                display: isVisibleHere ? "flex" : "none",
                flex: 1,
                minHeight: 0,
                flexDirection: "column",
              }}
            >
              <IntruderResultsView
                run={run.meta}
                results={run.results}
                persistedTotal={run.persistedTotal}
                loadingMore={run.loadingMore}
                storageKeyPrefix={`intruder.run.${run.meta.id}`}
                onPauseToggle={(p) => void pauseRun(run.meta.id, p)}
                onStop={() => void stopRun(run.meta.id)}
                onRerun={() => patchActive({ subView: "setup" })}
                onClearResults={() =>
                  setRuns((prev) =>
                    prev.map((r) => (r.meta.id === run.meta.id ? { ...r, results: [], persistedTotal: 0 } : r))
                  )
                }
                onLoadMore={() => loadMoreRunResults(run.meta.id)}
                onPopoutToggle={() => {
                  const z = nextZ();
                  setRuns((prev) =>
                    prev.map((r) => (r.meta.id === run.meta.id ? { ...r, viewMode: "popout", z } : r))
                  );
                  updateSession(activeSession.id, (cur) => ({ ...cur, subView: "setup" }));
                }}
              />
            </div>
          );
        })}

      {popoutRuns.map((run) => {
        const isRun = run.meta.status === "running" || run.meta.status === "paused";
        const paused = run.meta.status === "paused";
        const ownerTab = sessions.find((s) => s.runId === run.meta.id);
        return (
          <FloatingToolWindow
            key={run.meta.id}
            title={ownerTab ? `${ownerTab.name} — ${run.meta.name}` : run.meta.name}
            icon="crosshair"
            ariaLabel={run.meta.name}
            zIndex={run.z}
            rect={run.rect}
            onRectChange={(rect) => setRuns((prev) => prev.map((r) => (r.meta.id === run.meta.id ? { ...r, rect } : r)))}
            maximized={run.maximized}
            onMaximizedChange={(maximized) => setRuns((prev) => prev.map((r) => (r.meta.id === run.meta.id ? { ...r, maximized } : r)))}
            onFocus={() => bringRunToFront(run.meta.id)}
            subtitle={
              <span className="dim mono" style={{ fontSize: 11 }}>
                {run.meta.config.type} · {run.meta.config.threads}T
                {run.meta.config.delayMs > 0 ? ` · ${run.meta.config.delayMs}ms` : ""}
              </span>
            }
            headerActions={
              isRun ? (
                <>
                  <button type="button" onClick={() => void pauseRun(run.meta.id, !paused)}>
                    {paused ? "Resume" : "Pause"}
                  </button>
                  <button type="button" className="danger" onClick={() => void stopRun(run.meta.id)}>
                    Stop
                  </button>
                </>
              ) : null
            }
            onDock={() => {
              setRuns((prev) => prev.map((r) => (r.meta.id === run.meta.id ? { ...r, viewMode: "docked" } : r)));
              if (ownerTab) {
                setActiveSessionId(ownerTab.id);
                updateSession(ownerTab.id, (cur) => ({ ...cur, subView: "results" }));
              }
            }}
            onClose={() => void closeRun(run.meta.id)}
          >
            <IntruderResultsView
              run={run.meta}
              results={run.results}
              persistedTotal={run.persistedTotal}
              loadingMore={run.loadingMore}
              isPopout
              storageKeyPrefix={`intruder.pop.${run.meta.id}`}
              onPauseToggle={(p) => void pauseRun(run.meta.id, p)}
              onStop={() => void stopRun(run.meta.id)}
              onClearResults={() =>
                setRuns((prev) =>
                  prev.map((r) => (r.meta.id === run.meta.id ? { ...r, results: [], persistedTotal: 0 } : r))
                )
              }
              onLoadMore={() => loadMoreRunResults(run.meta.id)}
            />
          </FloatingToolWindow>
        );
      })}
    </div>
  );
}
