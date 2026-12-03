import { useEffect, useMemo, useRef, useState } from "react";
import type { MouseEvent as ReactMouseEvent } from "react";
import ResizableSplit from "./ResizableSplit";
import RawMessage from "./RawMessage";
import Icon from "./Icon";
import { ContextMenuItem } from "./ContextMenu";
import SelectMenu from "./SelectMenu";
import NumberStepper from "./NumberStepper";
import SecListsPicker from "./SecListsPicker";
import IntruderResultsView from "./IntruderResultsView";
import {
  resolveIntruderRequest,
  stripIntruderMarkersWithSelection,
} from "../lib/intruderRequest.js";
import { specToPSet } from "../lib/intruderSpec.js";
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
  // A flow sent from History or Repeater to seed the template/target.
  seed: FlowView | null;
  clearSeed: () => void;
}

interface PSet {
  mode:
    | "list"
    | "numbers"
    | "null_payloads"
    | "char_blocks"
    | "bruteforce"
    | "dates"
    | "custom_iterator"
    | "char_frobber"
    | "username_gen";
  list: string;
  from: number;
  to: number;
  step: number;
  pad: number;
  nullCount: number;
  charBase: string;
  charFrom: number;
  charTo: number;
  charStep: number;
  bruteCharset: string;
  bruteMin: number;
  bruteMax: number;
  dateFrom: string;
  dateTo: string;
  dateFormat: string;
  dateStepDays: number;
  iterSeparator: string;
  iterSet1: string;
  iterSet2: string;
  frobberSource: string;
  userFirst: string;
  userLast: string;
  processors: Processor[];
  processorSteps: ProcessorStep[];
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

const newPSet = (list = ""): PSet => ({
  mode: "list",
  list,
  from: 1,
  to: 100,
  step: 1,
  pad: 0,
  nullCount: 50,
  charBase: "A",
  charFrom: 10,
  charTo: 100,
  charStep: 10,
  bruteCharset: "abcdefghijklmnopqrstuvwxyz0123456789",
  bruteMin: 1,
  bruteMax: 3,
  dateFrom: new Date().toISOString().slice(0, 10),
  dateTo: new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10),
  dateFormat: "YYYY-MM-DD",
  dateStepDays: 1,
  iterSeparator: ":",
  iterSet1: "admin\nuser",
  iterSet2: "123\n456",
  frobberSource: "session_token",
  userFirst: "Jane",
  userLast: "Doe",
  processors: [],
  processorSteps: [],
});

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

function toSpec(p: PSet): PayloadSpec {
  const processors = p.processors.length ? p.processors : undefined;
  const processorSteps = p.processorSteps.length ? p.processorSteps : undefined;
  if (p.mode === "numbers") {
    return {
      list: [],
      numbers: { from: p.from, to: p.to, step: p.step, pad: p.pad },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "custom_iterator") {
    return {
      list: [],
      iterator: {
        separator: p.iterSeparator,
        sets: [
          p.iterSet1.split("\n").filter((x) => x.length > 0),
          p.iterSet2.split("\n").filter((x) => x.length > 0),
        ],
      },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "char_frobber") {
    return { list: [], frobberSource: p.frobberSource, processors, processorSteps };
  }
  if (p.mode === "username_gen") {
    return {
      list: [],
      usernameGen: { first: p.userFirst, last: p.userLast },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "null_payloads") {
    return {
      list: [],
      nullCount: Math.max(1, Math.min(50000, p.nullCount || 50)),
      processors,
      processorSteps,
    };
  }
  if (p.mode === "char_blocks") {
    return {
      list: [],
      charBlocks: {
        char: p.charBase || "A",
        start: Math.max(0, p.charFrom),
        end: Math.max(p.charFrom, p.charTo),
        step: Math.max(1, p.charStep || 1),
      },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "bruteforce") {
    const chars = p.bruteCharset || "abcdefghijklmnopqrstuvwxyz";
    const minLen = Math.max(1, p.bruteMin || 1);
    const maxLen = Math.max(minLen, p.bruteMax || 3);
    return {
      list: [],
      bruteForce: { charset: chars, minLen, maxLen },
      processors,
      processorSteps,
    };
  }
  if (p.mode === "dates") {
    const today = new Date().toISOString().slice(0, 10);
    return {
      list: [],
      dates: {
        from: p.dateFrom || today,
        to: p.dateTo || today,
        format: p.dateFormat || "YYYY-MM-DD",
        stepDays: Math.max(1, p.dateStepDays || 1),
      },
      processors,
      processorSteps,
    };
  }
  return {
    list: p.list.split("\n").filter((x) => x.length > 0),
    processors,
    processorSteps,
  };
}

const ATTACKS: { value: AttackType; label: string; hint: string }[] = [
  { value: "sniper", label: "Sniper", hint: "one set, one position at a time" },
  { value: "battering_ram", label: "Battering ram", hint: "same payload in all positions" },
  { value: "pitchfork", label: "Pitchfork", hint: "sets advance in lockstep" },
  { value: "cluster_bomb", label: "Cluster bomb", hint: "every combination" },
];

type Layout = "stacked" | "side-by-side";
const LAYOUT_KEY = "vexar.intruder.layout";
const WIDE_WINDOW = "(min-width: 900px)";

function savedLayout(): Layout {
  try {
    if (localStorage.getItem(LAYOUT_KEY) === "stacked") return "stacked";
  } catch {}
  return "side-by-side";
}

function defaultPopoutRect(index: number) {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const w = Math.max(640, Math.min(1020, vw - 120));
  const h = Math.max(420, Math.min(640, vh - 110));
  const step = (index % 5) * 28;
  const x = Math.max(24, Math.min(vw - w - 24, 96 + step));
  const y = Math.max(48, Math.min(vh - h - 24, 68 + step));
  return { x, y, w, h };
}

export default function IntruderView({ seed, clearSeed }: Props) {
  const [layout, setLayout] = useState<Layout>(savedLayout);
  const [wide, setWide] = useState(() => window.matchMedia(WIDE_WINDOW).matches);
  const [workspaceTab, setWorkspaceTab] = useState<"setup" | number>("setup");
  const [rightTab, setRightTab] = useState<"payloads" | "settings">("payloads");
  const [secListsOpen, setSecListsOpen] = useState(false);
  const sideBySide = layout === "side-by-side" && wide;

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

  const [starting, setStarting] = useState(false);
  const [scheme, setScheme] = useState("https");
  const [template, setTemplate] = useState(
    "GET /?q=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n"
  );
  const [marker, setMarker] = useState("§");
  const requestTarget = useMemo(
    () => resolveIntruderRequest(template, marker || "§"),
    [template, marker]
  );
  const [type, setType] = useState<AttackType>("sniper");
  const [threads, setThreads] = useState(10);
  const [delayMs, setDelayMs] = useState(0);
  const [protocol, setProtocol] = useState("auto");
  const [redirectPolicy, setRedirectPolicy] = useState<RedirectPolicy>("never");
  const [maxRedirects, setMaxRedirects] = useState(10);
  const [retryRateLimit, setRetryRateLimit] = useState(false);
  const [includeBaseline, setIncludeBaseline] = useState(true);
  const [maxRequests, setMaxRequests] = useState(0);
  const [pools, setPools] = useState<ResourcePoolSpec[]>([]);
  const [poolId, setPoolId] = useState("");
  const [grep, setGrep] = useState("");
  const [extract, setExtract] = useState("");
  const [chainEnabled, setChainEnabled] = useState(false);
  const [chainTargetPos, setChainTargetPos] = useState(0);
  const [chainExtractIdx, setChainExtractIdx] = useState(0);
  const [chainInitialVal, setChainInitialVal] = useState("");
  const [payloadSets, setPayloadSets] = useState<PSet[]>([
    newPSet("admin\nroot\ntest\nguest"),
  ]);
  const [payloadSetIndex, setPayloadSetIndex] = useState(0);
  const [error, setError] = useState("");

  // Multi-run concurrent state + pop-out windows
  const [runs, setRuns] = useState<AttackRunState[]>([]);
  const topZRef = useRef(120);
  const runBufRef = useRef<Map<number, IntruderResult[]>>(new Map());
  const templateRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const nextZ = () => ++topZRef.current;

  const bringRunToFront = (runId: number) => {
    const z = nextZ();
    setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, z } : r)));
  };

  const legacy =
    marker === "FUZZ" ||
    (marker === "§" && !template.includes("§") && template.includes("FUZZ"));
  const activeMarker = legacy ? "FUZZ" : marker;
  const markerHits = activeMarker ? template.split(activeMarker).length - 1 : 0;
  const markerCount = legacy ? markerHits : Math.floor(markerHits / 2);
  const markerUnbalanced = !legacy && markerHits % 2 === 1;

  /** Wrap the current selection in a marker pair, or insert an empty pair at the cursor. */
  const markSelection = (selection?: { start: number; end: number }) => {
    const el = templateRef.current;
    if (!el || !marker) return;
    const { value } = el;
    const s = selection?.start ?? el.selectionStart;
    const e = selection?.end ?? el.selectionEnd;
    if (s == null || e == null) return;
    if (s === e) {
      el.setRangeText(marker + marker, s, e, "end");
      el.setSelectionRange(s + marker.length, s + marker.length);
      el.focus({ preventScroll: true });
      return;
    }
    const wrapped = marker + value.slice(s, e) + marker;
    el.setRangeText(wrapped, s, e, "end");
    el.focus({ preventScroll: true });
  };

  /** Strip every marker from the template while keeping the cursor at its exact logical character. */
  const clearMarkers = () => {
    if (!activeMarker) return;
    const el = templateRef.current;
    if (el) {
      const cur = el.value;
      const res = stripIntruderMarkersWithSelection(
        cur,
        activeMarker,
        el.selectionStart,
        el.selectionEnd
      );
      if (res.text !== cur) {
        el.setRangeText(res.text, 0, cur.length, "end");
      }
      el.setSelectionRange(res.start, res.end);
      el.focus({ preventScroll: true });
      setTemplate(res.text);
      return;
    }
    setTemplate((t) => t.split(activeMarker).join(""));
  };

  const editRequestFromClipboard = async (
    action: "copy" | "cut" | "paste",
    start: number,
    end: number
  ) => {
    const editor = templateRef.current;
    if (!editor) return;
    const text = editor.value;
    try {
      let replacement = "";
      if (action === "paste") {
        replacement = await (
          window.runtime?.ClipboardGetText?.() ?? navigator.clipboard.readText()
        );
      } else {
        const selected = text.slice(start, end);
        const copied = await window.runtime?.ClipboardSetText?.(selected);
        if (!copied && !(await copyText(selected))) throw new Error("Unable to copy.");
        if (action === "copy") return;
      }
      if (
        templateRef.current !== editor ||
        editor.value !== text ||
        editor.selectionStart !== start ||
        editor.selectionEnd !== end
      )
        return;
      editor.setRangeText(replacement, start, end, "end");
      setTemplate(editor.value);
    } catch {
      notify(
        action === "paste"
          ? "Clipboard access is unavailable. Use the editor’s paste shortcut."
          : "Clipboard copy failed.",
        "error"
      );
    }
  };

  const buildIntruderContextItems = (): ContextMenuItem[] => {
    const editor = templateRef.current;
    const start = editor?.selectionStart ?? 0;
    const end = editor?.selectionEnd ?? 0;
    return [
      {
        label: "Cut",
        disabled: start === end,
        onClick: () => void editRequestFromClipboard("cut", start, end),
      },
      {
        label: "Copy",
        icon: "copy",
        disabled: start === end,
        onClick: () => void editRequestFromClipboard("copy", start, end),
      },
      { label: "Paste", onClick: () => void editRequestFromClipboard("paste", start, end) },
      { label: "Select All", onClick: () => templateRef.current?.select() },
      { separator: true },
      {
        label: start === end ? `Insert Marker Pair (${marker}${marker})` : "Mark Selection",
        disabled: !marker,
        onClick: () => markSelection({ start, end }),
      },
      { label: "Clear Markers", disabled: markerHits === 0, onClick: clearMarkers },
      { separator: true },
      {
        label: "Use HTTP",
        icon: scheme === "http" ? "check" : "globe",
        disabled: scheme === "http",
        onClick: () => setScheme("http"),
      },
      {
        label: "Use HTTPS",
        icon: scheme === "https" ? "check" : "globe",
        disabled: scheme === "https",
        onClick: () => setScheme("https"),
      },
    ];
  };

  useEffect(() => {
    if (seed) {
      setWorkspaceTab("setup");
      setScheme(seed.scheme);
      setTemplate(seed.requestRaw);
      clearSeed();
    }
  }, [seed, clearSeed]);

  const applySavedConfig = (saved?: IntruderConfig) => {
    if (!saved?.template) return;
    setScheme(saved.scheme);
    setTemplate(saved.template);
    setMarker(saved.marker || "§");
    setType(saved.type);
    setThreads(saved.threads);
    setDelayMs(saved.delayMs);
    setGrep(saved.grepMatch);
    setExtract((saved.extractGreps || []).join("\n") || saved.extractGrep || "");
    if (saved.protocol) setProtocol(saved.protocol);
    if (saved.redirectPolicy) {
      setRedirectPolicy(saved.redirectPolicy);
    } else if (saved.followRedirects !== undefined) {
      setRedirectPolicy(saved.followRedirects ? "always" : "never");
    }
    if (saved.maxRedirects !== undefined && saved.maxRedirects > 0) setMaxRedirects(saved.maxRedirects);
    if (saved.retryOnRateLimit !== undefined) setRetryRateLimit(saved.retryOnRateLimit);
    if (saved.includeBaseline !== undefined) setIncludeBaseline(saved.includeBaseline);
    if (saved.maxRequests !== undefined) setMaxRequests(saved.maxRequests);
    if (saved.poolId !== undefined) setPoolId(saved.poolId || "");
    if (saved.specs?.length) setPayloadSets(saved.specs.map((spec) => specToPSet(spec, newPSet)));
  };

  useEffect(() => {
    let live = true;
    const hydrate = async (restoreConfig: boolean) => {
      try {
        const [session, backendRuns] = await Promise.all([
          api.getIntruderSession(),
          api.listIntruderRuns().catch(() => [] as IntruderRunMeta[]),
        ]);
        if (!live) return;
        if (restoreConfig) applySavedConfig(session.config);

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
                rect: defaultPopoutRect(idx),
              };
            })
          );
          if (live) setRuns(loadedRuns);
        } else if (session.total > 0 && session.config?.template) {
          const page = await api.getIntruderResultsPage(0, 500).catch(() => ({
            results: [],
            total: session.total,
          }));
          if (!live) return;
          const legacyMeta: IntruderRunMeta = {
            id: 0,
            seq: 1,
            name: "Attack #1 — Saved Session",
            status: session.status || "completed",
            total: session.total,
            planned: session.total,
            startedAt: Date.now(),
            config: session.config,
          };
          setRuns([
            {
              meta: legacyMeta,
              results: page.results || [],
              persistedTotal: session.total,
              loadingMore: false,
              viewMode: "docked",
              maximized: false,
              z: nextZ(),
              rect: defaultPopoutRect(0),
            },
          ]);
        } else {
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
      setPayloadSetIndex(0);
      setWorkspaceTab("setup");
      setRuns([]);
      void hydrate(true);
    });

    const offMcp = on("intruder:external-start", async () => {
      try {
        const [session, backendRuns] = await Promise.all([
          api.getIntruderSession(),
          api.listIntruderRuns().catch(() => [] as IntruderRunMeta[]),
        ]);
        applySavedConfig(session.config);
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
              rect: defaultPopoutRect(prev.length),
            },
          ];
        });
      } catch {}
    });

    return () => {
      live = false;
      offProj();
      offMcp();
    };
  }, []);

  useEffect(() => {
    const offR = on(
      "intruder:run:result",
      (ev: { runId: number; result: IntruderResult }) => {
        if (!ev || !ev.result) return;
        const list = runBufRef.current.get(ev.runId) || [];
        list.push(ev.result);
        runBufRef.current.set(ev.runId, list);
      }
    );

    const flushBuffers = () => {
      if (runBufRef.current.size === 0) return;
      const snapshot = new Map(runBufRef.current);
      runBufRef.current.clear();
      setRuns((prev) =>
        prev.map((run) => {
          const batch = snapshot.get(run.meta.id);
          if (!batch || batch.length === 0) return run;
          const byIndex = new Map(
            [...run.results, ...batch].map((item) => [item.index, item])
          );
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

    const offD = on(
      "intruder:run:done",
      (ev: { runId: number; total: number; status: string }) => {
        flushBuffers();
        if (!ev) return;
        setRuns((prev) =>
          prev.map((run) =>
            run.meta.id === ev.runId
              ? {
                  ...run,
                  persistedTotal: Math.max(run.persistedTotal, ev.total),
                  meta: {
                    ...run.meta,
                    status: ev.status || "completed",
                    total: Math.max(run.meta.total, ev.total),
                  },
                }
              : run
          )
        );
      }
    );

    const timer = setInterval(flushBuffers, 200);
    return () => {
      offR();
      offD();
      clearInterval(timer);
    };
  }, []);

  const multiSet = type === "pitchfork" || type === "cluster_bomb";
  const activeSetIndex = multiSet ? Math.min(payloadSetIndex, payloadSets.length - 1) : 0;
  const activeSet = payloadSets[activeSetIndex];

  const cfg = (): IntruderConfig | null => {
    if (requestTarget.error !== undefined) return null;
    const sets = multiSet ? payloadSets : payloadSets.slice(0, 1);
    const rawLines = extract
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    const extractRules: ExtractRule[] = rawLines.map((line, idx) => {
      if (line.startsWith("delim:")) {
        const parts = line.slice(6).split("||");
        return {
          name: `Extract ${idx + 1}`,
          type: "delim",
          startDelim: parts[0] || "",
          endDelim: parts[1] || "",
        };
      }
      return {
        name: `Extract ${idx + 1}`,
        type: "regex",
        regex: line,
      };
    });

    return {
      type,
      scheme,
      host: requestTarget.host,
      template: requestTarget.raw,
      marker,
      grepMatch: grep,
      extractGrep: extract,
      extractGreps: rawLines,
      extractRules,
      chaining: chainEnabled
        ? {
            enabled: true,
            extractIndex: chainExtractIdx,
            targetPos: chainTargetPos,
            initialValue: chainInitialVal,
          }
        : undefined,
      threads: chainEnabled ? 1 : threads,
      delayMs,
      protocol,
      followRedirects: redirectPolicy !== "never",
      redirectPolicy,
      maxRedirects,
      retryOnRateLimit: retryRateLimit,
      includeBaseline,
      maxRequests,
      poolId: poolId || undefined,
      payloads: [],
      specs: sets.map(toSpec),
    };
  };

  const start = async () => {
    const config = cfg();
    if (!config) return;
    setStarting(true);
    setError("");
    try {
      const meta = await api.startIntruderAttack(config);
      setRuns((prev) => [
        ...prev,
        {
          meta,
          results: [],
          persistedTotal: 0,
          loadingMore: false,
          viewMode: "popout",
          maximized: false,
          z: nextZ(),
          rect: defaultPopoutRect(prev.length),
        },
      ]);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    } finally {
      setStarting(false);
    }
  };

  const pauseRun = async (runId: number, paused: boolean) => {
    try {
      if (runId > 0) {
        await api.pauseIntruderRun(runId, paused);
      } else {
        await api.pauseIntruder(paused);
      }
      setRuns((prev) =>
        prev.map((r) =>
          r.meta.id === runId
            ? { ...r, meta: { ...r.meta, status: paused ? "paused" : "running" } }
            : r
        )
      );
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const stopRun = async (runId: number) => {
    try {
      if (runId > 0) {
        await api.stopIntruderRun(runId);
      } else {
        await api.stopIntruder();
      }
      setRuns((prev) =>
        prev.map((r) =>
          r.meta.id === runId ? { ...r, meta: { ...r.meta, status: "stopped" } } : r
        )
      );
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const closeRun = async (runId: number) => {
    try {
      if (runId > 0) await api.closeIntruderRun(runId);
    } catch {}
    runBufRef.current.delete(runId);
    setRuns((prev) => prev.filter((r) => r.meta.id !== runId));
    setWorkspaceTab((cur) => (cur === runId ? "setup" : cur));
  };

  const loadMoreRunResults = async (runId: number) => {
    const target = runs.find((r) => r.meta.id === runId);
    if (!target || target.loadingMore || target.results.length >= target.persistedTotal) return;
    setRuns((prev) =>
      prev.map((r) => (r.meta.id === runId ? { ...r, loadingMore: true } : r))
    );
    try {
      const page =
        runId > 0
          ? await api.getIntruderRunResultsPage(runId, target.results.length, 500)
          : await api.getIntruderResultsPage(target.results.length, 500);
      const nextRows = page.results || [];
      setRuns((prev) =>
        prev.map((r) => {
          if (r.meta.id !== runId) return r;
          const byIndex = new Map(
            [...r.results, ...nextRows].map((item) => [item.index, item])
          );
          return {
            ...r,
            loadingMore: false,
            persistedTotal: typeof page.total === "number" ? page.total : r.persistedTotal,
            results: [...byIndex.values()].sort((a, b) => a.index - b.index),
          };
        })
      );
    } catch (e: any) {
      setRuns((prev) =>
        prev.map((r) => (r.meta.id === runId ? { ...r, loadingMore: false } : r))
      );
      setError(String(e?.message ?? e));
    }
  };

  const startDragPopout = (runId: number, e: ReactMouseEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest("button")) return;
    const run = runs.find((r) => r.meta.id === runId);
    if (!run || run.maximized) return;
    e.preventDefault();
    bringRunToFront(runId);
    const startX = e.clientX;
    const startY = e.clientY;
    const originX = run.rect.x;
    const originY = run.rect.y;
    const onMove = (me: MouseEvent) => {
      const nextX = Math.max(8, Math.min(window.innerWidth - 260, originX + (me.clientX - startX)));
      const nextY = Math.max(36, Math.min(window.innerHeight - 120, originY + (me.clientY - startY)));
      setRuns((prev) =>
        prev.map((r) =>
          r.meta.id === runId ? { ...r, rect: { ...r.rect, x: nextX, y: nextY } } : r
        )
      );
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const patchSet = (i: number, p: Partial<PSet>) =>
    setPayloadSets((prev) => prev.map((s, j) => (j === i ? { ...s, ...p } : s)));
  const toggleProc = (i: number, proc: Processor) =>
    setPayloadSets((prev) =>
      prev.map((s, j) => {
        if (j !== i) return s;
        const has = s.processors.includes(proc);
        return {
          ...s,
          processors: has ? s.processors.filter((p) => p !== proc) : [...s.processors, proc],
        };
      })
    );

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
      notify("Failed to read clipboard: " + String(e?.message ?? e), "error");
    }
  };

  const handlePresetSelect = async (presetKey: string) => {
    if (!presetKey) return;
    try {
      const presets = await api.getIntruderWordlistPresets();
      if (presets && presets[presetKey]) {
        patchSet(activeSetIndex, { list: presets[presetKey].join("\n") });
        notify(
          `Loaded ${presets[presetKey].length} ${presetKey.replace(/_/g, " ")} payloads`,
          "ok"
        );
      }
    } catch (e: any) {
      notify("Failed to load preset: " + String(e?.message ?? e), "error");
    }
  };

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
        schemeHint={scheme}
        value={template}
        editable
        editorRef={templateRef}
        editLineEndings="lf"
        payloadMarkers={{ text: activeMarker, paired: !legacy }}
        onChange={setTemplate}
        extraContextItems={buildIntruderContextItems}
        editorAttributes={{
          "aria-describedby": requestTarget.error ? "intruder-request-error" : undefined,
        }}
        toolbarPrefix={
          <div className="row workbench-bar">
            <span className="pill mono" title="Right-click the editor to switch HTTP or HTTPS">
              {scheme.toUpperCase()}
            </span>
            <button
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => markSelection()}
              title="Wrap the selected text in markers, or insert a marker pair at the cursor"
              disabled={!marker}
            >
              Add §
            </button>
            <button
              onMouseDown={(e) => e.preventDefault()}
              onClick={clearMarkers}
              title="Remove every marker from the template"
              disabled={!marker || markerHits === 0}
            >
              Clear markers
            </button>
            <span
              className={markerUnbalanced ? "pill err-text" : "pill"}
              title={legacy ? "Legacy FUZZ markers" : undefined}
            >
              {!marker
                ? "No marker"
                : markerUnbalanced
                  ? "Unbalanced markers"
                  : `${markerCount} ${markerCount === 1 ? "position" : "positions"}`}
            </span>
          </div>
        }
      />
    </section>
  );

  const payloadsContent = (
    <div className="pane intruder-configuration intruder-setup-panel" tabIndex={0}>
      <section className="intruder-section col" aria-label="Payload sets">
        <div className="row workbench-bar">
          <h3>Payload Sets</h3>
          <span className="grow" />
          {multiSet && (
            <button
              onClick={() => {
                setPayloadSetIndex(payloadSets.length);
                setPayloadSets((sets) => [...sets, newPSet()]);
              }}
            >
              Add Set
            </button>
          )}
        </div>
        <div className="col intruder-payload-set">
          <div className="row workbench-bar">
            {multiSet && (
              <select
                aria-label="Active payload set"
                value={activeSetIndex}
                onChange={(e) => setPayloadSetIndex(Number(e.target.value))}
              >
                {payloadSets.map((_, index) => (
                  <option key={index} value={index}>
                    Set {index + 1} (Position {index + 1})
                  </option>
                ))}
              </select>
            )}
            <select
              aria-label={`Payload source for set ${activeSetIndex + 1}`}
              value={activeSet.mode}
              onChange={(e) => patchSet(activeSetIndex, { mode: e.target.value as PSet["mode"] })}
            >
              <option value="list">Text List (Custom & Presets)</option>
              <option value="numbers">Number Range</option>
              <option value="null_payloads">Null Payloads (Repeat Request)</option>
              <option value="char_blocks">Character Blocks (Fuzz / Overflow)</option>
              <option value="bruteforce">Brute Forcer (Permutations)</option>
              <option value="dates">Dates Sequence</option>
              <option value="custom_iterator">Custom Iterator</option>
              <option value="char_frobber">Character Frobber</option>
              <option value="username_gen">Username Generator</option>
            </select>
            <span className="grow" />
            {multiSet && payloadSets.length > 1 && (
              <button
                className="danger"
                onClick={() => {
                  setPayloadSets((sets) => sets.filter((_, index) => index !== activeSetIndex));
                  setPayloadSetIndex(Math.min(activeSetIndex, payloadSets.length - 2));
                }}
              >
                Remove Set
              </button>
            )}
          </div>
          {activeSet.mode === "list" ? (
            <>
              <div
                className="row workbench-bar"
                style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}
              >
                <select
                  aria-label="Preset wordlists"
                  defaultValue=""
                  onChange={(e) => {
                    void handlePresetSelect(e.target.value);
                    e.target.value = "";
                  }}
                >
                  <option value="" disabled>
                    Load Wordlist Preset...
                  </option>
                  <optgroup label="Injection & Polyglots (SecLists-Derived)">
                    <option value="sqli_auth_bypass">SQL Injection (Auth Bypass)</option>
                    <option value="sqli_polyglots">SQLi Polyglots & Time/Union Probes</option>
                    <option value="xss_basic">Cross-Site Scripting (Basic)</option>
                    <option value="xss_polyglots">XSS Polyglots & CSP/Attr Breakouts</option>
                    <option value="ssti_polyglots">SSTI Polyglots (Jinja2/Twig/SpEL)</option>
                    <option value="cmd_injection">Command Injection</option>
                    <option value="nosqli_payloads">NoSQL Injection (MongoDB Operators)</option>
                  </optgroup>
                  <optgroup label="Traversal, SSRF & Header Attacks">
                    <option value="path_traversal">Path Traversal (Linux & Win)</option>
                    <option value="lfi_wrapper_traversal">LFI, PHP Wrappers & Proc Traversal</option>
                    <option value="ssrf_internal">SSRF (Localhost & Basic Metadata)</option>
                    <option value="ssrf_cloud_metadata">SSRF Cloud Metadata & IP Bypasses</option>
                    <option value="open_redirect_bypasses">Open Redirect Bypasses</option>
                    <option value="crlf_header_injection">CRLF / Header Injection</option>
                  </optgroup>
                  <optgroup label="Auth, Params & API Fuzzing">
                    <option value="common_usernames">Top Usernames</option>
                    <option value="common_passwords">Top Passwords</option>
                    <option value="api_fuzz_params">API / IDOR Parameter Names</option>
                    <option value="json_fuzz">JSON Boundary & Type Fuzz</option>
                  </optgroup>
                </select>
                <button
                  type="button"
                  onClick={handleLoadFile}
                  title="Load wordlist from text or dictionary file"
                >
                  Load File...
                </button>
                <button
                  type="button"
                  className={secListsOpen ? "active" : ""}
                  onClick={() => setSecListsOpen((v) => !v)}
                  title="Browse local SecLists / wordlists directory"
                >
                  SecLists…
                </button>
                <input
                  type="file"
                  ref={fileInputRef}
                  style={{ display: "none" }}
                  accept=".txt,.lst,.dic,.csv"
                  onChange={onFileInputChange}
                />
                <button type="button" onClick={handlePasteClipboard} title="Paste from clipboard">
                  Paste
                </button>
                <button
                  type="button"
                  onClick={() => patchSet(activeSetIndex, { list: "" })}
                  disabled={!activeSet.list}
                  title="Clear payload list"
                >
                  Clear
                </button>
                <span className="grow" />
                <span className="dim mono">
                  {activeSet.list.split("\n").filter((x) => x.length > 0).length} payloads
                </span>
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
                placeholder="One value per line, or load a preset or custom file from the toolbar above"
                value={activeSet.list}
                onChange={(e) => patchSet(activeSetIndex, { list: e.target.value })}
              />
            </>
          ) : activeSet.mode === "numbers" ? (
            <div className="row workbench-bar wrap" style={{ gap: 10 }}>
              <label className="field">
                From
                <NumberStepper
                  ariaLabel="Range from"
                  value={activeSet.from}
                  onChange={(v) => patchSet(activeSetIndex, { from: v })}
                />
              </label>
              <label className="field">
                To
                <NumberStepper
                  ariaLabel="Range to"
                  value={activeSet.to}
                  onChange={(v) => patchSet(activeSetIndex, { to: v })}
                />
              </label>
              <label className="field">
                Step
                <NumberStepper
                  ariaLabel="Range step"
                  min={1}
                  value={activeSet.step}
                  onChange={(v) => patchSet(activeSetIndex, { step: v })}
                />
              </label>
              <label className="field">
                Pad
                <NumberStepper
                  ariaLabel="Zero pad width"
                  min={0}
                  max={20}
                  value={activeSet.pad}
                  onChange={(v) => patchSet(activeSetIndex, { pad: v })}
                />
              </label>
            </div>
          ) : activeSet.mode === "null_payloads" ? (
            <div className="row workbench-bar" style={{ alignItems: "center", gap: 12 }}>
              <label className="field">
                Generation Count
                <NumberStepper
                  ariaLabel="Null payloads count"
                  min={1}
                  max={10000}
                  value={activeSet.nullCount}
                  onChange={(v) => patchSet(activeSetIndex, { nullCount: v })}
                />
              </label>
              <span className="dim" style={{ fontSize: 11.5 }}>
                Generates {activeSet.nullCount} empty payloads.
              </span>
            </div>
          ) : activeSet.mode === "char_blocks" ? (
            <div className="row workbench-bar" style={{ gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <label className="field" style={{ width: 95 }}>
                Base String
                <input
                  type="text"
                  value={activeSet.charBase}
                  onChange={(e) => patchSet(activeSetIndex, { charBase: e.target.value })}
                />
              </label>
              <label className="field">
                From Length
                <NumberStepper
                  ariaLabel="Block min length"
                  min={1}
                  value={activeSet.charFrom}
                  onChange={(v) => patchSet(activeSetIndex, { charFrom: v })}
                />
              </label>
              <label className="field">
                To Length
                <NumberStepper
                  ariaLabel="Block max length"
                  min={1}
                  value={activeSet.charTo}
                  onChange={(v) => patchSet(activeSetIndex, { charTo: v })}
                />
              </label>
              <label className="field">
                Step
                <NumberStepper
                  ariaLabel="Block step"
                  min={1}
                  value={activeSet.charStep}
                  onChange={(v) => patchSet(activeSetIndex, { charStep: v })}
                />
              </label>
            </div>
          ) : activeSet.mode === "bruteforce" ? (
            <div className="row workbench-bar" style={{ gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <label className="field" style={{ flex: 1, minWidth: 200 }}>
                Character Set
                <input
                  type="text"
                  className="mono"
                  value={activeSet.bruteCharset}
                  onChange={(e) => patchSet(activeSetIndex, { bruteCharset: e.target.value })}
                />
              </label>
              <label className="field">
                Min Length
                <NumberStepper
                  ariaLabel="Min length"
                  min={1}
                  max={5}
                  value={activeSet.bruteMin}
                  onChange={(v) => patchSet(activeSetIndex, { bruteMin: v })}
                />
              </label>
              <label className="field">
                Max Length
                <NumberStepper
                  ariaLabel="Max length"
                  min={1}
                  max={5}
                  value={activeSet.bruteMax}
                  onChange={(v) => patchSet(activeSetIndex, { bruteMax: v })}
                />
              </label>
            </div>
          ) : activeSet.mode === "custom_iterator" ? (
            <div className="split-v" style={{ gap: 6 }}>
              <label className="field" style={{ width: 120 }}>
                Separator
                <input
                  className="mono"
                  value={activeSet.iterSeparator}
                  onChange={(e) => patchSet(activeSetIndex, { iterSeparator: e.target.value })}
                />
              </label>
              <div className="row" style={{ gap: 8 }}>
                <label className="field grow">
                  Position A
                  <textarea
                    rows={3}
                    className="mono pane"
                    value={activeSet.iterSet1}
                    onChange={(e) => patchSet(activeSetIndex, { iterSet1: e.target.value })}
                  />
                </label>
                <label className="field grow">
                  Position B
                  <textarea
                    rows={3}
                    className="mono pane"
                    value={activeSet.iterSet2}
                    onChange={(e) => patchSet(activeSetIndex, { iterSet2: e.target.value })}
                  />
                </label>
              </div>
            </div>
          ) : activeSet.mode === "char_frobber" ? (
            <div className="row workbench-bar">
              <label className="field grow">
                Base Value to Mutate Byte-by-Byte
                <input
                  className="mono"
                  value={activeSet.frobberSource}
                  onChange={(e) => patchSet(activeSetIndex, { frobberSource: e.target.value })}
                />
              </label>
            </div>
          ) : activeSet.mode === "username_gen" ? (
            <div className="row workbench-bar" style={{ gap: 8 }}>
              <label className="field grow">
                First Name
                <input
                  value={activeSet.userFirst}
                  onChange={(e) => patchSet(activeSetIndex, { userFirst: e.target.value })}
                />
              </label>
              <label className="field grow">
                Last Name
                <input
                  value={activeSet.userLast}
                  onChange={(e) => patchSet(activeSetIndex, { userLast: e.target.value })}
                />
              </label>
            </div>
          ) : (
            <div className="row workbench-bar" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <label className="field" style={{ width: 130 }}>
                From Date
                <input
                  type="date"
                  value={activeSet.dateFrom}
                  onChange={(e) => patchSet(activeSetIndex, { dateFrom: e.target.value })}
                />
              </label>
              <label className="field" style={{ width: 130 }}>
                To Date
                <input
                  type="date"
                  value={activeSet.dateTo}
                  onChange={(e) => patchSet(activeSetIndex, { dateTo: e.target.value })}
                />
              </label>
              <label className="field" style={{ width: 120 }}>
                Format
                <select
                  value={activeSet.dateFormat}
                  onChange={(e) => patchSet(activeSetIndex, { dateFormat: e.target.value })}
                >
                  <option value="YYYY-MM-DD">YYYY-MM-DD</option>
                  <option value="DD/MM/YYYY">DD/MM/YYYY</option>
                  <option value="MM/DD/YYYY">MM/DD/YYYY</option>
                </select>
              </label>
              <label className="field">
                Step (Days)
                <NumberStepper
                  ariaLabel="Date step days"
                  min={1}
                  value={activeSet.dateStepDays}
                  onChange={(v) => patchSet(activeSetIndex, { dateStepDays: v })}
                />
              </label>
            </div>
          )}
          <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
            <span className="dim">Processing</span>
            {ALL_PROCESSORS.map((proc) => (
              <label key={proc} className="row" style={{ gap: 3 }} title={`apply ${proc} to each payload`}>
                <input
                  type="checkbox"
                  checked={activeSet.processors.includes(proc)}
                  onChange={() => toggleProc(activeSetIndex, proc)}
                />
                <span className="dim">{proc}</span>
              </label>
            ))}
          </div>

          <div
            className="split-v"
            style={{ gap: 6, marginTop: 6, paddingTop: 6, borderTop: "1px solid var(--border)" }}
          >
            <div className="row" style={{ justifyContent: "space-between" }}>
              <span className="dim" style={{ fontSize: 11.5 }}>
                Ordered Processing Rules ({activeSet.processorSteps.length})
              </span>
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
              <div key={sIdx} className="row" style={{ gap: 6, alignItems: "center" }}>
                <select
                  value={st.op}
                  onChange={(e) => {
                    const next = activeSet.processorSteps.map((x, i) =>
                      i === sIdx ? { ...x, op: e.target.value as ProcessorStep["op"] } : x
                    );
                    patchSet(activeSetIndex, { processorSteps: next });
                  }}
                >
                  <option value="prefix">Add Prefix</option>
                  <option value="suffix">Add Suffix</option>
                  <option value="replace">Match &amp; Replace</option>
                  <option value="regex_replace">Regex Replace</option>
                  <option value="hmac_sha256">HMAC-SHA256</option>
                  <option value="skip_regex">Skip if Regex Matches</option>
                  <option value="url_key">URL Encode Key Chars</option>
                  <option value="url_all">URL Encode All Bytes</option>
                  <option value="base64">Base64 Encode</option>
                  <option value="sha256">SHA-256</option>
                </select>
                {["prefix", "suffix", "replace", "regex_replace", "hmac_sha256", "skip_regex"].includes(
                  st.op
                ) && (
                  <input
                    className="mono grow"
                    placeholder={
                      st.op === "hmac_sha256"
                        ? "HMAC secret"
                        : st.op === "skip_regex"
                          ? "Regex"
                          : "Pattern / text"
                    }
                    value={st.arg1 || ""}
                    onChange={(e) => {
                      const next = activeSet.processorSteps.map((x, i) =>
                        i === sIdx ? { ...x, arg1: e.target.value } : x
                      );
                      patchSet(activeSetIndex, { processorSteps: next });
                    }}
                  />
                )}
                {["replace", "regex_replace"].includes(st.op) && (
                  <input
                    className="mono grow"
                    placeholder="Replacement"
                    value={st.arg2 || ""}
                    onChange={(e) => {
                      const next = activeSet.processorSteps.map((x, i) =>
                        i === sIdx ? { ...x, arg2: e.target.value } : x
                      );
                      patchSet(activeSetIndex, { processorSteps: next });
                    }}
                  />
                )}
                <button
                  type="button"
                  disabled={sIdx === 0}
                  onClick={() => {
                    const copy = [...activeSet.processorSteps];
                    [copy[sIdx - 1], copy[sIdx]] = [copy[sIdx], copy[sIdx - 1]];
                    patchSet(activeSetIndex, { processorSteps: copy });
                  }}
                >
                  ↑
                </button>
                <button
                  type="button"
                  disabled={sIdx === activeSet.processorSteps.length - 1}
                  onClick={() => {
                    const copy = [...activeSet.processorSteps];
                    [copy[sIdx + 1], copy[sIdx]] = [copy[sIdx], copy[sIdx + 1]];
                    patchSet(activeSetIndex, { processorSteps: copy });
                  }}
                >
                  ↓
                </button>
                <button
                  type="button"
                  className="danger"
                  onClick={() =>
                    patchSet(activeSetIndex, {
                      processorSteps: activeSet.processorSteps.filter((_, i) => i !== sIdx),
                    })
                  }
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );

  const settingsContent = (
    <div
      className="pane intruder-configuration intruder-setup-panel intruder-settings-grid"
      tabIndex={0}
    >
      <section className="intruder-section col" aria-label="Execution">
        <h3>Execution</h3>
        <div className="row workbench-bar wrap">
          <label className="field grow">
            Attack Type
            <SelectMenu
              ariaLabel="Attack type"
              value={type}
              options={ATTACKS.map((a) => ({ value: a.value, label: `${a.label} — ${a.hint}` }))}
              onChange={(val) => setType(val as AttackType)}
            />
          </label>
          <label className="field">
            Threads
            <NumberStepper
              ariaLabel="Threads"
              min={1}
              max={100}
              value={threads}
              onChange={setThreads}
            />
          </label>
          <label className="field" title="Milliseconds between requests">
            Delay (ms)
            <NumberStepper
              ariaLabel="Delay ms"
              min={0}
              max={60000}
              step={25}
              value={delayMs}
              onChange={setDelayMs}
            />
          </label>
        </div>
        <label className="field intruder-marker-setting">
          Payload Marker
          <input
            value={marker}
            onChange={(e) => setMarker(e.target.value)}
            onBlur={() => {
              if (!marker) setMarker("§");
            }}
            spellCheck={false}
          />
        </label>
        <div className="row wrap" style={{ gap: 10 }}>
          <label className="field" style={{ minWidth: 165 }}>
            Wire Protocol
            <SelectMenu
              ariaLabel="Wire protocol"
              value={protocol}
              options={[
                { value: "auto", label: "Auto" },
                { value: "http1", label: "HTTP/1.1" },
                { value: "http2", label: "HTTP/2" },
                { value: "raw", label: "Raw Wire" },
                { value: "single_packet", label: "H2 Single-Packet Attack" },
              ]}
              onChange={(val) => {
                setProtocol(val);
                if (val === "http2" || val === "single_packet") {
                  setTemplate((prev) => setRequestHttpVersion(prev, "HTTP/2"));
                } else if (val === "http1" || val === "auto") {
                  setTemplate((prev) => setRequestHttpVersion(prev, "HTTP/1.1"));
                }
              }}
            />
          </label>
          <label className="field" style={{ minWidth: 145 }}>
            Redirect Policy
            <SelectMenu
              ariaLabel="Redirect policy"
              value={redirectPolicy}
              options={[
                { value: "never", label: "Manual / Off" },
                { value: "same-site", label: "Same-Site" },
                { value: "in-scope", label: "In-Scope" },
                { value: "always", label: "Always" },
              ]}
              onChange={(val) => setRedirectPolicy(val as RedirectPolicy)}
            />
          </label>
          <label className="field" style={{ minWidth: 175 }}>
            Resource Pool
            <SelectMenu
              ariaLabel="Resource pool"
              value={poolId}
              options={[
                { value: "", label: "Manual Threads/Delay" },
                ...pools.map((p) => ({ value: p.id, label: p.name })),
              ]}
              onChange={setPoolId}
            />
          </label>
          <label className="field" style={{ minWidth: 150 }}>
            Request Cap
            <SelectMenu
              ariaLabel="Request cap"
              value={String(maxRequests)}
              options={[
                { value: "0", label: "Default (20,000)" },
                { value: "100000", label: "100,000" },
                { value: "-1", label: "Unlimited Streaming" },
              ]}
              onChange={(val) => setMaxRequests(Number(val))}
            />
          </label>
        </div>
        <div className="row wrap" style={{ gap: 8 }}>
          <label className={`check-pill ${includeBaseline ? "checked" : ""}`}>
            <input
              type="checkbox"
              checked={includeBaseline}
              onChange={(e) => setIncludeBaseline(e.target.checked)}
            />
            <span>Baseline #0 Delta</span>
          </label>
          <label className={`check-pill ${retryRateLimit ? "checked" : ""}`}>
            <input
              type="checkbox"
              checked={retryRateLimit}
              onChange={(e) => setRetryRateLimit(e.target.checked)}
            />
            <span>Retry on 429 / 503</span>
          </label>
        </div>
      </section>

      <section className="intruder-section col" aria-label="Response analysis">
        <h3>Response Analysis</h3>
        <label className="field">
          Grep Match (regular expression)
          <input value={grep} onChange={(e) => setGrep(e.target.value)} />
        </label>
        <label className="field" title="First match (or capture group) is copied into the Extract column">
          Grep Extract (one expression per line: regex or delim:start||end)
          <textarea
            rows={3}
            value={extract}
            onChange={(e) => setExtract(e.target.value)}
            placeholder="Regex: item=([A-Za-z0-9]+) or Delimiter: delim:token=||&"
          />
        </label>
      </section>

      <section className="intruder-section col" aria-label="Recursive payload chaining">
        <h3>Recursive Payload Chaining</h3>
        <label
          className="field"
          style={{ flexDirection: "row", alignItems: "center", gap: 8, cursor: "pointer" }}
        >
          <input
            type="checkbox"
            checked={chainEnabled}
            onChange={(e) => setChainEnabled(e.target.checked)}
          />
          <span>
            Enable recursive chaining (feeds extracted token from response N into position of N+1)
          </span>
        </label>
        {chainEnabled && (
          <div className="row" style={{ gap: 10, marginTop: 6, flexWrap: "wrap" }}>
            <label className="field">
              Target Position (0-based)
              <NumberStepper
                ariaLabel="Target position"
                min={0}
                value={chainTargetPos}
                onChange={setChainTargetPos}
              />
            </label>
            <label className="field">
              Extract Rule (0-based)
              <NumberStepper
                ariaLabel="Extract rule index"
                min={0}
                value={chainExtractIdx}
                onChange={setChainExtractIdx}
              />
            </label>
            <label className="field" style={{ flex: 1, minWidth: 160 }}>
              Initial Seed Token
              <input
                type="text"
                placeholder="Optional initial token"
                value={chainInitialVal}
                onChange={(e) => setChainInitialVal(e.target.value)}
              />
            </label>
          </div>
        )}
      </section>
    </div>
  );

  const rightConfigPane = (
    <section className="split-v intruder-right-panel" aria-label="Payload sets and settings">
      <div className="msg-head row" style={{ gap: 8 }}>
        <div className="workbench-views" role="tablist" aria-label="Attack configuration">
          <button
            role="tab"
            aria-selected={rightTab === "payloads"}
            onClick={() => setRightTab("payloads")}
          >
            Payload Sets
          </button>
          <button
            role="tab"
            aria-selected={rightTab === "settings"}
            onClick={() => setRightTab("settings")}
          >
            Settings ({type} · {threads}T{delayMs > 0 ? ` · ${delayMs}ms` : ""})
          </button>
        </div>
        <span className="grow" />
        <span className="dim mono" style={{ fontSize: 11 }}>
          {markerCount} {markerCount === 1 ? "pos" : "pos"}
        </span>
      </div>
      <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
        {rightTab === "payloads" ? payloadsContent : settingsContent}
      </div>
    </section>
  );

  const activeRunningCount = runs.filter(
    (r) => r.meta.status === "running" || r.meta.status === "paused"
  ).length;
  const dockedRun =
    workspaceTab !== "setup" ? runs.find((r) => r.meta.id === workspaceTab) : undefined;
  const popoutRuns = runs.filter((r) => r.viewMode === "popout");

  return (
    <div className="split-v intruder-workspace">
      <div className="toolbar workbench-bar">
        <div className="workbench-views" role="tablist" aria-label="Intruder workspace">
          <button
            role="tab"
            aria-selected={workspaceTab === "setup"}
            onClick={() => setWorkspaceTab("setup")}
          >
            Setup
          </button>
          {runs.map((run) => {
            const isActive = workspaceTab === run.meta.id;
            const isRun = run.meta.status === "running" || run.meta.status === "paused";
            return (
              <div
                key={run.meta.id}
                className={`intruder-run-tab ${isActive ? "active" : ""}`}
              >
                <button
                  role="tab"
                  aria-selected={isActive}
                  onClick={() => {
                    if (run.viewMode === "popout") {
                      bringRunToFront(run.meta.id);
                    } else {
                      setWorkspaceTab(run.meta.id);
                    }
                  }}
                  title={`${run.meta.name} (${run.meta.status})`}
                >
                  <span
                    className={`intruder-run-dot ${isRun ? "live" : run.meta.status}`}
                  />
                  <span>#{run.meta.seq}</span>
                  <span className="dim mono" style={{ fontSize: 10.5 }}>
                    {run.results.length}/{run.meta.planned || "?"}
                  </span>
                </button>
                <button
                  type="button"
                  className="intruder-run-close"
                  aria-label={`Close ${run.meta.name}`}
                  title="Close attack results"
                  onClick={(e) => {
                    e.stopPropagation();
                    void closeRun(run.meta.id);
                  }}
                >
                  ×
                </button>
              </div>
            );
          })}
        </div>

        <span className="grow" />
        {activeRunningCount > 0 && (
          <span className="pill" style={{ color: "var(--accent)" }}>
            {activeRunningCount} active
          </span>
        )}
        <button
          disabled={starting || !!requestTarget.error}
          title={requestTarget.error || "Launch a new concurrent Intruder attack window"}
          className="primary"
          onClick={start}
        >
          {starting ? "Starting…" : "Start attack"}
        </button>
        {workspaceTab === "setup" && (
          <button
            className="intruder-layout-toggle"
            disabled={!wide}
            onClick={() => chooseLayout(sideBySide ? "stacked" : "side-by-side")}
            title={
              !wide
                ? "Side by Side is available in wider windows"
                : sideBySide
                  ? "Place Request above Configuration"
                  : "Place Request beside Configuration"
            }
          >
            <Icon name={sideBySide ? "layout" : "columns"} size={15} />
            {sideBySide ? "Top / Bottom" : "Side by Side"}
          </button>
        )}
      </div>

      {error && (
        <div className="workbench-feedback err-text" role="alert">
          {error}
        </div>
      )}

      {workspaceTab === "setup" ? (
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
      ) : dockedRun ? (
        <IntruderResultsView
          run={dockedRun.meta}
          results={dockedRun.results}
          persistedTotal={dockedRun.persistedTotal}
          loadingMore={dockedRun.loadingMore}
          storageKeyPrefix={`intruder.run.${dockedRun.meta.id}`}
          onPauseToggle={(p) => void pauseRun(dockedRun.meta.id, p)}
          onStop={() => void stopRun(dockedRun.meta.id)}
          onClearResults={() =>
            setRuns((prev) =>
              prev.map((r) =>
                r.meta.id === dockedRun.meta.id
                  ? { ...r, results: [], persistedTotal: 0 }
                  : r
              )
            )
          }
          onLoadMore={() => loadMoreRunResults(dockedRun.meta.id)}
          onPopoutToggle={() => {
            const z = nextZ();
            setRuns((prev) =>
              prev.map((r) =>
                r.meta.id === dockedRun.meta.id
                  ? { ...r, viewMode: "popout", z }
                  : r
              )
            );
            setWorkspaceTab("setup");
          }}
        />
      ) : null}

      {/* Pop-Out Attack Windows (Burp Suite style, supports simultaneous concurrent runs) */}
      {popoutRuns.map((run) => {
        const isRun = run.meta.status === "running" || run.meta.status === "paused";
        const paused = run.meta.status === "paused";
        return (
          <div
            key={run.meta.id}
            className={`intruder-attack-window ${run.maximized ? "maximized" : ""}`}
            style={
              run.maximized
                ? { zIndex: run.z }
                : {
                    zIndex: run.z,
                    left: run.rect.x,
                    top: run.rect.y,
                    width: run.rect.w,
                    height: run.rect.h,
                  }
            }
            onMouseDown={() => bringRunToFront(run.meta.id)}
          >
            <div
              className="intruder-attack-win-head"
              onMouseDown={(e) => startDragPopout(run.meta.id, e)}
            >
              <Icon name="zap" size={14} />
              <b className="intruder-attack-win-title">{run.meta.name}</b>
              <span className="dim mono" style={{ fontSize: 11 }}>
                {run.meta.config.type} · {run.meta.config.threads}T
                {run.meta.config.delayMs > 0 ? ` · ${run.meta.config.delayMs}ms` : ""}
              </span>
              <span className="grow" />
              {isRun && (
                <>
                  <button onClick={() => void pauseRun(run.meta.id, !paused)}>
                    {paused ? "Resume" : "Pause"}
                  </button>
                  <button className="danger" onClick={() => void stopRun(run.meta.id)}>
                    Stop
                  </button>
                </>
              )}
              <button
                onClick={() => {
                  setRuns((prev) =>
                    prev.map((r) =>
                      r.meta.id === run.meta.id ? { ...r, viewMode: "docked" } : r
                    )
                  );
                  setWorkspaceTab(run.meta.id);
                }}
                title="Dock into Intruder tab"
              >
                Dock
              </button>
              <button
                onClick={() =>
                  setRuns((prev) =>
                    prev.map((r) =>
                      r.meta.id === run.meta.id
                        ? { ...r, maximized: !r.maximized }
                        : r
                    )
                  )
                }
                title={run.maximized ? "Restore size" : "Maximize"}
              >
                {run.maximized ? "❐" : "□"}
              </button>
              <button
                className="danger"
                onClick={() => void closeRun(run.meta.id)}
                title="Close attack window"
              >
                ✕
              </button>
            </div>
            <div className="intruder-attack-win-body">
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
                    prev.map((r) =>
                      r.meta.id === run.meta.id
                        ? { ...r, results: [], persistedTotal: 0 }
                        : r
                    )
                  )
                }
                onLoadMore={() => loadMoreRunResults(run.meta.id)}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
