import { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import RawMessage from "./RawMessage";
import Icon from "./Icon";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import SelectMenu from "./SelectMenu";
import NumberStepper from "./NumberStepper";
import {
  autoMarkIntruderTemplate,
  detectValueRangeAtCursor,
  findEnclosingMarkerRange,
  resolveIntruderRequest,
  stripIntruderMarkersWithSelection,
} from "../lib/intruderRequest.js";
import { specToPSet } from "../lib/intruderSpec.js";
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
  PayloadSpec,
  Processor,
  ProcessorStep,
  downloadFile,
  copyText,
} from "../lib/api";

interface Props {
  // A flow sent from History to seed the template/target.
  seed: FlowView | null;
  clearSeed: () => void;
}

// PSet is the editor state for one payload set: either a literal list or a
// generated numeric range, plus optional processors applied to each value.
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
    return { list: [], numbers: { from: p.from, to: p.to, step: p.step, pad: p.pad }, processors, processorSteps };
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
    return { list: [], usernameGen: { first: p.userFirst, last: p.userLast }, processors, processorSteps };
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

const RESULT_PAGE_SIZE = 200;
const MESSAGE_VIEWS = [
  ["request", "Request"],
  ["response", "Response"],
  ["split", "Side by Side"],
] as const;
type SortColumn = "index" | "statusCode" | "length" | "durationMs";

type Layout = "stacked" | "side-by-side";
const SETUP_TABS = [
  { id: "request", label: "Request" },
  { id: "payloads", label: "Payload Sets" },
  { id: "settings", label: "Settings" },
] as const;
type SetupPanel = (typeof SETUP_TABS)[number]["id"];

const LAYOUT_KEY = "vexar.intruder.layout";
const WIDE_WINDOW = "(min-width: 900px)";

function savedLayout(): Layout {
  try {
    if (localStorage.getItem(LAYOUT_KEY) === "side-by-side") return "side-by-side";
  } catch {}
  return "stacked";
}

export default function IntruderView({ seed, clearSeed }: Props) {
  const [layout, setLayout] = useState<Layout>(savedLayout);
  const [wide, setWide] = useState(() => window.matchMedia(WIDE_WINDOW).matches);
  const [setup, setSetup] = useState<SetupPanel>("request");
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
    try { localStorage.setItem(LAYOUT_KEY, next); } catch {}
  };

  const [starting, setStarting] = useState(false);
  const inspection = useRef(0);
  const [scheme, setScheme] = useState("https");
  const [template, setTemplate] = useState(
    "GET /?q=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n"
  );
  const [marker, setMarker] = useState("§");
  const [requestMenu, setRequestMenu] = useState<{ x: number; y: number; start: number; end: number } | null>(null);
  const requestTarget = useMemo(() => resolveIntruderRequest(template, marker || "§"), [template, marker]);
  const [type, setType] = useState<AttackType>("sniper");
  const [threads, setThreads] = useState(10);
  const [delayMs, setDelayMs] = useState(0);
  const [protocol, setProtocol] = useState("auto");
  const [followRedirects, setFollowRedirects] = useState(false);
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
  const [running, setRunning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [results, setResults] = useState<IntruderResult[]>([]);
  const [persistedTotal, setPersistedTotal] = useState(0);
  const [loadingMoreResults, setLoadingMoreResults] = useState(false);
  const [error, setError] = useState("");
  const [resultFilter, setResultFilter] = useState<"all" | "matched" | "errors" | "changed">("all");
  const [resultFiltersOpen, setResultFiltersOpen] = useState(false);
  const [payloadQuery, setPayloadQuery] = useState("");
  const [statusMin, setStatusMin] = useState("");
  const [statusMax, setStatusMax] = useState("");
  const [lengthMin, setLengthMin] = useState("");
  const [lengthMax, setLengthMax] = useState("");
  const [timeMin, setTimeMin] = useState("");
  const [timeMax, setTimeMax] = useState("");
  const [resultSort, setResultSort] = useState<{ column: SortColumn; descending: boolean }>({ column: "index", descending: false });
  const [clusterFilter, setClusterFilter] = useState("all");
  const [resultPage, setResultPage] = useState(0);
  const [messageView, setMessageView] = useState<(typeof MESSAGE_VIEWS)[number][0]>("response");
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<FlowView | null>(null);
  const [selectedError, setSelectedError] = useState("");
  const bufRef = useRef<IntruderResult[]>([]);
  const templateRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Live position count: a position is the text between two § markers. Old
  // templates saved with the FUZZ keyword keep the keyword semantics (one
  // occurrence per position, no base value) when no § appears at all.
  const legacy =
    marker === "FUZZ" ||
    (marker === "§" && !template.includes("§") && template.includes("FUZZ"));
  const activeMarker = legacy ? "FUZZ" : marker;
  const markerHits = activeMarker
    ? template.split(activeMarker).length - 1
    : 0;
  const markerCount = legacy ? markerHits : Math.floor(markerHits / 2);
  const markerUnbalanced = !legacy && markerHits % 2 === 1;

  /** Wrap selection, or intelligently detect the value under the cursor (toggling existing enclosing markers). */
  const markSelection = (selection?: { start: number; end: number }) => {
    const el = templateRef.current;
    if (!el || !marker) return;
    const { value } = el;
    const s = selection?.start ?? el.selectionStart;
    const e = selection?.end ?? el.selectionEnd;
    if (s == null || e == null) return;

    if (s === e) {
      if (!legacy) {
        const existing = findEnclosingMarkerRange(value, s, marker);
        if (existing) {
          const inner = value.slice(existing.innerStart, existing.innerEnd);
          const nextCursor = Math.max(
            existing.openStart,
            Math.min(s - marker.length, existing.openStart + inner.length)
          );
          el.setRangeText(inner, existing.openStart, existing.closeEnd, "end");
          el.setSelectionRange(nextCursor, nextCursor);
          el.focus({ preventScroll: true });
          return;
        }
        const detected = detectValueRangeAtCursor(value, s);
        if (detected) {
          const wrapped = marker + value.slice(detected.start, detected.end) + marker;
          el.setRangeText(wrapped, detected.start, detected.end, "end");
          el.setSelectionRange(detected.start + wrapped.length, detected.start + wrapped.length);
          el.focus({ preventScroll: true });
          return;
        }
      }
      el.setRangeText(marker + marker, s, e, "end");
      el.setSelectionRange(s + marker.length, s + marker.length);
      el.focus({ preventScroll: true });
      return;
    }

    const slice = value.slice(s, e);
    if (!legacy && slice.startsWith(marker) && slice.endsWith(marker) && slice.length >= marker.length * 2) {
      const inner = slice.slice(marker.length, slice.length - marker.length);
      el.setRangeText(inner, s, e, "select");
      el.focus({ preventScroll: true });
      return;
    }
    const wrapped = marker + slice + marker;
    el.setRangeText(wrapped, s, e, "end");
    el.setSelectionRange(s + marker.length, s + marker.length + slice.length);
    el.focus({ preventScroll: true });
  };

  /** Burp-style automatic marker placement across query, cookies, auth, and body parameters. */
  const autoDetectMarkers = () => {
    const m = legacy ? "§" : marker || "§";
    if (!marker) setMarker("§");
    const base = templateRef.current?.value ?? template;
    const { raw, count } = autoMarkIntruderTemplate(base, m);
    if (count === 0) {
      notify("No dynamic query, cookie, header, or body parameters detected automatically. Highlight any text and click Add §.", "info");
      return;
    }
    const el = templateRef.current;
    if (el) {
      const { value, selectionStart, selectionEnd } = el;
      const deltaEstimate = raw.length - value.length;
      el.setRangeText(raw, 0, value.length, "end");
      const nextPos = Math.max(0, Math.min(selectionStart + (selectionStart > 0 ? Math.max(0, deltaEstimate) : 0), raw.length));
      if (selectionStart === selectionEnd && selectionStart < value.length) {
        el.setSelectionRange(selectionStart, selectionStart);
      } else {
        el.setSelectionRange(nextPos, nextPos);
      }
      el.focus({ preventScroll: true });
    }
    setTemplate(raw);
    notify(`Auto-marked ${count} payload ${count === 1 ? "position" : "positions"}.`, "ok");
  };

  /** Strip every marker from the template while keeping the cursor at its exact logical character. */
  const clearMarkers = () => {
    if (!activeMarker) return;
    const el = templateRef.current;
    if (el) {
      const cur = el.value;
      const res = stripIntruderMarkersWithSelection(cur, activeMarker, el.selectionStart, el.selectionEnd);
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

  const openRequestMenu = (x: number, y: number) => {
    const editor = templateRef.current;
    if (editor) setRequestMenu({ x, y, start: editor.selectionStart, end: editor.selectionEnd });
  };

  const closeRequestMenu = () => {
    setRequestMenu(null);
    templateRef.current?.focus({ preventScroll: true });
  };

  const editRequestFromClipboard = async (action: "copy" | "cut" | "paste") => {
    const editor = templateRef.current;
    if (!editor || !requestMenu) return;
    const { start, end } = requestMenu;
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
      if (templateRef.current !== editor || editor.value !== text ||
          editor.selectionStart !== start || editor.selectionEnd !== end) return;
      editor.setRangeText(replacement, start, end, "end");
      setTemplate(editor.value);
    } catch {
      notify(action === "paste" ? "Clipboard access is unavailable. Use the editor’s paste shortcut." : "Clipboard copy failed.", "error");
    }
  };

  const requestMenuItems: ContextMenuItem[] = requestMenu ? [
    { label: "Cut", disabled: requestMenu.start === requestMenu.end, onClick: () => void editRequestFromClipboard("cut") },
    { label: "Copy", icon: "copy", disabled: requestMenu.start === requestMenu.end, onClick: () => void editRequestFromClipboard("copy") },
    { label: "Paste", onClick: () => void editRequestFromClipboard("paste") },
    { label: "Select All", onClick: () => templateRef.current?.select() },
    { separator: true },
    { label: requestMenu.start === requestMenu.end ? "Smart Mark Parameter / Insert Pair" : "Mark Selection", disabled: !marker, onClick: () => markSelection(requestMenu) },
    { label: "Auto § (Detect All Parameters)", onClick: autoDetectMarkers },
    { label: "Clear Markers", disabled: markerHits === 0, onClick: clearMarkers },
    { separator: true },
    { label: "Use HTTP", icon: scheme === "http" ? "check" : "globe", disabled: scheme === "http", onClick: () => setScheme("http") },
    { label: "Use HTTPS", icon: scheme === "https" ? "check" : "globe", disabled: scheme === "https", onClick: () => setScheme("https") },
  ] : [];

  useEffect(() => {
    if (seed) {
      setSetup("request");
      setScheme(seed.scheme);
      const m = marker || "§";
      if (!seed.requestRaw.includes(m) && !seed.requestRaw.includes("FUZZ")) {
        const auto = autoMarkIntruderTemplate(seed.requestRaw, m);
        setTemplate(auto.count > 0 ? auto.raw : seed.requestRaw);
        if (auto.count > 0) {
          notify(`Auto-marked ${auto.count} payload ${auto.count === 1 ? "position" : "positions"}.`, "ok");
        }
      } else {
        setTemplate(seed.requestRaw);
      }
      clearSeed();
    }
  }, [seed, clearSeed]);

  useEffect(() => {
    let live = true;
    let hydration = 0;
    const hydrate = async (restoreConfig: boolean, replaceResults = false) => {
      const request = ++hydration;
      try {
        const session = await api.getIntruderSession();
        if (!live || request !== hydration) return;
        const saved = session.config;
        if (restoreConfig && saved?.template) {
          setScheme(saved.scheme); setTemplate(saved.template); setMarker(saved.marker || "§");
          setType(saved.type); setThreads(saved.threads); setDelayMs(saved.delayMs); setGrep(saved.grepMatch);
          setExtract((saved.extractGreps || []).join("\n") || saved.extractGrep || "");
          if (saved.protocol) setProtocol(saved.protocol);
          if (saved.followRedirects !== undefined) setFollowRedirects(saved.followRedirects);
          if (saved.retryOnRateLimit !== undefined) setRetryRateLimit(saved.retryOnRateLimit);
          if (saved.includeBaseline !== undefined) setIncludeBaseline(saved.includeBaseline);
          if (saved.maxRequests !== undefined) setMaxRequests(saved.maxRequests);
          if (saved.poolId !== undefined) setPoolId(saved.poolId || "");
          if (saved.specs?.length) setPayloadSets(saved.specs.map((spec) => specToPSet(spec, newPSet)));
        }
        setRunning(session.status === "running" || session.status === "paused");
        setPaused(session.status === "paused");
        setPersistedTotal(session.total || 0);
        let loaded: IntruderResult[] = [];
        if (session.total > 0 && live && request === hydration) {
          const page = await api.getIntruderResultsPage(0, 500);
          loaded = page.results || [];
        }
        if (live && request === hydration) setResults((current) => {
          const byIndex = new Map([...loaded, ...(replaceResults ? [] : current)].map((item) => [item.index, item]));
          return [...byIndex.values()].sort((a, b) => a.index - b.index);
        });
      } catch (e) { if (live && request === hydration) setError(String((e as any)?.message ?? e)); }
    };
    hydrate(!seed);
    api.getResourcePools().then(setPools).catch(() => {});
    const off = on("project:loaded", () => {
      bufRef.current = [];
      setPayloadSetIndex(0);
      setSetup("request");
      setResults([]);
      closeInspection();
      void hydrate(true, true);
    });
    const offMcp = on("intruder:external-start", () => {
      bufRef.current = [];
      setPayloadSetIndex(0);
      setSetup("request");
      setResults([]);
      closeInspection();
      setResultPage(0);
      void hydrate(true, true);
    });
    return () => { live = false; off(); offMcp(); };
  }, []);

  useEffect(() => {
    const offR = on("intruder:result", (r: IntruderResult) => {
      bufRef.current.push(r);
    });
    const offD = on("intruder:done", () => {
      // Take the batch now: the updater runs later, after the reset below.
      const batch = bufRef.current;
      bufRef.current = [];
      setResults((prev) =>
        [...prev, ...batch].sort((a, b) => a.index - b.index)
      );
      setRunning(false);
      setPaused(false);
    });
    // Flush the buffer periodically so a large attack stays responsive.
    const timer = setInterval(() => {
      if (bufRef.current.length) {
        const batch = bufRef.current;
        bufRef.current = [];
        setResults((prev) =>
          [...prev, ...batch].sort((a, b) => a.index - b.index)
        );
      }
    }, 250);
    return () => {
      offR();
      offD();
      clearInterval(timer);
    };
  }, []);

  const cfg = (): IntruderConfig | null => {
    if (requestTarget.error !== undefined) return null;
    const sets = multiSet ? payloadSets : payloadSets.slice(0, 1);
    const rawLines = extract.split("\n").map((line) => line.trim()).filter(Boolean);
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
      chaining: chainEnabled ? {
        enabled: true,
        extractIndex: chainExtractIdx,
        targetPos: chainTargetPos,
        initialValue: chainInitialVal,
      } : undefined,
      threads: chainEnabled ? 1 : threads,
      delayMs,
      protocol,
      followRedirects,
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
    setResults([]);
    setPersistedTotal(0);
    closeInspection();
    setResultPage(0);
    bufRef.current = [];
    // Set before awaiting: a short attack can emit "intruder:done" before the call returns.
    setRunning(true);
    setPaused(false);
    try {
      await api.startIntruder(config);
      setSetup("request");
    } catch (e: any) {
      setRunning(false);
      setError(String(e?.message ?? e));
    } finally {
      setStarting(false);
    }
  };

  const loadMorePersistedResults = async () => {
    if (loadingMoreResults || results.length >= persistedTotal) return;
    setLoadingMoreResults(true);
    try {
      const page = await api.getIntruderResultsPage(results.length, 500);
      const nextRows = page.results || [];
      if (typeof page.total === "number") setPersistedTotal(page.total);
      if (nextRows.length > 0) {
        setResults((current) => {
          const byIndex = new Map([...current, ...nextRows].map((item) => [item.index, item]));
          return [...byIndex.values()].sort((a, b) => a.index - b.index);
        });
      }
    } catch (e: any) {
      setError(String(e?.message ?? e));
    } finally {
      setLoadingMoreResults(false);
    }
  };

  const stop = async () => {
    try {
      await api.stopIntruder();
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
    setRunning(false);
    setPaused(false);
  };

  const pause = async () => {
    try {
      await api.pauseIntruder(true);
      setPaused(true);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const resume = async () => {
    try {
      await api.pauseIntruder(false);
      setPaused(false);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    }
  };

  const multiSet = type === "pitchfork" || type === "cluster_bomb";
  const activeSetIndex = multiSet ? Math.min(payloadSetIndex, payloadSets.length - 1) : 0;
  const activeSet = payloadSets[activeSetIndex];
  const responseGroups = useMemo(() => {
    const groups = new Map<string, number>();
    for (const result of results) {
      const key = `${result.error ? "ERR" : result.statusCode}:${result.length}`;
      groups.set(key, (groups.get(key) || 0) + 1);
    }
    return groups;
  }, [results]);
  const commonGroups = useMemo(() => [...responseGroups.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12), [responseGroups]);
  const displayedGroups = useMemo(() => {
    const selectedKey = clusterFilter.startsWith("group:") ? clusterFilter.slice(6) : "";
    return selectedKey && responseGroups.has(selectedKey) && !commonGroups.some(([key]) => key === selectedKey)
      ? [...commonGroups, [selectedKey, responseGroups.get(selectedKey)!] as [string, number]]
      : commonGroups;
  }, [commonGroups, responseGroups, clusterFilter]);
  const rareResults = useMemo(() => results.filter((r) => (responseGroups.get(`${r.error ? "ERR" : r.statusCode}:${r.length}`) || 0) <= 2).length, [results, responseGroups]);
  const shownResults = useMemo(() => {
    const within = (value: number, min: string, max: string) =>
      (min === "" || !Number.isFinite(Number(min)) || value >= Number(min)) &&
      (max === "" || !Number.isFinite(Number(max)) || value <= Number(max));
    const filtered = results.filter((r) => {
      if (resultFilter === "matched" && !r.matched) return false;
      if (resultFilter === "errors" && !r.error && r.statusCode < 400) return false;
      if (resultFilter === "changed" && r.statusCode === results[0]?.statusCode && r.length === results[0]?.length) return false;
      const group = `${r.error ? "ERR" : r.statusCode}:${r.length}`;
      if (clusterFilter === "rare" && (responseGroups.get(group) || 0) > 2) return false;
      if (clusterFilter.startsWith("group:") && group !== clusterFilter.slice(6)) return false;
      return r.payloads.join(" ").toLowerCase().includes(payloadQuery.trim().toLowerCase()) &&
        within(r.statusCode, statusMin, statusMax) &&
        within(r.length, lengthMin, lengthMax) &&
        within(r.durationMs, timeMin, timeMax);
    });
    const { column, descending } = resultSort;
    return filtered.sort((a, b) => {
      const difference = a[column] - b[column];
      return (descending ? -difference : difference) || a.index - b.index;
    });
  }, [results, resultFilter, clusterFilter, responseGroups, payloadQuery, statusMin, statusMax, lengthMin, lengthMax, timeMin, timeMax, resultSort]);
  const showExtract = !!extract || results.some((row) => row.extracted || row.extractedValues?.length);
  const resultPageCount = Math.max(1, Math.ceil(shownResults.length / RESULT_PAGE_SIZE));
  const currentResultPage = Math.min(resultPage, resultPageCount - 1);
  const pageResults = useMemo(() => shownResults.slice(currentResultPage * RESULT_PAGE_SIZE, (currentResultPage + 1) * RESULT_PAGE_SIZE), [shownResults, currentResultPage]);
  useEffect(() => setResultPage(0), [resultFilter, clusterFilter, payloadQuery, statusMin, statusMax, lengthMin, lengthMax, timeMin, timeMax, resultSort]);

  function closeInspection() {
    inspection.current++;
    setSelectedIndex(null);
    setSelectedFlow(null);
    setSelectedError("");
  }

  const inspectResult = async (index: number) => {
    const request = ++inspection.current;
    setSelectedIndex(index);
    setSelectedFlow(null);
    setSelectedError("");
    try {
      const flow = await api.getIntruderFlow(index);
      if (request === inspection.current) setSelectedFlow(flow);
    } catch (e: any) {
      if (request === inspection.current) setSelectedError(String(e?.message ?? e));
    }
  };

  const selectedResult = results.find((result) => result.index === selectedIndex);
  const selectedRow = shownResults.findIndex((result) => result.index === selectedIndex);
  const previousResult = selectedRow > 0 ? shownResults[selectedRow - 1] : undefined;
  const nextResult = selectedRow >= 0 ? shownResults[selectedRow + 1] : undefined;
  const moveInspection = (row: number) => {
    const result = shownResults[row];
    if (!result) return;
    setResultPage(Math.floor(row / RESULT_PAGE_SIZE));
    void inspectResult(result.index);
  };

  const sortHeader = (column: SortColumn, label: string) => {
    const active = resultSort.column === column;
    const direction = resultSort.descending ? "descending" : "ascending";
    return (
      <th scope="col" aria-sort={active ? direction : undefined} className="intruder-sort-header">
        <button onClick={() => setResultSort({ column, descending: active && !resultSort.descending })}>
          {label}{active && <span aria-hidden="true">{resultSort.descending ? "↓" : "↑"}</span>}
        </button>
      </th>
    );
  };

  const exportResults = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const columns = ["index", "payloads", "status", "length", "durationMs", "matched", "extracted", "error"];
    const lines = shownResults.map((r) => [r.index, r.payloads.join(" | "), r.statusCode, r.length,
      r.durationMs, r.matched, r.extractedValues?.join(" | ") || r.extracted || "", r.error ?? ""].map(quote).join(","));
    downloadFile(`vexar-intruder-${Date.now()}.csv`, [columns.join(","), ...lines].join("\n"), "text/csv");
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
          processors: has
            ? s.processors.filter((p) => p !== proc)
            : [...s.processors, proc],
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
    } catch {
      // Fall back to hidden file input
    }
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
        notify(`Loaded ${presets[presetKey].length} ${presetKey.replace(/_/g, " ")} payloads`, "ok");
      }
    } catch (e: any) {
      notify("Failed to load preset: " + String(e?.message ?? e), "error");
    }
  };

  const requestPane = (
    <section className="split-v intruder-setup-panel" role="tabpanel" id="intruder-setup-request"
      aria-labelledby="intruder-tab-request" hidden={setup !== "request"}>
      {requestTarget.error && <div className="workbench-feedback err-text" id="intruder-request-error" role="status">{requestTarget.error}</div>}
      <RawMessage
        title="Request Template"
        value={template}
        editable
        alwaysColor
        editorRef={templateRef}
        editLineEndings="lf"
        payloadMarkers={{ text: activeMarker, paired: !legacy }}
        onChange={setTemplate}
        editorAttributes={{
          "aria-describedby": requestTarget.error ? "intruder-request-error" : undefined,
          onContextMenu: (event) => {
            event.preventDefault();
            openRequestMenu(event.clientX, event.clientY);
          },
          onKeyDown: (event) => {
            if (event.key !== "ContextMenu" && !(event.shiftKey && event.key === "F10")) return;
            event.preventDefault();
            const rect = event.currentTarget.getBoundingClientRect();
            openRequestMenu(rect.left + 12, rect.top + 12);
          },
        }}
        toolbarPrefix={(
          <div className="row workbench-bar">
            <span className="pill mono" title="Right-click the editor to switch HTTP or HTTPS">{scheme.toUpperCase()}</span>
            <button
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => markSelection()}
              title="Wrap selected text, auto-detect the parameter value under your cursor, or toggle an existing marker"
              disabled={!marker}
            >
              Add §
            </button>
            <button
              onMouseDown={(e) => e.preventDefault()}
              onClick={autoDetectMarkers}
              title="Automatically detect and mark query, cookie, header, and body parameters (Burp Auto § style)"
            >
              Auto §
            </button>
            <button
              onMouseDown={(e) => e.preventDefault()}
              onClick={clearMarkers}
              title="Remove every marker from the template"
              disabled={!marker || markerHits === 0}
            >
              Clear markers
            </button>
            <span className={markerUnbalanced ? "pill err-text" : "pill"} title={legacy ? "Legacy FUZZ markers" : undefined}>
              {!marker ? "No marker" : markerUnbalanced ? "Unbalanced markers" : `${markerCount} ${markerCount === 1 ? "position" : "positions"}`}
            </span>
          </div>
        )}
      />
      {requestMenu && <ContextMenu keyboard x={requestMenu.x} y={requestMenu.y} onClose={closeRequestMenu} items={requestMenuItems} />}
    </section>
  );

  const resultsPane = (
    <section className="split-v intruder-results" aria-label="Intruder results">
      <div className="toolbar workbench-bar">
        <b>Results</b>
        <span className="dim">
          {shownResults.length.toLocaleString()} of {results.length.toLocaleString()}
          {persistedTotal > results.length ? ` (${persistedTotal.toLocaleString()} saved)` : ""}
        </span>
        {persistedTotal > results.length && !running && (
          <button
            onClick={loadMorePersistedResults}
            disabled={loadingMoreResults}
            title="Load next 500 saved results from project session"
          >
            {loadingMoreResults ? "Loading…" : "Load +500"}
          </button>
        )}
        {results.length > 0 && <span className="dim intruder-response-groups" title="Groups use exact response status and wire body length">{responseGroups.size} response groups</span>}
        {resultPageCount > 1 && <div className="row" style={{ gap: 4 }}>
          <button aria-label="Previous result page" disabled={currentResultPage === 0} onClick={() => setResultPage(currentResultPage - 1)}>‹</button>
          <span className="dim mono">{currentResultPage + 1} / {resultPageCount}</span>
          <button aria-label="Next result page" disabled={currentResultPage >= resultPageCount - 1} onClick={() => setResultPage(currentResultPage + 1)}>›</button>
        </div>}
        <span className="grow" />
        <input aria-label="Search result payloads" type="search" placeholder="Search payloads…" value={payloadQuery} onChange={(e) => setPayloadQuery(e.target.value)} />
        <button aria-expanded={resultFiltersOpen} onClick={() => setResultFiltersOpen((open) => !open)}>
          Filters {resultFiltersOpen ? "▴" : "▾"}
        </button>
        <button onClick={exportResults} disabled={shownResults.length === 0}>Export CSV</button>
        <button onClick={() => { setResults([]); setPersistedTotal(0); closeInspection(); }} disabled={running || results.length === 0}>
          Clear
        </button>
      </div>
      {resultFiltersOpen && <div className="intruder-result-filter-panel">
        <label>Show
          <SelectMenu
            ariaLabel="Filter results"
            value={resultFilter}
            options={[
              { value: "all", label: "All Results" },
              { value: "matched", label: "Grep Matches" },
              { value: "errors", label: "Errors and 4xx/5xx" },
              { value: "changed", label: "Different from First Result" },
            ]}
            onChange={(val) => setResultFilter(val as typeof resultFilter)}
          />
        </label>
        <label>Response Group
          <SelectMenu
            ariaLabel="Filter response group"
            value={clusterFilter}
            options={[
              { value: "all", label: "All Groups" },
              { value: "rare", label: `Rare Results (${rareResults})` },
              ...displayedGroups.map(([key, count]) => ({ value: `group:${key}`, label: `${key.replace(":", ", ")} bytes (${count})` })),
            ]}
            onChange={setClusterFilter}
          />
        </label>
        <label>Minimum Status
          <input type="number" min="100" max="599" placeholder="Any" value={statusMin} onChange={(e) => setStatusMin(e.target.value)} />
        </label>
        <label>Maximum Status
          <input type="number" min="100" max="599" placeholder="Any" value={statusMax} onChange={(e) => setStatusMax(e.target.value)} />
        </label>
        <label>Minimum Wire Body (bytes)
          <input type="number" min="0" placeholder="Any" value={lengthMin} onChange={(e) => setLengthMin(e.target.value)} />
        </label>
        <label>Maximum Wire Body (bytes)
          <input type="number" min="0" placeholder="Any" value={lengthMax} onChange={(e) => setLengthMax(e.target.value)} />
        </label>
        <label>Minimum Time (ms)
          <input type="number" min="0" placeholder="Any" value={timeMin} onChange={(e) => setTimeMin(e.target.value)} />
        </label>
        <label>Maximum Time (ms)
          <input type="number" min="0" placeholder="Any" value={timeMax} onChange={(e) => setTimeMax(e.target.value)} />
        </label>
        <button onClick={() => { setResultFilter("all"); setClusterFilter("all"); setPayloadQuery(""); setStatusMin(""); setStatusMax(""); setLengthMin(""); setLengthMax(""); setTimeMin(""); setTimeMax(""); }}>Reset Filters</button>
      </div>}
      {results.length === 0 && !running ? (
        <EmptyState icon="zap" title="No results yet">
          Results will appear here when a run starts.
        </EmptyState>
      ) : (
        <ResizableSplit
          direction="vertical"
          storageKey="intruder.results.inspector"
          initialSize={46}
          minSize={26}
          maxSize={68}
          separatorLabel="Resize results and exchange inspector"
          hideSecond={selectedIndex === null}
          first={(
            <div className="table-scroll-container">
              <table className="hist-table intruder-results-table">
                <thead>
                  <tr>
                    {sortHeader("index", "#")}
                    <th scope="col">Payload</th>
                    {sortHeader("statusCode", "Status")}
                    {sortHeader("length", "Bytes")}
                    {includeBaseline && <th scope="col">Delta</th>}
                    {sortHeader("durationMs", "Time (ms)")}
                    <th scope="col">Match</th>
                    {showExtract && <th scope="col">Extract</th>}
                  </tr>
                </thead>
                <tbody>
                  {pageResults.map((r) => (
                    <tr key={r.index} className={selectedIndex === r.index ? "sel" : ""}
                      onClick={() => void inspectResult(r.index)}>
                      <td className="dim">{r.index}</td>
                      <td><button className="intruder-result-payload mono" title={r.payloads.join(", ")} aria-current={selectedIndex === r.index ? "true" : undefined}
                        aria-label={`Inspect result ${r.index}`} onClick={(e) => { e.stopPropagation(); void inspectResult(r.index); }}>
                        {r.payloads.join(", ") || "—"}
                      </button></td>
                      <td title={r.error || undefined}>
                        {r.error ? "Error" : r.statusCode || "—"}
                        {r.isBaseline && <span className="pill" style={{ marginLeft: 4, fontSize: 9 }}>BASE</span>}
                        {r.statusChanged && !r.isBaseline && <span className="pill" style={{ marginLeft: 4, fontSize: 9, color: "var(--accent)" }}>DIFF</span>}
                      </td>
                      <td className="dim">{r.length.toLocaleString()}</td>
                      {includeBaseline && (
                        <td className="dim mono" style={{ fontSize: 11 }}>
                          {r.isBaseline ? "—" : r.lengthDelta ? `${r.lengthDelta > 0 ? "+" : ""}${r.lengthDelta}` : "0"}
                        </td>
                      )}
                      <td className="dim">{r.durationMs.toLocaleString()}</td>
                      <td className={r.matched ? "matched" : "dim"}>
                        {r.matched ? "✓" : ""}
                      </td>
                      {showExtract && (
                        <td className="mono dim" title={(r.extractedValues || []).join(" | ") || r.extracted || ""}>
                          {(r.extractedValues || []).filter(Boolean).join(" | ") || r.extracted || "—"}
                        </td>
                      )}
                    </tr>
                  ))}
                  {shownResults.length === 0 && (
                    <tr>
                      <td colSpan={showExtract ? 7 : 6} className="empty">
                        {results.length === 0 ? "Waiting for results…" : "No results match the current filters."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
          second={selectedIndex !== null && (
            <section className="split-v" aria-label="Result inspector">
              <div className="toolbar workbench-bar">
                <nav className="workbench-views" aria-label="Result messages">
                  {MESSAGE_VIEWS.map(([value, label]) => (
                    <button key={value} aria-pressed={messageView === value} onClick={() => setMessageView(value)}>{label}</button>
                  ))}
                </nav>
                <span className="dim">#{selectedIndex}{selectedResult ? ` — ${selectedResult.error ? "Error" : selectedResult.statusCode || "—"}, ${selectedResult.length.toLocaleString()} B, ${selectedResult.durationMs.toLocaleString()} ms` : ""}</span>
                <span className="grow" />
                <button aria-label="Previous exchange" disabled={!previousResult} onClick={() => moveInspection(selectedRow - 1)}>‹</button>
                <button aria-label="Next exchange" disabled={!nextResult} onClick={() => moveInspection(selectedRow + 1)}>›</button>
                <button onClick={closeInspection}>Close</button>
              </div>
              {selectedError ? <p className="pad err-text" role="alert">{selectedError}</p>
                : !selectedFlow ? <p className="pad dim" role="status">Loading exchange…</p>
                : (
                  <div key={selectedIndex} className={messageView === "split" ? "intruder-message-split" : "split-v"}>
                    {messageView !== "response" && <RawMessage key="request" title="Request" alwaysColor value={selectedFlow.requestRaw} />}
                    {messageView !== "request" && <RawMessage key="response" title="Response" alwaysColor value={selectedFlow.responseRaw || selectedFlow.error || ""} placeholder="No response captured." />}
                  </div>
                )}
            </section>
          )}
        />
      )}
    </section>
  );

  const settingsPane = (
    <div className="pane intruder-configuration intruder-setup-panel intruder-settings-grid"
      role="tabpanel" id="intruder-setup-settings" aria-labelledby="intruder-tab-settings" hidden={setup !== "settings"} tabIndex={0}>
      <section className="intruder-section col" aria-label="Execution">
        <h3>Execution</h3>
        <div className="row workbench-bar">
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
          <input value={marker} onChange={(e) => setMarker(e.target.value)}
            onBlur={() => { if (!marker) setMarker("§"); }} spellCheck={false} />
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
              onChange={setProtocol}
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
            <input type="checkbox" checked={includeBaseline} onChange={(e) => setIncludeBaseline(e.target.checked)} />
            <span>Baseline #0 Delta</span>
          </label>
          <label className={`check-pill ${followRedirects ? "checked" : ""}`}>
            <input type="checkbox" checked={followRedirects} onChange={(e) => setFollowRedirects(e.target.checked)} />
            <span>Follow Redirects</span>
          </label>
          <label className={`check-pill ${retryRateLimit ? "checked" : ""}`}>
            <input type="checkbox" checked={retryRateLimit} onChange={(e) => setRetryRateLimit(e.target.checked)} />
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
          Grep Extract (one expression per line, up to 20: regex pattern or delim:start||end)
          <textarea rows={3}
            value={extract}
            onChange={(e) => setExtract(e.target.value)}
            placeholder="Regex: item=([A-Za-z0-9]+) or Delimiter: delim:token=||&"
          />
        </label>
      </section>
      <section className="intruder-section col" aria-label="Recursive payload chaining">
        <h3>Recursive Payload Chaining</h3>
        <label className="field" style={{ flexDirection: "row", alignItems: "center", gap: 8, cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={chainEnabled}
            onChange={(e) => setChainEnabled(e.target.checked)}
          />
          <span>Enable recursive chaining (feeds extracted token from response N into payload position of request N+1)</span>
        </label>
        {chainEnabled && (
          <div className="row" style={{ gap: 10, marginTop: 6, flexWrap: "wrap" }}>
            <label className="field" style={{ flex: 1 }}>
              Target Payload Position (0-based)
              <input
                type="number"
                min={0}
                value={chainTargetPos}
                onChange={(e) => setChainTargetPos(Math.max(0, parseInt(e.target.value) || 0))}
              />
            </label>
            <label className="field" style={{ flex: 1 }}>
              Extract Rule Index (0-based)
              <input
                type="number"
                min={0}
                value={chainExtractIdx}
                onChange={(e) => setChainExtractIdx(Math.max(0, parseInt(e.target.value) || 0))}
              />
            </label>
            <label className="field" style={{ flex: 1 }}>
              Initial Seed Token
              <input
                type="text"
                placeholder="Optional initial token for 1st request"
                value={chainInitialVal}
                onChange={(e) => setChainInitialVal(e.target.value)}
              />
            </label>
          </div>
        )}
      </section>
    </div>
  );

  const payloadsPane = (
    <div className="pane intruder-configuration intruder-setup-panel" role="tabpanel"
      id="intruder-setup-payloads" aria-labelledby="intruder-tab-payloads" hidden={setup !== "payloads"} tabIndex={0}>
      <section className="intruder-section col" aria-label="Payload sets">
        <div className="row workbench-bar">
          <h3>Payload Sets</h3>
          <span className="grow" />
          {multiSet && <button onClick={() => {
            setPayloadSetIndex(payloadSets.length);
            setPayloadSets((sets) => [...sets, newPSet()]);
          }}>Add Set</button>}
        </div>
        <div className="col intruder-payload-set">
          <div className="row workbench-bar">
            {multiSet && (
              <select aria-label="Active payload set" value={activeSetIndex}
                onChange={(e) => setPayloadSetIndex(Number(e.target.value))}>
                {payloadSets.map((_, index) => <option key={index} value={index}>Set {index + 1} (Position {index + 1})</option>)}
              </select>
            )}
            <select aria-label={`Payload source for set ${activeSetIndex + 1}`} value={activeSet.mode}
              onChange={(e) => patchSet(activeSetIndex, { mode: e.target.value as PSet["mode"] })}>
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
              <button className="danger" onClick={() => {
                setPayloadSets((sets) => sets.filter((_, index) => index !== activeSetIndex));
                setPayloadSetIndex(Math.min(activeSetIndex, payloadSets.length - 2));
              }}>Remove Set</button>
            )}
          </div>
          {activeSet.mode === "list" ? (
            <>
              <div className="row workbench-bar" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                <select
                  aria-label="Preset wordlists"
                  defaultValue=""
                  onChange={(e) => {
                    handlePresetSelect(e.target.value);
                    e.target.value = "";
                  }}
                >
                  <option value="" disabled>Load Wordlist Preset...</option>
                  <option value="sqli_auth_bypass">SQL Injection (Auth Bypass)</option>
                  <option value="xss_basic">Cross-Site Scripting (Basic)</option>
                  <option value="path_traversal">Path Traversal (Linux & Win)</option>
                  <option value="ssrf_internal">SSRF (Localhost & Cloud Metadata)</option>
                  <option value="common_usernames">Top Usernames (13)</option>
                  <option value="common_passwords">Top Passwords (14)</option>
                  <option value="cmd_injection">Command Injection</option>
                  <option value="json_fuzz">JSON Boundary & Type Fuzz</option>
                </select>
                <button type="button" onClick={handleLoadFile} title="Load wordlist from text or dictionary file">
                  Load File...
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
                <NumberStepper ariaLabel="Range from" value={activeSet.from} onChange={(v) => patchSet(activeSetIndex, { from: v })} />
              </label>
              <label className="field">
                To
                <NumberStepper ariaLabel="Range to" value={activeSet.to} onChange={(v) => patchSet(activeSetIndex, { to: v })} />
              </label>
              <label className="field">
                Step
                <NumberStepper ariaLabel="Range step" min={1} value={activeSet.step} onChange={(v) => patchSet(activeSetIndex, { step: v })} />
              </label>
              <label className="field">
                Pad
                <NumberStepper ariaLabel="Zero pad width" min={0} max={20} value={activeSet.pad} onChange={(v) => patchSet(activeSetIndex, { pad: v })} />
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
                Generates {activeSet.nullCount} empty payloads. Useful for repeating requests, race condition testing, or session token generation.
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
                <NumberStepper ariaLabel="Block min length" min={1} value={activeSet.charFrom} onChange={(v) => patchSet(activeSetIndex, { charFrom: v })} />
              </label>
              <label className="field">
                To Length
                <NumberStepper ariaLabel="Block max length" min={1} value={activeSet.charTo} onChange={(v) => patchSet(activeSetIndex, { charTo: v })} />
              </label>
              <label className="field">
                Step
                <NumberStepper ariaLabel="Block step" min={1} value={activeSet.charStep} onChange={(v) => patchSet(activeSetIndex, { charStep: v })} />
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
                <NumberStepper ariaLabel="Min length" min={1} max={5} value={activeSet.bruteMin} onChange={(v) => patchSet(activeSetIndex, { bruteMin: v })} />
              </label>
              <label className="field">
                Max Length
                <NumberStepper ariaLabel="Max length" min={1} max={5} value={activeSet.bruteMax} onChange={(v) => patchSet(activeSetIndex, { bruteMax: v })} />
              </label>
            </div>
          ) : activeSet.mode === "custom_iterator" ? (
            <div className="split-v" style={{ gap: 6 }}>
              <label className="field" style={{ width: 120 }}>
                Separator
                <input className="mono" value={activeSet.iterSeparator} onChange={(e) => patchSet(activeSetIndex, { iterSeparator: e.target.value })} />
              </label>
              <div className="row" style={{ gap: 8 }}>
                <label className="field grow">
                  Position A
                  <textarea rows={3} className="mono pane" value={activeSet.iterSet1} onChange={(e) => patchSet(activeSetIndex, { iterSet1: e.target.value })} />
                </label>
                <label className="field grow">
                  Position B
                  <textarea rows={3} className="mono pane" value={activeSet.iterSet2} onChange={(e) => patchSet(activeSetIndex, { iterSet2: e.target.value })} />
                </label>
              </div>
            </div>
          ) : activeSet.mode === "char_frobber" ? (
            <div className="row workbench-bar">
              <label className="field grow">
                Base Value to Mutate Byte-by-Byte
                <input className="mono" value={activeSet.frobberSource} onChange={(e) => patchSet(activeSetIndex, { frobberSource: e.target.value })} />
              </label>
            </div>
          ) : activeSet.mode === "username_gen" ? (
            <div className="row workbench-bar" style={{ gap: 8 }}>
              <label className="field grow">
                First Name
                <input value={activeSet.userFirst} onChange={(e) => patchSet(activeSetIndex, { userFirst: e.target.value })} />
              </label>
              <label className="field grow">
                Last Name
                <input value={activeSet.userLast} onChange={(e) => patchSet(activeSetIndex, { userLast: e.target.value })} />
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
              <label className="field" style={{ width: 70 }}>
                Step (Days)
                <input
                  type="number"
                  min={1}
                  value={activeSet.dateStepDays}
                  onChange={(e) => patchSet(activeSetIndex, { dateStepDays: Number(e.target.value) })}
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

          <div className="split-v" style={{ gap: 6, marginTop: 6, paddingTop: 6, borderTop: "1px solid var(--border)" }}>
            <div className="row" style={{ justifyContent: "space-between" }}>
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
              <div key={sIdx} className="row wrap" style={{ gap: 4 }}>
                <select
                  value={st.op}
                  onChange={(e) => {
                    const next = activeSet.processorSteps.map((x, i) => (i === sIdx ? { ...x, op: e.target.value } : x));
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
                {["prefix", "suffix", "replace", "regex_replace", "hmac_sha256", "skip_regex"].includes(st.op) && (
                  <input
                    className="mono grow"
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

  const chooseSetup = (panel: SetupPanel) => {
    setSetup(panel);
    setRequestMenu(null);
  };

  return (
    <div className="split-v intruder-workspace">
      <div className="toolbar workbench-bar">
        <div className="workbench-views" role="tablist" aria-label="Intruder setup"
          onKeyDown={(event) => {
            const direction = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
            if (!direction && event.key !== "Home" && event.key !== "End") return;
            event.preventDefault();
            const index = SETUP_TABS.findIndex((tab) => tab.id === setup);
            const total = SETUP_TABS.length;
            const next = event.key === "Home" ? 0 : event.key === "End" ? total - 1 : (index + direction + total) % total;
            chooseSetup(SETUP_TABS[next].id);
            event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus();
          }}
        >
          {SETUP_TABS.map(({ id, label }) => (
            <button key={id} id={`intruder-tab-${id}`} role="tab" aria-controls={`intruder-setup-${id}`}
              aria-selected={setup === id} tabIndex={setup === id ? 0 : -1} onClick={() => chooseSetup(id)}>
              {label}
            </button>
          ))}
        </div>
        <span className="grow" />
        {running ? (
          <>
            <span className="dim" role="status">{starting ? "Starting…" : paused ? "Paused" : "Running"}</span>
            <button disabled={starting} onClick={paused ? resume : pause}>{paused ? "Resume" : "Pause"}</button>
            <button disabled={starting} className="danger" onClick={stop}>Stop</button>
          </>
        ) : (
          <button disabled={starting || !!requestTarget.error} title={requestTarget.error} className="primary" onClick={start}>Start attack</button>
        )}
        <button className="intruder-layout-toggle" disabled={!wide}
          onClick={() => chooseLayout(sideBySide ? "stacked" : "side-by-side")}
          title={!wide ? "Side by Side is available in wider windows" : sideBySide ? "Place Request above Results" : "Place Request beside Results"}>
          <Icon name={sideBySide ? "layout" : "columns"} size={15} />
          {sideBySide ? "Top / Bottom" : "Side by Side"}
        </button>
      </div>
      {error && <div className="workbench-feedback err-text" role="alert">{error}</div>}
      <ResizableSplit
        direction={sideBySide ? "horizontal" : "vertical"}
        storageKey={sideBySide ? "intruder.workspace.columns" : "intruder.workspace.rows"}
        initialSize={sideBySide ? 42 : 36}
        minSize={sideBySide ? 28 : 25}
        maxSize={sideBySide ? 58 : 60}
        separatorLabel="Resize setup and results"
        first={
          <>
            {requestPane}
            {payloadsPane}
            {settingsPane}
          </>
        }
        second={resultsPane}
      />
    </div>
  );
}
