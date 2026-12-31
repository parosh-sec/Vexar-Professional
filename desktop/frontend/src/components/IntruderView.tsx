import { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit from "./ResizableSplit";
import RawMessage from "./RawMessage";
import Icon from "./Icon";
import { ContextMenuItem } from "./ContextMenu";
import CheckPill from "./CheckPill";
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
import { notify, runToast } from "../lib/toast";
import {
  api,
  on,
  AttackType,
  ResourcePoolSpec,
  ExtractRule,
  FlowView,
  IntruderConfig,
  IntruderPayloadMeta,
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

const PROC_OP_OPTIONS = [
  { value: "prefix", label: "Add Prefix" },
  { value: "suffix", label: "Add Suffix" },
  { value: "replace", label: "Match & Replace" },
  { value: "regex_replace", label: "Regex Replace" },
  { value: "skip_regex", label: "Skip if Regex Matches" },
  { value: "url_key", label: "URL Encode Key Chars" },
  { value: "url_all", label: "URL Encode All Bytes" },
  { value: "url", label: "URL Encode (Query)" },
  { value: "double_url", label: "Double URL Encode" },
  { value: "urldecode", label: "URL Decode" },
  { value: "base64", label: "Base64 Encode" },
  { value: "base64url", label: "Base64URL Encode" },
  { value: "base64decode", label: "Base64 Decode" },
  { value: "html_dec", label: "HTML Entities (Decimal)" },
  { value: "html_hex", label: "HTML Entities (Hex)" },
  { value: "unicode_u", label: "Unicode Escape (\\uXXXX)" },
  { value: "unicode_pct_u", label: "IIS Unicode (%uXXXX)" },
  { value: "hex", label: "Hex Encode" },
  { value: "hexdecode", label: "Hex Decode" },
  { value: "lower", label: "Lowercase" },
  { value: "upper", label: "Uppercase" },
  { value: "reverse", label: "Reverse" },
  { value: "md5", label: "MD5 Hash" },
  { value: "sha1", label: "SHA-1 Hash" },
  { value: "sha256", label: "SHA-256 Hash" },
  { value: "hmac_sha256", label: "HMAC-SHA256" },
];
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
  ["list", "Text List (Custom & Presets)"],
  ["numbers", "Number Range"],
  ["null_payloads", "Null Payloads (Repeat)"],
  ["char_blocks", "Character Blocks (Overflow)"],
  ["bruteforce", "Brute Forcer (Permutations)"],
  ["dates", "Dates Sequence"],
  ["custom_iterator", "Custom Iterator"],
  ["char_frobber", "Character Frobber"],
  ["username_gen", "Username Generator"],
].map(([value, label]) => ({ value, label }));

const PRESET_OPTIONS = [
  ["quick_test_quick", "Quick Test — Quick (all classes)"],
  ["quick_test_standard", "Quick Test — Standard (all classes)"],
  ["quick_test_full", "Quick Test — Full (all classes, aggressive)"],
  ["blind_xss", "XSS — Blind (OAST)"],
  ["nosql_auth_bypass", "NoSQL — Auth Bypass"],
  ["sqli_auth_bypass", "SQL Injection — Auth Bypass"],
  ["sqli_polyglots", "SQLi — Polyglots & Time/Union"],
  ["xss_basic", "XSS — Basic Probes"],
  ["xss_polyglots", "XSS — Polyglots & Breakouts"],
  ["ssti_polyglots", "SSTI — Jinja2/Twig/SpEL"],
  ["cmd_injection", "Command Injection"],
  ["nosqli_payloads", "NoSQL Injection (Mongo Operators)"],
  ["path_traversal", "Path Traversal (Linux & Win)"],
  ["lfi_wrapper_traversal", "LFI — Wrappers & /proc"],
  ["ssrf_internal", "SSRF — Localhost & Internal"],
  ["ssrf_cloud_metadata", "SSRF — Cloud Metadata Bypasses"],
  ["open_redirect_bypasses", "Open Redirect Bypasses"],
  ["crlf_header_injection", "CRLF / Header Injection"],
  ["common_usernames", "Top Usernames"],
  ["common_passwords", "Top Passwords"],
  ["api_fuzz_params", "API / IDOR Parameter Names"],
  ["json_fuzz", "JSON Boundary & Type Fuzz"],
].map(([value, label]) => ({ value, label }));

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

function countNonEmptyLines(text: string): number {
  if (!text) return 0;
  let count = 0;
  let start = 0;
  for (let i = 0; i <= text.length; i++) {
    if (i === text.length || text.charCodeAt(i) === 10) {
      if (i > start) count++;
      start = i + 1;
    }
  }
  return count;
}

function estimatePayloadCount(p: PSet): string {
  switch (p.mode) {
    case "list":
      return `${countNonEmptyLines(p.list)} items`;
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
      return `${countNonEmptyLines(p.iterSet1) * countNonEmptyLines(p.iterSet2)} pairs`;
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
    encoder: saved.encoder || "none",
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
  const [presetOptions, setPresetOptions] = useState<{ value: string; label: string }[]>(PRESET_OPTIONS);
  const [presetCatalog, setPresetCatalog] = useState<IntruderPayloadMeta[]>([]);
  const [presetCategory, setPresetCategory] = useState("All");
  const [presetSubcategory, setPresetSubcategory] = useState("All");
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

  useEffect(() => {
    let alive = true;
    api
      .getIntruderPayloadCatalog()
      .then((catalog) => {
        if (!alive || !catalog || catalog.length === 0) return;
        setPresetCatalog(catalog);
        setPresetOptions(
          catalog.map((m) => ({
            value: m.id,
            label: `${m.label} · ${m.count}${m.safety && m.safety !== "safe" ? ` · ${m.safety}` : ""}`,
          }))
        );
      })
      .catch(() => {
        /* keep the static fallback list */
      });
    return () => {
      alive = false;
    };
  }, []);

  const presetCategories = useMemo(() => {
    const seen = new Set<string>();
    const cats: string[] = [];
    for (const m of presetCatalog) {
      if (!seen.has(m.category)) {
        seen.add(m.category);
        cats.push(m.category);
      }
    }
    cats.sort((a, b) => {
      const aq = a.toLowerCase().includes("quick") ? 0 : 1;
      const bq = b.toLowerCase().includes("quick") ? 0 : 1;
      return aq !== bq ? aq - bq : a.localeCompare(b);
    });
    return [{ value: "All", label: "All categories" }, ...cats.map((c) => ({ value: c, label: c }))];
  }, [presetCatalog]);

  const presetSubcategories = useMemo(() => {
    const seen = new Set<string>();
    const out: { value: string; label: string }[] = [{ value: "All", label: "All subcategories" }];
    for (const m of presetCatalog) {
      if (presetCategory !== "All" && m.category !== presetCategory) continue;
      const sub = m.subcategory || m.vulnClass;
      if (sub && !seen.has(sub)) {
        seen.add(sub);
        out.push({ value: sub, label: sub });
      }
    }
    return out;
  }, [presetCatalog, presetCategory]);

  const filteredPresetOptions = useMemo(() => {
    if (presetCatalog.length === 0) return presetOptions;
    return presetCatalog
      .filter((m) => {
        if (presetCategory !== "All" && m.category !== presetCategory) return false;
        const sub = m.subcategory || m.vulnClass;
        if (presetSubcategory !== "All" && sub !== presetSubcategory) return false;
        return true;
      })
      .map((m) => ({
        value: m.id,
        label: `${m.label} · ${m.count}${m.safety && m.safety !== "safe" ? ` · ${m.safety}` : ""}`,
      }));
  }, [presetCategory, presetSubcategory, presetCatalog, presetOptions]);

  const [preSortSnapshot, setPreSortSnapshot] = useState<{ setIndex: number; list: string; mode: string } | null>(null);

  const sortActiveList = (mode: string) => {
    if (mode === "undo") {
      if (preSortSnapshot && preSortSnapshot.setIndex === activeSetIndex) {
        patchSet(activeSetIndex, { list: preSortSnapshot.list });
        setPreSortSnapshot(null);
      }
      return;
    }
    const lines = activeSet.list.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) return;
    setPreSortSnapshot((prev) =>
      prev && prev.setIndex === activeSetIndex
        ? { ...prev, mode }
        : { setIndex: activeSetIndex, list: activeSet.list, mode }
    );
    switch (mode) {
      case "az":
        lines.sort((a, b) => a.localeCompare(b));
        break;
      case "za":
        lines.sort((a, b) => b.localeCompare(a));
        break;
      case "len_asc":
        lines.sort((a, b) => a.length - b.length || a.localeCompare(b));
        break;
      case "len_desc":
        lines.sort((a, b) => b.length - a.length || a.localeCompare(b));
        break;
      case "shuffle":
        for (let i = lines.length - 1; i > 0; i--) {
          const j = Math.floor(Math.random() * (i + 1));
          [lines[i], lines[j]] = [lines[j], lines[i]];
        }
        break;
    }
    patchSet(activeSetIndex, { list: lines.join("\n") });
  };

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
    const makeRun = (meta: IntruderRunMeta, results: IntruderResult[], persistedTotal: number, viewMode: "docked" | "popout", idx: number): AttackRunState => ({
      meta, results, persistedTotal, loadingMore: false, viewMode, maximized: false, z: nextZ(), rect: getDefaultFloatingRect(idx),
    });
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
              return makeRun(meta, loaded, meta.total || loaded.length, "docked", idx);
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
            setRuns([makeRun(legacyMeta, page.results || [], session.total, "docked", 0)]);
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
          return [...prev, makeRun(latest, [], 0, "popout", prev.length)];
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
          const orderedBatch = batch.length === 1 ? batch : [...batch].sort((a, b) => a.index - b.index);
          const cur = run.results;
          const deduped: typeof cur = [];
          for (const item of orderedBatch) {
            if (deduped.length > 0 && deduped[deduped.length - 1].index === item.index) {
              deduped[deduped.length - 1] = item;
            } else {
              deduped.push(item);
            }
          }
          let merged: typeof cur;
          if (cur.length === 0) {
            merged = deduped;
          } else if (deduped[0].index > cur[cur.length - 1].index) {
            merged = [...cur, ...deduped];
          } else {
            const next = cur.slice();
            let needsSort = false;
            for (const item of deduped) {
              let lo = 0;
              let hi = next.length - 1;
              let found = -1;
              while (lo <= hi) {
                const mid = (lo + hi) >>> 1;
                const idx = next[mid].index;
                if (idx === item.index) {
                  found = mid;
                  break;
                }
                if (idx < item.index) lo = mid + 1;
                else hi = mid - 1;
              }
              if (found >= 0) {
                next[found] = item;
              } else {
                if (next.length > 0 && item.index < next[next.length - 1].index) needsSort = true;
                next.push(item);
              }
            }
            merged = needsSort ? next.sort((a, b) => a.index - b.index) : next;
          }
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

  const autoMarkParameters = () => {
    const m = activeMarker || "§";
    const raw = activeSession.template;
    const sepIdx = raw.search(/\r?\n\r?\n/);
    const head = sepIdx >= 0 ? raw.slice(0, sepIdx) : raw;
    const body = sepIdx >= 0 ? raw.slice(sepIdx) : "";
    const firstNl = head.search(/\r?\n/);
    const reqLine = firstNl >= 0 ? head.slice(0, firstNl) : head;
    const restHead = firstNl >= 0 ? head.slice(firstNl) : "";
    const markVal = (v: string) => (v.includes(m) ? v : `${m}${v}${m}`);
    const newReqLine = reqLine.replace(/([?&][^=\s&]+=)([^&\s]*)/g, (_, k, v) => `${k}${markVal(v)}`);
    let newBody = body;
    if (body.trim()) {
      if (/"[^"]+"\s*:/.test(body)) {
        newBody = body.replace(/("[^"]+"\s*:\s*)"([^"]*)"/g, (_, k, v) => `${k}"${markVal(v)}"`);
      } else if (/[^=\s&]+=[^&\s]*/.test(body)) {
        newBody = body.replace(/(^|[&\n])([^=\s&]+=)([^&\r\n]*)/g, (_, p, k, v) => `${p}${k}${markVal(v)}`);
      }
    }
    const updated = newReqLine + restHead + newBody;
    if (updated === raw) {
      notify("No unmarked query, form, or JSON parameters found.", "warn");
      return;
    }
    patchActive({ template: updated });
    notify("Auto-marked request parameters.", "ok");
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
      {
        label: "Auto-Mark Parameters (§)",
        disabled: !activeSession.marker,
        onClick: autoMarkParameters,
      },
      { label: "Clear Markers", disabled: markerHits === 0, onClick: clearMarkers },
      { separator: true },
      {
        label: "Duplicate Attack Tab",
        icon: "copy",
        onClick: () => {
          const copy = duplicateIntruderSession(activeSession, seqRef.current++);
          setSessions((prev) => [...prev, copy]);
          setActiveSessionId(copy.id);
        },
      },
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
      encoder: s.encoder,
      followRedirects: s.redirectPolicy !== "never",
      redirectPolicy: s.redirectPolicy,
      maxRedirects: s.maxRedirects,
      retryOnRateLimit: s.retryRateLimit,
      includeBaseline: s.includeBaseline,
      maxRequests: s.maxRequests,
      poolId: s.resourceMode === "pool" && s.poolId ? s.poolId : undefined,
      payloads: [],
      specs: sets.map(toSpec),
      payloadFlags: sets.map((ps) => ps.flags ?? 0),
    };
  };

  const setRunErr = (fn: () => Promise<void>) =>
    fn().catch((e: any) => setError(String(e?.message ?? e)));

  const start = async () => {
    const config = buildConfigFromSession(activeSession);
    if (!config) return;
    setStarting(true);
    setError("");
    const targetTabId = activeSession.id;
    await setRunErr(async () => {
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
    });
    setStarting(false);
  };

  const pauseRun = (runId: number, paused: boolean) =>
    setRunErr(async () => {
      await (runId > 0 ? api.pauseIntruderRun(runId, paused) : api.pauseIntruder(paused));
      setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, meta: { ...r.meta, status: paused ? "paused" : "running" } } : r)));
    });

  const stopRun = (runId: number) =>
    setRunErr(async () => {
      await (runId > 0 ? api.stopIntruderRun(runId) : api.stopIntruder());
      setRuns((prev) => prev.map((r) => (r.meta.id === runId ? { ...r, meta: { ...r.meta, status: "stopped" } } : r)));
    });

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

  const handlePasteClipboard = () =>
    void runToast(async () => {
      const text = await navigator.clipboard.readText();
      if (text) {
        patchSet(activeSetIndex, { list: activeSet.list ? activeSet.list + "\n" + text : text });
        notify("Pasted payloads from clipboard", "ok");
      }
    });

  const handlePresetSelect = (presetKey: string) =>
    !presetKey
      ? Promise.resolve()
      : runToast(async () => {
          const list = await api.getIntruderPayloadList(presetKey);
          if (!list?.length) throw new Error(`Preset ${presetKey} has no payloads`);
          const meta = presetCatalog.find((c) => c.id === presetKey);
          patchSet(activeSetIndex, { list: list.join("\n"), flags: meta?.flags ?? 0 });
          notify(`Loaded ${list.length} ${presetKey.replace(/_/g, " ")} payloads`, "ok");
        });

  const createCustomResourcePool = async () => {
    const name = await promptDialog("Resource Pool Name:", `Pool ${pools.length + 1}`, {
      title: "New Resource Pool",
      confirmLabel: "Create Pool",
    });
    if (!name?.trim()) return;
    const nextPool: ResourcePoolSpec = {
      id: `pool-${Date.now()}`,
      name: name.trim(),
      concurrency: activeSession.threads,
      requestsPerSec: 0,
    };
    const nextList = [...pools, nextPool];
    await runToast(async () => {
      await api.setResourcePools(nextList);
      setPools(nextList);
      patchActive({ resourceMode: "pool", poolId: nextPool.id });
    }, `Created resource pool "${nextPool.name}".`);
  };

  const updateSelectedPool = (patch: Partial<ResourcePoolSpec>) => {
    const curPool = pools.find((p) => p.id === activeSession.poolId);
    if (!curPool) return;
    const nextList = pools.map((p) => (p.id === curPool.id ? { ...p, ...patch } : p));
    return runToast(async () => {
      await api.setResourcePools(nextList);
      setPools(nextList);
    });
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
        hideSendToIntruder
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
              onClick={autoMarkParameters}
              title="Automatically wrap query, form, and JSON parameter values in payload markers"
              disabled={!activeSession.marker}
            >
              Auto §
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

  const estimatedPayloads = useMemo(() => estimatePayloadCount(activeSet), [activeSet]);

  const payloadsContent = (
    <div className="pane intruder-configuration intruder-setup-panel" tabIndex={0}>
      <section className="intruder-section col" aria-label="Payload sets">
        <div className="row wrap">
          <h3>Payload sets</h3>
          {multiSet && (
            <SelectMenu
              ariaLabel="Select payload set"
              value={String(activeSetIndex)}
              options={activeSession.payloadSets.map((_, index) => ({ value: String(index), label: `Set ${index + 1}` }))}
              onChange={(index) => patchActive({ payloadSetIndex: Number(index) })}
            />
          )}
          <span className="grow" />
          <span className="pill mono">{estimatedPayloads}</span>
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
              <Icon name="plus" size={12} /> Add Set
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
            <>
              <label className="field">
                Category
                <SelectMenu
                  ariaLabel="Filter presets by category"
                  value={presetCategory}
                  options={presetCategories}
                  onChange={(val) => {
                    setPresetCategory(val);
                    setPresetSubcategory("All");
                  }}
                />
              </label>
              <label className="field">
                Subcategory
                <SelectMenu
                  ariaLabel="Filter presets by subcategory"
                  value={presetSubcategory}
                  options={presetSubcategories}
                  onChange={(val) => setPresetSubcategory(val)}
                />
              </label>
              <label className="field">
                Payload List ({filteredPresetOptions.length})
                <SelectMenu
                  ariaLabel="Load wordlist preset"
                  value=""
                  placeholder="Choose payload list…"
                  options={filteredPresetOptions}
                  onChange={(val) => void handlePresetSelect(val)}
                />
              </label>
            </>
          )}
        </div>

        {activeSet.mode === "list" ? (
          <div className="col">
            <div className="row wrap g6">
              <button type="button" onClick={handleLoadFile} title="Import local .txt/.lst/.dic/.csv file">
                Load File…
              </button>
              <button
                type="button"
                className={secListsOpen ? "active" : ""}
                onClick={() => setSecListsOpen((v) => !v)}
                title="Browse local SecLists & built-in attack packs"
              >
                {secListsOpen ? "Hide SecLists" : "SecLists"}
              </button>
              <input
                type="file"
                ref={fileInputRef}
                hidden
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
              <SelectMenu
                ariaLabel="Sort payload lines"
                value={preSortSnapshot?.setIndex === activeSetIndex ? preSortSnapshot.mode : ""}
                placeholder="Sort…"
                disabled={!activeSet.list}
                options={[
                  ...(preSortSnapshot?.setIndex === activeSetIndex ? [{ value: "undo", label: "Undo Sort (Original)" }] : []),
                  { value: "az", label: "Sort A → Z" },
                  { value: "za", label: "Sort Z → A" },
                  { value: "len_asc", label: "Length ↑ (Shortest)" },
                  { value: "len_desc", label: "Length ↓ (Longest)" },
                  { value: "shuffle", label: "Shuffle (Random)" },
                ]}
                onChange={sortActiveList}
              />
              {preSortSnapshot?.setIndex === activeSetIndex && (
                <button type="button" onClick={() => sortActiveList("undo")} title="Restore original payload order">
                  Undo Sort
                </button>
              )}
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
              onChange={(e) => { setPreSortSnapshot(null); patchSet(activeSetIndex, { list: e.target.value }); }}
            />
          </div>
        ) : activeSet.mode === "numbers" ? (
          <div className="row wrap g10">
            {([
              ["From", "Range from", "from"],
              ["To", "Range to", "to"],
              ["Step", "Range step", "step", 1],
              ["Pad", "Zero pad width", "pad", 0, 20],
            ] as [string, string, "from" | "to" | "step" | "pad", number?, number?][]).map(([label, aria, key, min, max]) => (
              <label key={key} className="field">{label} <NumberStepper ariaLabel={aria} min={min} max={max} value={activeSet[key]} onChange={(v) => patchSet(activeSetIndex, { [key]: v })} /></label>
            ))}
          </div>
        ) : activeSet.mode === "null_payloads" ? (
          <div className="row wrap g12">
            <label className="field">
              Repeat Count
              <NumberStepper ariaLabel="Null payloads count" min={1} max={10000} value={activeSet.nullCount} onChange={(v) => patchSet(activeSetIndex, { nullCount: v })} />
            </label>
          </div>
        ) : activeSet.mode === "char_blocks" ? (
          <div className="row wrap g10">
            <label className="field" style={{ width: 95 }}>Base Char<input type="text" value={activeSet.charBase} onChange={(e) => patchSet(activeSetIndex, { charBase: e.target.value })} /></label>
            {([
              ["From Len", "Block min length", "charFrom"],
              ["To Len", "Block max length", "charTo"],
              ["Step", "Block step", "charStep"],
            ] as const).map(([label, aria, key]) => (
              <label key={key} className="field">{label} <NumberStepper ariaLabel={aria} min={1} value={activeSet[key]} onChange={(v) => patchSet(activeSetIndex, { [key]: v })} /></label>
            ))}
          </div>
        ) : activeSet.mode === "bruteforce" ? (
          <div className="row wrap g10">
            <label className="field grow">Charset<input type="text" className="mono" value={activeSet.bruteCharset} onChange={(e) => patchSet(activeSetIndex, { bruteCharset: e.target.value })} /></label>
            {([
              ["Min", "Min length", "bruteMin"],
              ["Max", "Max length", "bruteMax"],
            ] as const).map(([l, a, k]) => (
              <label key={k} className="field">{l} <NumberStepper ariaLabel={a} min={1} max={5} value={activeSet[k]} onChange={(v) => patchSet(activeSetIndex, { [k]: v })} /></label>
            ))}
          </div>
        ) : activeSet.mode === "custom_iterator" ? (
          <div className="split-v g8">
            <label className="field" style={{ width: 120 }}>Separator<input className="mono" value={activeSet.iterSeparator} onChange={(e) => patchSet(activeSetIndex, { iterSeparator: e.target.value })} /></label>
            <div className="intruder-form-grid">
              {([["Position A", "iterSet1"], ["Position B", "iterSet2"]] as const).map(([l, k]) => (
                <label key={k} className="field">{l}<textarea rows={3} className="mono pane" value={activeSet[k]} onChange={(e) => patchSet(activeSetIndex, { [k]: e.target.value })} /></label>
              ))}
            </div>
          </div>
        ) : activeSet.mode === "char_frobber" ? (
          <label className="field">Base Value<input className="mono" value={activeSet.frobberSource} onChange={(e) => patchSet(activeSetIndex, { frobberSource: e.target.value })} /></label>
        ) : activeSet.mode === "username_gen" ? (
          <div className="intruder-form-grid">
            {([["First Name", "userFirst"], ["Last Name", "userLast"]] as const).map(([l, k]) => (
              <label key={k} className="field">{l}<input value={activeSet[k]} onChange={(e) => patchSet(activeSetIndex, { [k]: e.target.value })} /></label>
            ))}
          </div>
        ) : (
          <div className="intruder-form-grid">
            {([["From Date", "dateFrom"], ["To Date", "dateTo"]] as const).map(([l, k]) => (
              <label key={k} className="field">{l}<input type="date" value={activeSet[k]} onChange={(e) => patchSet(activeSetIndex, { [k]: e.target.value })} /></label>
            ))}
            <label className="field">
              Format
              <SelectMenu
                ariaLabel="Date format"
                value={activeSet.dateFormat}
                options={["YYYY-MM-DD", "DD/MM/YYYY", "MM/DD/YYYY"].map((v) => ({ value: v, label: v }))}
                onChange={(val) => patchSet(activeSetIndex, { dateFormat: val })}
              />
            </label>
            <label className="field">Step Days<NumberStepper ariaLabel="Date step days" min={1} value={activeSet.dateStepDays} onChange={(v) => patchSet(activeSetIndex, { dateStepDays: v })} /></label>
          </div>
        )}

        <details className="compact-options">
          <summary>Quick Encoders / Hashes <span className="dim">({activeSet.processors.length} selected)</span></summary>
          <div className="row wrap g6">
            {ALL_PROCESSORS.map((proc) => (
              <CheckPill
                key={proc}
                label={proc}
                checked={activeSet.processors.includes(proc)}
                onChange={() => toggleProc(activeSetIndex, proc)}
              />
            ))}
          </div>
        </details>

        <div className="col g6 pt8 bt">
          <div className="row wrap row-bet">
            <span className="dim fs115">Ordered Processing Rules ({activeSet.processorSteps.length})</span>
            <button
              type="button"
              onClick={() =>
                patchSet(activeSetIndex, {
                  processorSteps: [...activeSet.processorSteps, { op: "prefix", arg1: "", arg2: "" }],
                })
              }
            >
              <Icon name="plus" size={12} /> Add Rule
            </button>
          </div>
          {activeSet.processorSteps.map((st, sIdx) => {
            const patchStep = (patch: Partial<ProcessorStep>) =>
              patchSet(activeSetIndex, {
                processorSteps: activeSet.processorSteps.map((x, i) => (i === sIdx ? { ...x, ...patch } : x)),
              });
            const moveStep = (delta: -1 | 1) => {
              const cp = [...activeSet.processorSteps];
              [cp[sIdx + delta], cp[sIdx]] = [cp[sIdx], cp[sIdx + delta]];
              patchSet(activeSetIndex, { processorSteps: cp });
            };
            return (
              <div key={sIdx} className="row wrap g6">
                <SelectMenu ariaLabel="Processing rule operation" value={st.op} options={PROC_OP_OPTIONS} onChange={(val) => patchStep({ op: val as ProcessorStep["op"] })} />
                {["prefix", "suffix", "replace", "regex_replace", "hmac_sha256", "skip_regex"].includes(st.op) && (
                  <input
                    className="mono grow"
                    style={{ minWidth: 120 }}
                    placeholder={st.op === "hmac_sha256" ? "HMAC secret" : st.op === "skip_regex" ? "Regex" : "Pattern / text"}
                    value={st.arg1 || ""}
                    onChange={(e) => patchStep({ arg1: e.target.value })}
                  />
                )}
                {["replace", "regex_replace"].includes(st.op) && (
                  <input
                    className="mono grow"
                    style={{ minWidth: 110 }}
                    placeholder="Replacement"
                    value={st.arg2 || ""}
                    onChange={(e) => patchStep({ arg2: e.target.value })}
                  />
                )}
                <button type="button" disabled={sIdx === 0} onClick={() => moveStep(-1)}>↑</button>
                <button type="button" disabled={sIdx === activeSet.processorSteps.length - 1} onClick={() => moveStep(1)}>↓</button>
                <button type="button" className="danger icon-btn" aria-label="Remove rule" onClick={() => patchSet(activeSetIndex, { processorSteps: activeSet.processorSteps.filter((_, i) => i !== sIdx) })}>
                  <Icon name="x" size={12} />
                </button>
              </div>
            );
          })}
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
        <div className="row wrap">
          <CheckPill label="Baseline #0 Delta" title="Include un-payloaded baseline request #0 for byte delta comparison" checked={activeSession.includeBaseline} onChange={(v) => patchActive({ includeBaseline: v })} />
        </div>
      </section>

      <section className="intruder-section col" aria-label="Resource Management and Traffic Control">
        <div className="row wrap row-bet">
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
          <div className="col g10">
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
              <div className="row ae">
                <button type="button" onClick={() => void createCustomResourcePool()}>
                  <Icon name="plus" size={12} /> New Resource Pool
                </button>
              </div>
            </div>
            {activePool && (
              <div className="row wrap g12">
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
                  Max Requests / Sec {activePool.requestsPerSec === 0 && <span className="dim fs11">(Unlimited)</span>}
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
          <div className="row wrap g12 ae">
            {([
              ["Threads", "Threads", 1, 100, 1, activeSession.threads, (v: number) => patchActive({ threads: v, resourceMode: "manual" }), undefined],
              ["Delay (ms)", "Delay ms", 0, 60000, 25, activeSession.delayMs, (v: number) => patchActive({ delayMs: v, resourceMode: "manual" }), "Milliseconds pause between dispatches"],
            ] as const).map(([label, aria, min, max, step, val, onChg, title]) => (
              <label key={label} className="field" title={title}>{label} <NumberStepper ariaLabel={aria} min={min} max={max} step={step} value={val} onChange={onChg} /></label>
            ))}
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
          <label className="field">
            Payload Encoding
            <SelectMenu
              ariaLabel="Payload encoding"
              value={activeSession.encoder}
              options={[
                { value: "none", label: "None (raw)" },
                { value: "auto", label: "Auto (context-aware)" },
                { value: "url", label: "URL / form" },
                { value: "json", label: "JSON string" },
                { value: "xml", label: "XML" },
                { value: "html", label: "HTML entity" },
                { value: "header", label: "Header (strip CRLF)" },
                { value: "cookie", label: "Cookie" },
                { value: "path", label: "Path" },
                { value: "base64", label: "Base64" },
                { value: "hex", label: "Hex" },
              ]}
              onChange={(val) => patchActive({ encoder: val })}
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

        <div className="row wrap">
          <CheckPill
            label="Retry on 429 / 503"
            title="Automatically back off and retry HTTP 429 / 503 responses"
            checked={activeSession.retryRateLimit}
            onChange={(v) => patchActive({ retryRateLimit: v })}
          />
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
        <CheckPill
          label="Recursive payload chaining (feeds extracted token from N into N+1)"
          checked={activeSession.chainEnabled}
          onChange={(v) => patchActive({ chainEnabled: v })}
        />
        {activeSession.chainEnabled && (
          <div className="row wrap g10">
            {([
              ["Target Pos (0-based)", "Target position", "chainTargetPos"],
              ["Extract Rule (0-based)", "Extract rule index", "chainExtractIdx"],
            ] as const).map(([l, a, k]) => (
              <label key={k} className="field">{l}<NumberStepper ariaLabel={a} min={0} value={activeSession[k]} onChange={(v) => patchActive({ [k]: v })} /></label>
            ))}
            <label className="field grow">Initial Seed Token<input type="text" placeholder="Optional initial token" value={activeSession.chainInitialVal} onChange={(e) => patchActive({ chainInitialVal: e.target.value })} /></label>
          </div>
        )}
      </section>
    </div>
  );

  const rightConfigPane = (
    <section className="split-v intruder-right-panel" aria-label="Payload sets and settings">
      <div className="msg-head row g8">
        <div className="workbench-views" role="tablist" aria-label="Attack configuration">
          <button type="button" role="tab" aria-selected={rightTab === "payloads"} onClick={() => setRightTab("payloads")}>
            Payload sets
          </button>
          <button type="button" role="tab" aria-selected={rightTab === "settings"} onClick={() => setRightTab("settings")}>
            Settings and resources
          </button>
        </div>
        <span className="grow" />
        <span className="dim mono fs11">
          {markerCount} pos · {activeSession.threads}T
        </span>
      </div>
      <div className="col-f1">
        <div className={`tab-panel${rightTab === "payloads" ? " active" : ""}`}>{payloadsContent}</div>
        <div className={`tab-panel${rightTab === "settings" ? " active" : ""}`}>{settingsContent}</div>
      </div>
    </section>
  );

  return (
    <div className="split-v intruder-workspace" data-layout={sideBySide ? "columns" : "rows"}>
      <div className="rep-tabs bb row workbench-bar" style={{ gap: 8 }}>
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

      <div className={`tab-panel${activeSession.subView === "setup" || !activeLinkedRun || activeLinkedRun.viewMode === "popout" ? " active" : ""}`}>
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

      {(() => {
        const renderResults = (run: AttackRunState, isPopout: boolean) => (
          <IntruderResultsView
            run={run.meta}
            results={run.results}
            persistedTotal={run.persistedTotal}
            loadingMore={run.loadingMore}
            isPopout={isPopout}
            storageKeyPrefix={`intruder.${isPopout ? "pop" : "run"}.${run.meta.id}`}
            onPauseToggle={(p) => void pauseRun(run.meta.id, p)}
            onStop={() => void stopRun(run.meta.id)}
            onRerun={isPopout ? undefined : () => patchActive({ subView: "setup" })}
            onClearResults={() =>
              setRuns((prev) => prev.map((r) => (r.meta.id === run.meta.id ? { ...r, results: [], persistedTotal: 0 } : r)))
            }
            onLoadMore={() => loadMoreRunResults(run.meta.id)}
            onPopoutToggle={isPopout ? undefined : () => {
              const z = nextZ();
              setRuns((prev) => prev.map((r) => (r.meta.id === run.meta.id ? { ...r, viewMode: "popout", z } : r)));
              updateSession(activeSession.id, (cur) => ({ ...cur, subView: "setup" }));
            }}
          />
        );
        return (
          <>
            {runs.filter((r) => r.viewMode === "docked").map((run) => (
              <div key={run.meta.id} className={`tab-panel${activeSession.runId === run.meta.id && activeSession.subView === "results" ? " active" : ""}`}>
                {renderResults(run, false)}
              </div>
            ))}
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
                    <span className="dim mono fs11">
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
                        <button type="button" className="danger" onClick={() => void stopRun(run.meta.id)}>Stop</button>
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
                  {renderResults(run, true)}
                </FloatingToolWindow>
              );
            })}
          </>
        );
      })()}
    </div>
  );
}
