import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import SelectMenu from "./SelectMenu";
import {
  api,
  BambdaRule,
  copyText,
  exportFlowsToCSV,
  redactedCSVBatch,
  exportFlowsToRawHTTP,
  hostOf,
  matchesTarget,
  on,
  Entry,
  FlowView,
  HistoryQuery,
  ScopeConfig,
} from "../lib/api";
import { exportFlowsToCurl, requestToCurl } from "../lib/httpMessage";
import { responsePreview, shareResponseSnapshot } from "../lib/responsePreview";
import { splitRawHeadersBody } from "../lib/httpEditorUtils";
import HttpExchangeSplit from "./HttpExchangeSplit";
import LazyCodeEditor from "./LazyCodeEditor";
import RequestInspector from "./RequestInspector";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import HistoryTable, { HistoryExtraCol } from "./history/HistoryTable";
import { HistoryFilterPopover, HistoryQueryBars } from "./history/HistoryFilterBar";
import EmptyState from "./EmptyState";
import { notify, runToast } from "../lib/toast";
import { confirmDialog, promptDialog } from "../lib/dialogs";
import { useCoalescedRefresh } from "../lib/coalesce";
import { buildHttpFlowMenu } from "../lib/flowMenu";
import { useWorkbenchActions } from "../lib/workbenchActions";
import { getRowFromBlocks, mergeAndPruneBlocks, missingBlocksForRange, VIRTUAL_BLOCK_SIZE } from "../lib/historyWindow";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const DEFAULT_PAGE_SIZE = 500;
const PAGE_SIZE_OPTIONS = [0, 200, 500, 2000, 10000];
const PAGE_SIZE_KEY = "vexar.history.pageSize";

function loadPageSize(): number {
  try {
    const raw = Number(localStorage.getItem(PAGE_SIZE_KEY));
    if (PAGE_SIZE_OPTIONS.includes(raw)) return raw;
  } catch {}
  return DEFAULT_PAGE_SIZE;
}

const HIGHLIGHTS = ["red", "orange", "yellow", "green", "blue", "purple"];
const COLS_KEY = "vexar.history.extraCols";
const EXTRA_COL_OPTIONS: [HistoryExtraCol, string][] = [
  ["scheme", "Scheme"],
  ["params", "Params"],
  ["mime", "MIME"],
  ["listener", "Listener"],
  ["edited", "Edited"],
];

function loadExtraCols(): HistoryExtraCol[] {
  try {
    const raw = JSON.parse(localStorage.getItem(COLS_KEY) || "[]");
    if (Array.isArray(raw)) {
      const valid = new Set(EXTRA_COL_OPTIONS.map(([k]) => k));
      return raw.filter((x): x is HistoryExtraCol => valid.has(x));
    }
  } catch {}
  return [];
}
type ExportFormat = "summary" | "har" | "curl" | "csv" | "csv-full" | "raw" | "json";
const EXPORT_FORMATS: [ExportFormat, string, string][] = [
  ["summary", "Redacted CSV · ID, status, bytes, duration only", ".csv"],
  ["har", "HAR archive", ".har"],
  ["json", "JSON with requests and responses", ".json"],
  ["raw", "HTTP requests and responses", ".txt"],
  ["csv-full", "CSV with requests and responses", ".csv"],
  ["csv", "CSV summary", ".csv"],
  ["curl", "cURL requests", ".sh"],
];
interface FilterPreset {
  name: string;
  filter: string;
  hostFilter?: string;
  pathFilter?: string;
  method: string;
  searchBodies: boolean;
  hideStatus: string;
  inScopeOnly?: boolean;
  statusMin?: string;
  statusMax?: string;
  lengthMin?: string;
  lengthMax?: string;
  durationMin?: string;
  durationMax?: string;
  mime?: string;
  extension?: string;
  hasParameters?: boolean;
  annotated?: boolean;
  edited?: boolean;
  listener?: string;
}

const PRESETS_KEY = "vexar.filterPresets";
const PRESETS_VERSION = 1;

function isPreset(p: any): p is FilterPreset {
  const optionalStrings = ["hostFilter", "pathFilter", "statusMin", "statusMax", "lengthMin", "lengthMax", "durationMin", "durationMax", "mime", "extension", "listener"];
  return (
    p != null &&
    typeof p.name === "string" &&
    typeof p.filter === "string" &&
    typeof p.method === "string" &&
    typeof p.searchBodies === "boolean" &&
    typeof p.hideStatus === "string" &&
    optionalStrings.every((key) => p[key] === undefined || typeof p[key] === "string")
  );
}

function loadPresets(): FilterPreset[] {
  try {
    const raw = localStorage.getItem(PRESETS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    const list = Array.isArray(parsed) ? parsed : parsed.presets;
    if (!Array.isArray(list)) return [];
    return list.filter(isPreset);
  } catch {
    return [];
  }
}

function storePresets(next: FilterPreset[]) {
  try {
    localStorage.setItem(PRESETS_KEY, JSON.stringify({ v: PRESETS_VERSION, presets: next }));
  } catch {
    /* storage full or unavailable: presets stay memory-only */
  }
}

interface Props {
  onSendToRepeater: (flowId: number) => void;
  onSendToIntruder: (flow: FlowView) => void;
  onSendToScanner?: (flows: FlowView | FlowView[]) => void;
  onOpenFindings: () => void;
  focusFlow?: number | null;
  clearFocus?: () => void;
  isVisible?: boolean;
}

export default function HistoryView({
  onSendToRepeater,
  onSendToIntruder,
  onSendToScanner,
  onOpenFindings,
  focusFlow,
  clearFocus,
  isVisible = true,
}: Props) {
  const actions = useWorkbenchActions();
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [rows, setRows] = useState<Entry[]>([]);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState("");
  const [hostFilter, setHostFilter] = useState("");
  const [pathFilter, setPathFilter] = useState("");
  const [searchBodies, setSearchBodies] = useState(false);
  const [method, setMethod] = useState("");
  const [hideStatus, setHideStatus] = useState("");
  const [statusMin, setStatusMin] = useState("");
  const [statusMax, setStatusMax] = useState("");
  const [lengthMin, setLengthMin] = useState("");
  const [lengthMax, setLengthMax] = useState("");
  const [durationMin, setDurationMin] = useState("");
  const [durationMax, setDurationMax] = useState("");
  const [mime, setMime] = useState("");
  const [extension, setExtension] = useState("");
  const [hasParameters, setHasParameters] = useState(false);
  const [annotated, setAnnotated] = useState(false);
  const [edited, setEdited] = useState(false);
  const [listener, setListener] = useState("");
  const [httpql, setHttpql] = useState("");
  const [httpqlErr, setHttpqlErr] = useState("");
  const [httpqlOpen, setHttpqlOpen] = useState(false);
  const [bambda, setBambda] = useState("");
  const [customColScript, setCustomColScript] = useState("");
  const [bambdaErr, setBambdaErr] = useState("");
  const [deduplicate, setDeduplicate] = useState(false);
  const [bambdaOpen, setBambdaOpen] = useState(false);
  const [bambdaAutoOpen, setBambdaAutoOpen] = useState(false);
  const [bambdaRules, setBambdaRules] = useState<BambdaRule[]>([]);
  const [bambdaRuleErr, setBambdaRuleErr] = useState("");
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [presets, setPresets] = useState<FilterPreset[]>(loadPresets);
  const [comment, setComment] = useState("");
  const [highlight, setHighlight] = useState("");
  const [poc, setPoc] = useState<string | null>(null);
  const [pocErr, setPocErr] = useState("");
  const [selected, setSelected] = useState<FlowView | null>(null);
  const view = selected;
  const [selId, setSelId] = useState<number | null>(null);
  const [ctx, setCtx] = useState<{ x: number; y: number; id: number } | null>(null);
  const [layout, setLayout] = useState<"vertical" | "horizontal">(() => {
    try {
      const saved = localStorage.getItem("vexar.history.layout");
      if (saved === "horizontal" || saved === "vertical") return saved;
    } catch { }
    return "vertical";
  });
  // Scope filter state
  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [] });
  const [inScopeOnly, setInScopeOnly] = useState<boolean>(() => {
    try {
      return localStorage.getItem("vexar.history.inScope") === "1";
    } catch {
      return false;
    }
  });

  // Multi-selection, sorting & sliding virtual window / paging state
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [lastClickedIdx, setLastClickedIdx] = useState<number | null>(null);
  const [pageSize, setPageSize] = useState<number>(loadPageSize);
  const [page, setPage] = useState(0);
  const [sortBy, setSortBy] = useState<string>("id");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [blockCache, setBlockCache] = useState<Map<number, Entry[]>>(() => new Map());
  const inflightBlocksRef = useRef<Set<number>>(new Set());
  const queryVersionRef = useRef(0);
  const dirtyRef = useRef(false);
  const visibleRef = useRef(isVisible);
  visibleRef.current = isVisible;

  // Export menus & busy state
  const [exportMenuPos, setExportMenuPos] = useState<{ x: number; y: number } | null>(null);
  const [batchExportPos, setBatchExportPos] = useState<{ x: number; y: number } | null>(null);
  const [colMenuPos, setColMenuPos] = useState<{ x: number; y: number } | null>(null);
  const [extraCols, setExtraCols] = useState<HistoryExtraCol[]>(loadExtraCols);
  const [findingCount, setFindingCount] = useState<number>(0);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const batchExportBtnRef = useRef<HTMLButtonElement>(null);
  const colBtnRef = useRef<HTMLButtonElement>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const cancelExport = useRef(false);
  useEffect(() => () => { cancelExport.current = true; }, []);
  const [exportProgress, setExportProgress] = useState<{ done: number; total: number } | null>(null);

  const filterInput = useRef<HTMLInputElement>(null);
  const filterPopover = useRef<HTMLDivElement>(null);
  const filterPopoverPanel = useRef<HTMLDivElement>(null);
  const [filterPos, setFilterPos] = useState<{ top: number; left: number; maxHeight: number }>({ top: 90, left: 16, maxHeight: 560 });
  const queryRef = useRef<HistoryQuery>({} as HistoryQuery);

  const parseHideStatus = (s: string): number[] =>
    s
      .split(",")
      .map((x) => Number(x.trim()))
      .filter((n) => Number.isFinite(n) && n > 0);

  const refresh = useCoalescedRefresh(async () => {
    const ver = ++queryVersionRef.current;
    if (pageSize === 0) {
      const result = await api.listHistoryPage({ ...queryRef.current, offset: 0, limit: VIRTUAL_BLOCK_SIZE });
      if (queryVersionRef.current !== ver) return;
      inflightBlocksRef.current.clear();
      setTotal(result.total);
      setRows(result.entries || []);
      setBlockCache(new Map([[0, result.entries || []]]));
      return;
    }
    const result = await api.listHistoryPage(queryRef.current);
    setRows(result.entries || []);
    setTotal(result.total);
    if (result.entries.length === 0 && result.total > 0 && queryRef.current.offset > 0) {
      setPage(Math.max(0, Math.ceil(result.total / pageSize) - 1));
    }
  });

  const handleVisibleRangeChange = (startIdx: number, endIdx: number) => {
    if (pageSize !== 0 || total === 0) return;
    const anchorBlock = Math.floor(((startIdx + endIdx) / 2) / VIRTUAL_BLOCK_SIZE);
    const missing = missingBlocksForRange(startIdx, endIdx, total, blockCache, VIRTUAL_BLOCK_SIZE);
    const ver = queryVersionRef.current;
    for (const blk of missing) {
      if (inflightBlocksRef.current.has(blk)) continue;
      inflightBlocksRef.current.add(blk);
      void api
        .listHistoryPage({ ...queryRef.current, offset: blk * VIRTUAL_BLOCK_SIZE, limit: VIRTUAL_BLOCK_SIZE })
        .then((res) => {
          if (queryVersionRef.current !== ver) return;
          setBlockCache((prev) => mergeAndPruneBlocks(prev, blk, res.entries || [], anchorBlock));
          setTotal(res.total);
        })
        .catch(() => {})
        .finally(() => {
          inflightBlocksRef.current.delete(blk);
        });
    }
  };

  const toggleSort = (col: string) => {
    inflightBlocksRef.current.clear();
    if (pageSize === 0) {
      setBlockCache(new Map());
    }
    if (sortBy === col) {
      setSortDir((d) => (d === "desc" ? "asc" : "desc"));
    } else {
      setSortBy(col);
      setSortDir(col === "id" ? "desc" : "asc");
    }
  };

  useEffect(() => {
    api.getScope().then(setScope).catch(() => { });
    const refreshFindings = () => {
      api.getFindings().then((fs) => setFindingCount(fs.length)).catch(() => {});
    };
    refreshFindings();
    const offs = [
      on("scope:changed", (s: ScopeConfig) => setScope(s)),
      on("scanner:finding", refreshFindings),
      on("scanner:changed", refreshFindings),
      on("project:loaded", refreshFindings),
    ];
    return () => offs.forEach((off) => off());
  }, []);

  const targetHosts = useMemo(() => scope?.hosts || [], [scope]);
  const numeric = (value: string) => value !== "" && Number.isFinite(Number(value)) && Number(value) > 0 ? Math.floor(Number(value)) : 0;
  const hasNonnegativeBound = (value: string) => value.trim() !== "" && Number.isFinite(Number(value)) && Number(value) >= 0;
  queryRef.current = {
    text: filter, methods: method ? [method] : [], searchBodies,
    hideStatus: parseHideStatus(hideStatus), scopeHosts: inScopeOnly ? targetHosts : [],
    inScopeOnly: inScopeOnly || undefined,
    minStatus: numeric(statusMin), maxStatus: numeric(statusMax),
    minLength: numeric(lengthMin), maxLength: numeric(lengthMax),
    maxLengthSet: hasNonnegativeBound(lengthMax),
    minDuration: numeric(durationMin), maxDuration: numeric(durationMax),
    maxDurationSet: hasNonnegativeBound(durationMax),
    mime, extension, hasParameters, annotated, edited, listener,
    host: hostFilter,
    path: pathFilter,
    query: httpqlErr ? "" : httpql,
    bambda: bambdaErr ? "" : bambda,
    customColScript: bambdaErr ? "" : customColScript,
    deduplicate,
    sortBy,
    sortDir,
    offset: pageSize === 0 ? 0 : page * pageSize,
    limit: pageSize === 0 ? VIRTUAL_BLOCK_SIZE : pageSize,
  };
  const virtualRowAt = pageSize === 0 ? (idx: number) => getRowFromBlocks(blockCache, idx, VIRTUAL_BLOCK_SIZE) : undefined;
  const visibleRows = rows;
  const effectivePageSize = pageSize === 0 ? VIRTUAL_BLOCK_SIZE : pageSize;
  const pageCount = Math.max(1, Math.ceil(total / effectivePageSize));
  const currentPage = Math.min(page, pageCount - 1);
  const pageRows = rows;

  useEffect(() => { setPage(0); setLastClickedIdx(null); }, [pageSize, sortBy, sortDir, filter, hostFilter, pathFilter, httpql, bambda, customColScript, deduplicate, method, hideStatus, searchBodies, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener]);
  useEffect(() => { setLastClickedIdx(null); }, [currentPage]);

  const toggleSelect = (id: number, idx: number, shiftKey: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (shiftKey && lastClickedIdx !== null) {
        const start = Math.min(lastClickedIdx, idx);
        const end = Math.max(lastClickedIdx, idx);
        const shouldAdd = !prev.has(id);
        for (let i = start; i <= end; i++) {
          const rowId = pageRows[i]?.id;
          if (rowId !== undefined) {
            if (shouldAdd) next.add(rowId);
            else next.delete(rowId);
          }
        }
      } else {
        if (next.has(id)) next.delete(id);
        else next.add(id);
      }
      return next;
    });
    setLastClickedIdx(idx);
  };

  const toggleSelectAll = () => {
    const allSelected = pageRows.length > 0 && pageRows.every((r) => selectedIds.has(r.id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      pageRows.forEach((r) => allSelected ? next.delete(r.id) : next.add(r.id));
      return next;
    });
  };

  const findCachedEntry = (id: number): Entry | undefined => {
    const direct = rows.find((r) => r.id === id);
    if (direct) return direct;
    for (const block of blockCache.values()) {
      const hit = block.find((r) => r.id === id);
      if (hit) return hit;
    }
    return undefined;
  };

  const resolveEntry = async (id: number): Promise<Entry | undefined> => {
    const cached = findCachedEntry(id);
    if (cached) return cached;
    try {
      const list = await api.historyEntriesByID([id]);
      return list[0];
    } catch {
      return undefined;
    }
  };

  const batchSendToRepeater = () => {
    if (selectedIds.size === 0) return;
    const ids = Array.from(selectedIds);
    ids.forEach((id) => onSendToRepeater(id));
    notify(`Queued ${ids.length} requests into Repeater.`, "ok");
  };

  const batchSendToIntruder = async () => {
    if (selectedIds.size === 0) return;
    const ids = Array.from(selectedIds);
    let sent = 0;
    for (const id of ids) {
      try {
        const f = await api.getFlow(id);
        onSendToIntruder(f);
        sent++;
      } catch {}
    }
    if (sent > 0) notify(`Sent ${sent} request(s) to Intruder.`, "ok");
  };

  const resetAllFilters = () => {
    for (const fn of [
      setFilter, setHostFilter, setPathFilter, setMethod, setHideStatus, setStatusMin,
      setStatusMax, setLengthMin, setLengthMax, setDurationMin, setDurationMax, setMime,
      setExtension, setListener, setHttpql, setBambda, setCustomColScript,
    ]) fn("");
    for (const fn of [
      setSearchBodies, setInScopeOnly, setHasParameters, setAnnotated, setEdited, setDeduplicate,
    ]) fn(false);
    try { localStorage.setItem("vexar.history.inScope", "0"); } catch {}
  };

  const toggleExtraCol = (col: HistoryExtraCol) => {
    setExtraCols((prev) => {
      const next = prev.includes(col) ? prev.filter((c) => c !== col) : [...prev, col];
      try { localStorage.setItem(COLS_KEY, JSON.stringify(next)); } catch {}
      return next;
    });
  };

  const runExport = async (ids: number[] | null, format: ExportFormat, limit?: number) => {
    setExportMenuPos(null);
    setBatchExportPos(null);
    if (exportBusy) return;
    cancelExport.current = false;
    setExportBusy(true);
    let token = "";
    try {
      if (format !== "summary" && !(await confirmDialog(
        format === "csv" ? "This file includes hosts, paths and notes. Choose Redacted CSV to share only numeric fields."
          : "This file can include private messages, cookies and credentials. Choose Redacted CSV to share only numeric fields.",
        { title: "Export sensitive data?", confirmLabel: "Choose location…" },
      ))) return;
      if (cancelExport.current) return;
      const entries = ids !== null
        ? await api.historyEntriesByID(ids)
        : limit !== undefined && limit <= 10000
          ? (await api.listHistoryPage({ ...queryRef.current, offset: 0, limit })).entries
          : (await api.listHistorySnapshot(queryRef.current)).slice(0, limit ?? Infinity);
      if (entries.length === 0) {
        notify("No flows to export.", "warn");
        return;
      }
      if (ids !== null && entries.length !== ids.length) {
        throw new Error("Some selected exchanges are no longer available. Refresh History and select them again.");
      }
      if (cancelExport.current) return;
      let path: string;
      if (format === "har") {
        path = await api.saveHistoryHAR(entries.map((entry) => entry.id));
      } else {
        token = await api.beginHistoryFile(format);
        if (!token) return;
        const full = format !== "csv" && format !== "summary";
        const batchSize = full ? 4 : 500;
        setExportProgress({ done: 0, total: entries.length });
        for (let offset = 0; offset < entries.length; offset += batchSize) {
          if (cancelExport.current) return;
          const batch = entries.slice(offset, offset + batchSize);
          const flows: FlowView[] = [];
          if (full) {
            for (const entry of batch) {
              if (cancelExport.current) return;
              flows.push(await api.getFlow(entry.id));
            }
          }
          const end = offset + batch.length;
          let chunk: string;
          if (format === "summary") {
            chunk = redactedCSVBatch(batch, offset === 0);
          } else if (format === "csv" || format === "csv-full") {
            chunk = exportFlowsToCSV(batch, full ? flows : undefined, offset === 0) + "\r\n";
          } else if (format === "json") {
            chunk = (offset ? ",\n" : "[\n") + flows.map(flow => JSON.stringify(flow, null, 2)).join(",\n") +
              (end === entries.length ? "\n]" : "");
          } else {
            chunk = (offset ? "\n\n" : "") + (format === "raw" ? exportFlowsToRawHTTP(flows) : exportFlowsToCurl(flows));
          }
          await api.appendHistoryFile(token, chunk);
          setExportProgress({ done: end, total: entries.length });
        }
        if (cancelExport.current) return;
        path = await api.finishHistoryFile(token, true);
        token = "";
      }
      if (path) notify(`Saved History export to ${path}`, "ok");
    } catch (e: any) {
      notify(`Export failed: ${e?.message ?? e}`, "error");
    } finally {
      if (token) await api.finishHistoryFile(token, false).catch(() => {});
      setExportBusy(false);
      setExportProgress(null);
    }
  };

  useEffect(() => {
    refresh();
    const markOrRefresh = () => {
      if (visibleRef.current) refresh();
      else dirtyRef.current = true;
    };
    const offFlow = on("proxy:flow", markOrRefresh);
    const offChanged = on("history:changed", markOrRefresh);
    const offProj = on("project:loaded", markOrRefresh);
    return () => {
      offFlow();
      offChanged();
      offProj();
    };
  }, []);

  useEffect(() => {
    if (!httpql.trim()) {
      setHttpqlErr("");
      return;
    }
    let live = true;
    const t = window.setTimeout(() => {
      api.validateHistoryQuery(httpql).then((err) => {
        if (live) setHttpqlErr(err || "");
      }).catch(() => {});
    }, 150);
    return () => { live = false; window.clearTimeout(t); };
  }, [httpql]);

  useEffect(() => {
    if (!bambda.trim() && !customColScript.trim()) { setBambdaErr(""); return; }
    let live = true;
    const t = window.setTimeout(() => {
      api.validateBambda(bambda, customColScript).then((err) => {
        if (live) setBambdaErr(err || "");
      }).catch(() => {});
    }, 180);
    return () => { live = false; window.clearTimeout(t); };
  }, [bambda, customColScript]);

  useEffect(() => {
    if (isVisible && dirtyRef.current) {
      dirtyRef.current = false;
      refresh();
    }
  }, [isVisible]);

  useEffect(() => {
    inflightBlocksRef.current.clear();
    if (pageSize === 0) {
      setBlockCache(new Map());
    }
    const timer = window.setTimeout(refresh, 140);
    return () => window.clearTimeout(timer);
  }, [page, pageSize, sortBy, sortDir, filter, hostFilter, pathFilter, httpql, httpqlErr, bambda, customColScript, bambdaErr, deduplicate, searchBodies, method, hideStatus, inScopeOnly, scope, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener]);

  useLayoutEffect(() => {
    if (!filtersOpen) return;
    const place = () => {
      const rect = filterPopover.current?.getBoundingClientRect();
      if (!rect) return;
      const panelW = Math.min(920, window.innerWidth - 32);
      const centeredLeft = rect.left + rect.width / 2 - panelW / 2;
      const left = Math.max(16, Math.min(centeredLeft, window.innerWidth - panelW - 16));
      const top = Math.max(8, Math.min(rect.bottom + 7, window.innerHeight - 280));
      const maxHeight = Math.max(240, Math.min(680, window.innerHeight - top - 12));
      setFilterPos({ top, left, maxHeight });
    };
    place();
    window.addEventListener("resize", place);
    return () => window.removeEventListener("resize", place);
  }, [filtersOpen]);

  useEffect(() => {
    if (!filtersOpen) return;
    const closeOutside = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!filterPopover.current?.contains(target) && !filterPopoverPanel.current?.contains(target)) {
        setFiltersOpen(false);
      }
    };
    const closeEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setFiltersOpen(false);
    };
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("keydown", closeEscape);
    return () => {
      document.removeEventListener("pointerdown", closeOutside);
      document.removeEventListener("keydown", closeEscape);
    };
  }, [filtersOpen]);

  // Ctrl/Cmd+K or / on the visible History tab focuses the quick search field.
  useEffect(() => {
    const focus = () => {
      if (!visibleRef.current) return;
      const el = filterInput.current;
      if (!el) return;
      el.focus();
      el.select();
    };
    window.addEventListener("vexar:focus-filter", focus);
    return () => window.removeEventListener("vexar:focus-filter", focus);
  }, []);

  // Keyboard shortcuts (active History tab only): Ctrl+R -> Repeater, Ctrl+I -> Intruder
  useEffect(() => {
    const handleCustomSend = () => {
      if (!visibleRef.current) return;
      if (selectedIds.size > 1) {
        batchSendToRepeater();
      } else {
        const id = selId ?? visibleRows[0]?.id;
        if (id != null) {
          onSendToRepeater(id);
          notify(`Flow #${id} queued into Repeater.`, "ok");
        }
      }
    };

    const handleCustomSendToIntruder = () => {
      if (!visibleRef.current) return;
      if (selectedIds.size > 1) {
        void batchSendToIntruder();
      } else if (view) {
        onSendToIntruder(view);
        notify(`Flow #${view.id} sent to Intruder.`, "ok");
      } else {
        const id = selId ?? visibleRows[0]?.id;
        if (id != null) {
          api.getFlow(id).then((f) => {
            onSendToIntruder(f);
            notify(`Flow #${f.id} sent to Intruder.`, "ok");
          }).catch(() => {});
        }
      }
    };

    const handleKey = (e: KeyboardEvent) => {
      if (!visibleRef.current || e.defaultPrevented) return;
      if (!(e.ctrlKey || e.metaKey) || e.shiftKey) return;
      const key = e.key.toLowerCase();
      if (key === "r") {
        e.preventDefault();
        e.stopPropagation();
        handleCustomSend();
      } else if (key === "i") {
        e.preventDefault();
        e.stopPropagation();
        handleCustomSendToIntruder();
      }
    };

    window.addEventListener("keydown", handleKey, true);
    window.addEventListener("vexar:send-to-repeater", handleCustomSend);
    window.addEventListener("vexar:send-to-intruder", handleCustomSendToIntruder);
    return () => {
      window.removeEventListener("keydown", handleKey, true);
      window.removeEventListener("vexar:send-to-repeater", handleCustomSend);
      window.removeEventListener("vexar:send-to-intruder", handleCustomSendToIntruder);
    };
  }, [selId, selectedIds, view, visibleRows, onSendToRepeater, onSendToIntruder]);

  const select = async (id: number) => {
    setSelId(id);
    setPoc(null);
    try {
      const f = await api.getFlow(id);
      setSelected(f);
      const row = await resolveEntry(id);
      setComment(row?.comment ?? "");
      setHighlight(row?.highlight && row.highlight !== "ai" ? row.highlight : "");
    } catch {
      setSelected(null);
      // Never fail silently: an unselectable row is usually an ID that lost
      // precision in the JSON bridge (legacy race flows).
      notify(`Flow #${id} could not be loaded (missing or out-of-range ID).`, "error");
    }
  };

  // When another tab asks to focus a flow (e.g. Findings → View), open it.
  useEffect(() => {
    if (focusFlow != null) {
      select(focusFlow);
      clearFocus?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusFlow]);

  const savePreset = async () => {
    const name = await promptDialog("Name this filter preset:", "", { title: "Save Filter Preset" });
    if (!name?.trim()) return;
    const next = [
      ...presets.filter((p) => p.name !== name.trim()),
      { name: name.trim(), filter, hostFilter, pathFilter, method, searchBodies, hideStatus, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener },
    ];
    setPresets(next);
    storePresets(next);
  };

  const applyPreset = (p: FilterPreset) => {
    setFilter(p.filter);
    setHostFilter(p.hostFilter || "");
    setPathFilter(p.pathFilter || "");
    setMethod(p.method);
    setSearchBodies(p.searchBodies);
    setHideStatus(p.hideStatus);
    setStatusMin(p.statusMin || "");
    setStatusMax(p.statusMax || "");
    setLengthMin(p.lengthMin || "");
    setLengthMax(p.lengthMax || "");
    setDurationMin(p.durationMin || "");
    setDurationMax(p.durationMax || "");
    setMime(p.mime || "");
    setExtension(p.extension || "");
    setHasParameters(!!p.hasParameters);
    setAnnotated(!!p.annotated);
    setEdited(!!p.edited);
    setListener(p.listener || "");
    if (typeof p.inScopeOnly === "boolean") {
      setInScopeOnly(p.inScopeOnly);
      try { localStorage.setItem("vexar.history.inScope", p.inScopeOnly ? "1" : "0"); } catch {}
    }
  };

  const deletePreset = (name: string) => {
    const next = presets.filter((p) => p.name !== name);
    setPresets(next);
    storePresets(next);
  };

  const saveAnnotation = () =>
    view == null
      ? Promise.resolve()
      : runToast(async () => {
          await api.annotateFlow(view.id, comment, highlight);
          refresh();
        });

  const buildCSRFPoC = (f: FlowView): string => {
    const esc = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
    const fields: Array<[string, string]> = [];
    const pushPairs = (qs: string) => {
      for (const part of qs.split("&")) {
        if (!part) continue;
        const i = part.indexOf("=");
        let k: string, v: string;
        try {
          k = decodeURIComponent((i < 0 ? part : part.slice(0, i)).replace(/\+/g, " "));
          v = decodeURIComponent(((i < 0 ? "" : part.slice(i + 1)) || "").replace(/\+/g, " "));
        } catch {
          continue; // lone % or %ZZ: skip the broken pair, keep the rest
        }
        fields.push([k, v]);
      }
    };
    const { headerLines, body: rawBody } = splitRawHeadersBody(f.requestRaw);
    const body = rawBody.trim();
    const ctLine = headerLines.find((ln) => /^content-type:/i.test(ln)) || "";
    const ct = ctLine.slice(ctLine.indexOf(":") + 1).trim().toLowerCase();
    const head = `<!-- CSRF PoC for ${esc(f.method)} ${esc(f.url)} — generated by VEXAR, authorised targets only -->`;

    if (f.method.toUpperCase() === "GET") {
      const q = f.url.indexOf("?");
      if (q >= 0) pushPairs(f.url.slice(q + 1));
    } else if (ct.includes("application/json") || (body.startsWith("{") && !ct.includes("x-www-form-urlencoded"))) {
      return `${head}\n<!-- Note: JSON body uses text/plain enctype (only works if server accepts JSON without strict Content-Type checks or via CORS/fetch). -->\n<html>\n  <body>\n    <form action="${esc(f.url)}" method="POST" enctype="text/plain">\n      <input type="hidden" name="${esc(body.replace(/"/g, '\\"'))}" value="">\n      <input type="submit" value="Submit request">\n    </form>\n    <script>document.forms[0].submit();</script>\n  </body>\n</html>\n`;
    } else if (ct.includes("multipart/form-data")) {
      const bMatch = ct.match(/boundary=([^;\s"]+)/i);
      if (bMatch) {
        for (const part of body.split("--" + bMatch[1])) {
          const nm = part.match(/Content-Disposition:[^\r\n]*;\s*name="([^"]+)"/i);
          if (!nm) continue;
          const val = part.split(/\r?\n\r?\n/).slice(1).join("\r\n\r\n").trim();
          fields.push([nm[1], val]);
        }
      }
      if (fields.length === 0) {
        return `${head}\n<!-- Multipart body could not be converted automatically; inspect request body manually. -->\n`;
      }
    } else if (body) {
      pushPairs(body);
    }

    const inputs = fields
      .map(([k, v]) => `      <input type="hidden" name="${esc(k)}" value="${esc(v)}">`)
      .join("\n");
    const action = f.method.toUpperCase() === "GET" ? f.url.split("?")[0] : f.url;
    const enctype = ct.includes("multipart/form-data") ? ' enctype="multipart/form-data"' : "";
    return `${head}\n<html>\n  <body>\n    <form action="${esc(action)}" method="${esc(f.method.toUpperCase())}"${enctype}>\n${inputs}\n      <input type="submit" value="Submit request">\n    </form>\n    <script>document.forms[0].submit();</script>\n  </body>\n</html>\n`;
  };

  const shareFlow = (id: number, open: boolean) => shareResponseSnapshot(async () => {
    const flow = await api.getFlow(id);
    const { body } = splitRawHeadersBody(flow.responseRaw);
    return responsePreview(body, flow.mime, Boolean(flow.isBinaryResp), flow.respRawBase64, flow.url, flow.previewNote);
  }, open);

  const copyFromFlow = (id: number, kind: "url" | "curl") =>
    runToast(async () => {
      const f = await api.getFlow(id);
      const text = kind === "url" ? f.url : requestToCurl(f.requestRaw, f.url);
      if (await copyText(text)) notify(kind === "url" ? "URL copied." : "cURL command copied.", "ok");
      else notify("Copy failed — select the text manually.", "error");
    });

  const copyRaw = (id: number, part: "request" | "response" | "body") =>
    runToast(async () => {
      const f = await api.getFlow(id);
      let text = part === "response" ? f.responseRaw : f.requestRaw;
      if (part === "body") {
        const sep = f.responseRaw.indexOf("\r\n\r\n");
        text = sep !== -1 ? f.responseRaw.slice(sep + 4) : f.responseRaw;
      }
      if (await copyText(text)) notify(`Copied ${part} to clipboard.`, "ok");
    });

  const saveToFile = (id: number, part: "request" | "response") =>
    runToast(async () => {
      const f = await api.getFlow(id);
      const path = await api.saveHistoryExport(part, part === "request" ? f.requestRaw : f.responseRaw);
      if (path) notify(`Saved to ${path}`, "ok");
    });

  const setHighlightColor = async (id: number, color: string) => {
    const targetIds = selectedIds.has(id) ? Array.from(selectedIds) : [id];
    for (const tid of targetIds) {
      const row = await resolveEntry(tid);
      try {
        await api.annotateFlow(tid, row?.comment ?? "", color);
      } catch { }
    }
    if (view && targetIds.includes(view.id)) setHighlight(color);
    refresh();
    notify(`Highlight updated for ${targetIds.length} ${targetIds.length === 1 ? "flow" : "flows"}.`, "ok");
  };

  const promptComment = async (id: number) => {
    const row = await resolveEntry(id);
    const text = await promptDialog("Enter note/comment for flow #" + id + ":", row?.comment ?? "", { title: "Flow Note" });
    if (text === null) return;
    await runToast(async () => {
      await api.annotateFlow(id, text.trim(), row?.highlight ?? "");
      if (view && view.id === id) setComment(text.trim());
      refresh();
    }, "Comment updated.");
  };

  const sendFlowToIntruder = (id: number) => runToast(() => api.getFlow(id).then(onSendToIntruder));

  const ctxRow = ctx ? findCachedEntry(ctx.id) : undefined;
  const ctxHost = ctxRow?.host;
  const ctxBare = ctxHost ? hostOf(ctxHost) : "";
  const ctxInTarget = Boolean(ctxBare && matchesTarget(ctxBare, targetHosts));
  const ctxBranchRule = ctxRow
    ? `${ctxRow.scheme || "https"}://${ctxRow.host}${(ctxRow.path || "/").split("?")[0]}`
    : "";
  const isMulti = ctx && selectedIds.has(ctx.id) && selectedIds.size > 1;

  const ctxItems: ContextMenuItem[] = ctx
    ? buildHttpFlowMenu({
        target: {
          flowId: ctx.id,
          url: ctxRow ? `${ctxRow.scheme || "https"}://${ctxRow.host}${ctxRow.path || "/"}` : undefined,
          scheme: ctxRow?.scheme,
          host: ctxRow?.host,
          method: ctxRow?.method,
          path: ctxRow?.path,
        },
        actions,
        selectedCount: isMulti ? selectedIds.size : 1,
        onSendToRepeater: () => {
          if (isMulti) batchSendToRepeater();
          else onSendToRepeater(ctx.id);
        },
        onSendToIntruder: () => {
          if (isMulti) void batchSendToIntruder();
          else void sendFlowToIntruder(ctx.id);
        },
        extraSendItems: [
          ...(onSendToScanner
            ? [
                {
                  label: isMulti ? `Scan Selected (${selectedIds.size})…` : "Scan in Active Scanner…",
                  icon: "shield" as const,
                  onClick: () => {
                    const ids = isMulti ? Array.from(selectedIds) : [ctx.id];
                    void runToast(() => Promise.all(ids.map((id) => api.getFlow(id))).then(onSendToScanner));
                  },
                },
                {
                  label: isMulti ? `Active Audit (${selectedIds.size})` : "Active Audit Now (Balanced)",
                  icon: "play" as const,
                  onClick: () => {
                    const flowIds = isMulti ? Array.from(selectedIds) : [ctx.id];
                    void runToast(
                      () => api.startActiveScan({ flowIds, scanType: "audit_messages", preset: "balanced", poolId: "standard" }),
                      `Started active audit for ${flowIds.length} flow(s).`
                    );
                  },
                },
                {
                  label: isMulti ? `Passive Analysis (${selectedIds.size})` : "Passive Analysis Now",
                  icon: "search" as const,
                  onClick: () => {
                    const flowIds = isMulti ? Array.from(selectedIds) : [ctx.id];
                    void runToast(
                      () => api.startActiveScan({ flowIds, scanType: "passive_analysis", preset: "lightweight", poolId: "standard" }),
                      `Started passive analysis for ${flowIds.length} flow(s).`
                    );
                  },
                },
              ]
            : []),
          { separator: true },
          {
            label: "Organizer",
            icon: "check",
            onClick: () => void runToast(() => api.organizerAddFlow(ctx.id, "", "medium"), `Added flow #${ctx.id} to Organizer.`),
          },
          {
            label: "Flag for AI Review",
            icon: "bot",
            onClick: () => void runToast(async () => {
              await api.organizerAddFlow(ctx.id, "AI Review", "high");
              await api.annotateFlow(ctx.id, "Flagged for AI review", "orange");
              refresh();
            }, `Flagged flow #${ctx.id} for AI review in Organizer.`),
          },
        ],
        extraCopyItems: [
          { label: "Copy Preview Link", icon: "copy", onClick: () => void shareFlow(ctx.id, false) },
          { label: "Copy Request URL", icon: "copy", onClick: () => void copyFromFlow(ctx.id, "url") },
          { label: "Copy as cURL", icon: "terminal", onClick: () => void copyFromFlow(ctx.id, "curl") },
          { label: "Copy HTTP Request", icon: "copy", onClick: () => void copyRaw(ctx.id, "request") },
          { label: "Copy HTTP Response", icon: "copy", onClick: () => void copyRaw(ctx.id, "response") },
          { label: "Copy Response Body", icon: "code", onClick: () => void copyRaw(ctx.id, "body") },
        ],
        exportItems: [
          { label: "Open Response Snapshot in Browser", icon: "globe", onClick: () => void shareFlow(ctx.id, true) },
          { label: "Save Request (*.http)", icon: "download", onClick: () => void saveToFile(ctx.id, "request") },
          { label: "Save Response (*.http)", icon: "download", onClick: () => void saveToFile(ctx.id, "response") },
          { separator: true },
          {
            label: isMulti ? `Export ${selectedIds.size} as HAR` : "Export Flow as HAR",
            icon: "download",
            onClick: () => void runExport(isMulti ? Array.from(selectedIds) : [ctx.id], "har"),
          },
          {
            label: isMulti ? `Export ${selectedIds.size} as JSON` : "Export Flow as JSON",
            icon: "download",
            onClick: () => void runExport(isMulti ? Array.from(selectedIds) : [ctx.id], "json"),
          },
        ],
        annotateItems: [
          {
            label: "Highlight",
            icon: "check",
            submenu: [
              ...HIGHLIGHTS.map((color) => ({ label: color[0].toUpperCase() + color.slice(1), onClick: () => void setHighlightColor(ctx.id, color) })),
              { separator: true } as ContextMenuItem,
              { label: "Clear highlight", icon: "x", onClick: () => void setHighlightColor(ctx.id, "") },
            ],
          },
          { label: "Add / Edit Comment…", icon: "code", onClick: () => void promptComment(ctx.id) },
          {
            label: "Save Auth as Role…",
            icon: "shield",
            onClick: () => {
              void promptDialog("Role name for extracted credentials (e.g. User B, Admin):", `Role #${ctx.id}`, { title: "Save Auth Role" }).then((name) => {
                if (!name?.trim()) return;
                void runToast(async () => {
                  const saved = await api.extractAuthRoleFromFlow(ctx.id, name.trim());
                  notify(`Saved auth role "${saved.name}" from #${ctx.id}`, "ok");
                });
              });
            },
          },
        ],
        filterScopeItems: ctxBare
          ? [
              { label: `Filter Host: ${ctxBare}`, icon: "filter", onClick: () => setHostFilter(ctxBare) },
              ...(ctxRow?.method ? [{ label: `Filter Method: ${ctxRow.method}`, icon: "filter" as const, onClick: () => setMethod(ctxRow.method) }] : []),
              ...(ctxRow?.path && ctxRow.path !== "/"
                ? [{ label: `Filter Path: ${(ctxRow.path || "/").split("?")[0]}`, icon: "filter" as const, onClick: () => setPathFilter((ctxRow.path || "/").split("?")[0]) }]
                : []),
              { separator: true },
              ctxInTarget
                ? {
                    label: `Remove ${ctxBare} from scope`,
                    icon: "trash",
                    onClick: () => void runToast(() => api.removeTarget(ctxBare), `${ctxBare} removed from scope.`),
                  }
                : {
                    label: `Add ${ctxBare} to scope`,
                    icon: "shield",
                    onClick: () => void runToast(() => api.addTarget(ctxBare), `${ctxBare} added to scope.`),
                  },
              {
                label: `Exclude ${ctxBare} from scope`,
                icon: "x",
                onClick: () => void runToast(() => api.addScopeRule(true, ctxBare), `Excluded ${ctxBare} from scope.`),
              },
              ...(ctxRow?.path && ctxRow.path !== "/"
                ? [{
                    label: `Exclude ${(ctxRow.path || "/").split("?")[0]} from scope`,
                    icon: "x" as const,
                    onClick: () => void runToast(() => api.addScopeRule(true, ctxBranchRule), `Excluded ${ctxBranchRule} from scope.`),
                  }]
                : []),
            ]
          : [],
      })
    : [];

  const activeFilterCount = [filter, hostFilter, pathFilter, httpql, bambda, customColScript, deduplicate, method, hideStatus, searchBodies, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener].filter(Boolean).length;

  const sharedFilterProps = {
    filtersOpen,
    setFiltersOpen,
    filterPopoverPanel,
    filterPos,
    filter,
    setFilter,
    hostFilter,
    setHostFilter,
    pathFilter,
    setPathFilter,
    searchBodies,
    setSearchBodies,
    method,
    setMethod,
    methods: METHODS,
    statusMin,
    setStatusMin,
    statusMax,
    setStatusMax,
    hideStatus,
    setHideStatus,
    lengthMin,
    setLengthMin,
    lengthMax,
    setLengthMax,
    durationMin,
    setDurationMin,
    durationMax,
    setDurationMax,
    mime,
    setMime,
    extension,
    setExtension,
    hasParameters,
    setHasParameters,
    annotated,
    setAnnotated,
    edited,
    setEdited,
    listener,
    setListener,
    inScopeOnly,
    setInScopeOnly,
    targetHosts,
    presets,
    applyPreset,
    savePreset,
    deletePreset,
    httpqlOpen,
    httpql,
    setHttpql,
    httpqlErr,
    bambdaOpen,
    bambda,
    setBambda,
    customColScript,
    setCustomColScript,
    bambdaErr,
    bambdaAutoOpen,
    onToggleBambdaAuto: () => {
      const next = !bambdaAutoOpen;
      setBambdaAutoOpen(next);
      if (next) api.getBambdaRules().then(setBambdaRules).catch(() => {});
    },
    bambdaRules,
    setBambdaRules,
    bambdaRuleErr,
    onSaveBambdaRules: async () => {
      setBambdaRuleErr("");
      try {
        await api.setBambdaRules(bambdaRules);
        notify("Saved Bambda auto-tag rules.", "ok");
      } catch (e: any) {
        setBambdaRuleErr(String(e?.message ?? e));
      }
    },
  };

  const layoutLabel = layout === "vertical" ? "Switch to side by side" : "Switch to top and bottom";

  return (
    <div className="split-v h100">
      <div className="toolbar history-toolbar">
        <div className="history-quick-search">
          <Icon name="search" size={14} />
          <input
            ref={filterInput}
            aria-label="Search Proxy History"
            placeholder="Search host, path, method…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          {filter && (
            <button type="button" className="icon-btn" aria-label="Clear search" title="Clear search" onClick={() => setFilter("")}>
              <Icon name="x" size={12} />
            </button>
          )}
        </div>
        <div className="seg-control history-mode-group" role="group" aria-label="History query helpers">
          <button
            type="button"
            className={inScopeOnly ? "active" : ""}
            disabled={targetHosts.length === 0 && !inScopeOnly}
            onClick={() => {
              const next = !inScopeOnly;
              setInScopeOnly(next);
              try { localStorage.setItem("vexar.history.inScope", next ? "1" : "0"); } catch {}
            }}
            title={targetHosts.length === 0 ? "Add hosts in Target Scope to filter in-scope traffic" : "Toggle in-scope traffic only"}
          >
            In-Scope
          </button>
          <button
            type="button"
            className={httpqlOpen || httpql ? "active" : ""}
            onClick={() => setHttpqlOpen((v) => !v)}
            title="Toggle HTTPQL boolean query bar (e.g. req.method:POST AND resp.code>=400)"
          >
            <Icon name="code" size={12} /> HTTPQL{httpql ? " *" : ""}
          </button>
          <button
            type="button"
            className={bambdaOpen || bambda || customColScript ? "active" : ""}
            onClick={() => setBambdaOpen((v) => !v)}
            title="Toggle JS Bambda filter & custom column evaluator"
          >
            Bambda{(bambda || customColScript) ? " *" : ""}
          </button>
          <button
            type="button"
            className={deduplicate ? "active" : ""}
            onClick={() => setDeduplicate((v) => !v)}
            title="Group identical method+host+path endpoints"
          >
            Dedup
          </button>
        </div>
        <div className="history-filter-anchor" ref={filterPopover}>
          <button
            type="button"
            className={`history-action ${filtersOpen || activeFilterCount > 0 ? "active" : ""}`}
            aria-expanded={filtersOpen}
            aria-controls="history-filters"
            style={{ fontVariantNumeric: "tabular-nums" }}
            onClick={() => setFiltersOpen((open) => !open)}
          >
            <Icon name="filter" size={14} />
            <span>Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}</span>
            <Icon name="chevron-down" size={12} />
          </button>
          <HistoryFilterPopover {...sharedFilterProps} />
        </div>
        {activeFilterCount > 0 && (
          <button type="button" onClick={resetAllFilters} title="Clear all active History filters">
            Reset
          </button>
        )}
        <span className="history-result-count">{total.toLocaleString()} Flows</span>
        <HistoryQueryBars {...sharedFilterProps} />
        <div className="row history-page-controls" style={{ gap: 6 }}>
          <SelectMenu
            ariaLabel="Rows per page"
            value={String(pageSize)}
            options={PAGE_SIZE_OPTIONS.map((sz) => ({ value: String(sz), label: sz === 0 ? "Virtual (100k+)" : `${sz}/pg` }))}
            onChange={(val) => {
              const next = Number(val);
              if (PAGE_SIZE_OPTIONS.includes(next)) {
                setPageSize(next);
                try { localStorage.setItem(PAGE_SIZE_KEY, String(next)); } catch {}
              }
            }}
          />
          {pageSize > 0 && total > pageSize && (
            <>
              <button type="button" className="icon-btn" title="Previous history page" aria-label="Previous history page" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>
                <Icon name="chevron-left" size={13} />
              </button>
              <span className="dim mono nw">{currentPage + 1} / {pageCount}</span>
              <button type="button" className="icon-btn" title="Next history page" aria-label="Next history page" disabled={currentPage >= pageCount - 1} onClick={() => setPage(currentPage + 1)}>
                <Icon name="chevron-right" size={13} />
              </button>
            </>
          )}
        </div>
        <div id="history-secondary-actions" className="row wrap toolbar-secondary">
            <span className="history-toolbar-divider" aria-hidden="true" />
            <button type="button" className="history-action" onClick={onOpenFindings}>
              <Icon name="shield" size={14} /> Findings{findingCount > 0 ? ` (${findingCount})` : ""}
            </button>
            <button
              ref={colBtnRef}
              type="button"
              className={`history-action toolbar-icon${extraCols.length > 0 ? " active" : ""}`}
              aria-label="Toggle optional columns"
              title="Toggle optional columns (Scheme, Params, MIME, Listener, Edited)"
              onClick={() => {
                if (colMenuPos) { setColMenuPos(null); return; }
                const rect = colBtnRef.current?.getBoundingClientRect();
                if (rect) setColMenuPos({ x: rect.left, y: rect.bottom + 4 });
              }}
            >
              <Icon name="columns" size={15} />
            </button>
            {colMenuPos && (
              <ContextMenu
                x={colMenuPos.x}
                y={colMenuPos.y}
                anchorRef={colBtnRef}
                onClose={() => setColMenuPos(null)}
                items={EXTRA_COL_OPTIONS.map(([key, label]) => ({
                  label,
                  checked: extraCols.includes(key),
                  onClick: () => toggleExtraCol(key),
                }))}
              />
            )}
            <button
              type="button"
              className="history-action toolbar-icon"
              aria-label={layoutLabel}
              title={layoutLabel}
              onClick={() => {
                const next = layout === "vertical" ? "horizontal" : "vertical";
                setLayout(next);
                try { localStorage.setItem("vexar.history.layout", next); } catch {}
              }}
            >
              <Icon name={layout === "vertical" ? "sidebar" : "layout"} size={15} />
            </button>
            <button
              type="button"
              className="history-action toolbar-icon"
              aria-label="Clear history"
              title="Clear history"
              onClick={async () => {
                if (await confirmDialog("Clear all Proxy History? This cannot be undone.", { title: "Clear history", confirmLabel: "Clear all", danger: true })) {
                  void api.clearHistory().then(() => {
                    setSelectedIds(new Set());
                    setSelected(null);
                    setSelId(null);
                    refresh();
                  });
                }
              }}
            >
              <Icon name="trash" size={16} />
            </button>
            <button
              type="button"
              className="history-action"
              title="Import HAR or Burp Suite XML into History (appends without clearing)"
              onClick={async () => {
                try {
                  const count = await api.importCaptureFile();
                  if (count > 0) {
                    notify(`Imported ${count} ${count === 1 ? "exchange" : "exchanges"} into History.`, "ok");
                    refresh();
                  }
                } catch (err: any) {
                  notify(`Import failed: ${String(err?.message ?? err)}`, "error");
                }
              }}
            >
              <Icon name="upload" size={13} />
              <span>Import</span>
            </button>
            <div className="export-dropdown">
              <button
                ref={exportBtnRef}
                type="button"
                className="icon-btn"
                aria-expanded={exportMenuPos !== null}
                title="Export filtered traffic in multiple formats"
                onClick={() => {
                  setBatchExportPos(null);
                  if (exportMenuPos) {
                    setExportMenuPos(null);
                    return;
                  }
                  const rect = exportBtnRef.current?.getBoundingClientRect();
                  if (rect) {
                    setExportMenuPos({ x: rect.left, y: rect.bottom + 4 });
                  }
                }}
                disabled={exportBusy || total === 0}
              >
                <Icon name="download" size={13} />
                <span>{exportProgress ? `Exporting ${exportProgress.done}/${exportProgress.total}` : "Export ▾"}</span>
              </button>
              {exportProgress && <button type="button" onClick={() => { cancelExport.current = true; }}>Cancel export</button>}
              {exportMenuPos && (
                <ContextMenu
                  x={exportMenuPos.x}
                  y={exportMenuPos.y}
                  anchorRef={exportBtnRef}
                  onClose={() => setExportMenuPos(null)}
                  items={[
                    { label: `All matching exchanges (${total})`, submenu: EXPORT_FORMATS.map(([fmt, label, hint]) => ({ label, hint, onClick: () => void runExport(null, fmt) })) },
                    { label: "First N matching exchanges", submenu: EXPORT_FORMATS.map(([fmt, label, hint]) => ({
                      label, hint, onClick: async () => {
                        const input = await promptDialog("How many matching exchanges should be exported, in the current table order?", String(Math.min(total, 100)));
                        if (input === null) return;
                        const count = Number(input);
                        if (!Number.isSafeInteger(count) || count < 1 || count > total) {
                          notify(`Enter a whole number from 1 to ${total}.`, "warn");
                          return;
                        }
                        void runExport(null, fmt, count);
                      },
                    })) },
                    { label: `Selected exchanges (${selectedIds.size})`, disabled: selectedIds.size === 0, submenu: EXPORT_FORMATS.map(([fmt, label, hint]) => ({ label, hint, onClick: () => void runExport(Array.from(selectedIds), fmt) })) },
                  ]}
                />
              )}
            </div>
          </div>
        {(() => {
          const chips: [string, () => void, boolean?][] = [
            ...(method ? [[`Method: ${method}`, () => setMethod("")] as [string, () => void]] : []),
            ...(hostFilter ? [[`Host: ${hostFilter}`, () => setHostFilter(""), true] as [string, () => void, boolean]] : []),
            ...(pathFilter ? [[`Path: ${pathFilter}`, () => setPathFilter(""), true] as [string, () => void, boolean]] : []),
            ...(inScopeOnly ? [["In-Scope", () => { setInScopeOnly(false); try { localStorage.setItem("vexar.history.inScope", "0"); } catch {} }] as [string, () => void]] : []),
            ...((statusMin || statusMax) ? [[`Status: ${statusMin || "*"}–${statusMax || "*"}`, () => { setStatusMin(""); setStatusMax(""); }] as [string, () => void]] : []),
            ...(hideStatus ? [[`Hide: ${hideStatus}`, () => setHideStatus("")] as [string, () => void]] : []),
            ...(mime ? [[`MIME: ${mime}`, () => setMime("")] as [string, () => void]] : []),
            ...(extension ? [[`Ext: ${extension}`, () => setExtension("")] as [string, () => void]] : []),
            ...(hasParameters ? [["Has Params", () => setHasParameters(false)] as [string, () => void]] : []),
            ...(annotated ? [["Annotated", () => setAnnotated(false)] as [string, () => void]] : []),
            ...(edited ? [["Edited", () => setEdited(false)] as [string, () => void]] : []),
          ];
          return chips.length > 0 ? (
            <div className="row wrap history-active-chips">
              <span className="dim fs11">Active filters:</span>
              {chips.map(([lbl, clr, mono]) => (
                <span key={lbl} className={`target-chip${mono ? " mono" : ""}`}>{lbl} <button type="button" onClick={clr}>×</button></span>
              ))}
            </div>
          ) : null;
        })()}
      </div>

      {selectedIds.size > 0 && (
        <div className="batch-bar">
          <span className="batch-count-badge">
            <Icon name="check" size={13} />
            {selectedIds.size} {selectedIds.size === 1 ? "flow" : "flows"} selected
          </span>
          <button onClick={() => setSelectedIds(new Set())}>Clear selection</button>
          <button className="primary" onClick={batchSendToRepeater}>
            <Icon name="repeat" size={12} />
            Send to Repeater ({selectedIds.size})
          </button>
          <button onClick={() => void batchSendToIntruder()}>
            <Icon name="crosshair" size={12} />
            Send to Intruder ({selectedIds.size})
          </button>
          {onSendToScanner && (
            <button onClick={() => void runToast(() => Promise.all(Array.from(selectedIds).map((id) => api.getFlow(id))).then(onSendToScanner))}>
              <Icon name="shield" size={12} />
              Scan Selected ({selectedIds.size})
            </button>
          )}
          <div className="export-dropdown">
            <button
              ref={batchExportBtnRef}
              type="button"
              aria-expanded={batchExportPos !== null}
              onClick={() => {
                setExportMenuPos(null);
                if (batchExportPos) {
                  setBatchExportPos(null);
                  return;
                }
                const rect = batchExportBtnRef.current?.getBoundingClientRect();
                if (rect) {
                  setBatchExportPos({ x: rect.left, y: rect.bottom + 4 });
                }
              }}
              disabled={exportBusy}
            >
              <Icon name="download" size={12} />
              Export Selected ▾
            </button>
            {batchExportPos && (
              <ContextMenu
                x={batchExportPos.x}
                y={batchExportPos.y}
                anchorRef={batchExportBtnRef}
                onClose={() => setBatchExportPos(null)}
                items={EXPORT_FORMATS.map(([fmt, label, hint]) => ({ label, hint, onClick: () => void runExport(Array.from(selectedIds), fmt) }))}
              />
            )}
          </div>
        </div>
      )}

      <ResizableSplit
        direction={layout}
        storageKey={`history.${layout}`}
        initialSize={layout === "vertical" ? 56 : 44}
        first={
          <HistoryTable
            rows={pageRows}
            rowAt={virtualRowAt}
            virtualMode={pageSize === 0}
            total={total}
            sortBy={sortBy}
            sortDir={sortDir}
            onSortChange={toggleSort}
            onVisibleRangeChange={handleVisibleRangeChange}
            selectedIds={selectedIds}
            selId={selId}
            customColScript={customColScript}
            extraCols={extraCols}
            inScopeOnly={inScopeOnly}
            onSelect={select}
            onContextMenu={setCtx}
            onToggleSelect={toggleSelect}
            onToggleSelectAll={toggleSelectAll}
          />
        }
        second={
          view ? (
            <div className="split-v h100">
              <div className="toolbar wrap g6">
                <span className="mono grow trunc" title={view.url} style={{ minWidth: 160 }}>
                  <b style={{ marginRight: 6 }}>{view.method}</b> {view.url}
                </span>
                <input
                  style={{ width: 190, minWidth: 120 }}
                  placeholder="Note / tag…"
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && saveAnnotation()}
                />
                <SelectMenu
                  ariaLabel="Highlight colour"
                  value={highlight}
                  onChange={(next) => {
                    setHighlight(next);
                    void runToast(async () => {
                      await api.annotateFlow(view.id, comment, next);
                      refresh();
                    });
                  }}
                  options={[
                    { value: "", label: "No highlight" },
                    { value: "red", label: "Red" },
                    { value: "orange", label: "Orange" },
                    { value: "yellow", label: "Yellow" },
                    { value: "green", label: "Green" },
                    { value: "blue", label: "Blue" },
                    { value: "purple", label: "Purple" },
                  ]}
                />
                <button type="button" onClick={saveAnnotation} title="Save note/tag">
                  Save
                </button>
                <button type="button" onClick={() => onSendToRepeater(view.id)} title="Send to Repeater (Ctrl+R)">
                  <Icon name="repeat" size={13} />
                  Repeater
                </button>
                <button type="button" onClick={() => onSendToIntruder(view)} title="Send to Intruder (Ctrl+I)">
                  <Icon name="crosshair" size={13} />
                  Intruder
                </button>
                {onSendToScanner && (
                  <button type="button" onClick={() => onSendToScanner(view)} title="Send to active Scanner (audit this request)">
                    <Icon name="shield" size={13} />
                    Scanner
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setPoc((p) => (p == null ? buildCSRFPoC(view) : null))}
                  title="Generate an auto-submitting HTML form PoC for this request"
                >
                  <Icon name="code" size={13} />
                  CSRF PoC
                </button>
                <button
                  type="button"
                  className={inspectorOpen ? "primary" : ""}
                  aria-pressed={inspectorOpen}
                  onClick={() => setInspectorOpen((v) => !v)}
                >
                  Inspector
                </button>
              </div>

              {poc != null && (
                <div className="split-v" style={{ maxHeight: 220, borderBottom: "1px solid var(--border)" }}>
                  <div className="toolbar">
                    <b>CSRF PoC</b>
                    <span className="dim">auto-submitting form — authorised targets only</span>
                    <span className="grow" />
                    {pocErr && <span className="err-text">{pocErr}</span>}
                    <button
                      onClick={async () => {
                        if (await copyText(poc)) setPocErr("");
                        else setPocErr("Copy failed — select the HTML manually.");
                      }}
                    >
                      Copy HTML
                    </button>
                    <button onClick={() => setPoc(null)}>Close</button>
                  </div>
                  <div className="f1 mh120 df bt">
                    <LazyCodeEditor
                      value={poc}
                      language="html"
                      ariaLabel="CSRF PoC HTML"
                      wordWrap
                    />
                  </div>
                </div>
              )}

              <div className="history-response-summary" aria-label="Selected response metrics">
                <span><b>Status</b> {view.error ? "Error" : view.statusCode || "No response"}</span>
                <span><b>Response Time</b> {view.durationMs.toLocaleString()} ms</span>
                <span><b>Wire Body</b> {view.respLength.toLocaleString()} bytes</span>
                <span><b>MIME Type</b> {view.mime || "Unknown"}</span>
                {view.respEncoding && <span><b>Encoding</b> {view.respEncoding}</span>}
                {view.timings && (
                  <span className="dim mono" title={`DNS: ${view.timings.dnsMs}ms | TCP: ${view.timings.connectMs}ms | TLS: ${view.timings.tlsMs}ms | TTFB: ${view.timings.ttfbMs}ms | Total: ${view.timings.totalMs}ms`}>
                    TLS {view.timings.tlsMs}ms · TTFB {view.timings.ttfbMs}ms
                  </span>
                )}
              </div>

              {(() => {
                const exchange = (
                  <HttpExchangeSplit
                    storageKey="history.reqres"
                    requestRaw={view.requestRaw}
                    responseRaw={view.responseRaw}
                    error={view.error}
                    urlHint={view.url}
                    hostHint={view.host}
                    schemeHint={view.scheme}
                    flowId={view.id}
                    reqRawBase64={view.reqRawBase64}
                    respRawBase64={view.respRawBase64}
                    isBinaryReq={view.isBinaryReq}
                    previewNote={view.previewNote}
                    isBinaryResp={view.isBinaryResp}
                    respHeaders={view.respHeaders}
                    mime={view.mime}
                    responseTitle={
                      view.error
                        ? "Response — error"
                        : `Response — ${view.statusCode}` +
                          (view.respEncoding ? `, decoded ${view.respEncoding}` : "")
                    }
                  />
                );
                if (inspectorOpen) {
                  return (
                    <ResizableSplit
                      direction="horizontal"
                      storageKey="history.inspector"
                      initialSize={74}
                      minSize={50}
                      maxSize={86}
                      separatorLabel="Resize exchange split and request inspector"
                      first={exchange}
                      second={
                        <RequestInspector
                          raw={view.requestRaw}
                          readOnly
                          onChange={() => {}}
                          notes={comment}
                          urlHint={view.url}
                        />
                      }
                    />
                  );
                }
                return exchange;
              })()}
            </div>
          ) : (
            <EmptyState icon="search" title="Select a request">
              Pick a request in the table to inspect its raw headers, body and response.
              Right-click any row for repeater, intruder, or cURL actions.
            </EmptyState>
          )
        }
      />
      {ctx && <ContextMenu x={ctx.x} y={ctx.y} items={ctxItems} onClose={() => setCtx(null)} />}
    </div>
  );
}
