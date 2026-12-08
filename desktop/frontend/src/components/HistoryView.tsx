import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import SelectMenu from "./SelectMenu";
import {
  api,
  BambdaRule,
  copyText,
  downloadFile,
  exportFlowsToCSV,
  exportFlowsToHAR,
  exportFlowsToJSON,
  exportFlowsToRawHTTP,
  hostOf,
  isNotTarget,
  matchesTarget,
  on,
  Entry,
  FlowView,
  HistoryQuery,
  ScopeConfig,
} from "../lib/api";
import { exportFlowsToCurl } from "../lib/httpMessage";
import { responsePreview, shareResponseSnapshot } from "../lib/responsePreview";
import { splitRawHeadersBody } from "../lib/httpEditorUtils";
import HttpExchangeSplit from "./HttpExchangeSplit";
import LazyCodeEditor from "./LazyCodeEditor";
import RequestInspector from "./RequestInspector";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import HistoryTable from "./history/HistoryTable";
import { HistoryFilterPopover, HistoryQueryBars } from "./history/HistoryFilterBar";
import EmptyState from "./EmptyState";
import { notify } from "../lib/toast";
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

const PLUS_KEY = "vexar.activeScanPlus";

function loadPlus(): boolean {
  try {
    const v = localStorage.getItem(PLUS_KEY);
    return v === "1";
  } catch {
    return false;
  }
}

interface Props {
  onSendToRepeater: (flowId: number) => void;
  onSendToIntruder: (flow: FlowView) => void;
  onOpenScanner: () => void;
  onConfigureScan: (flowId: number) => void;
  focusFlow?: number | null;
  clearFocus?: () => void;
  isVisible?: boolean;
}

export default function HistoryView({
  onSendToRepeater,
  onSendToIntruder,
  onOpenScanner,
  onConfigureScan,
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
  const [scanning, setScanning] = useState<Set<number>>(new Set());
  const [scanErr, setScanErr] = useState("");
  const [plus, setPlus] = useState(loadPlus);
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
  const [scanMenuOpen, setScanMenuOpen] = useState(false);
  const scanMenuButton = useRef<HTMLButtonElement>(null);
  const scanMenuPanel = useRef<HTMLDivElement>(null);
  const [scanMenuPosition, setScanMenuPosition] = useState({ top: 0, left: 0 });

  useLayoutEffect(() => {
    if (!scanMenuOpen) return;
    const position = () => {
      const rect = scanMenuButton.current?.getBoundingClientRect();
      if (!rect) return;
      const width = 260;
      const left = Math.max(8, Math.min(rect.right - width, window.innerWidth - width - 8));
      const top = rect.bottom + 8 + 210 > window.innerHeight ? Math.max(8, rect.top - 218) : rect.bottom + 8;
      setScanMenuPosition({ top, left });
    };
    const closeOutside = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!scanMenuButton.current?.contains(target) && !scanMenuPanel.current?.contains(target)) setScanMenuOpen(false);
    };
    const closeEscape = (event: KeyboardEvent) => { if (event.key === "Escape") setScanMenuOpen(false); };
    position();
    window.addEventListener("resize", position);
    window.addEventListener("scroll", position, true);
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("keydown", closeEscape);
    return () => {
      window.removeEventListener("resize", position);
      window.removeEventListener("scroll", position, true);
      document.removeEventListener("pointerdown", closeOutside);
      document.removeEventListener("keydown", closeEscape);
    };
  }, [scanMenuOpen]);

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
  const [toolbarMore, setToolbarMore] = useState(false);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const batchExportBtnRef = useRef<HTMLButtonElement>(null);
  const [exportBusy, setExportBusy] = useState(false);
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
    return on("scope:changed", (s: ScopeConfig) => setScope(s));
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

  const batchSendToRepeater = () => {
    if (selectedIds.size === 0) return;
    const ids = Array.from(selectedIds);
    ids.forEach((id) => onSendToRepeater(id));
    notify(`Queued ${ids.length} requests into Repeater.`, "ok");
  };

  const batchActiveScan = async (aggressive: boolean) => {
    if (selectedIds.size === 0) return;
    const ids = Array.from(selectedIds);
    notify(`Queuing ${ids.length} flows for active scan…`, "ok");
    for (const id of ids) {
      try {
        const f = await api.getFlow(id);
        await activeScan(f, aggressive, false);
      } catch { }
    }
    onOpenScanner();
  };

  const runExport = async (ids: number[] | null, format: "har" | "curl" | "csv" | "raw" | "json") => {
    setExportMenuPos(null);
    setBatchExportPos(null);
    if (ids !== null && ids.length === 0) {
      notify("No flows to export.", "warn");
      return;
    }
    setExportBusy(true);
    try {
      const ts = new Date().toISOString().slice(0, 19).replace(/[:.]/g, "-");
      let entries: Entry[];
      if (ids === null) {
        entries = await api.listHistorySnapshot(queryRef.current);
        ids = entries.map((entry) => entry.id);
      } else {
        entries = await api.historyEntriesByID(ids);
      }
      if (ids.length === 0) { notify("No flows to export.", "warn"); return; }
      if (format === "csv") {
        downloadFile(`vexar-history-${ts}.csv`, exportFlowsToCSV(entries), "text/csv");
        notify(`Exported ${entries.length} flows to CSV.`, "ok");
        return;
      }
      notify(`Preparing export for ${ids.length} flows…`, "ok");
      setExportProgress({ done: 0, total: ids.length });
      const flows: FlowView[] = [];
      for (let i = 0; i < ids.length; i++) {
        try {
          flows.push(await api.getFlow(ids[i]));
        } catch { }
        if ((i + 1) % 25 === 0 || i + 1 === ids.length) {
          setExportProgress({ done: i + 1, total: ids.length });
        }
      }
      if (format === "har") {
        downloadFile(`vexar-export-${ts}.har`, exportFlowsToHAR(flows), "application/json");
        notify(`Exported ${flows.length} flows to HAR.`, "ok");
      } else if (format === "curl") {
        downloadFile(`vexar-curl-${ts}.sh`, exportFlowsToCurl(flows), "text/x-shellscript");
        notify(`Exported ${flows.length} curl commands.`, "ok");
      } else if (format === "raw") {
        downloadFile(`vexar-raw-${ts}.txt`, exportFlowsToRawHTTP(flows), "text/plain");
        notify(`Exported ${flows.length} raw HTTP exchanges.`, "ok");
      } else if (format === "json") {
        downloadFile(`vexar-flows-${ts}.json`, exportFlowsToJSON(flows), "application/json");
        notify(`Exported ${flows.length} flows to JSON.`, "ok");
      }
    } catch (e: any) {
      notify(`Export failed: ${e?.message ?? e}`, "error");
    } finally {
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
    const offScan = on("activescan:done", (d: { flowId?: number; message?: string }) => {
      setScanning((prev) => {
        const next = new Set(prev);
        if (d && typeof d.flowId === "number") next.delete(d.flowId);
        else next.clear(); // legacy string payload: clear conservatively
        return next;
      });
      if (d && d.message) setScanErr(d.message);
    });
    return () => {
      offFlow();
      offChanged();
      offProj();
      offScan();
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
      const panelW = Math.min(440, window.innerWidth - 24);
      const left = Math.max(12, Math.min(rect.right - panelW, window.innerWidth - panelW - 12));
      const top = rect.bottom + 7;
      const maxHeight = Math.max(260, Math.min(680, window.innerHeight - top - 16));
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

  // Ctrl/Cmd+K from anywhere focuses the quick search field.
  useEffect(() => {
    const focus = () => {
      const el = filterInput.current;
      if (!el) return;
      el.focus();
      el.select();
    };
    window.addEventListener("vexar:focus-filter", focus);
    return () => window.removeEventListener("vexar:focus-filter", focus);
  }, []);

  // Keyboard shortcuts: Ctrl+R -> Send to Repeater, Ctrl+I -> Send to Intruder
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const key = e.key.toLowerCase();
      if (key === "r") {
        e.preventDefault();
        e.stopPropagation();
        if (selectedIds.size > 1) {
          batchSendToRepeater();
        } else if (selId != null) {
          onSendToRepeater(selId);
          notify(`Flow #${selId} queued into Repeater.`, "ok");
        } else if (visibleRows.length > 0) {
          onSendToRepeater(visibleRows[0].id);
          notify(`Flow #${visibleRows[0].id} queued into Repeater.`, "ok");
        }
      } else if (key === "i") {
        e.preventDefault();
        e.stopPropagation();
        handleCustomSendToIntruder();
      }
    };

    const handleCustomSend = () => {
      if (selectedIds.size > 1) {
        batchSendToRepeater();
      } else if (selId != null) {
        onSendToRepeater(selId);
        notify(`Flow #${selId} queued into Repeater.`, "ok");
      } else if (visibleRows.length > 0) {
        onSendToRepeater(visibleRows[0].id);
        notify(`Flow #${visibleRows[0].id} queued into Repeater.`, "ok");
      }
    };

    const handleCustomSendToIntruder = () => {
      if (view) {
        onSendToIntruder(view);
        notify(`Flow #${view.id} sent to Intruder.`, "ok");
      } else if (selId != null) {
        api.getFlow(selId).then((f) => {
          onSendToIntruder(f);
          notify(`Flow #${f.id} sent to Intruder.`, "ok");
        }).catch(() => {});
      } else if (visibleRows.length > 0) {
        api.getFlow(visibleRows[0].id).then((f) => {
          onSendToIntruder(f);
          notify(`Flow #${f.id} sent to Intruder.`, "ok");
        }).catch(() => {});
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
      const row = rows.find((r) => r.id === id) || (await api.historyEntriesByID([id]))[0];
      setComment(row?.comment ?? "");
      setHighlight(row?.highlight && row.highlight !== "ai" ? row.highlight : "");
    } catch {
      setSelected(null);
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

  // Only targets may be scanned; offer to add this request's host.
  const activeScan = async (flow: FlowView, aggressive: boolean, openScanner = true) => {
    setScanErr("");
    setScanning((prev) => new Set(prev).add(flow.id));
    const drop = () =>
      setScanning((prev) => {
        const next = new Set(prev);
        next.delete(flow.id);
        return next;
      });
    try {
      await api.activeScan(flow.id, aggressive, plus);
      if (openScanner) onOpenScanner();
    } catch (e) {
      drop();
      if (!isNotTarget(e)) {
        setScanErr("Active scan failed: " + ((e as any)?.message ?? e));
        return;
      }
      const host = hostOf(flow.host);
      if (!(await confirmDialog(`${host} isn't one of your targets, and VEXAR only scans targets.\n\nAdd ${host} as a target and scan? Only do this for sites you're allowed to test.`, { title: "Add Scan Target", confirmLabel: "Add Target & Scan" }))) {
        return;
      }
      try {
        await api.addTarget(host);
      } catch (err: any) {
        setScanErr("Add target failed: " + (err?.message ?? err));
        return;
      }
      setScanning((prev) => new Set(prev).add(flow.id));
      try {
        await api.activeScan(flow.id, aggressive, plus);
        if (openScanner) onOpenScanner();
      } catch (err: any) {
        drop();
        setScanErr("Active scan failed: " + (err?.message ?? err));
      }
    }
  };

  const togglePlus = (on: boolean) => {
    setPlus(on);
    try {
      localStorage.setItem(PLUS_KEY, on ? "1" : "0");
    } catch {
      /* storage unavailable: the choice lasts until reload */
    }
  };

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

  const saveAnnotation = async () => {
    if (view == null) return;
    setScanErr("");
    try {
      await api.annotateFlow(view.id, comment, highlight);
      refresh();
    } catch (e: any) {
      setScanErr("Save note failed: " + (e?.message ?? e));
    }
  };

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
    const q = f.url.indexOf("?");
    if (f.method.toUpperCase() === "GET" && q >= 0) {
      pushPairs(f.url.slice(q + 1));
    } else {
      const sep = f.requestRaw.indexOf("\r\n\r\n");
      const body = (sep >= 0 ? f.requestRaw.slice(sep + 4) : "").trim();
      if (body) pushPairs(body);
    }
    const inputs = fields
      .map(([k, v]) => `      <input type="hidden" name="${esc(k)}" value="${esc(v)}">`)
      .join("\n");
    // The comment is escaped too: a URL containing "-->" must not break out.
    const head = `<!-- CSRF PoC for ${esc(f.method)} ${esc(f.url)} — generated by VEXAR, authorised targets only -->`;
    // GET submits its params both in action and as inputs; strip the query
    // from action so each param goes exactly once.
    const action = f.method.toUpperCase() === "GET" ? f.url.split("?")[0] : f.url;
    return `${head}\n<html>\n  <body>\n    <form action="${esc(action)}" method="${esc(f.method.toUpperCase())}">\n${inputs}\n      <input type="submit" value="Submit request">\n    </form>\n    <script>document.forms[0].submit();</script>\n  </body>\n</html>\n`;
  };

  const buildCurl = (f: FlowView): string => {
    const sh = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
    const sep = f.requestRaw.indexOf("\r\n\r\n");
    const head = sep >= 0 ? f.requestRaw.slice(0, sep) : f.requestRaw;
    const body = sep >= 0 ? f.requestRaw.slice(sep + 4) : "";
    const lines = head.split("\r\n");
    const method = (lines[0]?.split(" ")[0] || f.method).toUpperCase();
    const parts = [`curl -i -sS -X ${method} ${sh(f.url)}`];
    for (const line of lines.slice(1)) {
      if (!line) continue;
      const i = line.indexOf(":");
      if (i < 0) continue;
      const name = line.slice(0, i).trim();
      // These are set by the client/transport, not the caller.
      if (/^(content-length|connection|accept-encoding|proxy-connection)$/i.test(name)) continue;
      parts.push(`  -H ${sh(line.trim())}`);
    }
    if (body) parts.push(`  --data-raw ${sh(body)}`);
    return parts.join(" \\\n");
  };

  const shareFlow = (id: number, open: boolean) => shareResponseSnapshot(async () => {
    const flow = await api.getFlow(id);
    const { body } = splitRawHeadersBody(flow.responseRaw);
    return responsePreview(body, flow.mime, Boolean(flow.isBinaryResp), flow.respRawBase64, flow.url, flow.previewNote);
  }, open);

  const copyFromFlow = async (id: number, kind: "url" | "curl") => {
    try {
      const f = await api.getFlow(id);
      const text = kind === "url" ? f.url : buildCurl(f);
      if (await copyText(text)) {
        notify(kind === "url" ? "URL copied." : "cURL command copied.", "ok");
      } else {
        notify("Copy failed — select the text manually.", "error");
      }
    } catch (e: any) {
      notify(`Could not read the request: ${e?.message ?? e}`, "error");
    }
  };

  const copyRaw = async (id: number, part: "request" | "response" | "body") => {
    try {
      const f = await api.getFlow(id);
      let text = f.requestRaw;
      if (part === "response") text = f.responseRaw;
      else if (part === "body") {
        const sep = f.responseRaw.indexOf("\r\n\r\n");
        text = sep !== -1 ? f.responseRaw.slice(sep + 4) : f.responseRaw;
      }
      if (await copyText(text)) {
        notify(`Copied ${part} to clipboard.`, "ok");
      }
    } catch (e: any) {
      notify(`Copy failed: ${e?.message ?? e}`, "error");
    }
  };

  const saveToFile = async (id: number, part: "request" | "response") => {
    try {
      const f = await api.getFlow(id);
      const text = part === "request" ? f.requestRaw : f.responseRaw;
      const filename = `flow-${id}-${part}.http`;
      downloadFile(filename, text, "text/plain");
      notify(`Saved to ${filename}`, "ok");
    } catch (e: any) {
      notify(`Save failed: ${e?.message ?? e}`, "error");
    }
  };

  const setHighlightColor = async (id: number, color: string) => {
    const targetIds = selectedIds.has(id) ? Array.from(selectedIds) : [id];
    for (const tid of targetIds) {
      const row = rows.find((r) => r.id === tid);
      try {
        await api.annotateFlow(tid, row?.comment ?? "", color);
      } catch { }
    }
    refresh();
    notify(`Highlight updated for ${targetIds.length} ${targetIds.length === 1 ? "flow" : "flows"}.`, "ok");
  };

  const promptComment = async (id: number) => {
    const row = rows.find((r) => r.id === id);
    const text = await promptDialog("Enter note/comment for flow #" + id + ":", row?.comment ?? "", { title: "Flow Note" });
    if (text === null) return;
    try {
      await api.annotateFlow(id, text.trim(), row?.highlight ?? "");
      refresh();
      notify("Comment updated.", "ok");
    } catch (e: any) {
      notify(`Failed to update comment: ${e?.message ?? e}`, "error");
    }
  };

  const sendFlowToIntruder = async (id: number) => {
    try {
      onSendToIntruder(await api.getFlow(id));
    } catch (e: any) {
      notify(`Could not open the request: ${e?.message ?? e}`, "error");
    }
  };

  const scanFromMenu = async (id: number, aggressive: boolean) => {
    try {
      const f = await api.getFlow(id);
      await activeScan(f, aggressive);
    } catch (e: any) {
      notify(`Scan failed: ${e?.message ?? e}`, "error");
    }
  };

  const ctxRow = ctx ? rows.find((r) => r.id === ctx.id) : undefined;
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
        onSendToIntruder: () => void sendFlowToIntruder(ctx.id),
        extraSendItems: [
          {
            label: "Active Scan (Safe)",
            icon: "search",
            onClick: () => void scanFromMenu(ctx.id, false),
          },
          {
            label: "Active Scan+ (Aggressive)",
            icon: "alert",
            danger: true,
            onClick: async () => {
              if (
                !(await confirmDialog(
                  "Aggressive scan sends boolean/time-based SQLi, command-injection and SSRF probes, which make the target do real work. Only run this against systems you are authorised to test.\n\nContinue?",
                  { title: "Confirm Aggressive Scan", confirmLabel: "Start Scan", danger: true }
                ))
              )
                return;
              void scanFromMenu(ctx.id, true);
            },
          },
          { separator: true },
          {
            label: "Organizer",
            icon: "check",
            onClick: async () => {
              try {
                await api.organizerAddFlow(ctx.id, "", "medium");
                notify(`Added flow #${ctx.id} to Organizer.`, "ok");
              } catch (e: any) {
                notify(`Organizer failed: ${e?.message ?? e}`, "error");
              }
            },
          },
          {
            label: "Flag for AI Review",
            icon: "bot",
            onClick: async () => {
              try {
                await api.organizerAddFlow(ctx.id, "AI Review", "high");
                await api.annotateFlow(ctx.id, "Flagged for AI review", "orange");
                refresh();
                notify(`Flagged flow #${ctx.id} for AI review in Organizer.`, "ok");
              } catch (e: any) {
                notify(`Flag for AI failed: ${e?.message ?? e}`, "error");
              }
            },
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
                    onClick: async () => {
                      try {
                        await api.removeTarget(ctxBare);
                        notify(`${ctxBare} removed from scope.`, "ok");
                      } catch (e: any) {
                        notify(`Remove target failed: ${e?.message ?? e}`, "error");
                      }
                    },
                  }
                : {
                    label: `Add ${ctxBare} to scope`,
                    icon: "shield",
                    onClick: async () => {
                      try {
                        await api.addTarget(ctxBare);
                        notify(`${ctxBare} added to scope.`, "ok");
                      } catch (e: any) {
                        notify(`Add target failed: ${e?.message ?? e}`, "error");
                      }
                    },
                  },
              {
                label: `Exclude ${ctxBare} from scope`,
                icon: "x",
                onClick: async () => {
                  try {
                    await api.addScopeRule(true, ctxBare);
                    notify(`Excluded ${ctxBare} from scope.`, "ok");
                  } catch (e: any) {
                    notify(`Exclude host failed: ${e?.message ?? e}`, "error");
                  }
                },
              },
              ...(ctxRow?.path && ctxRow.path !== "/"
                ? [{
                    label: `Exclude ${(ctxRow.path || "/").split("?")[0]} from scope`,
                    icon: "x" as const,
                    onClick: async () => {
                      try {
                        await api.addScopeRule(true, ctxBranchRule);
                        notify(`Excluded ${ctxBranchRule} from scope.`, "ok");
                      } catch (e: any) {
                        notify(`Exclude path failed: ${e?.message ?? e}`, "error");
                      }
                    },
                  }]
                : []),
            ]
          : [],
      })
    : [];

  const activeFilterCount = [filter, hostFilter, pathFilter, httpql, method, hideStatus, searchBodies, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener].filter(Boolean).length;

  return (
    <div className="split-v">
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
          {filter && <button type="button" aria-label="Clear search" title="Clear search" onClick={() => setFilter("")}>×</button>}
        </div>
        <div className="seg-control history-mode-group" role="group" aria-label="History query helpers">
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
            className={`history-action ${filtersOpen || activeFilterCount > 0 ? "active" : ""}`}
            aria-expanded={filtersOpen}
            aria-controls="history-filters"
            style={{ fontVariantNumeric: "tabular-nums" }}
            onClick={() => setFiltersOpen((open) => !open)}
          >
            <Icon name="filter" size={14} />
            <span>Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}</span>
            <span>▾</span>
          </button>
          <HistoryFilterPopover
            filtersOpen={filtersOpen}
            setFiltersOpen={setFiltersOpen}
            filterPopoverPanel={filterPopoverPanel}
            filterPos={filterPos}
            filter={filter}
            setFilter={setFilter}
            hostFilter={hostFilter}
            setHostFilter={setHostFilter}
            pathFilter={pathFilter}
            setPathFilter={setPathFilter}
            searchBodies={searchBodies}
            setSearchBodies={setSearchBodies}
            method={method}
            setMethod={setMethod}
            methods={METHODS}
            statusMin={statusMin}
            setStatusMin={setStatusMin}
            statusMax={statusMax}
            setStatusMax={setStatusMax}
            hideStatus={hideStatus}
            setHideStatus={setHideStatus}
            lengthMin={lengthMin}
            setLengthMin={setLengthMin}
            lengthMax={lengthMax}
            setLengthMax={setLengthMax}
            durationMin={durationMin}
            setDurationMin={setDurationMin}
            durationMax={durationMax}
            setDurationMax={setDurationMax}
            mime={mime}
            setMime={setMime}
            extension={extension}
            setExtension={setExtension}
            hasParameters={hasParameters}
            setHasParameters={setHasParameters}
            annotated={annotated}
            setAnnotated={setAnnotated}
            edited={edited}
            setEdited={setEdited}
            listener={listener}
            setListener={setListener}
            inScopeOnly={inScopeOnly}
            setInScopeOnly={setInScopeOnly}
            targetHosts={targetHosts}
            presets={presets}
            applyPreset={applyPreset}
            savePreset={savePreset}
            deletePreset={deletePreset}
            httpqlOpen={httpqlOpen}
            httpql={httpql}
            setHttpql={setHttpql}
            httpqlErr={httpqlErr}
            bambdaOpen={bambdaOpen}
            bambda={bambda}
            setBambda={setBambda}
            customColScript={customColScript}
            setCustomColScript={setCustomColScript}
            bambdaErr={bambdaErr}
            bambdaAutoOpen={bambdaAutoOpen}
            onToggleBambdaAuto={() => {
              const next = !bambdaAutoOpen;
              setBambdaAutoOpen(next);
              if (next) api.getBambdaRules().then(setBambdaRules).catch(() => {});
            }}
            bambdaRules={bambdaRules}
            setBambdaRules={setBambdaRules}
            bambdaRuleErr={bambdaRuleErr}
            onSaveBambdaRules={async () => {
              setBambdaRuleErr("");
              try {
                await api.setBambdaRules(bambdaRules);
                notify("Saved Bambda auto-tag rules.", "ok");
              } catch (e: any) {
                setBambdaRuleErr(String(e?.message ?? e));
              }
            }}
          />
        </div>
        <span className="history-result-count">{total.toLocaleString()} Flows</span>
        <HistoryQueryBars
          filtersOpen={filtersOpen}
          setFiltersOpen={setFiltersOpen}
          filterPopoverPanel={filterPopoverPanel}
          filterPos={filterPos}
          filter={filter}
          setFilter={setFilter}
          hostFilter={hostFilter}
          setHostFilter={setHostFilter}
          pathFilter={pathFilter}
          setPathFilter={setPathFilter}
          searchBodies={searchBodies}
          setSearchBodies={setSearchBodies}
          method={method}
          setMethod={setMethod}
          methods={METHODS}
          statusMin={statusMin}
          setStatusMin={setStatusMin}
          statusMax={statusMax}
          setStatusMax={setStatusMax}
          hideStatus={hideStatus}
          setHideStatus={setHideStatus}
          lengthMin={lengthMin}
          setLengthMin={setLengthMin}
          lengthMax={lengthMax}
          setLengthMax={setLengthMax}
          durationMin={durationMin}
          setDurationMin={setDurationMin}
          durationMax={durationMax}
          setDurationMax={setDurationMax}
          mime={mime}
          setMime={setMime}
          extension={extension}
          setExtension={setExtension}
          hasParameters={hasParameters}
          setHasParameters={setHasParameters}
          annotated={annotated}
          setAnnotated={setAnnotated}
          edited={edited}
          setEdited={setEdited}
          listener={listener}
          setListener={setListener}
          inScopeOnly={inScopeOnly}
          setInScopeOnly={setInScopeOnly}
          targetHosts={targetHosts}
          presets={presets}
          applyPreset={applyPreset}
          savePreset={savePreset}
          deletePreset={deletePreset}
          httpqlOpen={httpqlOpen}
          httpql={httpql}
          setHttpql={setHttpql}
          httpqlErr={httpqlErr}
          bambdaOpen={bambdaOpen}
          bambda={bambda}
          setBambda={setBambda}
          customColScript={customColScript}
          setCustomColScript={setCustomColScript}
          bambdaErr={bambdaErr}
          bambdaAutoOpen={bambdaAutoOpen}
          onToggleBambdaAuto={() => {
            const next = !bambdaAutoOpen;
            setBambdaAutoOpen(next);
            if (next) api.getBambdaRules().then(setBambdaRules).catch(() => {});
          }}
          bambdaRules={bambdaRules}
          setBambdaRules={setBambdaRules}
          bambdaRuleErr={bambdaRuleErr}
          onSaveBambdaRules={async () => {
            setBambdaRuleErr("");
            try {
              await api.setBambdaRules(bambdaRules);
              notify("Saved Bambda auto-tag rules.", "ok");
            } catch (e: any) {
              setBambdaRuleErr(String(e?.message ?? e));
            }
          }}
        />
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
              <button title="Previous history page" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>‹</button>
              <span className="dim mono" style={{ whiteSpace: "nowrap" }}>{currentPage + 1} / {pageCount}</span>
              <button title="Next history page" disabled={currentPage >= pageCount - 1} onClick={() => setPage(currentPage + 1)}>›</button>
            </>
          )}
        </div>
        <div className="responsive-toolbar-actions" data-expanded={toolbarMore}>
          <button type="button" className="toolbar-more" aria-expanded={toolbarMore}
            aria-controls="history-secondary-actions" onClick={() => {
              if (toolbarMore) setExportMenuPos(null);
              setToolbarMore(!toolbarMore);
            }}>
            <Icon name="more" size={14} /> More
          </button>
          <div id="history-secondary-actions" className="row wrap toolbar-secondary">
            <span className="history-toolbar-divider" aria-hidden="true" />
            <button
              className="history-action"
              title={layout === "vertical" ? "Switch to Side-by-Side view" : "Switch to Top/Bottom view"}
              onClick={() => {
                const next = layout === "vertical" ? "horizontal" : "vertical";
                setLayout(next);
                try { localStorage.setItem("vexar.history.layout", next); } catch {}
              }}
            >
              <Icon name={layout === "vertical" ? "layout" : "columns"} size={14} />
              {layout === "vertical" ? "Top/Bottom" : "Side-by-Side"}
            </button>
            <button
              className="history-action"
              title="Remove all Proxy History entries"
              onClick={async () => {
                if (await confirmDialog("Clear all Proxy History? This cannot be undone.", { title: "Clear History", confirmLabel: "Clear All", danger: true })) {
                  void api.clearHistory().then(() => {
                    setSelectedIds(new Set());
                    setSelected(null);
                    setSelId(null);
                    refresh();
                  });
                }
              }}
            >
              <Icon name="trash" size={14} /> Clear History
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
              {exportMenuPos && (
                <ContextMenu
                  x={exportMenuPos.x}
                  y={exportMenuPos.y}
                  anchorRef={exportBtnRef}
                  onClose={() => setExportMenuPos(null)}
                  items={[
                    { label: "HAR 1.2 Archive", hint: ".har", onClick: () => void runExport(null, "har") },
                    { label: "cURL Commands Script", hint: ".sh", onClick: () => void runExport(null, "curl") },
                    { label: "CSV Spreadsheet", hint: ".csv", onClick: () => void runExport(null, "csv") },
                    { label: "Raw HTTP Traffic", hint: ".txt", onClick: () => void runExport(null, "raw") },
                    { label: "JSON Flows Dump", hint: ".json", onClick: () => void runExport(null, "json") },
                  ]}
                />
              )}
            </div>
          </div>
        </div>
        {(method || hostFilter || pathFilter || inScopeOnly || statusMin || statusMax || hideStatus || mime || extension || hasParameters || annotated || edited) && (
          <div className="row wrap history-active-chips">
            <span className="dim" style={{ fontSize: 11 }}>Active filters:</span>
            {method && <span className="target-chip">Method: {method} <button type="button" onClick={() => setMethod("")}>×</button></span>}
            {hostFilter && <span className="target-chip mono">Host: {hostFilter} <button type="button" onClick={() => setHostFilter("")}>×</button></span>}
            {pathFilter && <span className="target-chip mono">Path: {pathFilter} <button type="button" onClick={() => setPathFilter("")}>×</button></span>}
            {inScopeOnly && <span className="target-chip">In-Scope <button type="button" onClick={() => { setInScopeOnly(false); try { localStorage.setItem("vexar.history.inScope", "0"); } catch {} }}>×</button></span>}
            {(statusMin || statusMax) && <span className="target-chip">Status: {statusMin || "*"}–{statusMax || "*"} <button type="button" onClick={() => { setStatusMin(""); setStatusMax(""); }}>×</button></span>}
            {hideStatus && <span className="target-chip">Hide: {hideStatus} <button type="button" onClick={() => setHideStatus("")}>×</button></span>}
            {mime && <span className="target-chip">MIME: {mime} <button type="button" onClick={() => setMime("")}>×</button></span>}
            {extension && <span className="target-chip">Ext: {extension} <button type="button" onClick={() => setExtension("")}>×</button></span>}
            {hasParameters && <span className="target-chip">Has Params <button type="button" onClick={() => setHasParameters(false)}>×</button></span>}
            {annotated && <span className="target-chip">Annotated <button type="button" onClick={() => setAnnotated(false)}>×</button></span>}
            {edited && <span className="target-chip">Edited <button type="button" onClick={() => setEdited(false)}>×</button></span>}
          </div>
        )}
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
          <button onClick={() => batchActiveScan(false)}>
            <Icon name="search" size={12} />
            Active Scan ({selectedIds.size})
          </button>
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
                items={[
                  { label: "HAR 1.2 Archive", hint: ".har", onClick: () => void runExport(Array.from(selectedIds), "har") },
                  { label: "cURL Command Script", hint: ".sh", onClick: () => void runExport(Array.from(selectedIds), "curl") },
                  { label: "CSV Spreadsheet", hint: ".csv", onClick: () => void runExport(Array.from(selectedIds), "csv") },
                  { label: "Raw HTTP Exchanges", hint: ".txt", onClick: () => void runExport(Array.from(selectedIds), "raw") },
                  { label: "JSON Flows", hint: ".json", onClick: () => void runExport(Array.from(selectedIds), "json") },
                ]}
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
            inScopeOnly={inScopeOnly}
            onSelect={select}
            onContextMenu={setCtx}
            onToggleSelect={toggleSelect}
            onToggleSelectAll={toggleSelectAll}
          />
        }
        second={
          view ? (
            <div className="split-v" style={{ height: "100%" }}>
              <div className="toolbar" style={{ flexWrap: "wrap", gap: 6 }}>
                <span className="mono grow" title={view.url} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  <b style={{ marginRight: 6 }}>{view.method}</b> {view.url}
                </span>
                <button onClick={() => onSendToRepeater(view.id)} title="Send to Repeater (Ctrl+R)">
                  <Icon name="repeat" size={13} />
                  Repeater
                </button>
                <button onClick={() => onSendToIntruder(view)} title="Send to Intruder (Ctrl+I)">
                  <Icon name="crosshair" size={13} />
                  Intruder
                </button>
                <button
                  onClick={() => setPoc((p) => (p == null ? buildCSRFPoC(view) : null))}
                  title="Generate an auto-submitting HTML form PoC for this request"
                >
                  <Icon name="code" size={13} />
                  CSRF PoC
                </button>

                <div style={{ position: "relative" }}>
                  {scanning.has(view.id) ? (
                    <button
                      className="danger"
                      onClick={async () => {
                        try {
                          await api.stopActiveScan(view.id);
                        } catch (e: any) {
                          setScanErr("Stop scan failed: " + (e?.message ?? e));
                        }
                        setScanning((prev) => {
                          const next = new Set(prev);
                          next.delete(view.id);
                          return next;
                        });
                      }}
                      title="Stop the running active scan for this request"
                    >
                      <Icon name="stop" size={13} />
                      Stop scan
                    </button>
                  ) : (
                    <button
                      ref={scanMenuButton}
                      onClick={() => setScanMenuOpen((o) => !o)}
                      title="Active scanning options"
                      className="primary"
                    >
                      <Icon name="search" size={13} />
                      Active Scan ▾
                    </button>
                  )}
                  {scanMenuOpen && !scanning.has(view.id) && createPortal(
                    <div
                      ref={scanMenuPanel}
                      className="history-scan-menu"
                      style={{ top: scanMenuPosition.top, left: scanMenuPosition.left }}
                    >
                      <button
                        style={{ justifyContent: "flex-start" }}
                        onClick={() => {
                          setScanMenuOpen(false);
                          activeScan(view, false);
                        }}
                      >
                        <Icon name="search" size={13} />
                        Active Scan (Safe)
                      </button>
                      <button
                        className="danger"
                        style={{ justifyContent: "flex-start" }}
                        onClick={async () => {
                          setScanMenuOpen(false);
                          if (
                            !(await confirmDialog(
                              "Aggressive scan also sends boolean/time-based SQLi, command-injection and SSRF probes, which make the target do real work. Only run this against systems you are authorised to test.\n\nContinue?",
                              { title: "Confirm Aggressive Scan", confirmLabel: "Start Scan", danger: true }
                            ))
                          )
                            return;
                          activeScan(view, true);
                        }}
                      >
                        <Icon name="alert" size={13} />
                        Active Scan+ (Aggressive)
                      </button>
                      <button onClick={() => { setScanMenuOpen(false); onConfigureScan(view.id); }}>
                        <Icon name="settings" size={13} />
                        Configure Scan…
                      </button>
                      <label
                        className="row"
                        style={{ padding: "4px 8px", cursor: "pointer", fontSize: 11.5 }}
                        title="Run checks from ActiveScan++ (Host header poisoning, ESI, XML/SAML, exposed files)"
                      >
                        <input
                          type="checkbox"
                          checked={plus}
                          onChange={(e) => togglePlus(e.target.checked)}
                        />
                        <span>Enable ActiveScan++</span>
                      </label>
                    </div>, document.body
                  )}
                </div>

                {scanErr && (
                  <span className="err-text" title={scanErr}>
                    {scanErr.length > 60 ? scanErr.slice(0, 60) + "…" : scanErr}
                  </span>
                )}
              </div>

              <div className="toolbar" style={{ paddingTop: 0, gap: 8 }}>
                <input
                  className="grow"
                  placeholder="Add note or tag to this request…"
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && saveAnnotation()}
                />
                <SelectMenu
                  ariaLabel="Highlight colour"
                  value={highlight}
                  onChange={setHighlight}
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
                <button onClick={saveAnnotation} title="Save the note/highlight tag">
                  Save Tag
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
                  <div style={{ flex: 1, minHeight: 120, display: "flex", borderTop: "1px solid var(--border)" }}>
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
