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
import RawMessage from "./RawMessage";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import { notify } from "../lib/toast";
import { useCoalescedRefresh } from "../lib/coalesce";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";

function statusClass(code: number): string {
  if (code >= 500) return "status-5";
  if (code >= 400) return "status-4";
  if (code >= 300) return "status-3";
  if (code >= 200) return "status-2";
  return "";
}

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const DEFAULT_PAGE_SIZE = 500;
const PAGE_SIZE_OPTIONS = [200, 500, 1000, 2000];
const PAGE_SIZE_KEY = "vexar.history.pageSize";

function loadPageSize(): number {
  try {
    const raw = Number(localStorage.getItem(PAGE_SIZE_KEY));
    if (PAGE_SIZE_OPTIONS.includes(raw)) return raw;
  } catch {}
  return DEFAULT_PAGE_SIZE;
}

const HIGHLIGHTS = ["red", "orange", "yellow", "green", "blue", "purple"];

function highlightColor(h?: string): string | undefined {
  return h && (HIGHLIGHTS as string[]).includes(h) ? h : undefined;
}

interface FilterPreset {
  name: string;
  filter: string;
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
  const optionalStrings = ["statusMin", "statusMax", "lengthMin", "lengthMax", "durationMin", "durationMax", "mime", "extension", "listener"];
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
  const [rows, setRows] = useState<Entry[]>([]);
  const [total, setTotal] = useState(0);
  const [filter, setFilter] = useState("");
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

  // Multi-selection & paging state
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [lastClickedIdx, setLastClickedIdx] = useState<number | null>(null);
  const [pageSize, setPageSize] = useState<number>(loadPageSize);
  const [page, setPage] = useState(0);
  const dirtyRef = useRef(false);
  const visibleRef = useRef(isVisible);
  visibleRef.current = isVisible;

  // Export menus & busy state
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [batchExportOpen, setBatchExportOpen] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);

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
    const result = await api.listHistoryPage(queryRef.current);
    setRows(result.entries || []);
    setTotal(result.total);
    if (result.entries.length === 0 && result.total > 0 && queryRef.current.offset > 0) {
      setPage(Math.max(0, Math.ceil(result.total / pageSize) - 1));
    }
  });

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
    query: httpqlErr ? "" : httpql,
    bambda: bambdaErr ? "" : bambda,
    customColScript: bambdaErr ? "" : customColScript,
    deduplicate,
    offset: page * pageSize, limit: pageSize,
  };
  const visibleRows = rows;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const currentPage = Math.min(page, pageCount - 1);
  const pageRows = rows;

  useEffect(() => { setPage(0); setLastClickedIdx(null); }, [pageSize, filter, httpql, bambda, customColScript, deduplicate, method, hideStatus, searchBodies, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener]);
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
    setExportMenuOpen(false);
    setBatchExportOpen(false);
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
      const flows: FlowView[] = [];
      for (const id of ids) {
        try {
          flows.push(await api.getFlow(id));
        } catch { }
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
    const timer = window.setTimeout(refresh, 180);
    return () => window.clearTimeout(timer);
  }, [page, pageSize, filter, httpql, httpqlErr, bambda, customColScript, bambdaErr, deduplicate, searchBodies, method, hideStatus, inScopeOnly, scope, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener]);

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
      if (!confirm(`${host} isn't one of your targets, and VEXAR only scans targets.\n\nAdd ${host} as a target and scan? Only do this for sites you're allowed to test.`)) {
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

  const savePreset = () => {
    const name = prompt("Name this filter preset:");
    if (!name?.trim()) return;
    const next = [
      ...presets.filter((p) => p.name !== name.trim()),
      { name: name.trim(), filter, method, searchBodies, hideStatus, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener },
    ];
    setPresets(next);
    storePresets(next);
  };

  const applyPreset = (p: FilterPreset) => {
    setFilter(p.filter);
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
    const text = prompt("Enter note/comment for flow #" + id + ":", row?.comment ?? "");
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
    ? [
      {
        label: isMulti ? `Send ${selectedIds.size} to Repeater` : "Send to Repeater",
        icon: "repeat",
        hint: "Ctrl+R",
        onClick: () => {
          if (isMulti) batchSendToRepeater();
          else onSendToRepeater(ctx.id);
        },
      },
      {
        label: "Send to Intruder",
        icon: "zap",
        hint: "Ctrl+I",
        onClick: () => void sendFlowToIntruder(ctx.id),
      },
      {
        label: "Send to Organizer",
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
      { separator: true },
      { label: "Copy URL", icon: "copy", onClick: () => void copyFromFlow(ctx.id, "url") },
      { label: "Copy as cURL", icon: "terminal", onClick: () => void copyFromFlow(ctx.id, "curl") },
      { label: "Copy HTTP Request", icon: "copy", onClick: () => void copyRaw(ctx.id, "request") },
      { label: "Copy HTTP Response", icon: "copy", onClick: () => void copyRaw(ctx.id, "response") },
      { label: "Copy Response Body", icon: "code", onClick: () => void copyRaw(ctx.id, "body") },
      { separator: true },
      { label: "Save Request to file (*.http)", icon: "download", onClick: () => void saveToFile(ctx.id, "request") },
      { label: "Save Response to file (*.http)", icon: "download", onClick: () => void saveToFile(ctx.id, "response") },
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
      { separator: true },
      { label: "Highlight", icon: "check", submenu: [
        ...HIGHLIGHTS.map((color) => ({ label: color[0].toUpperCase() + color.slice(1), onClick: () => void setHighlightColor(ctx.id, color) })),
        { separator: true } as ContextMenuItem,
        { label: "Clear highlight", icon: "x", onClick: () => void setHighlightColor(ctx.id, "") },
      ] },
      { label: "Add / Edit Comment…", icon: "code", onClick: () => void promptComment(ctx.id) },
      { separator: true },
      {
        label: "Active scan (safe)",
        icon: "search",
        onClick: () => void scanFromMenu(ctx.id, false),
      },
      {
        label: "Active scan+ (aggressive)",
        icon: "alert",
        danger: true,
        onClick: () => {
          if (
            !confirm(
              "Aggressive scan sends boolean/time-based SQLi, command-injection and SSRF probes, which make the target do real work. Only run this against systems you are authorised to test.\n\nContinue?"
            )
          )
            return;
          void scanFromMenu(ctx.id, true);
        },
      },
      ...(ctxBare
        ? [
          { separator: true } as ContextMenuItem,
          ctxInTarget
            ? {
              label: `Remove ${ctxBare} from scope`,
              icon: "trash" as const,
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
              icon: "shield" as const,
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
            icon: "x" as const,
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
        : []),
    ]
    : [];

  const activeFilterCount = [filter, httpql, method, hideStatus, searchBodies, inScopeOnly, statusMin, statusMax, lengthMin, lengthMax, durationMin, durationMax, mime, extension, hasParameters, annotated, edited, listener].filter(Boolean).length;

  return (
    <div className="split-v">
      <div className="toolbar history-toolbar">
        <div className="history-quick-search">
          <Icon name="search" size={14} />
          <input
            ref={filterInput}
            aria-label="Search Proxy History"
            placeholder="Search host, path, or method…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          {filter && <button type="button" aria-label="Clear search" title="Clear search" onClick={() => setFilter("")}>×</button>}
        </div>
        <button
          className={`history-action ${httpqlOpen || httpql ? "active" : ""}`}
          onClick={() => setHttpqlOpen((v) => !v)}
          title="Toggle HTTPQL boolean query bar (e.g. req.method:POST AND resp.code>=400)"
        >
          <Icon name="code" size={13} /> HTTPQL{httpql ? " *" : ""}
        </button>
        <button
          className={`history-action ${bambdaOpen || bambda || customColScript ? "active" : ""}`}
          onClick={() => setBambdaOpen((v) => !v)}
          title="Toggle JS Bambda filter & custom column evaluator"
        >
          Bambda{(bambda || customColScript) ? " *" : ""}
        </button>
        <button
          className={`history-action ${deduplicate ? "active" : ""}`}
          onClick={() => setDeduplicate((v) => !v)}
          title="Group identical method+host+path endpoints"
        >
          Dedup
        </button>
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
          {filtersOpen &&
            createPortal(
              <>
                <div className="popover-scrim" aria-hidden="true" onClick={() => setFiltersOpen(false)} />
                <div
                  ref={filterPopoverPanel}
                  id="history-filters"
                  className="history-filter-popover"
                  role="dialog"
                  aria-label="Proxy History filters"
                  style={{ top: filterPos.top, left: filterPos.left, maxHeight: filterPos.maxHeight }}
                >
              <div className="history-filter-heading">
                <div><strong>Filter History</strong><span>Results update as you change options.</span></div>
                <button type="button" aria-label="Close filters" onClick={() => setFiltersOpen(false)}>×</button>
              </div>
              <div className="history-filter-content">
                <section className="history-filter-section">
                  <h4>Search</h4>
                  <label className="history-filter-field">Host, Path, Method, or Body Text
                    <input placeholder="Enter a host, path, method, or text…" value={filter} onChange={(e) => setFilter(e.target.value)} />
                  </label>
                  <label className="history-filter-option">
                    <input type="checkbox" checked={searchBodies} onChange={(e) => setSearchBodies(e.target.checked)} />
                    Include Request and Response Bodies
                  </label>
                </section>
                <section className="history-filter-section">
                  <h4>Request Method</h4>
                  <div className="history-method-options" role="group" aria-label="Request method">
                    {["", ...METHODS].map((m) => (
                      <button key={m || "all"} type="button" className={method === m ? "active" : ""} aria-pressed={method === m} onClick={() => setMethod(m)}>
                        {m || "All Methods"}
                      </button>
                    ))}
                  </div>
                </section>
                <section className="history-filter-section">
                  <h4>Response Status</h4>
                  <div className="history-filter-range">
                    <label className="history-filter-field">Minimum Status
                      <input type="number" min="100" max="599" placeholder="100" value={statusMin} onChange={(e) => setStatusMin(e.target.value)} />
                    </label>
                    <label className="history-filter-field">Maximum Status
                      <input type="number" min="100" max="599" placeholder="599" value={statusMax} onChange={(e) => setStatusMax(e.target.value)} />
                    </label>
                  </div>
                  <label className="history-filter-field">Hide Status Codes
                    <input placeholder="Example: 304, 404" value={hideStatus} onChange={(e) => setHideStatus(e.target.value)} />
                  </label>
                  <span className="history-filter-hint">Separate codes with commas.</span>
                </section>
                <section className="history-filter-section">
                  <h4>Response Size and Time</h4>
                  <div className="history-filter-range">
                    <label className="history-filter-field">Minimum Wire Body (bytes)
                      <input type="number" min="0" placeholder="Any" value={lengthMin} onChange={(e) => setLengthMin(e.target.value)} />
                    </label>
                    <label className="history-filter-field">Maximum Wire Body (bytes)
                      <input type="number" min="0" placeholder="Any" value={lengthMax} onChange={(e) => setLengthMax(e.target.value)} />
                    </label>
                    <label className="history-filter-field">Minimum Time (ms)
                      <input type="number" min="0" placeholder="Any" value={durationMin} onChange={(e) => setDurationMin(e.target.value)} />
                    </label>
                    <label className="history-filter-field">Maximum Time (ms)
                      <input type="number" min="0" placeholder="Any" value={durationMax} onChange={(e) => setDurationMax(e.target.value)} />
                    </label>
                  </div>
                  <label className="history-filter-field">MIME Type
                    <input placeholder="Example: application/json" value={mime} onChange={(e) => setMime(e.target.value)} />
                  </label>
                  <label className="history-filter-field">Path Extension
                    <input placeholder="Example: js or .json" value={extension} onChange={(e) => setExtension(e.target.value)} />
                  </label>
                  <label className="history-filter-option"><input type="checkbox" checked={hasParameters} onChange={(e) => setHasParameters(e.target.checked)} /> Requests With Parameters</label>
                  <label className="history-filter-option"><input type="checkbox" checked={annotated} onChange={(e) => setAnnotated(e.target.checked)} /> Highlighted or Commented</label>
                  <label className="history-filter-option"><input type="checkbox" checked={edited} onChange={(e) => setEdited(e.target.checked)} /> Edited by Intercept or Match/Replace</label>
                  <label className="history-filter-field">Proxy Listener
                    <input placeholder="Example: 127.0.0.1:8080" value={listener} onChange={(e) => setListener(e.target.value)} />
                  </label>
                </section>
                <section className="history-filter-section">
                  <h4>Scope</h4>
                  <label className="history-filter-option">
                    <input type="checkbox" checked={inScopeOnly} disabled={targetHosts.length === 0} onChange={(e) => {
                      setInScopeOnly(e.target.checked);
                      try { localStorage.setItem("vexar.history.inScope", e.target.checked ? "1" : "0"); } catch {}
                    }} />
                    In Scope Only {targetHosts.length > 0 ? `(${targetHosts.length} hosts)` : ""}
                  </label>
                  {targetHosts.length === 0 && <span className="history-filter-hint">Add hosts in Scope settings to enable this filter.</span>}
                </section>
                <section className="history-filter-section">
                  <h4>Saved Filters</h4>
                  <div className="history-filter-presets">
                    <SelectMenu
                      ariaLabel="Apply saved filter"
                      value=""
                      placeholder="Select a saved filter…"
                      options={presets.map((p) => ({ value: p.name, label: p.name }))}
                      onChange={(val) => {
                        const preset = presets.find((p) => p.name === val);
                        if (preset) applyPreset(preset);
                      }}
                    />
                    <button type="button" onClick={savePreset}>Save Current</button>
                  </div>
                  {presets.length > 0 && <div className="history-saved-filter-list">
                    {presets.map((p) => <span key={p.name} className="pill">{p.name}<button type="button" title={`Delete ${p.name}`} aria-label={`Delete ${p.name}`} onClick={() => deletePreset(p.name)}>×</button></span>)}
                  </div>}
                </section>
              </div>
              <div className="history-filter-footer">
                <button type="button" onClick={() => {
                  setFilter(""); setMethod(""); setHideStatus(""); setSearchBodies(false); setInScopeOnly(false);
                  setStatusMin(""); setStatusMax(""); setLengthMin(""); setLengthMax(""); setDurationMin(""); setDurationMax(""); setMime(""); setExtension(""); setHasParameters(false); setAnnotated(false); setEdited(false); setListener("");
                  try { localStorage.setItem("vexar.history.inScope", "0"); } catch {}
                }}>Reset Filters</button>
                <button type="button" className="primary" onClick={() => setFiltersOpen(false)}>Done</button>
              </div>
              </div>
            </>,
            document.body
          )}
        </div>
        <span className="history-result-count">{total.toLocaleString()} Flows</span>
        {httpqlOpen && (
          <div className="row wrap" style={{ width: "100%", gap: 6, paddingTop: 6, borderTop: "1px solid var(--border)" }}>
            <input
              className="mono grow"
              placeholder='HTTPQL query, e.g. req.method:POST AND resp.code>=400 AND -req.ext:.js'
              value={httpql}
              onChange={(e) => setHttpql(e.target.value)}
              style={{ fontSize: 12, padding: "4px 8px" }}
            />
            {httpqlErr && <span className="err-text" style={{ fontSize: 11 }}>{httpqlErr}</span>}
            <button style={{ fontSize: 11 }} onClick={() => setHttpql("-req.ext:.css -req.ext:.js -req.ext:.png -req.ext:.svg -req.ext:.woff2")}>
              Hide Assets
            </button>
            <button style={{ fontSize: 11 }} onClick={() => setHttpql("resp.mime:json")}>
              JSON
            </button>
            <button style={{ fontSize: 11 }} onClick={() => setHttpql("resp.code>=400")}>
              Errors
            </button>
            <button style={{ fontSize: 11 }} onClick={() => setHttpql("(req.method:POST OR req.method:PUT OR req.method:PATCH)")}>
              Mutating
            </button>
            {httpql && <button style={{ fontSize: 11 }} onClick={() => setHttpql("")}>Clear</button>}
          </div>
        )}
        {bambdaOpen && (
          <div className="history-bambda-bar row wrap">
            <label className="field" style={{ flex: "2 1 320px" }}>
              <span style={{ fontWeight: 600, fontSize: 12 }}>Bambda Filter JS</span>
              <input
                className="mono"
                style={{ borderColor: bambdaErr ? "var(--err)" : undefined }}
                placeholder='e.statusCode >= 500 || e.path.includes("admin")'
                spellCheck={false}
                value={bambda}
                onChange={(e) => setBambda(e.target.value)}
              />
            </label>
            <label className="field" style={{ flex: "1 1 240px" }}>
              <span style={{ fontWeight: 600, fontSize: 12 }}>Custom Column JS</span>
              <input
                className="mono"
                style={{ borderColor: bambdaErr ? "var(--err)" : undefined }}
                placeholder='e.reqHeader("X-Request-Id")'
                spellCheck={false}
                value={customColScript}
                onChange={(e) => setCustomColScript(e.target.value)}
              />
            </label>
            {bambdaErr && <span className="err-text" style={{ fontSize: 11.5, alignSelf: "flex-end", paddingBottom: 6 }}>{bambdaErr}</span>}
            {(bambda || customColScript) && (
              <button style={{ alignSelf: "flex-end" }} onClick={() => { setBambda(""); setCustomColScript(""); }}>Clear</button>
            )}
            <button
              style={{ alignSelf: "flex-end" }}
              onClick={() => {
                const next = !bambdaAutoOpen;
                setBambdaAutoOpen(next);
                if (next) api.getBambdaRules().then(setBambdaRules).catch(() => {});
              }}
              title="Manage passive Bambda JavaScript rules that automatically highlight & comment incoming traffic"
            >
              Auto-Tag Rules ({bambdaRules.filter((r) => r.enabled).length})
            </button>
            {bambdaAutoOpen && (
              <div className="split-v" style={{ width: "100%", marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--border)", gap: 6 }}>
                <div className="row" style={{ gap: 8 }}>
                  <b style={{ fontSize: 12 }}>Passive Bambda Auto-Tag Rules</b>
                  <span className="dim" style={{ fontSize: 11.5 }}>Auto-highlight and tag new flows as they arrive.</span>
                  <span className="grow" />
                  <button
                    onClick={() => setBambdaRules((prev) => [...prev, { id: `b-${Date.now()}`, name: "New Auto-Tag", enabled: true, script: "flow.statusCode >= 500", highlight: "red", comment: "5xx error" }])}
                  >
                    + Rule
                  </button>
                  <button
                    className="primary"
                    onClick={async () => {
                      setBambdaRuleErr("");
                      try {
                        await api.setBambdaRules(bambdaRules);
                        notify("Saved Bambda auto-tag rules.", "ok");
                      } catch (e: any) {
                        setBambdaRuleErr(String(e?.message ?? e));
                      }
                    }}
                  >
                    Save Auto-Tags
                  </button>
                </div>
                {bambdaRuleErr && <div className="err-text" style={{ fontSize: 11.5 }}>{bambdaRuleErr}</div>}
                {bambdaRules.map((rule, idx) => (
                  <div key={rule.id || idx} className="row wrap" style={{ gap: 6 }}>
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onChange={(e) => setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, enabled: e.target.checked } : r)))}
                    />
                    <input
                      value={rule.name}
                      placeholder="Rule name"
                      style={{ width: 130 }}
                      onChange={(e) => setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))}
                    />
                    <input
                      className="mono grow"
                      value={rule.script}
                      placeholder='flow.statusCode >= 500 && flow.path.includes("/api/")'
                      onChange={(e) => setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, script: e.target.value } : r)))}
                    />
                    <select
                      value={rule.highlight || ""}
                      onChange={(e) => setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, highlight: e.target.value } : r)))}
                    >
                      <option value="">No color</option>
                      <option value="red">Red</option>
                      <option value="orange">Orange</option>
                      <option value="yellow">Yellow</option>
                      <option value="green">Green</option>
                      <option value="blue">Blue</option>
                      <option value="purple">Purple</option>
                    </select>
                    <input
                      value={rule.comment || ""}
                      placeholder="Auto note"
                      style={{ width: 130 }}
                      onChange={(e) => setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, comment: e.target.value } : r)))}
                    />
                    <button className="danger" onClick={() => setBambdaRules((prev) => prev.filter((_, i) => i !== idx))}>✕</button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
        <div className="row history-page-controls" style={{ gap: 6 }}>
          <SelectMenu
            ariaLabel="Rows per page"
            value={String(pageSize)}
            options={PAGE_SIZE_OPTIONS.map((sz) => ({ value: String(sz), label: `${sz}/pg` }))}
            onChange={(val) => {
              const next = Number(val);
              if (PAGE_SIZE_OPTIONS.includes(next)) {
                setPageSize(next);
                try { localStorage.setItem(PAGE_SIZE_KEY, String(next)); } catch {}
              }
            }}
          />
          {total > pageSize && (
            <>
              <button title="Previous history page" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>‹</button>
              <span className="dim mono" style={{ whiteSpace: "nowrap" }}>{currentPage + 1} / {pageCount}</span>
              <button title="Next history page" disabled={currentPage >= pageCount - 1} onClick={() => setPage(currentPage + 1)}>›</button>
            </>
          )}
        </div>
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
          onClick={() => {
            if (confirm("Clear all Proxy History? This cannot be undone.")) {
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
            className="icon-btn"
            title="Export filtered traffic in multiple formats"
            onClick={() => setExportMenuOpen((v) => !v)}
            disabled={exportBusy || total === 0}
          >
            <Icon name="download" size={13} />
            <span>Export ▾</span>
          </button>
          {exportMenuOpen && (
            <div className="export-menu" onMouseLeave={() => setExportMenuOpen(false)}>
              <button
                className="export-menu-item"
                onClick={() => runExport(null, "har")}
              >
                <span>HAR 1.2 Archive</span>
                <span className="ext">.har</span>
              </button>
              <button
                className="export-menu-item"
                onClick={() => runExport(null, "curl")}
              >
                <span>cURL Commands Script</span>
                <span className="ext">.sh</span>
              </button>
              <button
                className="export-menu-item"
                onClick={() => runExport(null, "csv")}
              >
                <span>CSV Spreadsheet</span>
                <span className="ext">.csv</span>
              </button>
              <button
                className="export-menu-item"
                onClick={() => runExport(null, "raw")}
              >
                <span>Raw HTTP Traffic</span>
                <span className="ext">.txt</span>
              </button>
              <button
                className="export-menu-item"
                onClick={() => runExport(null, "json")}
              >
                <span>JSON Flows Dump</span>
                <span className="ext">.json</span>
              </button>
            </div>
          )}
        </div>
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
              onClick={() => setBatchExportOpen((v) => !v)}
              disabled={exportBusy}
              style={{ fontWeight: 600 }}
            >
              <Icon name="download" size={12} />
              Export Selected ▾
            </button>
            {batchExportOpen && (
              <div className="export-menu" onMouseLeave={() => setBatchExportOpen(false)}>
                <button
                  className="export-menu-item"
                  onClick={() => runExport(Array.from(selectedIds), "har")}
                >
                  <span>HAR 1.2 Archive</span>
                  <span className="ext">.har</span>
                </button>
                <button
                  className="export-menu-item"
                  onClick={() => runExport(Array.from(selectedIds), "curl")}
                >
                  <span>cURL Command Script</span>
                  <span className="ext">.sh</span>
                </button>
                <button
                  className="export-menu-item"
                  onClick={() => runExport(Array.from(selectedIds), "csv")}
                >
                  <span>CSV Spreadsheet</span>
                  <span className="ext">.csv</span>
                </button>
                <button
                  className="export-menu-item"
                  onClick={() => runExport(Array.from(selectedIds), "raw")}
                >
                  <span>Raw HTTP Exchanges</span>
                  <span className="ext">.txt</span>
                </button>
                <button
                  className="export-menu-item"
                  onClick={() => runExport(Array.from(selectedIds), "json")}
                >
                  <span>JSON Flows</span>
                  <span className="ext">.json</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      <ResizableSplit
        direction={layout}
        storageKey={`history.${layout}`}
        initialSize={layout === "vertical" ? 48 : 42}
        first={
          <div className="table-scroll-container">
            <table className="hist-table">
              <thead>
                <tr>
                  <th style={{ width: 34, textAlign: "center" }}>
                    <input
                      type="checkbox"
                      className="hist-checkbox"
                      checked={
                        pageRows.length > 0 &&
                        pageRows.every((r) => selectedIds.has(r.id))
                      }
                      ref={(el) => {
                        if (el) {
                          const all =
                            pageRows.length > 0 &&
                            pageRows.every((r) => selectedIds.has(r.id));
                          const some =
                            pageRows.some((r) => selectedIds.has(r.id)) && !all;
                          el.indeterminate = some;
                        }
                      }}
                      onChange={toggleSelectAll}
                      title="Select / Deselect this page"
                    />
                  </th>
                  <th style={{ width: 44 }}>#</th>
                  <th style={{ width: 84 }}>Method</th>
                  <th style={{ width: 170 }}>Host</th>
                  <th>Path</th>
                  <th style={{ width: 68 }}>Status</th>
                  <th style={{ width: 75 }}>Length</th>
                  <th style={{ width: 68 }}>Time</th>
                  {customColScript && <th style={{ width: 120 }}>Custom</th>}
                </tr>
              </thead>
              <tbody>
                {pageRows.map((r, idx) => (
                  <tr
                    key={r.id}
                    className={[(selId === r.id ? "sel" : ""), (selectedIds.has(r.id) ? "row-checked" : ""), (highlightColor(r.highlight) ? `history-highlight-${r.highlight}` : "")].filter(Boolean).join(" ")}
                    onClick={() => select(r.id)}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      void select(r.id);
                      setCtx({ x: e.clientX, y: e.clientY, id: r.id });
                    }}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") select(r.id);
                    }}
                    title={r.comment || `${r.method} ${r.host}${r.path}`}
                  >
                    <td
                      style={{ width: 34, textAlign: "center" }}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleSelect(r.id, idx, e.shiftKey);
                      }}
                    >
                      <input
                        type="checkbox"
                        className="hist-checkbox"
                        checked={selectedIds.has(r.id)}
                        onChange={() => { }}
                      />
                    </td>
                    <td className="dim">{r.id}</td>
                    <td className="method">
                      {r.method}
                      {r.highlight === "ai" ? (
                        <span className="ai-tag" title={r.comment || "Sent through MCP"}>
                          MCP
                        </span>
                      ) : null}
                      {r.comment && r.highlight !== "ai" && (
                        <span className="dim" title={r.comment}>
                          {" *"}
                        </span>
                      )}
                    </td>
                    <td title={r.host}>{r.host}</td>
                    <td title={r.path}>{r.path}</td>
                    <td className={statusClass(r.statusCode)}>
                      {r.error ? "ERR" : r.statusCode || "—"}
                    </td>
                    <td className="dim">{r.length}</td>
                    <td className="dim">{r.durationMs}ms</td>
                    {customColScript && <td className="mono dim" title={r.customCol || ""}>{r.customCol || "—"}</td>}
                  </tr>
                ))}
                {total === 0 && (
                  <tr>
                    <td colSpan={customColScript ? 9 : 8}>
                      <EmptyState icon="globe" title="No traffic matches filter">
                        {inScopeOnly
                          ? "No traffic captured matches the current in-scope targets. Try unchecking 'In-scope only' or adding more target domains in Settings."
                          : "Start the proxy and route a browser through it. Requests appear here as soon as they arrive."}
                      </EmptyState>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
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
                  <Icon name="zap" size={13} />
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
                        onClick={() => {
                          setScanMenuOpen(false);
                          if (
                            !confirm(
                              "Aggressive scan also sends boolean/time-based SQLi, command-injection and SSRF probes, which make the target do real work. Only run this against systems you are authorised to test.\n\nContinue?"
                            )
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
                <select
                  title="Highlight colour"
                  value={highlight}
                  onChange={(e) => setHighlight(e.target.value)}
                >
                  <option value="">No highlight</option>
                  <option value="red">Red</option>
                  <option value="orange">Orange</option>
                  <option value="yellow">Yellow</option>
                  <option value="green">Green</option>
                  <option value="blue">Blue</option>
                  <option value="purple">Purple</option>
                </select>
                <button onClick={saveAnnotation} title="Save the note/highlight tag">
                  Save Tag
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
                  <textarea
                    className="pane msg"
                    style={{ minHeight: 120, resize: "none" }}
                    spellCheck={false}
                    readOnly
                    value={poc}
                  />
                </div>
              )}

              <div className="history-response-summary" aria-label="Selected response metrics">
                <span><b>Status</b> {view.error ? "Error" : view.statusCode || "No response"}</span>
                <span><b>Response Time</b> {view.durationMs.toLocaleString()} ms</span>
                <span><b>Wire Body</b> {view.respLength.toLocaleString()} bytes</span>
                <span><b>MIME Type</b> {view.mime || "Unknown"}</span>
                {view.respEncoding && <span><b>Encoding</b> {view.respEncoding}</span>}
              </div>

              <ResizableSplit
                direction="horizontal"
                storageKey="history.reqres"
                initialSize={50}
                first={<RawMessage title="Request" value={view.requestRaw} />}
                second={
                  <RawMessage
                    title={
                      view.error
                        ? "Response — error"
                        : `Response — ${view.statusCode}` +
                        (view.respEncoding ? `, decoded ${view.respEncoding}` : "")
                    }
                    value={view.error ? view.error : view.responseRaw}
                  />
                }
              />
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
