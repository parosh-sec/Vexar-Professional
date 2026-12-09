import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { TaskFlowDetail, TaskFlowSummary } from "../lib/api";
import { statusClass } from "../lib/httpEditorUtils";
import { buildHttpFlowMenu } from "../lib/flowMenu";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
import Tooltip from "./Tooltip";
import HttpExchangeSplit from "./HttpExchangeSplit";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";
import SortableTh from "./SortableTh";

type SortCol = "id" | "method" | "path" | "statusCode" | "length" | "durationMs" | "kind";
type StatusGroup = "all" | "hits" | "2xx" | "3xx" | "4xx" | "5xx" | "errors";

export interface TaskViewerState {
  search: string;
  statusGroup: StatusGroup;
  kindFilter: string;
  minLength: string;
  sortCol: SortCol;
  sortDir: "asc" | "desc";
  selectedId: number | null;
}

export const defaultTaskViewerState = (): TaskViewerState => ({
  search: "",
  statusGroup: "all",
  kindFilter: "",
  minLength: "",
  sortCol: "id",
  sortDir: "asc",
  selectedId: null,
});

interface Props {
  title: string;
  mode: "crawler" | "discovery";
  entries: TaskFlowSummary[];
  loadDetail: (id: number) => Promise<TaskFlowDetail>;
  viewState?: TaskViewerState;
  onViewStateChange?: (next: TaskViewerState) => void;
  onClear?: () => void;
  onConfigure?: () => void;
  onPopoutToggle?: () => void;
  isPopout?: boolean;
}

function hostSchemeFromUrl(rawUrl?: string): { scheme?: string; host?: string } {
  if (!rawUrl) return {};
  try {
    const u = new URL(rawUrl);
    return { scheme: u.protocol.replace(":", ""), host: u.host };
  } catch {
    return {};
  }
}

export default function TaskResultsViewer({
  title,
  mode,
  entries,
  loadDetail,
  viewState,
  onViewStateChange,
  onClear,
  onConfigure,
  onPopoutToggle,
  isPopout = false,
}: Props) {
  const actions = useWorkbenchActions();
  const [innerState, setInnerState] = useState<TaskViewerState>(defaultTaskViewerState);
  const vs = viewState ?? innerState;
  const patchVs = (patch: Partial<TaskViewerState>) => {
    const next = { ...vs, ...patch };
    if (onViewStateChange) onViewStateChange(next);
    else setInnerState(next);
  };
  const { search, statusGroup, kindFilter, minLength, sortCol, sortDir, selectedId } = vs;
  const setSearch = (v: string) => patchVs({ search: v });
  const setStatusGroup = (v: StatusGroup) => patchVs({ statusGroup: v });
  const setKindFilter = (v: string) => patchVs({ kindFilter: v });
  const setMinLength = (v: string) => patchVs({ minLength: v });
  const setSelectedId = (v: number | null) => patchVs({ selectedId: v });
  const [detail, setDetail] = useState<TaskFlowDetail | null>(null);
  const [detailErr, setDetailErr] = useState("");
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  const toggleSort = (col: SortCol) => {
    if (sortCol === col) {
      patchVs({ sortDir: sortDir === "asc" ? "desc" : "asc" });
    } else {
      patchVs({ sortCol: col, sortDir: col === "id" ? "asc" : "desc" });
    }
  };

  useEffect(() => {
    if (selectedId == null) {
      setDetail(null);
      setDetailErr("");
      return;
    }
    let alive = true;
    setDetailErr("");
    loadDetail(selectedId)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch((e: any) => {
        if (alive) setDetailErr(String(e?.message ?? e));
      });
    return () => {
      alive = false;
    };
  }, [selectedId, loadDetail]);

  const distinctKinds = useMemo(
    () => Array.from(new Set(entries.map((e) => e.kind).filter(Boolean))).sort(),
    [entries]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const minLenNum = minLength !== "" && Number.isFinite(Number(minLength)) ? Number(minLength) : -1;
    const list = entries.filter((row) => {
      if (kindFilter && row.kind !== kindFilter) return false;
      if (minLenNum >= 0 && row.length < minLenNum) return false;
      if (statusGroup === "hits") {
        if (mode === "discovery" && row.kind !== "hit") return false;
        if (mode === "crawler" && (row.error || row.statusCode < 200 || row.statusCode >= 400)) return false;
      } else if (statusGroup === "2xx" && (row.statusCode < 200 || row.statusCode >= 300)) {
        return false;
      } else if (statusGroup === "3xx" && (row.statusCode < 300 || row.statusCode >= 400)) {
        return false;
      } else if (statusGroup === "4xx" && (row.statusCode < 400 || row.statusCode >= 500)) {
        return false;
      } else if (statusGroup === "5xx" && row.statusCode < 500) {
        return false;
      } else if (statusGroup === "errors" && !row.error && row.kind !== "error" && row.kind !== "rate-limited") {
        return false;
      }
      if (!q) return true;
      return `${row.method} ${row.path} ${row.url} ${row.statusCode} ${row.kind} ${row.contentType} ${row.error || ""}`
        .toLowerCase()
        .includes(q);
    });
    return [...list].sort((a, b) => {
      const av = sortCol === "path" ? (a.path || a.url) : a[sortCol];
      const bv = sortCol === "path" ? (b.path || b.url) : b[sortCol];
      const cmp = (typeof av === "string" ? av.localeCompare(String(bv)) : Number(av) - Number(bv)) || a.id - b.id;
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [entries, kindFilter, minLength, statusGroup, mode, search, sortCol, sortDir]);

  const tableContainerRef = useRef<HTMLDivElement>(null);

  const hitsCount = useMemo(
    () =>
      entries.filter((r) =>
        mode === "discovery" ? r.kind === "hit" : !r.error && r.statusCode >= 200 && r.statusCode < 400
      ).length,
    [entries, mode]
  );

  const errCount = useMemo(
    () => entries.filter((r) => Boolean(r.error) || r.kind === "error" || r.kind === "rate-limited").length,
    [entries]
  );

  const rowVirtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => tableContainerRef.current,
    estimateSize: () => 28,
    overscan: 16,
  });
  const virtualRows = rowVirtualizer.getVirtualItems();
  const paddingTop = virtualRows.length > 0 ? virtualRows[0].start : 0;
  const paddingBottom =
    virtualRows.length > 0
      ? rowVirtualizer.getTotalSize() - virtualRows[virtualRows.length - 1].end
      : 0;

  const renderTh = (col: SortCol, label: string) => (
    <SortableTh
      label={label}
      active={sortCol === col}
      sortDir={sortDir}
      onClick={() => toggleSort(col)}
      title={`Sort by ${label}`}
    />
  );

  const openRowContextMenu = useCallback(
    async (e: React.MouseEvent, row: TaskFlowSummary) => {
      e.preventDefault();
      e.stopPropagation();
      const x = e.clientX;
      const y = e.clientY;
      setSelectedId(row.id);
      let rowDetail = detail?.id === row.id ? detail : null;
      if (!rowDetail) {
        try {
          rowDetail = await loadDetail(row.id);
          setDetail(rowDetail);
        } catch {}
      }
      const { scheme, host } = hostSchemeFromUrl(row.url);
      const items = buildHttpFlowMenu({
        target: {
          flowId: row.flowId,
          url: row.url,
          scheme,
          host,
          method: row.method,
          path: row.path,
          requestRaw: rowDetail?.requestRaw,
          responseRaw: rowDetail?.responseRaw,
        },
        actions,
        filterScopeItems: [
          {
            label: `Filter Result: ${row.kind}`,
            icon: "filter",
            onClick: () => setKindFilter(row.kind),
          },
          ...(row.path && row.path !== "/"
            ? [{
                label: `Search Path: ${row.path.split("?")[0]}`,
                icon: "search" as const,
                onClick: () => setSearch(row.path.split("?")[0]),
              }]
            : []),
        ],
      });
      setCtxMenu({ x, y, items });
    },
    [actions, detail, loadDetail]
  );

  const detailTarget = hostSchemeFromUrl(detail?.url);

  const tablePane = (
    <div className="split-v oh">
      <div className="task-results-toolbar">
        <div className="row" style={{ gap: 8, alignItems: "center", minWidth: 0 }}>
          <b style={{ whiteSpace: "nowrap" }}>{title}</b>
          <span className="pill mono">{filtered.length}/{entries.length}</span>
          <span className="grow" />
          {!isPopout && onConfigure && (
            <button type="button" onClick={onConfigure}>
              Configure
            </button>
          )}
          {onClear && entries.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setSelectedId(null);
                setDetail(null);
                onClear();
              }}
            >
              Clear
            </button>
          )}
          {!isPopout && onPopoutToggle && (
            <Tooltip content="Open results in movable floating window">
              <button type="button" onClick={onPopoutToggle}>
                Pop out ↗
              </button>
            </Tooltip>
          )}
        </div>
        <div className="row wrap" style={{ gap: 7, minWidth: 0 }}>
          <div className="seg-control" role="group" aria-label="Filter status group">
            {([
              ["all", "All"],
              ["hits", mode === "discovery" ? `Hits (${hitsCount})` : `OK (${hitsCount})`],
              ["3xx", "3xx"],
              ["4xx", "4xx"],
              ["5xx", "5xx"],
            ] as const).map(([g, label]) => (
              <button key={g} type="button" className={statusGroup === g ? "active" : ""} onClick={() => setStatusGroup(g)}>
                {label}
              </button>
            ))}
            {errCount > 0 && (
              <button type="button" className={statusGroup === "errors" ? "active seg-warn" : ""} onClick={() => setStatusGroup("errors")}>
                Err/429 ({errCount})
              </button>
            )}
          </div>
          <SelectMenu
            ariaLabel="Filter by result kind"
            value={kindFilter}
            options={[{ value: "", label: "All Kinds" }, ...distinctKinds.map((k) => ({ value: k, label: k }))]}
            onChange={setKindFilter}
          />
          <input
            className="mono"
            type="number"
            min={0}
            style={{ width: 112 }}
            placeholder="Min bytes"
            title="Minimum response size in bytes"
            value={minLength}
            onChange={(e) => setMinLength(e.target.value)}
          />
          <input
            className="mono grow"
            style={{ minWidth: 160 }}
            placeholder="Search path, status, type, error…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <div ref={tableContainerRef} className="table-scroll-container f1">
        <table className="hist-table" style={{ minWidth: 660 }}>
          <colgroup>
            <col style={{ width: 62 }} />
            <col style={{ width: 82 }} />
            <col />
            <col style={{ width: 88 }} />
            <col style={{ width: 116 }} />
            <col style={{ width: 96 }} />
            <col style={{ width: 86 }} />
            <col style={{ width: mode === "crawler" ? 72 : 148 }} />
          </colgroup>
          <thead>
            <tr>
              {renderTh("id", "#")}
              {renderTh("method", "Method")}
              {renderTh("path", "Path / URL")}
              {renderTh("statusCode", "Status")}
              {renderTh("kind", "Result")}
              {renderTh("length", "Length")}
              {renderTh("durationMs", "Time")}
              <th>{mode === "crawler" ? "Links" : "Content-Type"}</th>
            </tr>
          </thead>
          <tbody>
            {paddingTop > 0 && (
              <tr className="virtual-spacer-row">
                <td colSpan={8} style={{ height: paddingTop, padding: 0, border: 0 }} />
              </tr>
            )}
            {virtualRows.map((vRow) => {
              const row = filtered[vRow.index];
              return (
                <tr
                  key={row.id}
                  className={selectedId === row.id ? "sel" : undefined}
                  onClick={() => setSelectedId(row.id)}
                  onContextMenu={(e) => void openRowContextMenu(e, row)}
                  title={`${row.url || row.path}${row.error ? `\nError: ${row.error}` : ""}\nRight-click for Repeater / Intruder / Copy`}
                >
                  <td className="dim mono">{row.id}</td>
                  <td className="method">{row.method}</td>
                  <td className="mono">{row.path || row.url}</td>
                  <td className={`mono ${statusClass(row.statusCode, row.error)}`}>
                    {row.error ? "ERR" : row.statusCode || "—"}
                  </td>
                  <td>
                    <span className={`pill mono fs10 ${row.kind === "hit" || row.kind === "page" ? "status-2" : row.kind === "error" || row.kind === "rate-limited" ? "status-5" : "dim"}`}>
                      {row.kind}
                    </span>
                  </td>
                  <td className="mono dim">{row.length.toLocaleString()} B</td>
                  <td className="mono dim">{row.durationMs} ms</td>
                  <td className="mono dim" title={mode === "crawler" ? `${row.linksFound || 0} links` : row.contentType}>
                    {mode === "crawler" ? (row.linksFound ? `+${row.linksFound}` : "0") : (row.contentType || "—")}
                  </td>
                </tr>
              );
            })}
            {paddingBottom > 0 && (
              <tr className="virtual-spacer-row">
                <td colSpan={8} style={{ height: paddingBottom, padding: 0, border: 0 }} />
              </tr>
            )}
          </tbody>
        </table>
        {filtered.length === 0 && (
          <div className="table-empty-fill">
            <EmptyState icon="search" title={entries.length === 0 ? "No requests sent yet" : "No matching requests"}>
              {entries.length === 0
                ? `Run ${mode === "crawler" ? "a crawl" : "content discovery"} to populate this table.`
                : "Adjust your filters or search query."}
            </EmptyState>
          </div>
        )}
      </div>
    </div>
  );

  const inspectorPane = (
    <div className="split-v oh">
      {detailErr ? (
        <div className="pad err-text">{detailErr}</div>
      ) : !detail ? (
        <EmptyState icon="globe" title="Select a request">
          Select a row to view its request and response.
        </EmptyState>
      ) : (
        <HttpExchangeSplit
          requestRaw={detail.requestRaw || `${detail.method} ${detail.path} HTTP/1.1`}
          responseRaw={detail.responseRaw}
          error={detail.error}
          urlHint={detail.url}
          hostHint={detailTarget.host}
          schemeHint={detailTarget.scheme}
          flowId={detail.flowId || undefined}
          requestTitle={`Request #${detail.id} — ${detail.method} ${detail.path}`}
          responseTitle={`Response — ${detail.error ? "Error" : `${detail.statusCode} (${detail.length.toLocaleString()} B · ${detail.durationMs} ms)`}`}
          responsePlaceholder="No response received."
        />
      )}
    </div>
  );

  return (
    <div className="task-results-panel h100 f1">
      {entries.length === 0 ? tablePane : <ResizableSplit
        direction="vertical"
        storageKey={`vexar.${mode}.resultsSplit`}
        initialSize={50}
        minSize={22}
        maxSize={78}
        separatorLabel={`Resize ${mode} results table and HTTP inspector`}
        first={tablePane}
        second={inspectorPane}
      />}
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          items={ctxMenu.items}
          onClose={() => setCtxMenu(null)}
        />
      )}
    </div>
  );
}
