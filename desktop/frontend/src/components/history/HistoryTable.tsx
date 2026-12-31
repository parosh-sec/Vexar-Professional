import { useEffect, useRef } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Entry } from "../../lib/api";
import { statusClass } from "../../lib/httpEditorUtils";
import EmptyState from "../EmptyState";
import SortableTh from "../SortableTh";

const HIGHLIGHTS = new Set(["red", "orange", "yellow", "green", "blue", "purple"]);

function highlightColor(h?: string): string | undefined {
  return h && HIGHLIGHTS.has(h) ? h : undefined;
}

export type HistoryExtraCol = "scheme" | "mime" | "params" | "listener" | "edited";

function pathParamCount(path: string): string {
  const qIdx = path.indexOf("?");
  if (qIdx < 0) return "—";
  const qs = path.slice(qIdx + 1).split("#")[0];
  if (!qs) return "—";
  const count = qs.split("&").filter(Boolean).length;
  return count > 0 ? String(count) : "—";
}

export interface HistoryTableProps {
  rows: Entry[];
  rowAt?: (idx: number) => Entry | undefined;
  virtualMode?: boolean;
  total: number;
  sortBy?: string;
  sortDir?: "asc" | "desc";
  onSortChange?: (col: string) => void;
  onVisibleRangeChange?: (startIdx: number, endIdx: number) => void;
  selectedIds: Set<number>;
  selId: number | null;
  customColScript: string;
  extraCols?: HistoryExtraCol[];
  inScopeOnly: boolean;
  onSelect: (id: number) => void | Promise<void>;
  onContextMenu: (coords: { x: number; y: number; id: number }) => void;
  onToggleSelect: (id: number, idx: number, shiftKey: boolean) => void;
  onToggleSelectAll: () => void;
}

export default function HistoryTable({
  rows,
  rowAt,
  virtualMode = false,
  total,
  sortBy = "id",
  sortDir = "desc",
  onSortChange,
  onVisibleRangeChange,
  selectedIds,
  selId,
  customColScript,
  extraCols = [],
  inScopeOnly,
  onSelect,
  onContextMenu,
  onToggleSelect,
  onToggleSelectAll,
}: HistoryTableProps) {
  const scrollParentRef = useRef<HTMLDivElement>(null);
  const itemCount = virtualMode ? total : rows.length;

  const rowVirtualizer = useVirtualizer({
    count: itemCount,
    getScrollElement: () => scrollParentRef.current,
    estimateSize: () => 28,
    overscan: 16,
  });

  const virtualItems = rowVirtualizer.getVirtualItems();
  const rangeStart = virtualItems.length > 0 ? virtualItems[0].index : -1;
  const rangeEnd = virtualItems.length > 0 ? virtualItems[virtualItems.length - 1].index : -1;
  useEffect(() => {
    if (virtualMode && onVisibleRangeChange && rangeStart >= 0 && rangeEnd >= rangeStart) {
      onVisibleRangeChange(rangeStart, rangeEnd);
    }
  }, [virtualMode, onVisibleRangeChange, rangeStart, rangeEnd]);

  const totalSize = rowVirtualizer.getTotalSize();
  const paddingTop = virtualItems.length > 0 ? virtualItems[0].start : 0;
  const paddingBottom =
    virtualItems.length > 0 ? Math.max(0, totalSize - virtualItems[virtualItems.length - 1].end) : 0;

  const showScheme = extraCols.includes("scheme");
  const showMime = extraCols.includes("mime");
  const showParams = extraCols.includes("params");
  const showListener = extraCols.includes("listener");
  const showEdited = extraCols.includes("edited");
  const colCount =
    8 +
    (showScheme ? 1 : 0) +
    (showMime ? 1 : 0) +
    (showParams ? 1 : 0) +
    (showListener ? 1 : 0) +
    (showEdited ? 1 : 0) +
    (customColScript ? 1 : 0);

  const renderSortableTh = (col: string, label: string, title?: string) => (
    <SortableTh
      label={label}
      active={Boolean(onSortChange && sortBy === col)}
      sortDir={sortDir}
      onClick={onSortChange ? () => onSortChange(col) : undefined}
      title={title || `Sort by ${label}`}
    />
  );

  const stepSelection = (currentIdx: number, delta: number) => {
    const nextIdx = Math.max(0, Math.min(itemCount - 1, currentIdx + delta));
    if (nextIdx === currentIdx) return;
    const nextRow = rowAt ? rowAt(nextIdx) : rows[nextIdx];
    rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" });
    if (nextRow) {
      void onSelect(nextRow.id);
      requestAnimationFrame(() => {
        scrollParentRef.current
          ?.querySelector<HTMLElement>(`tr[data-index="${nextIdx}"]`)
          ?.focus();
      });
    }
  };

  return (
    <div className="table-scroll-container" ref={scrollParentRef}>
      <table className="hist-table">
        <colgroup>
          {[
            36,
            64,
            102,
            ...(showScheme ? [64] : []),
            205,
            0,
            ...(showParams ? [64] : []),
            82,
            88,
            ...(showMime ? [130] : []),
            80,
            ...(showListener ? [120] : []),
            ...(showEdited ? [62] : []),
            ...(customColScript ? [140] : []),
          ].map((w, i) => (
            <col key={i} style={w ? { width: w } : undefined} />
          ))}
        </colgroup>
        <thead>
          <tr>
            <th className="tac" style={{ padding: "7px 4px" }}>
              <input
                type="checkbox"
                className="hist-checkbox"
                checked={rows.length > 0 && rows.every((r) => selectedIds.has(r.id))}
                ref={(el) => {
                  if (el) {
                    const all = rows.length > 0 && rows.every((r) => selectedIds.has(r.id));
                    const some = rows.some((r) => selectedIds.has(r.id)) && !all;
                    el.indeterminate = some;
                  }
                }}
                onChange={onToggleSelectAll}
                title="Select / Deselect this page"
              />
            </th>
            {renderSortableTh("id", "#", "Sort by ID")}
            {renderSortableTh("method", "Method", "Sort by Method")}
            {showScheme && <th>Scheme</th>}
            {renderSortableTh("host", "Host", "Sort by Host")}
            {renderSortableTh("path", "Path", "Sort by Path")}
            {showParams && <th>Params</th>}
            {renderSortableTh("status", "Status", "Sort by Status")}
            {renderSortableTh("length", "Length", "Sort by Length")}
            {showMime && <th>MIME</th>}
            {renderSortableTh("time", "Time", "Sort by Time")}
            {showListener && <th>Listener</th>}
            {showEdited && <th>Edited</th>}
            {customColScript && <th title={customColScript}>Custom</th>}
          </tr>
        </thead>
        <tbody>
          {paddingTop > 0 && (
            <tr aria-hidden="true" className="virtual-spacer-row">
              <td colSpan={colCount} style={{ height: paddingTop, padding: 0, border: 0 }} />
            </tr>
          )}
          {virtualItems.map((vRow) => {
            const idx = vRow.index;
            const r = rowAt ? rowAt(idx) : rows[idx];
            if (!r) {
              if (!virtualMode) return null;
              return (
                <tr key={`pending-${idx}`} data-index={idx} style={{ height: 28 }}>
                  <td colSpan={colCount} className="dim mono fs11">
                    Loading row #{idx + 1}…
                  </td>
                </tr>
              );
            }
            const hl = highlightColor(r.highlight);
            return (
              <tr
                key={r.id}
                data-index={idx}
                ref={rowVirtualizer.measureElement}
                className={[
                  selId === r.id ? "sel" : "",
                  selectedIds.has(r.id) ? "row-checked" : "",
                  hl ? `history-highlight-${hl}` : "",
                ]
                  .filter(Boolean)
                  .join(" ")}
                onClick={() => void onSelect(r.id)}
                onContextMenu={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  void onSelect(r.id);
                  onContextMenu({ x: e.clientX, y: e.clientY, id: r.id });
                }}
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    void onSelect(r.id);
                  } else if (e.key === "ArrowDown") {
                    e.preventDefault();
                    stepSelection(idx, 1);
                  } else if (e.key === "ArrowUp") {
                    e.preventDefault();
                    stepSelection(idx, -1);
                  }
                }}
                title={r.comment || `${r.method} ${r.host}${r.path}`}
              >
                <td
                  style={{ width: 34, textAlign: "center" }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onToggleSelect(r.id, idx, e.shiftKey);
                  }}
                >
                  <input
                    type="checkbox"
                    className="hist-checkbox"
                    checked={selectedIds.has(r.id)}
                    onChange={() => {}}
                  />
                </td>
                <td className="dim">{r.id}</td>
                <td className="method">
                  <span className="http-badge" data-method={r.method}>{r.method}</span>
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
                {showScheme && <td className="dim mono">{r.scheme || "—"}</td>}
                <td title={r.host}>{r.host}</td>
                <td title={r.path}>{r.path}</td>
                {showParams && <td className="dim mono">{pathParamCount(r.path)}</td>}
                <td className={statusClass(r.statusCode)}>
                  <span className="http-badge">{r.error ? "ERR" : r.statusCode || "—"}</span>
                </td>
                <td className="dim">{r.length}</td>
                {showMime && <td className="dim mono trunc" title={r.mime}>{r.mime || "—"}</td>}
                <td className="dim">{r.durationMs}ms</td>
                {showListener && <td className="dim mono trunc" title={r.listener}>{r.listener || "—"}</td>}
                {showEdited && <td className="dim">{r.edited ? "yes" : "—"}</td>}
                {customColScript && (
                  <td className="mono dim" title={r.customCol || ""}>
                    {r.customCol || "—"}
                  </td>
                )}
              </tr>
            );
          })}
          {paddingBottom > 0 && (
            <tr aria-hidden="true" className="virtual-spacer-row">
              <td colSpan={colCount} style={{ height: paddingBottom, padding: 0, border: 0 }} />
            </tr>
          )}
        </tbody>
      </table>
      {total === 0 && (
        <div className="table-empty-fill">
          <EmptyState icon="globe" title="No traffic matches filter">
            {inScopeOnly
              ? "No traffic captured matches the current in-scope targets. Try toggling 'In-Scope' off or adding target domains in Scope settings."
              : "Start the proxy and route a browser through it. Requests appear here as soon as they arrive."}
          </EmptyState>
        </div>
      )}
    </div>
  );
}
