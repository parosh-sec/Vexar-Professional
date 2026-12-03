import { useRef } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Entry } from "../../lib/api";
import EmptyState from "../EmptyState";

const HIGHLIGHTS = new Set(["red", "orange", "yellow", "green", "blue", "purple"]);

function statusClass(code: number): string {
  if (code >= 500) return "status-5";
  if (code >= 400) return "status-4";
  if (code >= 300) return "status-3";
  if (code >= 200) return "status-2";
  return "";
}

function highlightColor(h?: string): string | undefined {
  return h && HIGHLIGHTS.has(h) ? h : undefined;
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
  if (virtualMode && onVisibleRangeChange && virtualItems.length > 0) {
    const startIdx = virtualItems[0].index;
    const endIdx = virtualItems[virtualItems.length - 1].index;
    queueMicrotask(() => onVisibleRangeChange(startIdx, endIdx));
  }
  const totalSize = rowVirtualizer.getTotalSize();
  const paddingTop = virtualItems.length > 0 ? virtualItems[0].start : 0;
  const paddingBottom =
    virtualItems.length > 0 ? Math.max(0, totalSize - virtualItems[virtualItems.length - 1].end) : 0;

  const colCount = customColScript ? 9 : 8;
  const renderSortableTh = (col: string, label: string, title?: string) => {
    const active = Boolean(onSortChange && sortBy === col);
    return (
      <th
        className={`${onSortChange ? "hist-th-sortable" : ""}${active ? " hist-th-sorted" : ""}`}
        onClick={() => onSortChange?.(col)}
        title={title || `Sort by ${label}`}
        aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
      >
        <span className="hist-th-inner">
          <span>{label}</span>
          <span className="hist-sort-arrow" aria-hidden="true">
            {active ? (sortDir === "asc" ? "▲" : "▼") : ""}
          </span>
        </span>
      </th>
    );
  };

  return (
    <div className="table-scroll-container" ref={scrollParentRef}>
      <table className="hist-table">
        <colgroup>
          <col style={{ width: 36 }} />
          <col style={{ width: 70 }} />
          <col style={{ width: 108 }} />
          <col style={{ width: 205 }} />
          <col />
          <col style={{ width: 82 }} />
          <col style={{ width: 88 }} />
          <col style={{ width: 80 }} />
          {customColScript && <col style={{ width: 140 }} />}
        </colgroup>
        <thead>
          <tr>
            <th style={{ textAlign: "center", padding: "7px 4px" }}>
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
            {renderSortableTh("host", "Host", "Sort by Host")}
            {renderSortableTh("path", "Path", "Sort by Path")}
            {renderSortableTh("status", "Status", "Sort by Status")}
            {renderSortableTh("length", "Length", "Sort by Length")}
            {renderSortableTh("time", "Time", "Sort by Time")}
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
                  <td colSpan={colCount} className="dim mono" style={{ fontSize: 11 }}>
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
                  if (e.key === "Enter") void onSelect(r.id);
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
          {total === 0 && (
            <tr>
              <td colSpan={colCount}>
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
  );
}
