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
  const sortIndicator = (col: string) => {
    if (!onSortChange || sortBy !== col) return "";
    return sortDir === "asc" ? " ▲" : " ▼";
  };
  const sortThProps = (col: string) =>
    onSortChange
      ? {
          onClick: () => onSortChange(col),
          style: { cursor: "pointer", userSelect: "none" as const },
          title: `Sort by ${col}`,
        }
      : {};

  return (
    <div className="table-scroll-container" ref={scrollParentRef}>
      <table className="hist-table">
        <thead>
          <tr>
            <th style={{ width: 34, textAlign: "center" }}>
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
            <th style={{ width: 52, cursor: onSortChange ? "pointer" : undefined, userSelect: "none" }} onClick={() => onSortChange?.("id")} title="Sort by ID">#{sortIndicator("id")}</th>
            <th style={{ width: 88, cursor: onSortChange ? "pointer" : undefined, userSelect: "none" }} onClick={() => onSortChange?.("method")} title="Sort by Method">Method{sortIndicator("method")}</th>
            <th style={{ width: 170, cursor: onSortChange ? "pointer" : undefined, userSelect: "none" }} onClick={() => onSortChange?.("host")} title="Sort by Host">Host{sortIndicator("host")}</th>
            <th {...sortThProps("path")}>Path{sortIndicator("path")}</th>
            <th style={{ width: 72, cursor: onSortChange ? "pointer" : undefined, userSelect: "none" }} onClick={() => onSortChange?.("status")} title="Sort by Status">Status{sortIndicator("status")}</th>
            <th style={{ width: 78, cursor: onSortChange ? "pointer" : undefined, userSelect: "none" }} onClick={() => onSortChange?.("length")} title="Sort by Length">Length{sortIndicator("length")}</th>
            <th style={{ width: 72, cursor: onSortChange ? "pointer" : undefined, userSelect: "none" }} onClick={() => onSortChange?.("time")} title="Sort by Time">Time{sortIndicator("time")}</th>
            {customColScript && <th style={{ width: 120 }}>Custom</th>}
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
