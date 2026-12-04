import { useCallback, useEffect, useMemo, useState } from "react";
import { TaskFlowDetail, TaskFlowSummary } from "../lib/api";
import { buildHttpFlowMenu } from "../lib/flowMenu";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import EmptyState from "./EmptyState";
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

function statusClass(code: number, err?: string): string {
  if (err) return "status-5";
  if (code >= 500) return "status-5";
  if (code >= 400) return "status-4";
  if (code >= 300) return "status-3";
  if (code >= 200) return "status-2";
  return "dim";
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
      let cmp = 0;
      switch (sortCol) {
        case "id":
          cmp = a.id - b.id;
          break;
        case "method":
          cmp = a.method.localeCompare(b.method);
          break;
        case "path":
          cmp = (a.path || a.url).localeCompare(b.path || b.url);
          break;
        case "statusCode":
          cmp = a.statusCode - b.statusCode;
          break;
        case "length":
          cmp = a.length - b.length;
          break;
        case "durationMs":
          cmp = a.durationMs - b.durationMs;
          break;
        case "kind":
          cmp = a.kind.localeCompare(b.kind);
          break;
      }
      if (cmp === 0) cmp = a.id - b.id;
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [entries, kindFilter, minLength, statusGroup, mode, search, sortCol, sortDir]);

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
    <div className="split-v" style={{ minHeight: 0, overflow: "hidden" }}>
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
            <button type="button" onClick={onPopoutToggle} title="Open results in movable floating window">
              Pop out ↗
            </button>
          )}
        </div>
        <div className="row wrap" style={{ gap: 7, alignItems: "center", minWidth: 0 }}>
          <div className="seg-control" role="group" aria-label="Filter status group">
            <button type="button" className={statusGroup === "all" ? "active" : ""} onClick={() => setStatusGroup("all")}>All</button>
            <button type="button" className={statusGroup === "hits" ? "active" : ""} onClick={() => setStatusGroup("hits")}>
              {mode === "discovery" ? `Hits (${hitsCount})` : `OK (${hitsCount})`}
            </button>
            <button type="button" className={statusGroup === "3xx" ? "active" : ""} onClick={() => setStatusGroup("3xx")}>3xx</button>
            <button type="button" className={statusGroup === "4xx" ? "active" : ""} onClick={() => setStatusGroup("4xx")}>4xx</button>
            <button type="button" className={statusGroup === "5xx" ? "active" : ""} onClick={() => setStatusGroup("5xx")}>5xx</button>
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

      <div className="table-scroll-container" style={{ flex: 1, minHeight: 0 }}>
        <table className="hist-table" style={{ minWidth: 660 }}>
          <colgroup>
            <col style={{ width: 62 }} />
            <col style={{ width: 82 }} />
            <col />
            <col style={{ width: 82 }} />
            <col style={{ width: 102 }} />
            <col style={{ width: 92 }} />
            <col style={{ width: 82 }} />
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
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={8}>
                  <EmptyState icon="search" title={entries.length === 0 ? "No requests sent yet" : "No matching requests"}>
                    {entries.length === 0
                      ? `Start ${mode === "crawler" ? "crawling" : "Content Discovery"} to inspect requests and responses live. Right-click any row for Repeater, Intruder, or Copy actions.`
                      : "Adjust your filters or search query."}
                  </EmptyState>
                </td>
              </tr>
            ) : (
              filtered.map((row) => (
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
                    <span className={`pill mono ${row.kind === "hit" || row.kind === "page" ? "status-2" : row.kind === "error" || row.kind === "rate-limited" ? "status-5" : "dim"}`} style={{ fontSize: 10 }}>
                      {row.kind}
                    </span>
                  </td>
                  <td className="mono dim">{row.length.toLocaleString()} B</td>
                  <td className="mono dim">{row.durationMs} ms</td>
                  <td className="mono dim" title={mode === "crawler" ? `${row.linksFound || 0} links` : row.contentType}>
                    {mode === "crawler" ? (row.linksFound ? `+${row.linksFound}` : "0") : (row.contentType || "—")}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );

  const inspectorPane = (
    <div className="split-v" style={{ minHeight: 0, overflow: "hidden" }}>
      {detailErr ? (
        <div className="pad err-text">{detailErr}</div>
      ) : !detail ? (
        <EmptyState icon="globe" title="Select any request above to inspect its Request & Response">
          Click a row to inspect raw headers, response body, or redirects; right-click any row or inside the request editor to send to Repeater or Intruder.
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
    <div className="task-results-panel" style={{ height: "100%", flex: 1, minHeight: 0 }}>
      <ResizableSplit
        direction="vertical"
        storageKey={`vexar.${mode}.resultsSplit`}
        initialSize={50}
        minSize={22}
        maxSize={78}
        separatorLabel={`Resize ${mode} results table and HTTP inspector`}
        first={tablePane}
        second={inspectorPane}
      />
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
