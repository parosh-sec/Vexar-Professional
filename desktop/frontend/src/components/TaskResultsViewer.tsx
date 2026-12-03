import { useEffect, useMemo, useState } from "react";
import { TaskFlowDetail, TaskFlowSummary } from "../lib/api";
import RawMessage from "./RawMessage";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";

type SortCol = "id" | "method" | "path" | "statusCode" | "length" | "durationMs" | "kind";
type KindFilter = "all" | "hits" | "2xx" | "3xx" | "4xx" | "5xx" | "errors";

interface Props {
  title: string;
  mode: "crawler" | "discovery";
  entries: TaskFlowSummary[];
  loadDetail: (id: number) => Promise<TaskFlowDetail>;
  onClear?: () => void;
  onSendToRepeater?: (flowId: number) => void;
}

function statusClass(code: number, err?: string): string {
  if (err) return "status-5";
  if (code >= 500) return "status-5";
  if (code >= 400) return "status-4";
  if (code >= 300) return "status-3";
  if (code >= 200) return "status-2";
  return "dim";
}

export default function TaskResultsViewer({
  title,
  mode,
  entries,
  loadDetail,
  onClear,
  onSendToRepeater,
}: Props) {
  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [sortCol, setSortCol] = useState<SortCol>("id");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<TaskFlowDetail | null>(null);
  const [detailErr, setDetailErr] = useState("");

  const toggleSort = (col: SortCol) => {
    if (sortCol === col) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortCol(col);
      setSortDir(col === "id" ? "asc" : "desc");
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

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = entries.filter((row) => {
      if (kindFilter === "hits") {
        if (mode === "discovery" && row.kind !== "hit") return false;
        if (mode === "crawler" && (row.error || row.statusCode < 200 || row.statusCode >= 400)) return false;
      } else if (kindFilter === "2xx" && (row.statusCode < 200 || row.statusCode >= 300)) {
        return false;
      } else if (kindFilter === "3xx" && (row.statusCode < 300 || row.statusCode >= 400)) {
        return false;
      } else if (kindFilter === "4xx" && (row.statusCode < 400 || row.statusCode >= 500)) {
        return false;
      } else if (kindFilter === "5xx" && row.statusCode < 500) {
        return false;
      } else if (kindFilter === "errors" && !row.error && row.kind !== "error" && row.kind !== "rate-limited") {
        return false;
      }
      if (!q) return true;
      return `${row.method} ${row.path} ${row.url} ${row.statusCode} ${row.kind} ${row.contentType} ${row.error || ""}`
        .toLowerCase()
        .includes(q);
    });
    const sorted = [...list].sort((a, b) => {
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
    return sorted;
  }, [entries, kindFilter, mode, search, sortCol, sortDir]);

  const sortArrow = (col: SortCol) => (sortCol === col ? (sortDir === "asc" ? " ▲" : " ▼") : "");

  const hitsCount = useMemo(
    () =>
      entries.filter((r) =>
        mode === "discovery"
          ? r.kind === "hit"
          : !r.error && r.statusCode >= 200 && r.statusCode < 400
      ).length,
    [entries, mode]
  );

  const errCount = useMemo(
    () => entries.filter((r) => Boolean(r.error) || r.kind === "error" || r.kind === "rate-limited").length,
    [entries]
  );

  const tablePane = (
    <div className="split-v" style={{ minHeight: 0, overflow: "hidden" }}>
      <div className="toolbar" style={{ padding: "6px 10px", gap: 8, borderBottom: "1px solid var(--border)", flexWrap: "wrap" }}>
        <b>{title}</b>
        <span className="pill mono">{filtered.length}/{entries.length}</span>
        <div className="seg-control" role="group" aria-label="Filter results">
          <button type="button" className={kindFilter === "all" ? "active" : ""} onClick={() => setKindFilter("all")}>All</button>
          <button type="button" className={kindFilter === "hits" ? "active" : ""} onClick={() => setKindFilter("hits")}>
            {mode === "discovery" ? `Hits (${hitsCount})` : `OK (${hitsCount})`}
          </button>
          <button type="button" className={kindFilter === "3xx" ? "active" : ""} onClick={() => setKindFilter("3xx")}>3xx</button>
          <button type="button" className={kindFilter === "4xx" ? "active" : ""} onClick={() => setKindFilter("4xx")}>4xx</button>
          <button type="button" className={kindFilter === "5xx" ? "active" : ""} onClick={() => setKindFilter("5xx")}>5xx</button>
          {errCount > 0 && (
            <button type="button" className={kindFilter === "errors" ? "active seg-warn" : ""} onClick={() => setKindFilter("errors")}>
              Err/429 ({errCount})
            </button>
          )}
        </div>
        <input
          className="mono grow"
          style={{ minWidth: 160, maxWidth: 280 }}
          placeholder="Filter path, status, content-type, error…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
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
      </div>

      <div className="table-scroll-container" style={{ flex: 1, minHeight: 140 }}>
        <table className="hist-table" style={{ minWidth: 620 }}>
          <colgroup>
            <col style={{ width: 58 }} />
            <col style={{ width: 78 }} />
            <col />
            <col style={{ width: 78 }} />
            <col style={{ width: 92 }} />
            <col style={{ width: 84 }} />
            <col style={{ width: 76 }} />
            <col style={{ width: 100 }} />
          </colgroup>
          <thead>
            <tr>
              <th className="hist-th-sortable" onClick={() => toggleSort("id")}>#{sortArrow("id")}</th>
              <th className="hist-th-sortable" onClick={() => toggleSort("method")}>Method{sortArrow("method")}</th>
              <th className="hist-th-sortable" onClick={() => toggleSort("path")}>Path / URL{sortArrow("path")}</th>
              <th className="hist-th-sortable" onClick={() => toggleSort("statusCode")}>Status{sortArrow("statusCode")}</th>
              <th className="hist-th-sortable" onClick={() => toggleSort("kind")}>Result{sortArrow("kind")}</th>
              <th className="hist-th-sortable" onClick={() => toggleSort("length")}>Length{sortArrow("length")}</th>
              <th className="hist-th-sortable" onClick={() => toggleSort("durationMs")}>Time{sortArrow("durationMs")}</th>
              <th>{mode === "crawler" ? "Links" : "Flow"}</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={8}>
                  <EmptyState icon="search" title={entries.length === 0 ? "No requests sent yet" : "No matching requests"}>
                    {entries.length === 0
                      ? `Start ${mode === "crawler" ? "crawling" : "Content Discovery"} above to inspect every request and response live here.`
                      : "Adjust your filter or status selection."}
                  </EmptyState>
                </td>
              </tr>
            ) : (
              filtered.map((row) => (
                <tr
                  key={row.id}
                  className={selectedId === row.id ? "sel" : undefined}
                  onClick={() => setSelectedId(row.id)}
                  title={row.error || row.url || row.path}
                >
                  <td className="dim mono">{row.id}</td>
                  <td className="method">{row.method}</td>
                  <td className="mono" title={row.url || row.path}>
                    {row.path || row.url}
                  </td>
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
                  <td className="mono">
                    {mode === "crawler" ? (
                      <span className="dim">
                        {row.linksFound ? `+${row.linksFound}` : "0"}
                        {row.flowId && onSendToRepeater ? (
                          <>
                            {" "}
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onSendToRepeater(row.flowId!);
                              }}
                              title={`Open Flow #${row.flowId} in Repeater`}
                            >
                              Rep
                            </button>
                          </>
                        ) : null}
                      </span>
                    ) : row.flowId && onSendToRepeater ? (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSendToRepeater(row.flowId!);
                        }}
                      >
                        Repeater #{row.flowId}
                      </button>
                    ) : (
                      <span className="dim">{row.error ? "error" : "—"}</span>
                    )}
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
          Click a row in the table above to inspect raw headers, response body, redirects, or errors.
        </EmptyState>
      ) : (
        <div className="split-h" style={{ flex: 1, minHeight: 0 }}>
          <RawMessage
            title={`Request #${detail.id} — ${detail.method} ${detail.path}`}
            messageKind="request"
            allowHeadersMode
            urlHint={detail.url}
            flowId={detail.flowId || undefined}
            value={detail.requestRaw || `${detail.method} ${detail.path} HTTP/1.1`}
          />
          <div className="divider" />
          <RawMessage
            title={`Response — ${detail.error ? `Error` : `${detail.statusCode} (${detail.length} B · ${detail.durationMs} ms)`}`}
            messageKind="response"
            allowHeadersMode
            allowPreviewMode
            urlHint={detail.url}
            flowId={detail.flowId || undefined}
            value={detail.responseRaw || (detail.error ? `Transport error:\n${detail.error}` : "No response received.")}
          />
        </div>
      )}
    </div>
  );

  return (
    <div className="task-results-panel">
      <ResizableSplit
        direction="vertical"
        storageKey={`vexar.${mode}.resultsSplit`}
        initialSize={54}
        minSize={25}
        maxSize={78}
        separatorLabel={`Resize ${mode} results table and HTTP inspector`}
        first={tablePane}
        second={inspectorPane}
      />
    </div>
  );
}
