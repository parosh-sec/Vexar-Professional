import { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import RawMessage from "./RawMessage";
import SelectMenu from "./SelectMenu";
import { api, downloadFile, FlowView, IntruderResult, IntruderRunMeta } from "../lib/api";

const RESULT_PAGE_SIZE = 200;
const MESSAGE_VIEWS = [
  ["request", "Request"],
  ["response", "Response"],
  ["split", "Side by Side"],
] as const;
type SortColumn = "index" | "statusCode" | "length" | "durationMs";

interface Props {
  run: IntruderRunMeta;
  results: IntruderResult[];
  persistedTotal: number;
  storageKeyPrefix: string;
  isPopout?: boolean;
  onPauseToggle: (paused: boolean) => void;
  onStop: () => void;
  onClearResults: () => void;
  onLoadMore?: () => Promise<void>;
  loadingMore?: boolean;
  onPopoutToggle?: () => void;
}

export default function IntruderResultsView({
  run,
  results,
  persistedTotal,
  storageKeyPrefix,
  isPopout = false,
  onPauseToggle,
  onStop,
  onClearResults,
  onLoadMore,
  loadingMore = false,
  onPopoutToggle,
}: Props) {
  const inspection = useRef(0);
  const [resultFilter, setResultFilter] = useState<"all" | "matched" | "errors" | "changed">("all");
  const [resultFiltersOpen, setResultFiltersOpen] = useState(false);
  const [payloadQuery, setPayloadQuery] = useState("");
  const [statusMin, setStatusMin] = useState("");
  const [statusMax, setStatusMax] = useState("");
  const [lengthMin, setLengthMin] = useState("");
  const [lengthMax, setLengthMax] = useState("");
  const [timeMin, setTimeMin] = useState("");
  const [timeMax, setTimeMax] = useState("");
  const [resultSort, setResultSort] = useState<{ column: SortColumn; descending: boolean }>({
    column: "index",
    descending: false,
  });
  const [clusterFilter, setClusterFilter] = useState("all");
  const [resultPage, setResultPage] = useState(0);
  const [messageView, setMessageView] = useState<(typeof MESSAGE_VIEWS)[number][0]>("response");
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<FlowView | null>(null);
  const [selectedError, setSelectedError] = useState("");

  const running = run.status === "running" || run.status === "paused";
  const paused = run.status === "paused";
  const includeBaseline = Boolean(run.config.includeBaseline);
  const hasExtract = Boolean(
    run.config.extractGrep ||
    (run.config.extractGreps && run.config.extractGreps.length > 0) ||
    results.some((row) => row.extracted || row.extractedValues?.length)
  );

  const responseGroups = useMemo(() => {
    const groups = new Map<string, number>();
    for (const result of results) {
      const key = `${result.error ? "ERR" : result.statusCode}:${result.length}`;
      groups.set(key, (groups.get(key) || 0) + 1);
    }
    return groups;
  }, [results]);

  const commonGroups = useMemo(
    () => [...responseGroups.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12),
    [responseGroups]
  );

  const displayedGroups = useMemo(() => {
    const selectedKey = clusterFilter.startsWith("group:") ? clusterFilter.slice(6) : "";
    return selectedKey && responseGroups.has(selectedKey) && !commonGroups.some(([key]) => key === selectedKey)
      ? [...commonGroups, [selectedKey, responseGroups.get(selectedKey)!] as [string, number]]
      : commonGroups;
  }, [commonGroups, responseGroups, clusterFilter]);

  const rareResults = useMemo(
    () =>
      results.filter(
        (r) => (responseGroups.get(`${r.error ? "ERR" : r.statusCode}:${r.length}`) || 0) <= 2
      ).length,
    [results, responseGroups]
  );

  const shownResults = useMemo(() => {
    const within = (value: number, min: string, max: string) =>
      (min === "" || !Number.isFinite(Number(min)) || value >= Number(min)) &&
      (max === "" || !Number.isFinite(Number(max)) || value <= Number(max));
    const filtered = results.filter((r) => {
      if (resultFilter === "matched" && !r.matched) return false;
      if (resultFilter === "errors" && !r.error && r.statusCode < 400) return false;
      if (
        resultFilter === "changed" &&
        r.statusCode === results[0]?.statusCode &&
        r.length === results[0]?.length
      )
        return false;
      const group = `${r.error ? "ERR" : r.statusCode}:${r.length}`;
      if (clusterFilter === "rare" && (responseGroups.get(group) || 0) > 2) return false;
      if (clusterFilter.startsWith("group:") && group !== clusterFilter.slice(6)) return false;
      return (
        r.payloads.join(" ").toLowerCase().includes(payloadQuery.trim().toLowerCase()) &&
        within(r.statusCode, statusMin, statusMax) &&
        within(r.length, lengthMin, lengthMax) &&
        within(r.durationMs, timeMin, timeMax)
      );
    });
    const { column, descending } = resultSort;
    return filtered.sort((a, b) => {
      const difference = a[column] - b[column];
      return (descending ? -difference : difference) || a.index - b.index;
    });
  }, [
    results,
    resultFilter,
    clusterFilter,
    responseGroups,
    payloadQuery,
    statusMin,
    statusMax,
    lengthMin,
    lengthMax,
    timeMin,
    timeMax,
    resultSort,
  ]);

  const resultPageCount = Math.max(1, Math.ceil(shownResults.length / RESULT_PAGE_SIZE));
  const currentResultPage = Math.min(resultPage, resultPageCount - 1);
  const pageResults = useMemo(
    () =>
      shownResults.slice(
        currentResultPage * RESULT_PAGE_SIZE,
        (currentResultPage + 1) * RESULT_PAGE_SIZE
      ),
    [shownResults, currentResultPage]
  );

  useEffect(
    () => setResultPage(0),
    [resultFilter, clusterFilter, payloadQuery, statusMin, statusMax, lengthMin, lengthMax, timeMin, timeMax, resultSort]
  );

  function closeInspection() {
    inspection.current++;
    setSelectedIndex(null);
    setSelectedFlow(null);
    setSelectedError("");
  }

  const inspectResult = async (index: number) => {
    const request = ++inspection.current;
    setSelectedIndex(index);
    setSelectedFlow(null);
    setSelectedError("");
    try {
      const flow =
        run.id > 0
          ? await api.getIntruderRunFlow(run.id, index)
          : await api.getIntruderFlow(index);
      if (request === inspection.current) setSelectedFlow(flow);
    } catch (e: any) {
      if (request === inspection.current) setSelectedError(String(e?.message ?? e));
    }
  };

  const selectedResult = results.find((result) => result.index === selectedIndex);
  const selectedRow = shownResults.findIndex((result) => result.index === selectedIndex);
  const previousResult = selectedRow > 0 ? shownResults[selectedRow - 1] : undefined;
  const nextResult = selectedRow >= 0 ? shownResults[selectedRow + 1] : undefined;

  const moveInspection = (row: number) => {
    const result = shownResults[row];
    if (!result) return;
    setResultPage(Math.floor(row / RESULT_PAGE_SIZE));
    void inspectResult(result.index);
  };

  const sortHeader = (column: SortColumn, label: string) => {
    const active = resultSort.column === column;
    const direction = resultSort.descending ? "descending" : "ascending";
    return (
      <th scope="col" aria-sort={active ? direction : undefined} className="intruder-sort-header">
        <button
          onClick={() =>
            setResultSort({ column, descending: active && !resultSort.descending })
          }
        >
          {label}
          {active && <span aria-hidden="true">{resultSort.descending ? "↓" : "↑"}</span>}
        </button>
      </th>
    );
  };

  const exportResults = () => {
    const quote = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const columns = [
      "index",
      "payloads",
      "status",
      "length",
      "durationMs",
      "matched",
      "extracted",
      "error",
    ];
    const lines = shownResults.map((r) =>
      [
        r.index,
        r.payloads.join(" | "),
        r.statusCode,
        r.length,
        r.durationMs,
        r.matched,
        r.extractedValues?.join(" | ") || r.extracted || "",
        r.error ?? "",
      ]
        .map(quote)
        .join(",")
    );
    downloadFile(
      `vexar-intruder-${run.seq || 1}-${Date.now()}.csv`,
      [columns.join(","), ...lines].join("\n"),
      "text/csv"
    );
  };

  return (
    <section className="split-v intruder-results" aria-label={`${run.name} results`} style={{ height: "100%" }}>
      <div className="toolbar workbench-bar">
        {!isPopout && <b>{run.name}</b>}
        <span className="pill">
          {run.status === "running"
            ? `Running ${results.length}/${run.planned || "?"}`
            : run.status === "paused"
              ? `Paused ${results.length}/${run.planned || "?"}`
              : run.status === "stopped"
                ? `Stopped (${results.length})`
                : `Completed (${results.length})`}
        </span>
        <span className="dim">
          {shownResults.length.toLocaleString()} of {results.length.toLocaleString()}
          {persistedTotal > results.length ? ` (${persistedTotal.toLocaleString()} saved)` : ""}
        </span>
        {persistedTotal > results.length && !running && onLoadMore && (
          <button
            onClick={() => void onLoadMore()}
            disabled={loadingMore}
            title="Load next 500 saved results"
          >
            {loadingMore ? "Loading…" : "Load +500"}
          </button>
        )}
        {results.length > 0 && (
          <span
            className="dim intruder-response-groups"
            title="Groups use exact response status and wire body length"
          >
            {responseGroups.size} response groups
          </span>
        )}
        {resultPageCount > 1 && (
          <div className="row" style={{ gap: 4 }}>
            <button
              aria-label="Previous result page"
              disabled={currentResultPage === 0}
              onClick={() => setResultPage(currentResultPage - 1)}
            >
              ‹
            </button>
            <span className="dim mono">
              {currentResultPage + 1} / {resultPageCount}
            </span>
            <button
              aria-label="Next result page"
              disabled={currentResultPage >= resultPageCount - 1}
              onClick={() => setResultPage(currentResultPage + 1)}
            >
              ›
            </button>
          </div>
        )}
        <span className="grow" />
        {!isPopout && running && (
          <>
            <button onClick={() => onPauseToggle(!paused)}>
              {paused ? "Resume" : "Pause"}
            </button>
            <button className="danger" onClick={onStop}>
              Stop
            </button>
          </>
        )}
        <input
          aria-label="Search result payloads"
          type="search"
          placeholder="Search payloads…"
          value={payloadQuery}
          onChange={(e) => setPayloadQuery(e.target.value)}
        />
        <button
          aria-expanded={resultFiltersOpen}
          onClick={() => setResultFiltersOpen((open) => !open)}
        >
          Filters {resultFiltersOpen ? "▴" : "▾"}
        </button>
        <button onClick={exportResults} disabled={shownResults.length === 0}>
          Export CSV
        </button>
        <button
          onClick={() => {
            onClearResults();
            closeInspection();
          }}
          disabled={running || results.length === 0}
        >
          Clear
        </button>
        {!isPopout && onPopoutToggle && (
          <button onClick={onPopoutToggle} title="Pop out into floating Attack window">
            Pop out ↗
          </button>
        )}
      </div>

      {resultFiltersOpen && (
        <div className="intruder-result-filter-panel">
          <label>
            Show
            <SelectMenu
              ariaLabel="Filter results"
              value={resultFilter}
              options={[
                { value: "all", label: "All Results" },
                { value: "matched", label: "Grep Matches" },
                { value: "errors", label: "Errors and 4xx/5xx" },
                { value: "changed", label: "Different from First Result" },
              ]}
              onChange={(val) => setResultFilter(val as typeof resultFilter)}
            />
          </label>
          <label>
            Response Group
            <SelectMenu
              ariaLabel="Filter response group"
              value={clusterFilter}
              options={[
                { value: "all", label: "All Groups" },
                { value: "rare", label: `Rare Results (${rareResults})` },
                ...displayedGroups.map(([key, count]) => ({
                  value: `group:${key}`,
                  label: `${key.replace(":", ", ")} bytes (${count})`,
                })),
              ]}
              onChange={setClusterFilter}
            />
          </label>
          <label>
            Minimum Status
            <input
              type="number"
              min="100"
              max="599"
              placeholder="Any"
              value={statusMin}
              onChange={(e) => setStatusMin(e.target.value)}
            />
          </label>
          <label>
            Maximum Status
            <input
              type="number"
              min="100"
              max="599"
              placeholder="Any"
              value={statusMax}
              onChange={(e) => setStatusMax(e.target.value)}
            />
          </label>
          <label>
            Minimum Wire Body (bytes)
            <input
              type="number"
              min="0"
              placeholder="Any"
              value={lengthMin}
              onChange={(e) => setLengthMin(e.target.value)}
            />
          </label>
          <label>
            Maximum Wire Body (bytes)
            <input
              type="number"
              min="0"
              placeholder="Any"
              value={lengthMax}
              onChange={(e) => setLengthMax(e.target.value)}
            />
          </label>
          <label>
            Minimum Time (ms)
            <input
              type="number"
              min="0"
              placeholder="Any"
              value={timeMin}
              onChange={(e) => setTimeMin(e.target.value)}
            />
          </label>
          <label>
            Maximum Time (ms)
            <input
              type="number"
              min="0"
              placeholder="Any"
              value={timeMax}
              onChange={(e) => setTimeMax(e.target.value)}
            />
          </label>
          <button
            onClick={() => {
              setResultFilter("all");
              setClusterFilter("all");
              setPayloadQuery("");
              setStatusMin("");
              setStatusMax("");
              setLengthMin("");
              setLengthMax("");
              setTimeMin("");
              setTimeMax("");
            }}
          >
            Reset Filters
          </button>
        </div>
      )}

      {results.length === 0 && !running ? (
        <EmptyState icon="zap" title="No results yet">
          Results will appear here as requests complete.
        </EmptyState>
      ) : (
        <ResizableSplit
          direction="vertical"
          storageKey={`${storageKeyPrefix}.inspector`}
          initialSize={48}
          minSize={24}
          maxSize={72}
          separatorLabel="Resize results and exchange inspector"
          hideSecond={selectedIndex === null}
          first={
            <div className="table-scroll-container">
              <table className="hist-table intruder-results-table">
                <thead>
                  <tr>
                    {sortHeader("index", "#")}
                    <th scope="col">Payload</th>
                    {sortHeader("statusCode", "Status")}
                    {sortHeader("length", "Bytes")}
                    {includeBaseline && <th scope="col">Delta</th>}
                    {sortHeader("durationMs", "Time (ms)")}
                    <th scope="col">Match</th>
                    {hasExtract && <th scope="col">Extract</th>}
                  </tr>
                </thead>
                <tbody>
                  {pageResults.map((r) => (
                    <tr
                      key={r.index}
                      className={selectedIndex === r.index ? "sel" : ""}
                      onClick={() => void inspectResult(r.index)}
                    >
                      <td className="dim">{r.index}</td>
                      <td>
                        <button
                          className="intruder-result-payload mono"
                          title={r.payloads.join(", ")}
                          aria-current={selectedIndex === r.index ? "true" : undefined}
                          aria-label={`Inspect result ${r.index}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            void inspectResult(r.index);
                          }}
                        >
                          {r.payloads.join(", ") || "—"}
                        </button>
                      </td>
                      <td title={r.error || undefined}>
                        {r.error ? "Error" : r.statusCode || "—"}
                        {r.isBaseline && (
                          <span className="pill" style={{ marginLeft: 4, fontSize: 9 }}>
                            BASE
                          </span>
                        )}
                        {r.statusChanged && !r.isBaseline && (
                          <span
                            className="pill"
                            style={{ marginLeft: 4, fontSize: 9, color: "var(--accent)" }}
                          >
                            DIFF
                          </span>
                        )}
                      </td>
                      <td className="dim">{r.length.toLocaleString()}</td>
                      {includeBaseline && (
                        <td className="dim mono" style={{ fontSize: 11 }}>
                          {r.isBaseline
                            ? "—"
                            : r.lengthDelta
                              ? `${r.lengthDelta > 0 ? "+" : ""}${r.lengthDelta}`
                              : "0"}
                        </td>
                      )}
                      <td className="dim">{r.durationMs.toLocaleString()}</td>
                      <td className={r.matched ? "matched" : "dim"}>{r.matched ? "✓" : ""}</td>
                      {hasExtract && (
                        <td
                          className="mono dim"
                          title={(r.extractedValues || []).join(" | ") || r.extracted || ""}
                        >
                          {(r.extractedValues || []).filter(Boolean).join(" | ") ||
                            r.extracted ||
                            "—"}
                        </td>
                      )}
                    </tr>
                  ))}
                  {shownResults.length === 0 && (
                    <tr>
                      <td colSpan={hasExtract ? 7 : 6} className="empty">
                        {results.length === 0
                          ? "Waiting for results…"
                          : "No results match the current filters."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          }
          second={
            selectedIndex !== null && (
              <section className="split-v" aria-label="Result inspector">
                <div className="toolbar workbench-bar">
                  <nav className="workbench-views" aria-label="Result messages">
                    {MESSAGE_VIEWS.map(([value, label]) => (
                      <button
                        key={value}
                        aria-pressed={messageView === value}
                        onClick={() => setMessageView(value)}
                      >
                        {label}
                      </button>
                    ))}
                  </nav>
                  <span className="dim">
                    #{selectedIndex}
                    {selectedResult
                      ? ` — ${selectedResult.error ? "Error" : selectedResult.statusCode || "—"}, ${selectedResult.length.toLocaleString()} B, ${selectedResult.durationMs.toLocaleString()} ms`
                      : ""}
                  </span>
                  <span className="grow" />
                  <button
                    aria-label="Previous exchange"
                    disabled={!previousResult}
                    onClick={() => moveInspection(selectedRow - 1)}
                  >
                    ‹
                  </button>
                  <button
                    aria-label="Next exchange"
                    disabled={!nextResult}
                    onClick={() => moveInspection(selectedRow + 1)}
                  >
                    ›
                  </button>
                  <button onClick={closeInspection}>Close</button>
                </div>
                {selectedError ? (
                  <p className="pad err-text" role="alert">
                    {selectedError}
                  </p>
                ) : !selectedFlow ? (
                  <p className="pad dim" role="status">
                    Loading exchange…
                  </p>
                ) : (
                  <div
                    key={selectedIndex}
                    className={
                      messageView === "split" ? "intruder-message-split" : "split-v"
                    }
                  >
                    {messageView !== "response" && (
                      <RawMessage
                        key="request"
                        title="Request"
                        messageKind="request"
                        allowHeadersMode
                        urlHint={selectedFlow.url}
                        hostHint={selectedFlow.host}
                        schemeHint={selectedFlow.scheme}
                        value={selectedFlow.requestRaw}
                        rawBase64={selectedFlow.reqRawBase64}
                        isBinary={selectedFlow.isBinaryReq}
                      />
                    )}
                    {messageView !== "request" && (
                      <RawMessage
                        key="response"
                        title="Response"
                        messageKind="response"
                        allowHeadersMode
                        allowPreviewMode
                        headersMap={selectedFlow.respHeaders}
                        mime={selectedFlow.mime}
                        urlHint={selectedFlow.url}
                        value={selectedFlow.responseRaw || selectedFlow.error || ""}
                        rawBase64={selectedFlow.error ? undefined : selectedFlow.respRawBase64}
                        isBinary={selectedFlow.error ? false : selectedFlow.isBinaryResp}
                        placeholder="No response captured."
                      />
                    )}
                  </div>
                )}
              </section>
            )
          }
        />
      )}
    </section>
  );
}
