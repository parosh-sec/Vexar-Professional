import { useEffect, useMemo, useRef, useState } from "react";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import HttpExchangeSplit from "./HttpExchangeSplit";
import SortableTh from "./SortableTh";
import SelectMenu from "./SelectMenu";
import Icon from "./Icon";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import { api, downloadFile, FlowView, IntruderResult, IntruderRunMeta } from "../lib/api";
import { buildHttpFlowMenu } from "../lib/flowMenu";
import { toCsv } from "../lib/httpEditorUtils";
import { notify } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";

const RESULT_PAGE_SIZE = 200;
const MESSAGE_VIEWS = [
  ["request", "Request"],
  ["response", "Response"],
  ["split", "Side by Side"],
] as const;
type SortColumn = "index" | "statusCode" | "length" | "durationMs" | "matched";
type SearchScope = "all" | "payload" | "request" | "response" | "extracted";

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
  onRerun?: () => void;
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
  onRerun,
}: Props) {
  const inspection = useRef(0);
  const ctxSeq = useRef(0);
  const actions = useWorkbenchActions();
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);
  const [resultFilter, setResultFilter] = useState<"all" | "matched" | "extracted" | "errors" | "changed" | "confirmed">("all");
  const [resultFiltersOpen, setResultFiltersOpen] = useState(false);
  const [payloadQuery, setPayloadQuery] = useState("");
  const [searchScope, setSearchScope] = useState<SearchScope>("all");
  const [searchRegex, setSearchRegex] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [backendMatches, setBackendMatches] = useState<Set<number> | null>(null);
  const backendSearchSeq = useRef(0);
  const [statusExpr, setStatusExpr] = useState("");
  const [extractQuery, setExtractQuery] = useState("");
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

  const grepMatchCount = useMemo(() => results.filter((r) => r.matched).length, [results]);
  const confirmedCount = useMemo(
    () => results.filter((r) => r.confirmed || r.confidence === "high" || r.confidence === "confirmed").length,
    [results]
  );
  const extractCount = useMemo(
    () => results.filter((r) => Boolean(r.extracted || r.extractedValues?.some(Boolean))).length,
    [results]
  );

  // Use Go backend search when scanning Request/Response HTTP raw messages, regex, or status expressions.
  useEffect(() => {
    const q = payloadQuery.trim();
    const stExpr = statusExpr.trim();
    const needsBackend =
      Boolean(stExpr) ||
      (Boolean(q) && (searchRegex || searchScope === "all" || searchScope === "request" || searchScope === "response"));
    if (!needsBackend) {
      backendSearchSeq.current++;
      setBackendMatches(null);
      setSearchError("");
      return;
    }
    const seq = ++backendSearchSeq.current;
    const timer = window.setTimeout(() => {
      void api
        .filterIntruderRun(run.id, {
          query: q,
          regex: searchRegex,
          scope: searchScope,
          statusExpr: stExpr,
        })
        .then((indices) => {
          if (seq !== backendSearchSeq.current) return;
          setSearchError("");
          setBackendMatches(new Set(indices));
        })
        .catch((err: any) => {
          if (seq !== backendSearchSeq.current) return;
          setSearchError(String(err?.message ?? err));
        });
    }, 90);
    return () => window.clearTimeout(timer);
  }, [run.id, payloadQuery, searchScope, searchRegex, statusExpr, results.length]);

  const shownResults = useMemo(() => {
    const within = (value: number, min: string, max: string) =>
      (min === "" || !Number.isFinite(Number(min)) || value >= Number(min)) &&
      (max === "" || !Number.isFinite(Number(max)) || value <= Number(max));
    const q = payloadQuery.trim().toLowerCase();
    const extQ = extractQuery.trim().toLowerCase();
    const baselineRow = results.find((x) => x.isBaseline) ?? results[0];
    const filtered = results.filter((r) => {
      const extCombined = (r.extractedValues || []).filter(Boolean).join(" ") || r.extracted || "";
      if (resultFilter === "matched" && !r.matched) return false;
      if (resultFilter === "extracted" && !extCombined) return false;
      if (resultFilter === "confirmed" && !(r.confirmed || r.confidence === "high" || r.confidence === "confirmed")) return false;
      if (resultFilter === "errors" && !r.error && r.statusCode < 400) return false;
      if (
        resultFilter === "changed" &&
        baselineRow &&
        r.statusCode === baselineRow.statusCode &&
        r.length === baselineRow.length
      )
        return false;
      const group = `${r.error ? "ERR" : r.statusCode}:${r.length}`;
      if (clusterFilter === "rare" && (responseGroups.get(group) || 0) > 2) return false;
      if (clusterFilter.startsWith("group:") && group !== clusterFilter.slice(6)) return false;
      if (extQ && !extCombined.toLowerCase().includes(extQ)) return false;
      if (backendMatches !== null) {
        if (!backendMatches.has(r.index)) return false;
      } else if (q) {
        const hay =
          searchScope === "payload"
            ? r.payloads.join(" ").toLowerCase()
            : searchScope === "extracted"
              ? extCombined.toLowerCase()
              : `${r.payloads.join(" ")} ${extCombined} ${r.error ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return (
        within(r.statusCode, statusMin, statusMax) &&
        within(r.length, lengthMin, lengthMax) &&
        within(r.durationMs, timeMin, timeMax)
      );
    });
    const { column, descending } = resultSort;
    return filtered.sort((a, b) => {
      const av = column === "matched" ? (a.matched ? 1 : 0) : a[column];
      const bv = column === "matched" ? (b.matched ? 1 : 0) : b[column];
      const difference = av - bv;
      return (descending ? -difference : difference) || a.index - b.index;
    });
  }, [
    results,
    resultFilter,
    clusterFilter,
    responseGroups,
    payloadQuery,
    searchScope,
    extractQuery,
    backendMatches,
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
    [
      resultFilter,
      clusterFilter,
      payloadQuery,
      searchScope,
      searchRegex,
      statusExpr,
      extractQuery,
      statusMin,
      statusMax,
      lengthMin,
      lengthMax,
      timeMin,
      timeMax,
      resultSort,
    ]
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

  const sortHeader = (column: SortColumn, label: string) => (
    <SortableTh
      label={label}
      active={resultSort.column === column}
      sortDir={resultSort.descending ? "desc" : "asc"}
      onClick={() => setResultSort({ column, descending: resultSort.column === column && !resultSort.descending })}
      title={`Sort by ${label}`}
    />
  );

  const exportResults = () => {
    downloadFile(
      `vexar-intruder-${run.seq || 1}-${Date.now()}.csv`,
      toCsv(
        ["index", "payloads", "status", "length", "durationMs", "confidence", "signals", "matched", "extracted", "error"],
        shownResults.map((r) => [
          r.index,
          r.payloads.join(" | "),
          r.statusCode,
          r.length,
          r.durationMs,
          r.confidence ?? "",
          (r.signals || []).map((s) => s.kind).join(" | "),
          r.matched,
          r.extractedValues?.join(" | ") || r.extracted || "",
          r.error ?? "",
        ])
      ),
      "text/csv"
    );
  };

  return (
    <section className="split-v intruder-results h100" aria-label={`${run.name} results`}>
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
            {grepMatchCount > 0 ? ` · ${grepMatchCount} grep` : ""}
            {extractCount > 0 ? ` · ${extractCount} extracted` : ""}
          </span>
        )}
        {resultPageCount > 1 && (
          <div className="row g4">
            <button type="button" className="icon-btn" aria-label="Previous result page" disabled={currentResultPage === 0} onClick={() => setResultPage(currentResultPage - 1)}>
              <Icon name="chevron-left" size={13} />
            </button>
            <span className="dim mono">{currentResultPage + 1} / {resultPageCount}</span>
            <button type="button" className="icon-btn" aria-label="Next result page" disabled={currentResultPage >= resultPageCount - 1} onClick={() => setResultPage(currentResultPage + 1)}>
              <Icon name="chevron-right" size={13} />
            </button>
          </div>
        )}
        <span className="grow" />
        {running ? (
          <>
            <button onClick={() => onPauseToggle(!paused)} title={`${paused ? "Resume" : "Pause"} attack`}>{paused ? "Resume" : "Pause"}</button>
            <button className="danger" onClick={onStop} title="Stop running attack">Stop</button>
          </>
        ) : onRerun && <button onClick={onRerun} title="Load this attack configuration back into Setup">Re-run Setup</button>}
        <div className="row g4">
          <input
            aria-label="Search payloads, requests, or responses"
            type="search"
            className="w220"
            placeholder="Search request, response, payload…"
            value={payloadQuery}
            onChange={(e) => setPayloadQuery(e.target.value)}
          />
          <SelectMenu
            ariaLabel="Search scope"
            value={searchScope}
            options={[
              { value: "all", label: "All (HTTP + Payload)" },
              { value: "response", label: "Response Body/Headers" },
              { value: "request", label: "Request Body/Headers" },
              { value: "payload", label: "Payloads Only" },
              { value: "extracted", label: "Extracted Only" },
            ]}
            onChange={(val) => setSearchScope(val as SearchScope)}
          />
          <button
            type="button"
            aria-pressed={searchRegex}
            className={searchRegex ? "active mono" : "mono"}
            title="Use Regular Expression search"
            onClick={() => setSearchRegex((v) => !v)}
          >
            .*
          </button>
        </div>
        <button
          type="button"
          className={resultFiltersOpen ? "primary" : ""}
          aria-expanded={resultFiltersOpen}
          onClick={() => setResultFiltersOpen((open) => !open)}
        >
          <Icon name="filter" size={13} />
          Filters
          <Icon name="chevron-down" size={12} />
        </button>
        <button type="button" onClick={exportResults} disabled={shownResults.length === 0}>
          Export CSV
        </button>
        <button
          type="button"
          onClick={() => {
            onClearResults();
            closeInspection();
          }}
          disabled={running || results.length === 0}
        >
          Clear
        </button>
        {!isPopout && onPopoutToggle && (
          <button type="button" onClick={onPopoutToggle} title="Pop out into floating Attack window">
            <Icon name="external-link" size={13} />
            Pop out
          </button>
        )}
      </div>

      {searchError && <div className="err-text p4-12 fs115">Search error: {searchError}</div>}

      {resultFiltersOpen && (
        <div className="intruder-result-filter-panel">
          <label>
            Show
            <SelectMenu
              ariaLabel="Filter results"
              value={resultFilter}
              options={[
                { value: "all", label: "All Results" },
                { value: "matched", label: `Grep Matches Only (${grepMatchCount})` },
                { value: "confirmed", label: `High Confidence / Confirmed (${confirmedCount})` },
                { value: "extracted", label: `Has Extracted Value (${extractCount})` },
                { value: "errors", label: "Errors and 4xx/5xx" },
                { value: "changed", label: "Different from First Result" },
              ]}
              onChange={(val) => setResultFilter(val as typeof resultFilter)}
            />
          </label>
          <label>
            Status Expression
            <input
              className="mono"
              placeholder="200, 3xx, !404"
              value={statusExpr}
              onChange={(e) => setStatusExpr(e.target.value)}
              title="Filter by exact status, range (200-299), wildcard (3xx), or negation (!404)"
            />
          </label>
          <label>
            Extract Filter
            <input
              className="mono"
              placeholder="Filter extracted text…"
              value={extractQuery}
              onChange={(e) => setExtractQuery(e.target.value)}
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
          {([
            ["Minimum Status", statusMin, setStatusMin, "100", "599"],
            ["Maximum Status", statusMax, setStatusMax, "100", "599"],
            ["Minimum Wire Body (bytes)", lengthMin, setLengthMin, "0", undefined],
            ["Maximum Wire Body (bytes)", lengthMax, setLengthMax, "0", undefined],
            ["Minimum Time (ms)", timeMin, setTimeMin, "0", undefined],
            ["Maximum Time (ms)", timeMax, setTimeMax, "0", undefined],
          ] as const).map(([label, val, set, min, max]) => (
            <label key={label}>
              {label}
              <input type="number" min={min} max={max} placeholder="Any" value={val} onChange={(e) => set(e.target.value)} />
            </label>
          ))}
          <button
            onClick={() => {
              setResultFilter("all");
              setClusterFilter("all");
              setSearchScope("all");
              setSearchRegex(false);
              for (const fn of [setPayloadQuery, setSearchError, setStatusExpr, setExtractQuery, setStatusMin, setStatusMax, setLengthMin, setLengthMax, setTimeMin, setTimeMax]) fn("");
            }}
          >
            Reset Filters
          </button>
        </div>
      )}

      {results.length === 0 && !running ? (
        <EmptyState icon="crosshair" title="No results yet">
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
                <colgroup>{[58, 0, 112, 92, ...(includeBaseline ? [84] : []), 94, 86, 78, ...(hasExtract ? [150] : [])].map((w, i) => <col key={i} style={w ? { width: w } : undefined} />)}</colgroup>
                <thead>
                  <tr>
                    {sortHeader("index", "#")}
                    <th scope="col">Payload</th>
                    {sortHeader("statusCode", "Status")}
                    {sortHeader("length", "Bytes")}
                    {includeBaseline && <th scope="col">Delta</th>}
                    {sortHeader("durationMs", "Time (ms)")}
                    <th scope="col">Conf</th>
                    {sortHeader("matched", "Match")}
                    {hasExtract && <th scope="col">Extract</th>}
                  </tr>
                </thead>
                <tbody>
                  {pageResults.map((r) => (
                    <tr
                      key={r.index}
                      tabIndex={0}
                      className={selectedIndex === r.index ? "sel" : ""}
                      onClick={() => void inspectResult(r.index)}
                      onKeyDown={(e) => {
                        const rowIdx = shownResults.findIndex((x) => x.index === r.index);
                        if (e.key === "ArrowDown" && rowIdx >= 0 && rowIdx < shownResults.length - 1) {
                          e.preventDefault();
                          moveInspection(rowIdx + 1);
                        } else if (e.key === "ArrowUp" && rowIdx > 0) {
                          e.preventDefault();
                          moveInspection(rowIdx - 1);
                        } else if (e.key === "Enter") {
                          void inspectResult(r.index);
                        }
                      }}
                      onContextMenu={async (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const x = e.clientX;
                        const y = e.clientY;
                        const seq = ++ctxSeq.current;
                        void inspectResult(r.index);
                        try {
                          const flow = run.id > 0
                            ? await api.getIntruderRunFlow(run.id, r.index)
                            : await api.getIntruderFlow(r.index);
                          if (seq !== ctxSeq.current) return;
                          setCtxMenu({
                            x,
                            y,
                            items: buildHttpFlowMenu({
                              target: {
                                url: flow.url,
                                scheme: flow.scheme,
                                host: flow.host,
                                method: flow.method,
                                path: flow.path,
                                requestRaw: flow.requestRaw,
                                responseRaw: flow.responseRaw,
                              },
                              actions,
                            }),
                          });
                        } catch (err: unknown) {
                          if (seq === ctxSeq.current) {
                            notify(`Could not load result #${r.index}: ${err instanceof Error ? err.message : String(err)}`, "error");
                          }
                        }
                      }}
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
                        {r.isBaseline && <span className="pill ml4 fs10">BASE</span>}
                        {r.statusChanged && !r.isBaseline && <span className="pill ml4 c-acc fs10">DIFF</span>}
                      </td>
                      <td className="dim">{r.length.toLocaleString()}</td>
                      {includeBaseline && (
                        <td className="dim mono fs11">
                          {r.isBaseline ? "—" : r.lengthDelta ? `${r.lengthDelta > 0 ? "+" : ""}${r.lengthDelta}` : "0"}
                        </td>
                      )}
                      <td className="dim">{r.durationMs.toLocaleString()}</td>
                      <td
                        title={(r.signals || []).map((s) => `${s.kind}: ${s.detail ?? ""}`).join("\n") || undefined}
                      >
                        {r.confidence ? (
                          <span
                            className="pill fs10"
                            style={{
                              color:
                                r.confidence === "confirmed" || r.confidence === "high"
                                  ? "var(--ok)"
                                  : r.confidence === "medium"
                                    ? "var(--acc)"
                                    : "var(--dim)",
                              borderColor:
                                r.confidence === "confirmed" || r.confidence === "high"
                                  ? "var(--ok)"
                                  : r.confidence === "medium"
                                    ? "var(--acc)"
                                    : undefined,
                            }}
                          >
                            {r.confidence.toUpperCase()}
                          </span>
                        ) : (
                          <span className="dim">—</span>
                        )}
                      </td>
                      <td className={r.matched ? "matched" : "dim"}>
                        {r.matched ? <span className="pill fs10" style={{ color: "var(--ok)", borderColor: "var(--ok)" }}>MATCH</span> : "—"}
                      </td>
                      {hasExtract && (
                        <td className="mono" title={(r.extractedValues || []).filter(Boolean).join(" | ") || r.extracted || ""}>
                          {(r.extractedValues || []).filter(Boolean).length > 0 ? (
                            <span className="row g4 oh nw">
                              {(r.extractedValues || []).filter(Boolean).slice(0, 3).map((val, vi) => (
                                <span key={vi} className="pill mono fs10 trunc" style={{ maxWidth: 120 }}>{val}</span>
                              ))}
                            </span>
                          ) : r.extracted ? (
                            <span className="pill mono fs10">{r.extracted}</span>
                          ) : (
                            <span className="dim">—</span>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                  {shownResults.length === 0 && (
                    <tr>
                      <td colSpan={7 + (includeBaseline ? 1 : 0) + (hasExtract ? 1 : 0)} className="empty">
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
                    type="button"
                    className="icon-btn"
                    aria-label="Previous exchange"
                    disabled={!previousResult}
                    onClick={() => moveInspection(selectedRow - 1)}
                  >
                    <Icon name="chevron-left" size={13} />
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Next exchange"
                    disabled={!nextResult}
                    onClick={() => moveInspection(selectedRow + 1)}
                  >
                    <Icon name="chevron-right" size={13} />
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
                  <div key={selectedIndex} className="split-v f1">
                    <HttpExchangeSplit
                      requestRaw={selectedFlow.requestRaw}
                      responseRaw={selectedFlow.responseRaw}
                      error={selectedFlow.error}
                      urlHint={selectedFlow.url}
                      hostHint={selectedFlow.host}
                      schemeHint={selectedFlow.scheme}
                      reqRawBase64={selectedFlow.reqRawBase64}
                      respRawBase64={selectedFlow.respRawBase64}
                      isBinaryReq={selectedFlow.isBinaryReq}
                      previewNote={selectedFlow.previewNote}
                      isBinaryResp={selectedFlow.isBinaryResp}
                      respHeaders={selectedFlow.respHeaders}
                      mime={selectedFlow.mime}
                      viewMode={messageView}
                      responsePlaceholder="No response captured."
                    />
                  </div>
                )}
              </section>
            )
          }
        />
      )}
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          items={ctxMenu.items}
          onClose={() => setCtxMenu(null)}
        />
      )}
    </section>
  );
}
