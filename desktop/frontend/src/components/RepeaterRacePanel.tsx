export interface RaceResultItem {
  tabId: number;
  tabName: string;
  method: string;
  path: string;
  statusCode: number;
  durationMs: number;
  length: number;
  proto?: string;
  altSvcH3?: boolean;
  flow: any;
}

interface RepeaterRacePanelProps {
  results: RaceResultItem[];
  activeTabId: number | null;
  mode: "parallel" | "sequence" | "single_packet" | "last_byte_h1";
  onSelectTab: (tabId: number) => void;
  onClose: () => void;
}

/**
 * Collapsible comparison table displaying parallel or sequential Repeater group sends.
 */
export default function RepeaterRacePanel({
  results,
  activeTabId,
  mode,
  onSelectTab,
  onClose,
}: RepeaterRacePanelProps) {
  return (
    <div className="race-panel">
      <div className="row row-bet bg-e2 bb fs115 fw6" style={{ padding: "5px 10px" }}>
        <div className="row g6">
          <span>Group results</span>
          <span className="dim">
            ({results.length}{" "}
            {mode === "parallel" ? "parallel" : mode === "single_packet" ? "single-packet" : mode === "last_byte_h1" ? "H1 last-byte sync" : "sequential"}{" "}
            requests sent)
          </span>
        </div>
        <button className="fs105" style={{ padding: "1px 6px" }} onClick={onClose}>✕ Close Results</button>
      </div>

      <div className="ovy f1">
        <table className="race-table">
          <thead>
            <tr>
              <th style={{ width: 36 }}>#</th>
              <th style={{ width: 140 }}>Tab Name</th>
              <th>Method &amp; Path</th>
              <th style={{ width: 85 }}>Proto</th>
              <th style={{ width: 90 }}>Status</th>
              <th style={{ width: 90 }}>Latency</th>
              <th style={{ width: 90 }}>Length</th>
              <th style={{ width: 100, textAlign: "right" }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {results.map((r, i) => {
              const isCur = activeTabId === r.tabId;
              const statusClass = `status-${String(r.statusCode)[0]}xx`;
              return (
                <tr
                  key={r.tabId + "-" + i}
                  className={`cp${isCur ? " selected" : ""}`}
                  onClick={() => onSelectTab(r.tabId)}
                >
                  <td className="dim">{i + 1}</td>
                  <td className="fw6">{r.tabName}</td>
                  <td className="mono" title={`${r.method} ${r.path}`}>
                    {r.method} {r.path}
                  </td>
                  <td className="mono dim fs11">
                    {r.proto || "HTTP/1.1"}
                    {r.altSvcH3 && <span className="badge acc-pill ml4" style={{ fontSize: 9 }}>H3</span>}
                  </td>
                  <td><span className={`status-pill ${statusClass}`}>{r.statusCode}</span></td>
                  <td className="mono fw6 c-acc">{r.durationMs} ms</td>
                  <td className="dim mono">{r.length} B</td>
                  <td className="tar">
                    <button className="fs105" style={{ padding: "2px 7px" }} onClick={(e) => { e.stopPropagation(); onSelectTab(r.tabId); }}>
                      Inspect
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
