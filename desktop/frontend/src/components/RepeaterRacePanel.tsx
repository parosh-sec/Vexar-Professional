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
  mode: "parallel" | "sequence" | "single_packet";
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
      <div
        className="row"
        style={{
          justifyContent: "space-between",
          padding: "5px 10px",
          background: "var(--bg-elev-2)",
          borderBottom: "1px solid var(--border)",
          fontSize: 11.5,
          fontWeight: 600,
        }}
      >
        <div className="row" style={{ gap: 6 }}>
          <span>Group results</span>
          <span className="dim">
            ({results.length}{" "}
            {mode === "parallel"
              ? "parallel"
              : mode === "single_packet"
                ? "single-packet"
                : "sequential"}{" "}
            requests sent)
          </span>
        </div>
        <button style={{ padding: "1px 6px", fontSize: 10.5 }} onClick={onClose}>
          ✕ Close Results
        </button>
      </div>

      <div style={{ overflowY: "auto", flex: 1 }}>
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
                  className={isCur ? "selected" : ""}
                  onClick={() => onSelectTab(r.tabId)}
                  style={{ cursor: "pointer" }}
                >
                  <td className="dim">{i + 1}</td>
                  <td style={{ fontWeight: 600 }}>{r.tabName}</td>
                  <td className="mono" title={`${r.method} ${r.path}`}>
                    {r.method} {r.path}
                  </td>
                  <td className="mono dim" style={{ fontSize: 11 }}>
                    {r.proto || "HTTP/1.1"}
                    {r.altSvcH3 && (
                      <span
                        className="badge"
                        style={{
                          marginLeft: 4,
                          fontSize: 9,
                          background: "var(--accent-subtle)",
                          color: "var(--accent)",
                        }}
                      >
                        H3
                      </span>
                    )}
                  </td>
                  <td>
                    <span className={`status-pill ${statusClass}`}>{r.statusCode}</span>
                  </td>
                  <td className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {r.durationMs} ms
                  </td>
                  <td className="dim mono">{r.length} B</td>
                  <td style={{ textAlign: "right" }}>
                    <button
                      style={{ padding: "2px 7px", fontSize: 10.5 }}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectTab(r.tabId);
                      }}
                    >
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
