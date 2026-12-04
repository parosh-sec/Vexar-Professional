import Icon from "./Icon";

export interface TaskControlBarProps {
  active: boolean;
  paused: boolean;
  statusLabel?: string;
  startLabel?: string;
  busyLabel?: string;
  disabledStart?: boolean;
  hideStart?: boolean;
  onStart?: () => void;
  onPauseToggle: () => void;
  onStop: () => void;
}

/**
 * Shared Start / Pause / Resume / Stop button cluster and status badge
 * reused consistently across Scanner, Crawler, and Content Discovery.
 */
export default function TaskControlBar({
  active,
  paused,
  statusLabel,
  startLabel = "Start",
  busyLabel,
  disabledStart = false,
  hideStart = false,
  onStart,
  onPauseToggle,
  onStop,
}: TaskControlBarProps) {
  return (
    <div className="row" style={{ gap: 6, flexShrink: 0 }}>
      {statusLabel && (
        <span className={`scan-job-status ${paused ? "paused" : active ? "running" : ""}`}>
          {statusLabel}
        </span>
      )}
      {!hideStart && onStart && (
        <button
          type="button"
          className="primary"
          disabled={active || disabledStart}
          onClick={onStart}
        >
          <Icon name="play" size={12} />
          {paused ? "Paused" : active && busyLabel ? busyLabel : startLabel}
        </button>
      )}
      {active && (
        <>
          <button
            type="button"
            onClick={onPauseToggle}
            title={paused ? "Resume running task" : "Pause running task"}
          >
            <Icon name={paused ? "play" : "pause"} size={12} />
            {paused ? "Resume" : "Pause"}
          </button>
          <button
            type="button"
            className="danger"
            onClick={onStop}
            title="Stop task"
          >
            <Icon name="stop" size={12} />
            Stop
          </button>
        </>
      )}
    </div>
  );
}
