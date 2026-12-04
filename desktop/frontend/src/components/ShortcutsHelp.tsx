import { useEffect } from "react";
import Icon from "./Icon";
import { SHORTCUTS } from "../lib/shortcuts";

interface Props {
  open: boolean;
  onClose: () => void;
}

export default function ShortcutsHelp({ open, onClose }: Props) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="modal-scrim modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal"
        role="dialog"
        aria-modal="true"
        aria-label="Keyboard shortcuts"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <div className="row" style={{ gap: 8 }}>
            <Icon name="terminal" size={16} />
            <h3 style={{ margin: 0 }}>Keyboard shortcuts</h3>
          </div>
          <button className="icon-btn" title="Close" onClick={onClose}>
            <Icon name="x" size={14} />
          </button>
        </div>
        <div className="modal-body shortcut-list">
          {SHORTCUTS.map((s) => (
            <div className="shortcut-row" key={s.label}>
              <span>{s.label}</span>
              <span className="shortcut-keys">
                {s.keys.map((k) => (
                  <kbd key={k}>{k}</kbd>
                ))}
              </span>
            </div>
          ))}
        </div>
        <div className="modal-foot">
          <p className="dim" style={{ margin: 0, fontSize: 11.5 }}>
            Shortcuts are ignored while typing in fields. Press <kbd>?</kbd> anywhere to toggle this cheat sheet.
          </p>
        </div>
      </div>
    </div>
  );
}
