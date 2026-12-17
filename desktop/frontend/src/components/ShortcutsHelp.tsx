import Modal from "./Modal";
import Icon from "./Icon";
import { SHORTCUTS } from "../lib/shortcuts";

interface Props {
  open: boolean;
  onClose: () => void;
}

export default function ShortcutsHelp({ open, onClose }: Props) {
  if (!open) return null;

  return (
    <Modal label="Keyboard shortcuts" onClose={onClose}>
        <div className="modal-head">
          <div className="row">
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
          <p className="dim" style={{ margin: 0, fontSize: "var(--fs115)" }}>
            Shortcuts are ignored while typing in fields. Press <kbd>Esc</kbd> to close.
          </p>
        </div>
    </Modal>
  );
}
