import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import Icon, { IconName } from "./Icon";

export type ContextMenuItem =
  | {
      label: string;
      icon?: IconName;
      hint?: string;
      danger?: boolean;
      disabled?: boolean;
      onClick: () => void;
    }
  | { separator: true };

interface Props {
  x: number;
  y: number;
  items: ContextMenuItem[];
  onClose: () => void;
}

/** A right-click menu rendered into <body> so pane overflow can't clip it. */
export default function ContextMenu({ x, y, items, onClose }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const [pos, setPos] = useState({ x, y });

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    setPos({
      x: Math.min(x, window.innerWidth - r.width - 8),
      y: Math.min(y, window.innerHeight - r.height - 8),
    });
  }, [x, y]);

  useEffect(() => {
    const handleDown = (e: MouseEvent) => {
      if (ref.current && e.target instanceof Node && ref.current.contains(e.target)) {
        return;
      }
      onCloseRef.current();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCloseRef.current();
    };
    const onResize = () => {
      onCloseRef.current();
    };

    // Use a short delay so the event that triggered the menu doesn't immediately dismiss it
    const timer = setTimeout(() => {
      window.addEventListener("mousedown", handleDown);
    }, 50);

    window.addEventListener("resize", onResize);
    window.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("mousedown", handleDown);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("keydown", onKey);
    };
  }, []);

  return createPortal(
    <div
      ref={ref}
      className="context-menu ctx-menu"
      style={{ left: pos.x, top: pos.y }}
      role="menu"
    >
      {items.map((item, i) =>
        "separator" in item ? (
          <div key={i} className="ctx-sep" />
        ) : (
          <button
            key={i}
            role="menuitem"
            className={"ctx-item" + (item.danger ? " danger" : "")}
            disabled={item.disabled}
            onClick={() => {
              item.onClick();
              onClose();
            }}
          >
            <span className="ctx-icon-slot">
              {item.icon ? <Icon name={item.icon} size={13} /> : null}
            </span>
            <span className="ctx-label">{item.label}</span>
            {item.hint && <kbd className="ctx-hint">{item.hint}</kbd>}
          </button>
        )
      )}
    </div>,
    document.body
  );
}
