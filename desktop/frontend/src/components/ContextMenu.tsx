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
      onClick?: () => void;
      submenu?: ContextMenuItem[];
    }
  | { separator: true };

interface Props {
  x: number;
  y: number;
  items: ContextMenuItem[];
  onClose: () => void;
  keyboard?: boolean;
}

/** A right-click menu rendered into <body> so pane overflow can't clip it. */
export default function ContextMenu({ x, y, items, onClose, keyboard = false }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const [pos, setPos] = useState({ x, y });
  const [activeSubmenu, setActiveSubmenu] = useState<{ title: string; items: ContextMenuItem[] } | null>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    setPos({
      x: Math.max(8, Math.min(x, window.innerWidth - r.width - 8)),
      y: Math.max(8, Math.min(y, window.innerHeight - r.height - 8)),
    });
  }, [x, y, activeSubmenu]);

  useLayoutEffect(() => {
    if (keyboard) ref.current?.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
  }, [keyboard, activeSubmenu, x, y]);

  useEffect(() => {
    const handleDown = (e: MouseEvent) => {
      if (ref.current && e.target instanceof Node && ref.current.contains(e.target)) {
        return;
      }
      onCloseRef.current();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (activeSubmenu) setActiveSubmenu(null);
        else onCloseRef.current();
      }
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
  }, [activeSubmenu]);

  return createPortal(
    <div
      ref={ref}
      className="context-menu ctx-menu"
      style={{ left: pos.x, top: pos.y }}
      role="menu"
      onKeyDown={keyboard ? (e) => {
        if (e.key === "Tab") {
          e.preventDefault();
          onClose();
          return;
        }
        if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
        e.preventDefault();
        const focusable = Array.from(ref.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? []);
        if (!focusable.length) return;
        const current = focusable.indexOf(document.activeElement as HTMLButtonElement);
        const last = focusable.length - 1;
        if (e.key === "Home") focusable[0].focus();
        else if (e.key === "End") focusable[last].focus();
        else if (e.key === "ArrowDown") focusable[(current + 1) % focusable.length].focus();
        else focusable[current > 0 ? current - 1 : last].focus();
      } : undefined}
    >
      {activeSubmenu && <button className="ctx-item ctx-back" role="menuitem" onClick={() => setActiveSubmenu(null)}>Back: {activeSubmenu.title}</button>}
      {(activeSubmenu?.items ?? items).map((item, i) =>
        "separator" in item ? (
          <div key={i} className="ctx-sep" />
        ) : (
          <button
            key={i}
            role="menuitem"
            className={"ctx-item" + (item.danger ? " danger" : "")}
            disabled={item.disabled}
            aria-haspopup={item.submenu ? "menu" : undefined}
            onClick={() => {
              if (item.submenu) setActiveSubmenu({ title: item.label, items: item.submenu });
              else { item.onClick?.(); onClose(); }
            }}
          >
            <span className="ctx-icon-slot">
              {item.icon ? <Icon name={item.icon} size={13} /> : null}
            </span>
            <span className="ctx-label">{item.label}</span>
            {item.submenu && <span aria-hidden="true">›</span>}
            {item.hint && <kbd className="ctx-hint">{item.hint}</kbd>}
          </button>
        )
      )}
    </div>,
    document.body
  );
}
