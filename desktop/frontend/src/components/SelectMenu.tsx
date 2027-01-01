import { CSSProperties, useEffect, useLayoutEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import Icon from "./Icon";

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

interface Props {
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  placeholder?: string;
  triggerLabel?: string;
  ariaLabel?: string;
  title?: string;
  disabled?: boolean;
  className?: string;
  style?: CSSProperties;
}

/**
 * Reusable frosted-glass dropdown trigger + portal menu matching VEXAR's
 * consistent control radius and dark/light theme surfaces across all views.
 */
export default function SelectMenu({
  value,
  options,
  onChange,
  placeholder,
  triggerLabel,
  ariaLabel,
  title,
  disabled,
  className = "",
  style,
}: Props) {
  const listId = useId();
  const [open, setOpen] = useState(false);
  const [activeIdx, setActiveIdx] = useState(0);
  const [pos, setPos] = useState<{ top: number; left: number; minWidth: number; maxHeight: number }>({
    top: 0,
    left: 0,
    minWidth: 140,
    maxHeight: 280,
  });

  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const wasOpenRef = useRef(false);
  const shouldScrollActiveRef = useRef(false);

  const selected = options.find((opt) => opt.value === value);
  const displayLabel = triggerLabel ?? selected?.label ?? placeholder ?? value ?? "Select…";

  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const rect = triggerRef.current?.getBoundingClientRect();
      if (!rect) return;
      const estimatedH = Math.min(280, options.length * 32 + 12);
      const spaceBelow = window.innerHeight - rect.bottom - 12;
      const spaceAbove = rect.top - 12;
      const openUp = spaceBelow < estimatedH && spaceAbove > spaceBelow;
      const maxHeight = Math.max(0, Math.min(280, openUp ? spaceAbove : spaceBelow));
      const width = Math.min(Math.max(0, window.innerWidth - 16), Math.max(rect.width, 150));
      const measuredW = menuRef.current?.getBoundingClientRect().width || width;
      const effectiveW = Math.max(width, measuredW);
      const left = Math.max(8, Math.min(rect.left, window.innerWidth - effectiveW - 8));
      const top = openUp
        ? Math.max(8, rect.top - Math.min(estimatedH, maxHeight) - 5)
        : rect.bottom + 5;
      setPos({ top, left, minWidth: width, maxHeight });
    };
    place();
    const raf = window.requestAnimationFrame(place);
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open, options.length]);

  // Initialize highlighted index when the menu opens or options list shrinks,
  // without resetting activeIdx during keyboard/hover traversal.
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (!wasOpenRef.current) {
      wasOpenRef.current = true;
      const selIndex = options.findIndex((opt) => opt.value === value && !opt.disabled);
      const firstEnabled = options.findIndex((opt) => !opt.disabled);
      setActiveIdx(selIndex >= 0 ? selIndex : Math.max(0, firstEnabled));
    } else if (activeIdx >= options.length) {
      setActiveIdx(Math.max(0, options.length - 1));
    }
  }, [open, options, value, activeIdx]);

  useEffect(() => {
    if (!open) return;
    const moveActive = (delta: 1 | -1) => {
      if (options.length === 0) return;
      shouldScrollActiveRef.current = true;
      setActiveIdx((cur) => {
        for (let step = 1; step <= options.length; step++) {
          const next = (cur + delta * step + options.length) % options.length;
          if (!options[next]?.disabled) return next;
        }
        return cur;
      });
    };
    const onDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (!triggerRef.current?.contains(target) && !menuRef.current?.contains(target)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Tab") {
        setOpen(false);
      } else if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        moveActive(1);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        moveActive(-1);
      } else if (e.key === "Home") {
        e.preventDefault();
        shouldScrollActiveRef.current = true;
        const first = options.findIndex((opt) => !opt.disabled);
        if (first >= 0) setActiveIdx(first);
      } else if (e.key === "End") {
        e.preventDefault();
        shouldScrollActiveRef.current = true;
        for (let i = options.length - 1; i >= 0; i--) {
          if (!options[i]?.disabled) {
            setActiveIdx(i);
            break;
          }
        }
      } else if (e.key === "Enter") {
        const item = options[activeIdx];
        if (item && !item.disabled) {
          e.preventDefault();
          onChange(item.value);
          setOpen(false);
          triggerRef.current?.focus();
        }
      }
    };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, options, activeIdx, onChange]);

  useLayoutEffect(() => {
    if (!shouldScrollActiveRef.current) return;
    shouldScrollActiveRef.current = false;
    const menu = menuRef.current;
    const option = menu?.querySelectorAll<HTMLElement>('[role="option"]')[activeIdx];
    if (!open || !menu || !option) return;
    const panel = menu.getBoundingClientRect();
    const rect = option.getBoundingClientRect();
    if (rect.top < panel.top) menu.scrollTop += rect.top - panel.top;
    else if (rect.bottom > panel.bottom) menu.scrollTop += rect.bottom - panel.bottom;
  }, [open, activeIdx, pos.maxHeight]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open && options[activeIdx] ? listId + "-" + activeIdx : undefined}
        onKeyDown={(event) => {
          if (!open && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
            event.preventDefault();
            event.stopPropagation();
            setOpen(true);
          }
        }}
        aria-haspopup="listbox"
        aria-label={ariaLabel}
        title={title}
        disabled={disabled}
        className={`select-menu-trigger ${open ? "open" : ""} ${!selected && placeholder ? "is-placeholder" : ""} ${className}`}
        style={style}
        onClick={() => !disabled && setOpen((v) => !v)}
      >
        <span className="select-menu-label">{displayLabel}</span>
        <Icon name="chevron-down" size={12} className="select-menu-chevron" />
      </button>
      {open &&
        createPortal(
          <div
            ref={menuRef}
            role="listbox"
            id={listId}
            aria-label={ariaLabel}
            className="select-menu-popover"
            style={{
              top: pos.top,
              left: pos.left,
              minWidth: pos.minWidth,
              maxHeight: pos.maxHeight,
            }}
          >
            {options.map((opt, idx) => {
              const isSelected = opt.value === value && (value !== "" || !placeholder);
              return (
                <button
                  key={`${opt.value}-${idx}`}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  id={listId + "-" + idx}
                  onMouseDown={(event) => event.preventDefault()}
                  aria-selected={isSelected}
                  disabled={opt.disabled}
                  className={`select-menu-option ${isSelected ? "selected" : ""} ${idx === activeIdx ? "active" : ""}`}
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => {
                    if (opt.disabled) return;
                    onChange(opt.value);
                    triggerRef.current?.focus();
                    setOpen(false);
                  }}
                >
                  <span className="select-menu-option-text">{opt.label}</span>
                  {isSelected && <Icon name="check" size={12} className="select-menu-check" />}
                </button>
              );
            })}
          </div>,
          triggerRef.current?.closest("dialog[open]") ?? document.body
        )}
    </>
  );
}
