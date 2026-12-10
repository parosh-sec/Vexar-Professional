import { RefObject, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import Icon, { IconName } from "./Icon";

export type ContextMenuItem =
  | { separator: true }
  | {
      separator?: false;
      label: string;
      icon?: IconName;
      hint?: string;
      active?: boolean;
      checked?: boolean;
      disabled?: boolean;
      danger?: boolean;
      onClick?: () => void;
      submenu?: ContextMenuItem[];
    };

interface Props {
  x: number;
  y: number;
  items: ContextMenuItem[];
  onClose: () => void;
  keyboard?: boolean;
  anchorRef?: RefObject<HTMLElement | null>;
}

interface SubmenuLevel {
  itemIdx: number;
  title: string;
  items: ContextMenuItem[];
  anchorRect: { left: number; right: number; top: number; bottom: number };
}

function clampPosition(left: number, top: number, width: number, height: number) {
  const pad = 8;
  const maxX = Math.max(pad, window.innerWidth - width - pad);
  const maxY = Math.max(pad, window.innerHeight - height - pad);
  return {
    x: Math.min(Math.max(pad, left), maxX),
    y: Math.min(Math.max(pad, top), maxY),
  };
}

interface PanelProps {
  items: ContextMenuItem[];
  depth: number;
  initialPos: { x: number; y: number };
  anchorRect?: { left: number; right: number; top: number; bottom: number };
  activeChildIdx: number | null;
  onPanelMouseEnter: (depth: number) => void;
  onItemHover: (depth: number, idx: number, item: ContextMenuItem, el: HTMLElement) => void;
  onOpenSubmenu: (depth: number, idx: number, item: ContextMenuItem, el: HTMLElement, focusChild?: boolean) => void;
  onTriggerLeaf: (item: ContextMenuItem) => void;
  registerPanelRef: (depth: number, el: HTMLDivElement | null) => void;
}

function ContextMenuPanel({
  items,
  depth,
  initialPos,
  anchorRect,
  activeChildIdx,
  onPanelMouseEnter,
  onItemHover,
  onOpenSubmenu,
  onTriggerLeaf,
  registerPanelRef,
}: PanelProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState(initialPos);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const pad = 8;
    if (!anchorRect) {
      setPos(clampPosition(initialPos.x, initialPos.y, rect.width, rect.height));
      return;
    }
    let nextX = anchorRect.right - 2;
    if (nextX + rect.width + pad > window.innerWidth) {
      nextX = anchorRect.left - rect.width + 2;
    }
    const nextY = anchorRect.top - 5;
    setPos(clampPosition(nextX, nextY, rect.width, rect.height));
  }, [initialPos.x, initialPos.y, anchorRect, items]);

  return (
    <div
      ref={(el) => {
        ref.current = el;
        registerPanelRef(depth, el);
      }}
      className={depth === 0 ? "ctx-menu ctx-menu-panel" : "ctx-menu ctx-menu-panel ctx-submenu-panel"}
      role="menu"
      data-depth={depth}
      style={{ left: pos.x, top: pos.y }}
      onMouseEnter={() => onPanelMouseEnter(depth)}
      onContextMenu={(e) => { e.preventDefault(); e.stopPropagation(); }}
    >
      {items.map((item, idx) => {
        if ("separator" in item && item.separator) {
          return <div key={`sep-${depth}-${idx}`} className="ctx-sep" role="separator" />;
        }
        const hasSub = Boolean(item.submenu && item.submenu.length > 0);
        const isOpen = activeChildIdx === idx;
        return (
          <button
            key={`${item.label}-${idx}`}
            type="button"
            className={`ctx-item${item.danger ? " danger" : ""}${isOpen ? " is-open" : ""}${item.active ? " is-active" : ""}`}
            role="menuitem"
            aria-haspopup={hasSub ? "menu" : undefined}
            aria-expanded={hasSub ? isOpen : undefined}
            data-has-submenu={hasSub ? "true" : undefined}
            data-item-idx={idx}
            disabled={item.disabled}
            onMouseEnter={(e) => onItemHover(depth, idx, item, e.currentTarget)}
            onClick={(e) => {
              e.stopPropagation();
              if (item.disabled) return;
              if (hasSub) {
                onOpenSubmenu(depth, idx, item, e.currentTarget, false);
              } else {
                onTriggerLeaf(item);
              }
            }}
          >
            <span className="ctx-icon-slot">
              {item.checked ? <Icon name="check" size={13} /> : item.icon ? <Icon name={item.icon} size={13} /> : null}
            </span>
            <span className="ctx-label">{item.label}</span>
            {item.hint && <span className="ctx-hint">{item.hint}</span>}
            {hasSub && (
              <span className="ctx-submenu-arrow" aria-hidden="true">
                ›
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export default function ContextMenu({ x, y, items, onClose, keyboard = true, anchorRef }: Props) {
  const [submenus, setSubmenus] = useState<SubmenuLevel[]>([]);
  const panelRefs = useRef<Map<number, HTMLDivElement>>(new Map());
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const anchorRefLatest = useRef(anchorRef);
  anchorRefLatest.current = anchorRef;
  const submenusRef = useRef(submenus);
  submenusRef.current = submenus;
  const keyboardRef = useRef(keyboard);
  keyboardRef.current = keyboard;
  const hoverTimerRef = useRef<number | null>(null);
  const triggeredRef = useRef(false);

  const clearHoverTimer = useCallback(() => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    setSubmenus([]);
    triggeredRef.current = false;
    return () => clearHoverTimer();
  }, [x, y, items, clearHoverTimer]);

  const registerPanelRef = useCallback((depth: number, el: HTMLDivElement | null) => {
    if (el) panelRefs.current.set(depth, el);
    else panelRefs.current.delete(depth);
  }, []);

  const focusPanelItem = useCallback((depth: number, preferredIndex = 0) => {
    window.requestAnimationFrame(() => {
      const panel = panelRefs.current.get(depth);
      if (!panel) return;
      const buttons = Array.from(panel.querySelectorAll<HTMLButtonElement>("button.ctx-item:not(:disabled)"));
      if (buttons.length === 0) return;
      const idx = Math.min(Math.max(0, preferredIndex), buttons.length - 1);
      buttons[idx]?.focus();
    });
  }, []);

  const openSubmenuAt = useCallback(
    (depth: number, idx: number, item: ContextMenuItem, el: HTMLElement, focusChild = false) => {
      if ("separator" in item || !item.submenu || item.submenu.length === 0 || item.disabled) return;
      const rect = el.getBoundingClientRect();
      const level: SubmenuLevel = {
        itemIdx: idx,
        title: item.label,
        items: item.submenu,
        anchorRect: { left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom },
      };
      setSubmenus((prev) => [...prev.slice(0, depth), level]);
      if (focusChild) {
        focusPanelItem(depth + 1, 0);
      }
    },
    [focusPanelItem],
  );

  const handlePanelMouseEnter = useCallback(
    (depth: number) => {
      if (depth > 0) {
        clearHoverTimer();
      }
    },
    [clearHoverTimer],
  );

  const handleItemHover = useCallback(
    (depth: number, idx: number, item: ContextMenuItem, el: HTMLElement) => {
      clearHoverTimer();
      if ("separator" in item) return;
      if (item.submenu && item.submenu.length > 0 && !item.disabled) {
        hoverTimerRef.current = window.setTimeout(() => {
          openSubmenuAt(depth, idx, item, el, false);
        }, 55);
      } else {
        hoverTimerRef.current = window.setTimeout(() => {
          setSubmenus((prev) => (prev.length > depth ? prev.slice(0, depth) : prev));
        }, 90);
      }
    },
    [clearHoverTimer, openSubmenuAt],
  );

  const handleTriggerLeaf = useCallback((item: ContextMenuItem) => {
    if ("separator" in item || item.disabled || triggeredRef.current) return;
    triggeredRef.current = true;
    clearHoverTimer();
    try {
      item.onClick?.();
    } finally {
      onCloseRef.current();
    }
  }, [clearHoverTimer]);

  useEffect(() => {
    focusPanelItem(0, 0);
  }, [x, y, focusPanelItem]);

  useEffect(() => {
    const closeAll = () => {
      clearHoverTimer();
      onCloseRef.current();
    };
    const isInsideAnyPanel = (target: Node | null): boolean => {
      if (!target) return false;
      for (const el of panelRefs.current.values()) {
        if (el.contains(target)) return true;
      }
      return false;
    };
    const onDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (target && anchorRefLatest.current?.current?.contains(target)) {
        return;
      }
      if (!isInsideAnyPanel(target)) {
        closeAll();
      }
    };
    const onResizeOrBlur = () => closeAll();
    const onScroll = (e: Event) => {
      if (isInsideAnyPanel(e.target as Node | null)) return;
      closeAll();
    };
    const onKey = (e: KeyboardEvent) => {
      if (!keyboardRef.current) return;
      const stack = submenusRef.current;
      const activeDepth = stack.length;
      const activePanel = panelRefs.current.get(activeDepth);

      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        if (activeDepth > 0) {
          const parentLevel = stack[activeDepth - 1];
          setSubmenus((prev) => prev.slice(0, activeDepth - 1));
          window.requestAnimationFrame(() => {
            const parentPanel = panelRefs.current.get(activeDepth - 1);
            const btn = parentPanel?.querySelector<HTMLButtonElement>(`button.ctx-item[data-item-idx="${parentLevel.itemIdx}"]`);
            btn?.focus();
          });
        } else {
          closeAll();
        }
        return;
      }

      if (e.key === "Tab") {
        closeAll();
        return;
      }

      if (!activePanel) return;
      const buttons = Array.from(activePanel.querySelectorAll<HTMLButtonElement>("button.ctx-item:not(:disabled)"));
      if (buttons.length === 0) return;
      const focusedEl = document.activeElement as HTMLButtonElement | null;
      const curIdx = focusedEl ? buttons.indexOf(focusedEl) : -1;

      if (e.key === "ArrowDown") {
        e.preventDefault();
        e.stopPropagation();
        const nextIdx = curIdx < 0 ? 0 : (curIdx + 1) % buttons.length;
        buttons[nextIdx]?.focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        e.stopPropagation();
        const nextIdx = curIdx <= 0 ? buttons.length - 1 : curIdx - 1;
        buttons[nextIdx]?.focus();
      } else if (e.key === "ArrowRight" && focusedEl && activePanel.contains(focusedEl)) {
        if (focusedEl.dataset.hasSubmenu === "true") {
          e.preventDefault();
          e.stopPropagation();
          const itemIdx = Number(focusedEl.dataset.itemIdx ?? -1);
          const panelItems = activeDepth === 0 ? items : stack[activeDepth - 1]?.items || [];
          const item = itemIdx >= 0 ? panelItems[itemIdx] : undefined;
          if (item) openSubmenuAt(activeDepth, itemIdx, item, focusedEl, true);
        }
      } else if (e.key === "ArrowLeft" && activeDepth > 0) {
        e.preventDefault();
        e.stopPropagation();
        const parentLevel = stack[activeDepth - 1];
        setSubmenus((prev) => prev.slice(0, activeDepth - 1));
        window.requestAnimationFrame(() => {
          const parentPanel = panelRefs.current.get(activeDepth - 1);
          const btn = parentPanel?.querySelectorAll<HTMLButtonElement>("button.ctx-item")[parentLevel.itemIdx];
          btn?.focus();
        });
      }
    };

    window.addEventListener("pointerdown", onDown, true);
    window.addEventListener("resize", onResizeOrBlur);
    window.addEventListener("blur", onResizeOrBlur);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("pointerdown", onDown, true);
      window.removeEventListener("resize", onResizeOrBlur);
      window.removeEventListener("blur", onResizeOrBlur);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [clearHoverTimer, items, openSubmenuAt]);

  return createPortal(
    <>
      <ContextMenuPanel
        items={items}
        depth={0}
        initialPos={{ x, y }}
        activeChildIdx={submenus[0]?.itemIdx ?? null}
        onPanelMouseEnter={handlePanelMouseEnter}
        onItemHover={handleItemHover}
        onOpenSubmenu={openSubmenuAt}
        onTriggerLeaf={handleTriggerLeaf}
        registerPanelRef={registerPanelRef}
      />
      {submenus.map((level, idx) => (
        <ContextMenuPanel
          key={`sub-${idx}-${level.itemIdx}-${level.title}`}
          items={level.items}
          depth={idx + 1}
          initialPos={{ x: level.anchorRect.right - 2, y: level.anchorRect.top - 5 }}
          anchorRect={level.anchorRect}
          activeChildIdx={submenus[idx + 1]?.itemIdx ?? null}
          onPanelMouseEnter={handlePanelMouseEnter}
          onItemHover={handleItemHover}
          onOpenSubmenu={openSubmenuAt}
          onTriggerLeaf={handleTriggerLeaf}
          registerPanelRef={registerPanelRef}
        />
      ))}
    </>,
    document.body,
  );
}
