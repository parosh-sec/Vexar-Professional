import { useEffect, useState } from "react";
import type { MouseEvent as ReactMouseEvent, ReactNode } from "react";
import Icon, { type IconName } from "./Icon";

export interface FloatingWindowRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

interface Props {
  title: string;
  icon?: IconName;
  subtitle?: ReactNode;
  zIndex?: number;
  defaultRect?: FloatingWindowRect;
  rect?: FloatingWindowRect;
  onRectChange?: (rect: FloatingWindowRect) => void;
  maximized?: boolean;
  onMaximizedChange?: (maximized: boolean) => void;
  onFocus?: () => void;
  headerActions?: ReactNode;
  onDock?: () => void;
  onClose?: () => void;
  ariaLabel?: string;
  children: ReactNode;
}

type ResizeEdge = "e" | "w" | "s" | "n" | "se" | "sw" | "ne" | "nw";

const MIN_W = 540;
const MIN_H = 340;

export function getDefaultFloatingRect(index = 0): FloatingWindowRect {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const w = Math.max(MIN_W, Math.min(1040, vw - 110));
  const h = Math.max(MIN_H, Math.min(680, vh - 110));
  const step = (index % 5) * 28;
  const x = Math.max(20, Math.min(vw - w - 20, Math.round((vw - w) / 2) + step));
  const y = Math.max(48, Math.min(vh - h - 20, Math.round((vh - h) / 2) + step));
  return { x, y, w, h };
}

function clampRect(r: FloatingWindowRect): FloatingWindowRect {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const w = Math.max(MIN_W, Math.min(vw - 16, r.w));
  const h = Math.max(MIN_H, Math.min(vh - 48, r.h));
  const x = Math.max(8, Math.min(vw - Math.min(w, 260), r.x));
  const y = Math.max(38, Math.min(vh - 90, r.y));
  return { x, y, w, h };
}

/**
 * Shared movable, edge/corner-resizable floating tool window used consistently
 * across Intruder, Content Discovery, and Autonomous Crawler.
 */
export default function FloatingToolWindow({
  title,
  icon = "external-link",
  subtitle,
  zIndex = 920,
  defaultRect,
  rect: controlledRect,
  onRectChange,
  maximized: controlledMaximized,
  onMaximizedChange,
  onFocus,
  headerActions,
  onDock,
  onClose,
  ariaLabel,
  children,
}: Props) {
  const [innerRect, setInnerRect] = useState<FloatingWindowRect>(
    () => controlledRect ?? defaultRect ?? getDefaultFloatingRect(0)
  );
  const [innerMaximized, setInnerMaximized] = useState(false);

  const rect = controlledRect ?? innerRect;
  const maximized = controlledMaximized ?? innerMaximized;

  const updateRect = (next: FloatingWindowRect) => {
    const clamped = clampRect(next);
    if (onRectChange) onRectChange(clamped);
    else setInnerRect(clamped);
  };

  const setMaximized = (next: boolean) => {
    if (onMaximizedChange) onMaximizedChange(next);
    else setInnerMaximized(next);
  };

  useEffect(() => {
    const handleViewportResize = () => {
      updateRect(rect);
    };
    window.addEventListener("resize", handleViewportResize);
    return () => window.removeEventListener("resize", handleViewportResize);
  }, [rect.x, rect.y, rect.w, rect.h]);

  const startDrag = (e: ReactMouseEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest("button, input, select, a")) return;
    onFocus?.();
    if (maximized) return;
    e.preventDefault();
    const startX = e.clientX;
    const startY = e.clientY;
    const base = rect;
    const onMove = (me: MouseEvent) => {
      updateRect({
        ...base,
        x: base.x + (me.clientX - startX),
        y: base.y + (me.clientY - startY),
      });
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const startResize = (edge: ResizeEdge, e: ReactMouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    onFocus?.();
    if (maximized) return;
    const startX = e.clientX;
    const startY = e.clientY;
    const base = rect;

    const onMove = (me: MouseEvent) => {
      const dx = me.clientX - startX;
      const dy = me.clientY - startY;
      let { x, y, w, h } = base;

      if (edge.includes("e")) w = Math.max(MIN_W, base.w + dx);
      if (edge.includes("s")) h = Math.max(MIN_H, base.h + dy);
      if (edge.includes("w")) {
        const nextW = Math.max(MIN_W, base.w - dx);
        x = base.x + (base.w - nextW);
        w = nextW;
      }
      if (edge.includes("n")) {
        const nextH = Math.max(MIN_H, base.h - dy);
        y = Math.max(38, base.y + (base.h - nextH));
        h = base.h + (base.y - y);
      }
      updateRect({ x, y, w, h });
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  return (
    <>
      <div className="floating-tool-scrim" style={{ zIndex: Math.max(1, zIndex - 1) }} aria-hidden="true" />
      <div
        className={`floating-tool-window ${maximized ? "maximized" : ""}`}
        role="dialog"
        aria-label={ariaLabel || title}
        style={
          maximized
            ? { zIndex }
            : { zIndex, left: rect.x, top: rect.y, width: rect.w, height: rect.h }
        }
        onMouseDown={() => onFocus?.()}
      >
      <div
        className="floating-tool-head"
        onMouseDown={startDrag}
        onDoubleClick={(e) => {
          if (!(e.target as HTMLElement).closest("button")) {
            setMaximized(!maximized);
          }
        }}
        title="Drag to move window · Double-click to maximize"
      >
        <Icon name={icon} size={14} />
        <b className="floating-tool-title">{title}</b>
        {subtitle && <div className="floating-tool-sub">{subtitle}</div>}
        <span className="grow" />
        {headerActions}
        {onDock && (
          <button type="button" onClick={onDock} title="Dock back into main workspace">
            Dock ↙
          </button>
        )}
        <button
          type="button"
          onClick={() => setMaximized(!maximized)}
          title={maximized ? "Restore window size" : "Maximize window"}
          aria-label={maximized ? "Restore window size" : "Maximize window"}
        >
          <Icon name={maximized ? "minimize" : "maximize"} size={13} />
        </button>
        {onClose && (
          <button
            type="button"
            className="danger"
            onClick={onClose}
            title="Close window"
            aria-label="Close window"
          >
            <Icon name="x" size={13} />
          </button>
        )}
      </div>

      <div className="floating-tool-body">{children}</div>

      {!maximized && (
        <>
          <div className="floating-resize n" onMouseDown={(e) => startResize("n", e)} />
          <div className="floating-resize s" onMouseDown={(e) => startResize("s", e)} />
          <div className="floating-resize e" onMouseDown={(e) => startResize("e", e)} />
          <div className="floating-resize w" onMouseDown={(e) => startResize("w", e)} />
          <div className="floating-resize nw" onMouseDown={(e) => startResize("nw", e)} />
          <div className="floating-resize ne" onMouseDown={(e) => startResize("ne", e)} />
          <div className="floating-resize sw" onMouseDown={(e) => startResize("sw", e)} />
          <div className="floating-resize se" onMouseDown={(e) => startResize("se", e)} />
        </>
      )}
      </div>
    </>
  );
}
