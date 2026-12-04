import { cloneElement, isValidElement, ReactElement, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

interface TooltipProps {
  content?: string | null;
  placement?: "top" | "bottom";
  delayMs?: number;
  children: ReactElement;
}

/**
 * Shared delayed portal tooltip replacing raw OS `title` hover popups on dense
 * VEXAR toolbars and icon actions, with automatic viewport edge clamping.
 */
export default function Tooltip({
  content,
  placement = "bottom",
  delayMs = 450,
  children,
}: TooltipProps) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number; actualPlacement: "top" | "bottom" }>({
    top: 0,
    left: 0,
    actualPlacement: placement,
  });
  const anchorElRef = useRef<HTMLElement | null>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const timerRef = useRef<number | null>(null);

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  };

  useEffect(() => clearTimer, []);

  useEffect(() => {
    if (!content) {
      clearTimer();
      setOpen(false);
    }
  }, [content]);

  useLayoutEffect(() => {
    if (!open || !anchorElRef.current || !tipRef.current) return;
    const rect = anchorElRef.current.getBoundingClientRect();
    const tipRect = tipRef.current.getBoundingClientRect();
    const tipW = Math.min(tipRect.width || 180, 240);
    const tipH = tipRect.height || 30;
    const margin = 8;

    let actualPlacement: "top" | "bottom" = placement;
    if (placement === "bottom" && rect.bottom + tipH + margin > window.innerHeight && rect.top - tipH - margin > 0) {
      actualPlacement = "top";
    } else if (placement === "top" && rect.top - tipH - margin < 0 && rect.bottom + tipH + margin < window.innerHeight) {
      actualPlacement = "bottom";
    }

    const top = actualPlacement === "bottom" ? rect.bottom + 6 : Math.max(margin, rect.top - tipH - 6);
    const idealLeft = rect.left + rect.width / 2 - tipW / 2;
    const left = Math.max(margin, Math.min(idealLeft, window.innerWidth - tipW - margin));
    setCoords({ top, left, actualPlacement });
  }, [open, content, placement]);

  if (!content || !isValidElement(children)) {
    return children;
  }

  const origProps = children.props as Record<string, any>;

  const scheduleShow = (el: HTMLElement) => {
    anchorElRef.current = el;
    clearTimer();
    timerRef.current = window.setTimeout(() => {
      setOpen(true);
    }, delayMs);
  };

  const hideNow = () => {
    clearTimer();
    setOpen(false);
  };

  const enhanced = cloneElement(children as ReactElement<any>, {
    onMouseEnter: (e: React.MouseEvent<HTMLElement>) => {
      origProps.onMouseEnter?.(e);
      scheduleShow(e.currentTarget);
    },
    onMouseLeave: (e: React.MouseEvent<HTMLElement>) => {
      origProps.onMouseLeave?.(e);
      hideNow();
    },
    onFocus: (e: React.FocusEvent<HTMLElement>) => {
      origProps.onFocus?.(e);
      scheduleShow(e.currentTarget);
    },
    onBlur: (e: React.FocusEvent<HTMLElement>) => {
      origProps.onBlur?.(e);
      hideNow();
    },
    onMouseDown: (e: React.MouseEvent<HTMLElement>) => {
      origProps.onMouseDown?.(e);
      hideNow();
    },
  });

  return (
    <>
      {enhanced}
      {open &&
        createPortal(
          <div
            ref={tipRef}
            role="tooltip"
            className={`vexar-tooltip glass-panel placement-${coords.actualPlacement}`}
            style={{ top: coords.top, left: coords.left }}
          >
            {content}
          </div>,
          document.body
        )}
    </>
  );
}
