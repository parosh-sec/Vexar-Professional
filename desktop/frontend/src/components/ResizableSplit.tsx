import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

interface Props {
  direction?: "horizontal" | "vertical";
  initialSize?: number; // percentage 1..99
  minSize?: number; // percentage min threshold
  maxSize?: number; // percentage max threshold
  storageKey?: string;
  first: React.ReactNode;
  second: React.ReactNode;
  className?: string;
  separatorLabel?: string;
  hideSecond?: boolean;
}

function readSize(key: string | undefined, initialSize: number, minSize: number, maxSize: number) {
  try {
    const saved = key ? localStorage.getItem(`vexar.split.${key}`) : null;
    const size = saved === null ? NaN : Number(saved);
    if (size >= minSize && size <= maxSize) return size;
  } catch {}
  return initialSize;
}

export default function ResizableSplit({
  direction = "horizontal",
  initialSize = 50,
  minSize = 15,
  maxSize = 85,
  storageKey,
  first,
  second,
  className = "",
  separatorLabel,
  hideSecond = false,
}: Props) {
  const [size, setSize] = useState(() => readSize(storageKey, initialSize, minSize, maxSize));
  useLayoutEffect(() => {
    setSize(readSize(storageKey, initialSize, minSize, maxSize));
  }, [storageKey, initialSize, minSize, maxSize]);

  const [isDragging, setIsDragging] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const firstPaneRef = useRef<HTMLDivElement>(null);
  const secondPaneRef = useRef<HTMLDivElement>(null);
  const dividerRef = useRef<HTMLDivElement>(null);
  const sizeRef = useRef(size);
  sizeRef.current = size;

  const applyDOMSize = useCallback(
    (percent: number) => {
      if (firstPaneRef.current && !hideSecond) {
        firstPaneRef.current.style.flex = `0 0 ${percent}%`;
      }
      if (secondPaneRef.current && !hideSecond) {
        secondPaneRef.current.style.flex = `1 1 calc(${100 - percent}% - 5px)`;
      }
      if (dividerRef.current) {
        dividerRef.current.setAttribute("aria-valuenow", String(Math.round(percent)));
      }
    },
    [hideSecond]
  );

  const resize = useCallback(
    (value: number) => {
      const percent = Math.max(minSize, Math.min(maxSize, value));
      sizeRef.current = percent;
      setSize(percent);
      if (storageKey) {
        try {
          localStorage.setItem(`vexar.split.${storageKey}`, String(percent));
        } catch {}
      }
    },
    [minSize, maxSize, storageKey]
  );

  const onMouseDown = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  useEffect(() => {
    if (!isDragging || hideSecond || !containerRef.current) return;

    const rect = containerRef.current.getBoundingClientRect();
    let rafId = 0;
    let latestClientX = 0;
    let latestClientY = 0;
    let pending = false;

    const flush = () => {
      pending = false;
      rafId = 0;
      let percent: number;
      if (direction === "horizontal") {
        percent = ((latestClientX - rect.left) / rect.width) * 100;
      } else {
        percent = ((latestClientY - rect.top) / rect.height) * 100;
      }
      if (Number.isFinite(percent)) {
        const clamped = Math.max(minSize, Math.min(maxSize, percent));
        sizeRef.current = clamped;
        applyDOMSize(clamped);
      }
    };

    const onMouseMove = (e: MouseEvent) => {
      latestClientX = e.clientX;
      latestClientY = e.clientY;
      if (!pending) {
        pending = true;
        rafId = window.requestAnimationFrame(flush);
      }
    };

    const onMouseUp = () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        flush();
      }
      resize(sizeRef.current);
      setIsDragging(false);
    };

    window.addEventListener("mousemove", onMouseMove, { passive: true });
    window.addEventListener("mouseup", onMouseUp);

    document.body.classList.add("is-resizing");
    document.body.style.userSelect = "none";
    document.body.style.cursor = direction === "horizontal" ? "col-resize" : "row-resize";

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
      document.body.classList.remove("is-resizing");
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
    };
  }, [isDragging, direction, minSize, maxSize, resize, applyDOMSize, hideSecond]);

  const isH = direction === "horizontal";

  return (
    <div
      ref={containerRef}
      className={`resizable-split ${isH ? "split-h" : "split-v"} ${className}`}
      style={{
        display: "flex",
        flexDirection: isH ? "row" : "column",
        flex: 1,
        overflow: "hidden",
        position: "relative",
        height: "100%",
        width: "100%",
      }}
    >
      <div
        ref={firstPaneRef}
        className="split-pane first-pane"
        style={{
          flex: hideSecond ? "1" : `0 0 ${size}%`,
          overflow: "hidden",
          display: "flex",
          flexDirection: "column",
          minWidth: 0,
          minHeight: 0,
        }}
      >
        {first}
      </div>

      <div
        ref={dividerRef}
        className={`split-divider ${isH ? "divider-h" : "divider-v"} ${
          isDragging ? "dragging" : ""
        }`}
        onMouseDown={onMouseDown}
        hidden={hideSecond}
        role="separator"
        aria-label={separatorLabel}
        aria-orientation={isH ? "vertical" : "horizontal"}
        aria-valuenow={Math.round(size)}
        aria-valuemin={minSize}
        aria-valuemax={maxSize}
        tabIndex={0}
        onKeyDown={(e) => {
          const backward = isH ? "ArrowLeft" : "ArrowUp";
          const forward = isH ? "ArrowRight" : "ArrowDown";
          if (![backward, forward, "Home", "End"].includes(e.key)) return;
          e.preventDefault();
          if (e.key === "Home") resize(minSize);
          else if (e.key === "End") resize(maxSize);
          else resize(size + (e.key === forward ? 2 : -2));
        }}
      />

      <div
        ref={secondPaneRef}
        className="split-pane second-pane"
        style={{
          flex: `1 1 calc(${100 - size}% - 5px)`,
          overflow: "hidden",
          display: hideSecond ? "none" : "flex",
          flexDirection: "column",
          minWidth: 0,
          minHeight: 0,
        }}
      >
        {second}
      </div>
    </div>
  );
}
