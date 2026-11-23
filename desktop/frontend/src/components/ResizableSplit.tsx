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
  const resize = useCallback((value: number) => {
    const percent = Math.max(minSize, Math.min(maxSize, value));
    setSize(percent);
    if (storageKey) {
      try {
        localStorage.setItem(`vexar.split.${storageKey}`, String(percent));
      } catch {}
    }
  }, [minSize, maxSize, storageKey]);

  const onMouseDown = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      setIsDragging(true);
    },
    []
  );

  useEffect(() => {
    if (!isDragging || hideSecond) return;

    const onMouseMove = (e: MouseEvent) => {
      if (!containerRef.current) return;
      const rect = containerRef.current.getBoundingClientRect();
      let percent: number;
      if (direction === "horizontal") {
        const offset = e.clientX - rect.left;
        percent = (offset / rect.width) * 100;
      } else {
        const offset = e.clientY - rect.top;
        percent = (offset / rect.height) * 100;
      }

      if (Number.isFinite(percent)) resize(percent);
    };

    const onMouseUp = () => {
      setIsDragging(false);
    };

    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);

    // Prevent text selection during drag
    document.body.style.userSelect = "none";
    document.body.style.cursor = direction === "horizontal" ? "col-resize" : "row-resize";

    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
    };
  }, [isDragging, direction, resize, hideSecond]);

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
