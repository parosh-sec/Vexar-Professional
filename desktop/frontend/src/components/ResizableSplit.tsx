import React, { useCallback, useEffect, useRef, useState } from "react";

interface Props {
  direction?: "horizontal" | "vertical";
  initialSize?: number; // percentage 1..99
  minSize?: number; // percentage min threshold
  maxSize?: number; // percentage max threshold
  storageKey?: string;
  first: React.ReactNode;
  second: React.ReactNode;
  className?: string;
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
}: Props) {
  const [size, setSize] = useState<number>(() => {
    if (storageKey) {
      try {
        const saved = localStorage.getItem(`vexar.split.${storageKey}`);
        if (saved != null) {
          const n = parseFloat(saved);
          if (!isNaN(n) && n >= minSize && n <= maxSize) return n;
        }
      } catch {}
    }
    return initialSize;
  });

  const [isDragging, setIsDragging] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const onMouseDown = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      setIsDragging(true);
    },
    []
  );

  useEffect(() => {
    if (!isDragging) return;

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

      if (percent < minSize) percent = minSize;
      if (percent > maxSize) percent = maxSize;

      setSize(percent);
      if (storageKey) {
        try {
          localStorage.setItem(`vexar.split.${storageKey}`, String(percent));
        } catch {}
      }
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
  }, [isDragging, direction, minSize, maxSize, storageKey]);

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
          flex: `0 0 ${size}%`,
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
        role="separator"
        aria-orientation={isH ? "vertical" : "horizontal"}
        tabIndex={0}
      />

      <div
        className="split-pane second-pane"
        style={{
          flex: `1 1 calc(${100 - size}% - 5px)`,
          overflow: "hidden",
          display: "flex",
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
