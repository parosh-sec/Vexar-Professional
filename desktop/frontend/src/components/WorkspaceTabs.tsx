import { useCallback, useLayoutEffect, useRef, useState } from "react";
import Icon, { IconName } from "./Icon";

export interface WorkspaceTab<Key extends string> {
  key: Key;
  label: string;
  icon: IconName;
  badge?: number;
}

interface Props<Key extends string> {
  tabs: WorkspaceTab<Key>[];
  active: Key;
  onSelect: (key: Key) => void;
}

export default function WorkspaceTabs<Key extends string>({ tabs, active, onSelect }: Props<Key>) {
  const root = useRef<HTMLDivElement>(null);
  const viewport = useRef<HTMLDivElement>(null);
  const track = useRef<HTMLDivElement>(null);
  const buttons = useRef(new Map<Key, HTMLButtonElement>());
  const [scroll, setScroll] = useState({ overflow: false, left: false, right: false });
  const focusIndex = Math.max(0, tabs.findIndex((tab) => tab.key === active));

  const measure = useCallback(() => {
    const wrapper = root.current;
    const rail = viewport.current;
    const items = track.current;
    if (!wrapper || !rail || !items) return;

    const overflow = items.offsetWidth > wrapper.clientWidth;
    const left = overflow && rail.scrollLeft > 1;
    const right = overflow && rail.scrollLeft < rail.scrollWidth - rail.clientWidth - 1;
    setScroll((current) => current.overflow === overflow && current.left === left && current.right === right
      ? current : { overflow, left, right });
  }, []);

  const reveal = useCallback((key: Key) => {
    const rail = viewport.current;
    const button = buttons.current.get(key);
    if (!rail || !button) return;
    const bounds = rail.getBoundingClientRect();
    const tab = button.getBoundingClientRect();
    if (tab.left < bounds.left) rail.scrollLeft += tab.left - bounds.left;
    else if (tab.right > bounds.right) rail.scrollLeft += tab.right - bounds.right;
  }, []);

  useLayoutEffect(() => {
    const observer = new ResizeObserver((entries) => {
      if (entries.some((entry) => entry.target === viewport.current)) reveal(active);
      measure();
    });
    for (const element of [root.current, viewport.current, track.current]) {
      if (element) observer.observe(element);
    }
    return () => observer.disconnect();
  }, [active, measure, reveal]);

  useLayoutEffect(() => {
    reveal(active);
    measure();
  }, [active, measure, reveal, scroll.overflow]);

  const scrollModules = (direction: -1 | 1) => {
    const rail = viewport.current;
    if (rail) rail.scrollBy({ left: direction * Math.max(80, rail.clientWidth * 0.75) });
  };

  const renderTab = (tab: WorkspaceTab<Key>, index: number) => (
    <button
      key={tab.key}
      ref={(element) => {
        if (element) buttons.current.set(tab.key, element);
        else buttons.current.delete(tab.key);
      }}
      type="button"
      role="tab"
      aria-label={tab.label}
      aria-description={tab.badge ? `${tab.badge} queued` : undefined}
      aria-selected={active === tab.key}
      tabIndex={focusIndex === index ? 0 : -1}
      title={index < 9 ? `${tab.label} (Ctrl+${index + 1})` : tab.label}
      className={`tab${active === tab.key ? " active" : ""}`}
      onClick={() => onSelect(tab.key)}
    >
      <Icon name={tab.icon} size={15} />
      <span className="tab-label">{tab.label}</span>
      {!!tab.badge && <span className="badge" aria-hidden="true">{tab.badge}</span>}
    </button>
  );

  return (
    <div className="workspace-modules" ref={root}>
      <div className="workspace-module-rail" role="tablist" aria-label="Modules" ref={viewport} onScroll={measure} onKeyDown={(event) => {
        if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
        event.preventDefault();
        const direction = event.key === "ArrowLeft" ? -1 : 1;
        const last = tabs.length - 1;
        const next = event.key === "Home" ? 0 : event.key === "End" ? last : (focusIndex + direction + tabs.length) % tabs.length;
        const key = tabs[next].key;
        onSelect(key);
        buttons.current.get(key)?.focus({ preventScroll: true });
        reveal(key);
      }}>
        <div className="workspace-tab-track" ref={track}>
          {tabs.map(renderTab)}
        </div>
      </div>
      {scroll.overflow && (
        <div className="workspace-module-scroll" role="group" aria-label="Scroll modules">
          <button type="button" disabled={!scroll.left} aria-label="Scroll modules left" title="Scroll modules left" onClick={() => scrollModules(-1)}>
            <Icon name="chevron-right" size={13} />
          </button>
          <button type="button" disabled={!scroll.right} aria-label="Scroll modules right" title="Scroll modules right" onClick={() => scrollModules(1)}>
            <Icon name="chevron-right" size={13} />
          </button>
        </div>
      )}
    </div>
  );
}
