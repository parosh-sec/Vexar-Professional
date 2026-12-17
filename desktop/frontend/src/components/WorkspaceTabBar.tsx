import { ReactNode, useLayoutEffect, useRef, useState } from "react";
import Icon from "./Icon";
import SelectMenu, { SelectOption } from "./SelectMenu";

interface Props {
  label: string;
  activeId: string;
  options: SelectOption[];
  onSelect: (id: string) => void;
  actions?: ReactNode;
  picker?: ReactNode;
  children: ReactNode;
}

export default function WorkspaceTabBar({ label, activeId, options, onSelect, actions, picker, children }: Props) {
  const track = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState({ left: false, right: false });
  const updateEdges = () => {
    const strip = track.current;
    if (!strip) return;
    const left = strip.scrollLeft > 1;
    const right = strip.scrollWidth - strip.clientWidth - strip.scrollLeft > 1;
    setEdges((prev) => prev.left === left && prev.right === right ? prev : { left, right });
  };
  const scrollTabs = (direction: number) => {
    const strip = track.current;
    if (strip) strip.scrollBy(direction * Math.max(100, strip.clientWidth * 0.65), 0);
  };

  useLayoutEffect(() => {
    const strip = track.current;
    if (!strip) return;
    const revealActive = () => {
      const tab = strip.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]');
      if (!tab || !strip.clientWidth) return;
      const viewport = strip.getBoundingClientRect();
      const selected = tab.getBoundingClientRect();
      if (selected.left < viewport.left) strip.scrollLeft += selected.left - viewport.left;
      else if (selected.right > viewport.right) strip.scrollLeft += selected.right - viewport.right;
    };
    revealActive();
    updateEdges();
    const observer = new ResizeObserver(() => {
      revealActive();
      updateEdges();
    });
    observer.observe(strip);
    for (const child of strip.children) observer.observe(child);
    return () => observer.disconnect();
  }, [activeId, options.length]);

  return (
    <div className="workspace-tab-bar">
      <div className="workspace-tab-track" ref={track} onScroll={updateEdges} role="tablist" aria-label={label}>
        {children}
      </div>
      <div className="workspace-tab-actions">
        {options.length > 1 && <>
          {(edges.left || edges.right) && <div className="workspace-tab-arrows" role="group" aria-label="Scroll tabs">
            <button type="button" aria-label="Scroll tabs left" title="Scroll tabs left" disabled={!edges.left} onClick={() => scrollTabs(-1)}><Icon name="chevron-right" size={13} /></button>
            <button type="button" aria-label="Scroll tabs right" title="Scroll tabs right" disabled={!edges.right} onClick={() => scrollTabs(1)}><Icon name="chevron-right" size={13} /></button>
          </div>}
          {!picker && <SelectMenu
            value={activeId}
            triggerLabel={`Tabs (${options.length})`}
            ariaLabel={`Jump to a tab in ${label}`}
            options={options}
            onChange={onSelect}
          />}
        </>}
        {picker}
        {actions}
      </div>
    </div>
  );
}
