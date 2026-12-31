import { useState } from "react";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import Icon from "./Icon";
import WorkspaceTabBar from "./WorkspaceTabBar";
import { promptDialog } from "../lib/dialogs";

export interface WorkspaceTabItem {
  id: string;
  name: string;
  group?: string;
  badge?: string;
  dot?: "live" | "completed" | "stopped" | "paused" | "error";
  title?: string;
  canClose?: boolean;
}

interface Props {
  tabs: WorkspaceTabItem[];
  activeId: string;
  onSelect: (id: string) => void;
  onAdd?: () => void;
  addLabel?: string;
  addTitle?: string;
  onDuplicate?: (id: string) => void;
  onRename?: (id: string, nextName: string) => void;
  onSetGroup?: (id: string, nextGroup: string) => void;
  onClose?: (id: string) => void;
  extraAddButtons?: { label: string; title?: string; onClick: () => void }[];
}

/**
 * Shared multi-session tab bar (used by Intruder attack tabs and Target
 * Discovery/Crawler task tabs) with rename, duplicate, group, and close.
 */
export default function WorkspaceTabStrip({
  tabs,
  activeId,
  onSelect,
  onAdd,
  addLabel = "+ New",
  addTitle,
  onDuplicate,
  onRename,
  onSetGroup,
  onClose,
  extraAddButtons,
}: Props) {
  const [ctx, setCtx] = useState<{ x: number; y: number; tab: WorkspaceTabItem } | null>(null);

  const handleRename = async (tab: WorkspaceTabItem) => {
    if (!onRename) return;
    const next = await promptDialog(`Rename "${tab.name}":`, tab.name, {
      title: "Rename Tab",
      confirmLabel: "Rename",
    });
    if (next && next.trim()) {
      onRename(tab.id, next.trim());
    }
  };

  const handleGroup = async (tab: WorkspaceTabItem) => {
    if (!onSetGroup) return;
    const next = await promptDialog(`Group label for "${tab.name}" (leave blank to clear):`, tab.group || "", {
      title: "Group Tab",
      confirmLabel: "Apply",
    });
    if (next !== null) {
      onSetGroup(tab.id, next.trim());
    }
  };

  const buildMenu = (tab: WorkspaceTabItem): ContextMenuItem[] => {
    const items: ContextMenuItem[] = [];
    if (onRename) {
      items.push({ label: "Rename Tab…", onClick: () => void handleRename(tab) });
    }
    if (onDuplicate) {
      items.push({ label: "Duplicate Tab", icon: "duplicate", onClick: () => onDuplicate(tab.id) });
    }
    if (onSetGroup) {
      items.push({ label: tab.group ? `Group (${tab.group})…` : "Assign Group…", onClick: () => void handleGroup(tab) });
    }
    if (onClose && tab.canClose !== false) {
      if (items.length > 0) items.push({ separator: true });
      items.push({ label: "Close Tab", danger: true, onClick: () => onClose(tab.id) });
    }
    return items;
  };

  return (
    <>
      <WorkspaceTabBar
        label="Workspace sessions"
        activeId={activeId}
        options={tabs.map((tab) => ({ value: tab.id, label: tab.group ? `${tab.name} · ${tab.group}` : tab.name }))}
        onSelect={onSelect}
        actions={<>
          {onAdd && (
            <button type="button" onClick={onAdd} title={addTitle || addLabel}>
              {addLabel.startsWith("+ ") ? (
                <>
                  <Icon name="plus" size={12} />
                  {addLabel.slice(2)}
                </>
              ) : (
                addLabel
              )}
            </button>
          )}
          {extraAddButtons?.map((btn, idx) => (
            <button key={idx} type="button" onClick={btn.onClick} title={btn.title || btn.label}>{btn.label}</button>
          ))}
        </>}
      >
        {tabs.map((tab, index) => {
          const active = tab.id === activeId;
          return (
            <div
              key={tab.id}
              className={`ws-tab ${active ? "active" : ""}`}
              onContextMenu={(e) => {
                const items = buildMenu(tab);
                if (items.length === 0) return;
                e.preventDefault();
                e.stopPropagation();
                setCtx({ x: e.clientX, y: e.clientY, tab });
              }}
            >
              <button
                type="button"
                role="tab"
                aria-selected={active}
                tabIndex={active || (!activeId && index === 0) ? 0 : -1}
                onKeyDown={(e) => {
                  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
                  e.preventDefault();
                  const next = e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1
                    : (index + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
                  onSelect(tabs[next].id);
                  e.currentTarget.closest('[role="tablist"]')?.querySelectorAll<HTMLElement>('[role="tab"]')[next]?.focus();
                }}
                className="ws-tab-main"
                onClick={() => onSelect(tab.id)}
                onDoubleClick={() => void handleRename(tab)}
                title={tab.title || `${tab.name} (double-click to rename, right-click for options)`}
              >
                {tab.dot && <span className={`intruder-run-dot ${tab.dot}`} />}
                {tab.group && (
                  <span className="dim mono" style={{ fontSize: 10 }}>
                    [{tab.group}]
                  </span>
                )}
                <span className="workspace-tab-name">{tab.name}</span>
                {tab.badge && (
                  <span className="dim mono" style={{ fontSize: 10.5 }}>
                    {tab.badge}
                  </span>
                )}
              </button>
              {onDuplicate && (
                <button
                  type="button"
                  className="ws-tab-btn"
                  title={`Duplicate ${tab.name}`}
                  aria-label={`Duplicate ${tab.name}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    onDuplicate(tab.id);
                  }}
                >
                  <Icon name="duplicate" size={12} />
                </button>
              )}
              {onClose && tab.canClose !== false && (
                <button
                  type="button"
                  className="ws-tab-btn close"
                  title={`Close ${tab.name}`}
                  aria-label={`Close ${tab.name}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    onClose(tab.id);
                  }}
                >
                  <Icon name="x" size={11} />
                </button>
              )}
            </div>
          );
        })}
      </WorkspaceTabBar>
      {ctx && <ContextMenu x={ctx.x} y={ctx.y} onClose={() => setCtx(null)} items={buildMenu(ctx.tab)} />}
    </>
  );
}
