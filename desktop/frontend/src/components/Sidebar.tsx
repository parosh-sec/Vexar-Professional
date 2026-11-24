import { useEffect, useRef } from "react";
import Icon, { IconName } from "./Icon";
import { ThemeToggle } from "./ThemeToggle";

export interface NavItem<Key extends string> {
  key: Key;
  label: string;
  icon: IconName;
  group?: "traffic" | "attack" | "automation" | "tools" | "system";
  badge?: number;
  shortcut?: string;
}

interface Props<Key extends string> {
  items: NavItem<Key>[];
  active: Key;
  onSelect: (key: Key) => void;
  isOpen: boolean;
  onClose: () => void;
  onOpenHelp: () => void;
}

const GROUPS: { id: NavItem<string>["group"]; title: string }[] = [
  { id: "traffic", title: "Traffic & Target" },
  { id: "attack", title: "Testing" },
  { id: "automation", title: "Interception Rules" },
  { id: "tools", title: "Utilities" },
  { id: "system", title: "Workspace" },
];

export default function Sidebar<Key extends string>({
  items,
  active,
  onSelect,
  isOpen,
  onClose,
  onOpenHelp,
}: Props<Key>) {
  const drawerRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest(".sidebar-toggle-btn")) return;
      if (drawerRef.current && target && !drawerRef.current.contains(target)) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [isOpen, onClose]);

  const grouped = GROUPS.map((g) => ({
    ...g,
    entries: items.filter((i) => i.group === g.id),
  })).filter((g) => g.entries.length > 0);

  if (!isOpen) return null;

  return (
    <>
      <div className="sidebar-drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <aside ref={drawerRef} className="app-sidebar-drawer" aria-label="Workspace Navigation">
        <div className="sidebar-drawer-head">
          <div className="col" style={{ gap: 1 }}>
            <strong>All Tools &amp; Modules</strong>
            <span className="dim">Jump to any proxy, testing, or utility workbench</span>
          </div>
          <button
            type="button"
            className="sidebar-drawer-close"
            onClick={onClose}
            title="Close Navigation Menu (Esc)"
            aria-label="Close Navigation Menu"
          >
            <Icon name="x" size={14} />
          </button>
        </div>

        <div className="sidebar-scrollable">
          {grouped.map((g) => (
            <div key={g.id} className="sidebar-group">
              <div className="sidebar-group-title">{g.title}</div>
              <div className="sidebar-group-items">
                {g.entries.map((item) => {
                  const isSelected = active === item.key;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      className={`sidebar-nav-item${isSelected ? " active" : ""}`}
                      onClick={() => {
                        onSelect(item.key);
                        onClose();
                      }}
                      title={item.shortcut ? `${item.label} (${item.shortcut})` : item.label}
                    >
                      <span className="sidebar-item-icon">
                        <Icon name={item.icon} size={16} />
                      </span>
                      <span className="sidebar-item-label">{item.label}</span>
                      {!!item.badge && item.badge > 0 && (
                        <span className="badge sidebar-badge">{item.badge}</span>
                      )}
                      {item.shortcut && (
                        <span className="sidebar-item-shortcut">{item.shortcut}</span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        <div className="sidebar-footer">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", width: "100%", padding: "4px 6px" }}>
            <ThemeToggle />
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenHelp();
              }}
              title="Keyboard Shortcuts (?)"
            >
              <Icon name="info" size={13} /> Shortcuts
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
