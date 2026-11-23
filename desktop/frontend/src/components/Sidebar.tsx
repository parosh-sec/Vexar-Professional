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
  onClose?: () => void;
  onOpenHelp: () => void;
}

export default function Sidebar<Key extends string>({
  items,
  active,
  onSelect,
  isOpen,
  onOpenHelp,
}: Props<Key>) {
  if (!isOpen) return null;

  const trafficItems = items.filter((i) => i.group === "traffic");
  const attackItems = items.filter((i) => i.group === "attack");
  const automationItems = items.filter((i) => i.group === "automation");
  const toolItems = items.filter((i) => i.group === "tools");
  const systemItems = items.filter((i) => i.group === "system");

  const renderGroup = (title: string, groupItems: NavItem<Key>[]) => {
    if (groupItems.length === 0) return null;
    return (
      <div className="sidebar-group">
        <div className="sidebar-group-title">{title}</div>
        <div className="sidebar-group-items">
          {groupItems.map((item) => {
            const isSelected = active === item.key;
            return (
              <button
                key={item.key}
                type="button"
                className={`sidebar-nav-item${isSelected ? " active" : ""}`}
                onClick={() => onSelect(item.key)}
                title={item.shortcut ? `${item.label} (${item.shortcut})` : item.label}
              >
                <span className="sidebar-item-icon">
                  <Icon name={item.icon} size={15} />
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
    );
  };

  return (
    <aside className="app-sidebar" aria-label="Main Navigation">
      <div className="sidebar-scrollable">
        {renderGroup("Traffic & Proxy", trafficItems)}
        {renderGroup("Attacks & Testing", attackItems)}
        {renderGroup("Tamper & Rules", automationItems)}
        {renderGroup("Utilities", toolItems)}
        {renderGroup("System & Config", systemItems)}
      </div>

      <div className="sidebar-footer">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", width: "100%", padding: "4px 8px" }}>
          <ThemeToggle />
          <button
            type="button"
            className="btn btn-subtle"
            style={{ padding: "4px 8px", fontSize: 11 }}
            onClick={onOpenHelp}
            title="Keyboard Shortcuts (?)"
          >
            <Icon name="info" size={13} /> Shortcuts
          </button>
        </div>
      </div>
    </aside>
  );
}
