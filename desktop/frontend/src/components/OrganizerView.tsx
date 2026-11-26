import { useEffect, useState } from "react";
import { api, on, OrganizerItem } from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { notify } from "../lib/toast";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";

interface Props {
  onSendToRepeater: (flowId: number) => void;
  onOpenFlow: (flowId: number) => void;
}

export default function OrganizerView({ onSendToRepeater, onOpenFlow }: Props) {
  const [items, setItems] = useState<OrganizerItem[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [priorityFilter, setPriorityFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newURL, setNewURL] = useState("");

  const refresh = () => {
    api.organizerList().then((list) => setItems(list)).catch(() => {});
  };

  useEffect(() => {
    refresh();
    return on("project:loaded", refresh);
  }, []);

  const visible = items.filter((it) => {
    if (statusFilter !== "all" && it.status !== statusFilter) return false;
    if (priorityFilter !== "all" && it.priority !== priorityFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      if (
        !it.title.toLowerCase().includes(q) &&
        !it.url.toLowerCase().includes(q) &&
        !it.notes.toLowerCase().includes(q)
      ) {
        return false;
      }
    }
    return true;
  });

  const selected = items.find((i) => i.id === selectedId) ?? visible[0] ?? null;

  const updateItem = async (next: OrganizerItem) => {
    try {
      const saved = await api.organizerUpdate(next);
      setItems((prev) => prev.map((it) => (it.id === saved.id ? saved : it)));
    } catch (e: any) {
      notify(`Could not update item: ${e?.message ?? e}`, "error");
    }
  };

  const addManual = async () => {
    if (!newTitle.trim()) return;
    const item = await api.organizerAdd({
      id: 0,
      method: "GET",
      url: newURL.trim(),
      statusCode: 0,
      title: newTitle.trim(),
      notes: "",
      priority: "medium",
      status: "todo",
      createdAt: new Date().toISOString(),
    });
    setItems((prev) => [item, ...prev]);
    setSelectedId(item.id);
    setNewTitle("");
    setNewURL("");
    notify("Added task to Organizer.", "ok");
  };

  return (
    <div className="split-v">
      <div className="toolbar" style={{ gap: 8, padding: "8px 12px" }}>
        <Icon name="check" size={14} />
        <b>Organizer &amp; Triage</b>
        <span className="dim">Bookmark interesting requests, track leads, and organize findings</span>
        <span className="grow" />
        <input
          placeholder="Filter items..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 170 }}
        />
        <SelectMenu
          ariaLabel="Filter status"
          value={statusFilter}
          options={[
            { value: "all", label: "All Status" },
            { value: "todo", label: "To Do" },
            { value: "in-progress", label: "In Progress" },
            { value: "done", label: "Done" },
          ]}
          onChange={setStatusFilter}
        />
        <SelectMenu
          ariaLabel="Filter priority"
          value={priorityFilter}
          options={[
            { value: "all", label: "All Priorities" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High" },
            { value: "medium", label: "Medium" },
            { value: "low", label: "Low" },
            { value: "info", label: "Info" },
          ]}
          onChange={setPriorityFilter}
        />
        {items.length > 0 && (
          <button
            className="danger"
            onClick={async () => {
              if (await confirmDialog("Clear all organizer items?", { title: "Clear Organizer", confirmLabel: "Clear All", danger: true })) {
                api.organizerClear().then(() => {
                  setItems([]);
                  setSelectedId(null);
                });
              }
            }}
          >
            Clear
          </button>
        )}
      </div>

      <div className="row wrap" style={{ gap: 6, padding: "6px 12px", borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)" }}>
        <input
          placeholder="New triage note / hypothesis title..."
          value={newTitle}
          onChange={(e) => setNewTitle(e.target.value)}
          style={{ minWidth: 220, flex: 1 }}
        />
        <input
          placeholder="Optional target URL..."
          value={newURL}
          onChange={(e) => setNewURL(e.target.value)}
          style={{ minWidth: 200, flex: 1 }}
          onKeyDown={(e) => e.key === "Enter" && void addManual()}
        />
        <button className="primary" onClick={addManual} disabled={!newTitle.trim()}>
          + Add Item
        </button>
      </div>

      {visible.length === 0 ? (
        <EmptyState icon="check" title="No Organizer items yet">
          Right-click any request in Proxy History and choose “Send to Organizer”, or create a manual triage note above.
        </EmptyState>
      ) : (
        <div className="row" style={{ flex: 1, minHeight: 0, alignItems: "stretch" }}>
          <div style={{ flex: 1.4, overflowY: "auto", borderRight: "1px solid var(--border)" }}>
            <table className="race-table">
              <thead>
                <tr>
                  <th style={{ width: 65 }}>Priority</th>
                  <th style={{ width: 95 }}>Status</th>
                  <th>Title / Endpoint</th>
                  <th style={{ width: 70 }}>Flow</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((it) => (
                  <tr
                    key={it.id}
                    className={selected?.id === it.id ? "selected" : ""}
                    onClick={() => setSelectedId(it.id)}
                    style={{ cursor: "pointer" }}
                  >
                    <td>
                      <span className="pill" style={{ fontSize: 10, textTransform: "uppercase" }}>
                        {it.priority}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 11 }}>{it.status}</td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{it.title}</div>
                      {it.url && <div className="mono dim" style={{ fontSize: 11 }}>{it.method} {it.url}</div>}
                    </td>
                    <td className="mono dim">{it.flowId ? `#${it.flowId}` : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selected && (
            <div className="split-v pad" style={{ flex: 1, overflowY: "auto", gap: 10 }}>
              <div className="row" style={{ justifyContent: "space-between", gap: 8 }}>
                <strong>Triage Detail #{selected.id}</strong>
                <div className="row" style={{ gap: 6 }}>
                  {selected.flowId ? (
                    <>
                      <button onClick={() => onOpenFlow(selected.flowId!)}>Open Flow</button>
                      <button className="primary" onClick={() => onSendToRepeater(selected.flowId!)}>Repeater</button>
                    </>
                  ) : null}
                  <button
                    className="danger"
                    onClick={() =>
                      api.organizerDelete(selected.id).then(() => {
                        setItems((prev) => prev.filter((x) => x.id !== selected.id));
                        if (selectedId === selected.id) setSelectedId(null);
                      })
                    }
                  >
                    Delete
                  </button>
                </div>
              </div>

              <label className="field">
                Title
                <input
                  value={selected.title}
                  onChange={(e) => void updateItem({ ...selected, title: e.target.value })}
                />
              </label>

              <div className="row" style={{ gap: 10 }}>
                <label className="field grow">
                  Priority
                  <select
                    value={selected.priority}
                    onChange={(e) => void updateItem({ ...selected, priority: e.target.value as OrganizerItem["priority"] })}
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>
                </label>
                <label className="field grow">
                  Status
                  <select
                    value={selected.status}
                    onChange={(e) => void updateItem({ ...selected, status: e.target.value as OrganizerItem["status"] })}
                  >
                    <option value="todo">To Do</option>
                    <option value="in-progress">In Progress</option>
                    <option value="done">Done</option>
                  </select>
                </label>
              </div>

              <label className="field" style={{ flex: 1 }}>
                Notes &amp; Evidence
                <textarea
                  className="pane mono"
                  style={{ minHeight: 180, padding: 8, resize: "vertical" }}
                  value={selected.notes}
                  onChange={(e) => void updateItem({ ...selected, notes: e.target.value })}
                  placeholder="Write reproduction notes, impact, or test vectors..."
                />
              </label>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
