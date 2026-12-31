import { useCallback, useEffect, useRef, useState } from "react";
import { api, copyText, FlowView, on, OrganizerItem } from "../lib/api";
import { confirmDialog } from "../lib/dialogs";
import { buildHttpFlowMenu } from "../lib/flowMenu";
import { notify, runToast } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import ContextMenu from "./ContextMenu";
import EmptyState from "./EmptyState";
import HttpExchangeSplit from "./HttpExchangeSplit";
import Icon from "./Icon";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

interface Props {
  onSendToRepeater: (flowId: number) => void;
  onOpenFlow: (flowId: number) => void;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err || "Unknown error");
}

export default function OrganizerView({ onSendToRepeater, onOpenFlow }: Props) {
  const actions = useWorkbenchActions();
  const [items, setItems] = useState<OrganizerItem[]>([]);
  const [loadErr, setLoadErr] = useState("");
  const [ctx, setCtx] = useState<{
    x: number;
    y: number;
    item: OrganizerItem;
    flow: FlowView | null;
  } | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [linkedFlow, setLinkedFlow] = useState<FlowView | null>(null);
  const [previewSide, setPreviewSide] = useState<"request" | "response">("request");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [priorityFilter, setPriorityFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newURL, setNewURL] = useState("");

  const [draft, setDraft] = useState<{ id: number; title: string; notes: string } | null>(null);
  const draftRef = useRef<{ id: number; title: string; notes: string } | null>(null);
  const itemsRef = useRef<OrganizerItem[]>(items);
  itemsRef.current = items;
  const saveTimerRef = useRef<number | null>(null);
  const ctxSeqRef = useRef(0);

  const refresh = useCallback(async () => {
    try {
      const list = await api.organizerList();
      setItems(list || []);
      setLoadErr("");
    } catch (e) {
      setLoadErr(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const offProj = on("project:loaded", () => void refresh());
    const offOrg = on("organizer:changed", () => void refresh());
    return () => {
      offProj();
      offOrg();
    };
  }, [refresh]);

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

  const selected = visible.find((i) => i.id === selectedId) ?? visible[0] ?? null;

  useEffect(() => {
    const fid = selected?.flowId;
    if (!fid || fid <= 0) {
      setLinkedFlow(null);
      return;
    }
    let live = true;
    api
      .getFlow(fid)
      .then((f) => {
        if (live) setLinkedFlow(f);
      })
      .catch(() => {
        if (live) setLinkedFlow(null);
      });
    return () => {
      live = false;
    };
  }, [selected?.flowId]);

  const updateItem = useCallback(async (next: OrganizerItem) => {
    try {
      const saved = await api.organizerUpdate(next);
      setItems((prev) => prev.map((it) => (it.id === saved.id ? saved : it)));
    } catch (e: unknown) {
      notify(`Could not update item: ${errorMessage(e)}`, "error");
    }
  }, []);

  // Merge pending title/notes against latest item snapshot so priority/status edits aren't clobbered.
  const flushPendingDraft = useCallback(() => {
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = null;
    }
    const pending = draftRef.current;
    draftRef.current = null;
    if (!pending) return;
    const latest = itemsRef.current.find((x) => x.id === pending.id);
    if (!latest) return;
    void updateItem({ ...latest, title: pending.title, notes: pending.notes });
  }, [updateItem]);

  useEffect(() => {
    if (!selected) {
      setDraft(null);
      return;
    }
    if (!draft || draft.id !== selected.id) {
      flushPendingDraft();
      setDraft({ id: selected.id, title: selected.title, notes: selected.notes });
      return;
    }
    // Sync external organizer:changed updates when no local edit is pending.
    if (!draftRef.current && (draft.title !== selected.title || draft.notes !== selected.notes)) {
      setDraft({ id: selected.id, title: selected.title, notes: selected.notes });
    }
  }, [selected?.id, selected?.title, selected?.notes, draft, flushPendingDraft]);

  useEffect(() => () => flushPendingDraft(), [flushPendingDraft]);

  const scheduleTextDraft = (item: OrganizerItem, patch: { title?: string; notes?: string }) => {
    const nextTitle = patch.title ?? (draft?.id === item.id ? draft.title : item.title);
    const nextNotes = patch.notes ?? (draft?.id === item.id ? draft.notes : item.notes);
    setDraft({ id: item.id, title: nextTitle, notes: nextNotes });
    setItems((prev) =>
      prev.map((it) => (it.id === item.id ? { ...it, title: nextTitle, notes: nextNotes } : it))
    );
    draftRef.current = { id: item.id, title: nextTitle, notes: nextNotes };
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current);
    }
    saveTimerRef.current = window.setTimeout(() => {
      flushPendingDraft();
    }, 300);
  };

  const addManual = () => {
    if (!newTitle.trim()) return;
    void runToast(async () => {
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
    }, "Added task to Organizer.");
  };

  const deleteItem = async (item: OrganizerItem) => {
    const ok = await confirmDialog(`Delete organizer item "${item.title}"?`, {
      title: "Delete Item",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    if (draftRef.current?.id === item.id) {
      if (saveTimerRef.current !== null) {
        window.clearTimeout(saveTimerRef.current);
        saveTimerRef.current = null;
      }
      draftRef.current = null;
    }
    await runToast(async () => {
      await api.organizerDelete(item.id);
      setItems((prev) => prev.filter((x) => x.id !== item.id));
      if (selectedId === item.id) setSelectedId(null);
    }, "Deleted organizer item.");
  };

  const handleRowContextMenu = (e: React.MouseEvent, item: OrganizerItem) => {
    e.preventDefault();
    setSelectedId(item.id);
    const immediate = linkedFlow && linkedFlow.id === item.flowId ? linkedFlow : null;
    setCtx({ x: e.clientX, y: e.clientY, item, flow: immediate });
    if (item.flowId && item.flowId > 0 && !immediate) {
      const seq = ++ctxSeqRef.current;
      api
        .getFlow(item.flowId)
        .then((fl) => {
          if (seq !== ctxSeqRef.current) return;
          setCtx((cur) => (cur && cur.item.id === item.id ? { ...cur, flow: fl } : cur));
        })
        .catch(() => {
          // keep menu open without raw payload
        });
    }
  };

  const hasFilters = Boolean(search) || statusFilter !== "all" || priorityFilter !== "all";

  const stepSelection = (dir: 1 | -1) => {
    if (!visible.length) return;
    const cur = visible.findIndex((i) => i.id === selected?.id);
    const next =
      dir > 0
        ? Math.min(visible.length - 1, cur < 0 ? 0 : cur + 1)
        : Math.max(0, cur < 0 ? 0 : cur - 1);
    setSelectedId(visible[next].id);
  };

  return (
    <div className="split-v">
      <div className="toolbar g8 p8-12">
        <Icon name="check" size={14} />
        <b>Organizer</b>
        <span className="dim">{visible.length} / {items.length}</span>
        <span className="grow" />
        {items.length > 0 && (
          <button
            type="button"
            className="danger"
            onClick={async () => {
              if (
                await confirmDialog("Clear all organizer items?", {
                  title: "Clear Organizer",
                  confirmLabel: "Clear All",
                  danger: true,
                })
              ) {
                void runToast(async () => {
                  await api.organizerClear();
                  draftRef.current = null;
                  setItems([]);
                  setSelectedId(null);
                }, "Cleared Organizer.");
              }
            }}
          >
            Clear
          </button>
        )}
      </div>

      {loadErr && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>Failed to load organizer items: {loadErr}</span>
          <button type="button" onClick={() => void refresh()}>
            Retry
          </button>
        </div>
      )}

      <div className="row wrap g6 p6-14 bb bg-e2">
        <input
          className="f1"
          placeholder="New triage note / hypothesis title..."
          value={newTitle}
          onChange={(e) => setNewTitle(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && addManual()}
          style={{ minWidth: 220 }}
        />
        <input
          className="f1"
          placeholder="Optional target URL..."
          value={newURL}
          onChange={(e) => setNewURL(e.target.value)}
          style={{ minWidth: 200 }}
          onKeyDown={(e) => e.key === "Enter" && addManual()}
        />
        <button type="button" className="primary" onClick={addManual} disabled={!newTitle.trim()}>
          Add item
        </button>
      </div>

      <div className="toolbar organizer-filters" aria-label="Item filters">
        <input
          type="search"
          aria-label="Filter organizer items"
          placeholder="Filter items"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 170 }}
        />
        <SelectMenu
          ariaLabel="Filter status"
          value={statusFilter}
          options={[
            { value: "all", label: "All statuses" },
            { value: "todo", label: "To do" },
            { value: "in-progress", label: "In progress" },
            { value: "done", label: "Done" },
          ]}
          onChange={setStatusFilter}
        />
        <SelectMenu
          ariaLabel="Filter priority"
          value={priorityFilter}
          options={[
            { value: "all", label: "All priorities" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High" },
            { value: "medium", label: "Medium" },
            { value: "low", label: "Low" },
            { value: "info", label: "Info" },
          ]}
          onChange={setPriorityFilter}
        />
        {hasFilters && (
          <button
            type="button"
            onClick={() => {
              setSearch("");
              setStatusFilter("all");
              setPriorityFilter("all");
            }}
          >
            Reset
          </button>
        )}
      </div>

      {visible.length === 0 ? (
        <EmptyState icon="check" title={items.length ? "No matching items" : "No organizer items"}>
          {items.length
            ? "Change or reset filters to see more items."
            : "Add an item here or send a request from History."}
        </EmptyState>
      ) : (
        <ResizableSplit
          direction="horizontal"
          storageKey="organizer.split"
          initialSize={52}
          minSize={28}
          maxSize={75}
          className="f1"
          first={
            <div
              className="ovy h100"
              tabIndex={0}
              onKeyDown={(e) => {
                const tag = (e.target as HTMLElement | null)?.tagName;
                if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  stepSelection(1);
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  stepSelection(-1);
                }
              }}
            >
              <table className="hist-table">
                <thead>
                  <tr>
                    <th style={{ width: 72 }}>Priority</th>
                    <th style={{ width: 95 }}>Status</th>
                    <th>Title / Endpoint</th>
                    <th style={{ width: 68 }}>Flow</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((it) => (
                    <tr
                      key={it.id}
                      className={`cp${selected?.id === it.id ? " sel" : ""}`}
                      aria-selected={selected?.id === it.id}
                      onClick={() => setSelectedId(it.id)}
                      onContextMenu={(e) => handleRowContextMenu(e, it)}
                    >
                      <td>
                        <span className="pill fs10" style={{ textTransform: "uppercase" }}>
                          {it.priority}
                        </span>
                      </td>
                      <td className="mono fs11">{it.status}</td>
                      <td>
                        <div className="fw6">{it.title}</div>
                        {it.url && (
                          <div className="mono dim fs11">
                            {it.method} {it.url}
                          </div>
                        )}
                      </td>
                      <td className="mono dim">{it.flowId ? `#${it.flowId}` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          }
          second={
            selected ? (
              <div className="split-v pad h100 ovy g10">
                <div className="row row-bet g8">
                  <strong>Triage Detail #{selected.id}</strong>
                  <div className="row g6">
                    {selected.flowId ? (
                      <>
                        <button type="button" onClick={() => onOpenFlow(selected.flowId!)}>
                          Open Flow
                        </button>
                        <button
                          type="button"
                          className="primary"
                          onClick={() => onSendToRepeater(selected.flowId!)}
                        >
                          Repeater
                        </button>
                      </>
                    ) : null}
                    <button
                      type="button"
                      className="danger"
                      onClick={() => void deleteItem(selected)}
                    >
                      Delete
                    </button>
                  </div>
                </div>

                <label className="field">
                  Title
                  <input
                    value={draft?.id === selected.id ? draft.title : selected.title}
                    onChange={(e) => scheduleTextDraft(selected, { title: e.target.value })}
                    onBlur={flushPendingDraft}
                  />
                </label>

                <div className="row g10">
                  <label className="field grow">
                    Priority
                    <SelectMenu
                      ariaLabel="Item priority"
                      value={selected.priority}
                      options={[
                        { value: "critical", label: "Critical" },
                        { value: "high", label: "High" },
                        { value: "medium", label: "Medium" },
                        { value: "low", label: "Low" },
                        { value: "info", label: "Info" },
                      ]}
                      onChange={(val) => {
                        flushPendingDraft();
                        void updateItem({
                          ...selected,
                          priority: val as OrganizerItem["priority"],
                        });
                      }}
                    />
                  </label>
                  <label className="field grow">
                    Status
                    <SelectMenu
                      ariaLabel="Item status"
                      value={selected.status}
                      options={[
                        { value: "todo", label: "To Do" },
                        { value: "in-progress", label: "In Progress" },
                        { value: "done", label: "Done" },
                      ]}
                      onChange={(val) => {
                        flushPendingDraft();
                        void updateItem({ ...selected, status: val as OrganizerItem["status"] });
                      }}
                    />
                  </label>
                </div>

                <label className="field" style={{ flex: linkedFlow ? "0 0 auto" : 1 }}>
                  Notes &amp; Evidence
                  <textarea
                    className="pane mono"
                    style={{ minHeight: linkedFlow ? 96 : 180, padding: 8, resize: "vertical" }}
                    value={draft?.id === selected.id ? draft.notes : selected.notes}
                    onChange={(e) => scheduleTextDraft(selected, { notes: e.target.value })}
                    onBlur={flushPendingDraft}
                    placeholder="Write reproduction notes, impact, or test vectors..."
                  />
                </label>

                {linkedFlow && (
                  <div className="editor-box wh100 mnh220 f1 col" style={{ borderRadius: 6 }}>
                    <div className="toolbar workbench-bar bb p4-8">
                      <span className="fs115 fw6">Captured flow #{linkedFlow.id}</span>
                      <nav className="workbench-views" aria-label="Linked flow preview">
                        <button
                          type="button"
                          aria-pressed={previewSide === "request"}
                          onClick={() => setPreviewSide("request")}
                        >
                          Request
                        </button>
                        <button
                          type="button"
                          aria-pressed={previewSide === "response"}
                          onClick={() => setPreviewSide("response")}
                        >
                          Response
                        </button>
                      </nav>
                      <span className="grow" />
                      <span className="dim mono fs11">
                        {linkedFlow.statusCode || "—"} · {linkedFlow.respLength} B
                      </span>
                    </div>
                    <HttpExchangeSplit
                      requestRaw={linkedFlow.requestRaw}
                      responseRaw={linkedFlow.responseRaw || linkedFlow.error || ""}
                      error={linkedFlow.error}
                      urlHint={linkedFlow.url}
                      hostHint={linkedFlow.host}
                      schemeHint={linkedFlow.scheme}
                      flowId={linkedFlow.id}
                      reqRawBase64={linkedFlow.reqRawBase64}
                      respRawBase64={linkedFlow.error ? undefined : linkedFlow.respRawBase64}
                      isBinaryReq={linkedFlow.isBinaryReq}
                      previewNote={linkedFlow.previewNote}
                      isBinaryResp={linkedFlow.error ? false : linkedFlow.isBinaryResp}
                      respHeaders={linkedFlow.respHeaders}
                      mime={linkedFlow.mime}
                      responsePlaceholder="No response captured."
                      viewMode={previewSide}
                    />
                  </div>
                )}
              </div>
            ) : (
              <EmptyState icon="check" title="Select an item">
                Choose an item on the left to inspect and edit triage notes.
              </EmptyState>
            )
          }
        />
      )}

      {ctx && (
        <ContextMenu
          x={ctx.x}
          y={ctx.y}
          onClose={() => setCtx(null)}
          items={[
            ...buildHttpFlowMenu({
              target: {
                flowId: ctx.item.flowId || 0,
                method: ctx.item.method,
                url: ctx.item.url,
                requestRaw: ctx.flow?.requestRaw,
                responseRaw: ctx.flow?.responseRaw,
              },
              actions,
              onSendToRepeater: ctx.item.flowId
                ? () => onSendToRepeater(ctx.item.flowId!)
                : undefined,
              extraSendItems: ctx.item.flowId
                ? [
                    {
                      label: `Open in History (#${ctx.item.flowId})`,
                      onClick: () => onOpenFlow(ctx.item.flowId!),
                    },
                  ]
                : undefined,
            }),
            { separator: true },
            {
              label: ctx.item.status === "done" ? "Mark To Do" : "Mark Done",
              icon: "check",
              onClick: () => {
                flushPendingDraft();
                void updateItem({
                  ...ctx.item,
                  status: ctx.item.status === "done" ? "todo" : "done",
                });
              },
            },
            {
              label: "Copy Notes",
              icon: "copy",
              disabled: !ctx.item.notes,
              onClick: async () => {
                const ok = await copyText(ctx.item.notes);
                notify(ok ? "Copied notes." : "Clipboard unavailable.", ok ? "ok" : "error");
              },
            },
            {
              label: "Delete Item",
              icon: "trash",
              danger: true,
              onClick: () => void deleteItem(ctx.item),
            },
          ]}
        />
      )}
    </div>
  );
}
