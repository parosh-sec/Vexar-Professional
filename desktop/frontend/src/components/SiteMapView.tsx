import { useEffect, useMemo, useState } from "react";
import { api, copyText, on, SiteMapNode, Entry, FlowView, HistoryPage } from "../lib/api";
import { ScanPlanPanel, ScanStatusBar, useSiteScan } from "./SiteScan";
import { useCoalescedRefresh } from "../lib/coalesce";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import { notify } from "../lib/toast";
import RawMessage from "./RawMessage";
import ContextMenu from "./ContextMenu";

const PAGE_SIZE = 100;
const emptyPage: HistoryPage = { entries: [], total: 0 };

function statusClass(code: number): string {
  return code >= 200 && code < 600 ? "status-" + Math.floor(code / 100) : "dim";
}

function origin(node: Pick<SiteMapNode, "scheme" | "host">): string {
  return node.scheme + "://" + node.host;
}

function nodeKey(node: SiteMapNode): string {
  return origin(node) + node.path;
}

function findNode(node: SiteMapNode, key: string): SiteMapNode | undefined {
  if (key === nodeKey(node)) return node;
  for (const child of node.children ?? []) {
    const prefix = nodeKey(child);
    if (key === prefix || key.startsWith(prefix + "/")) return findNode(child, key);
  }
}

interface TreeProps {
  selectedKey: string;
  onSelect: (node: SiteMapNode) => void;
  onContext: (node: SiteMapNode, x: number, y: number) => void;
}

function TreeNode({ node, depth, selectedKey, onSelect, onContext }: TreeProps & { node: SiteMapNode; depth: number }) {
  const [open, setOpen] = useState(false);
  const children = node.children ?? [];
  const key = nodeKey(node);
  const label = depth === 0 ? node.host : node.name;
  const selected = selectedKey === key;

  return (
    <li>
      <div
        className={`sitemap-tree-row${selected ? " sel" : ""}`}
        style={{ paddingInlineStart: 6 + Math.min(depth, 10) * 13 }}
        onContextMenu={(e) => {
          e.preventDefault();
          onContext(node, e.clientX, e.clientY);
        }}
      >
        {children.length > 0 ? (
          <button className="sitemap-tree-toggle" aria-label={`${open ? "Collapse" : "Expand"} ${label}`} aria-expanded={open} onClick={() => setOpen(!open)}>
            <Icon name="chevron-right" size={13} />
          </button>
        ) : <span className="sitemap-tree-toggle" aria-hidden="true" />}
        <button className="sitemap-tree-entry" aria-current={selected ? "true" : undefined} title={key} onClick={() => onSelect(node)}>
          <Icon name={depth === 0 ? "globe" : children.length ? (open ? "folder-open" : "folder") : "file"} size={15} />
          <span className="sitemap-truncate">{label}</span>
          {depth === 0 && <span className="sitemap-scheme">{node.scheme.toUpperCase()}</span>}
          <span className="sitemap-count" title={`${node.count} captured exchanges`}>{node.count.toLocaleString()}</span>
        </button>
      </div>
      {open && children.length > 0 && (
        <ul>
          {children.map((child) => (
            <TreeNode key={nodeKey(child)} node={child} depth={depth + 1} selectedKey={selectedKey} onSelect={onSelect} onContext={onContext} />
          ))}
        </ul>
      )}
    </li>
  );
}

interface Props {
  onOpenFindings: () => void;
  onSendToRepeater: (flowId: number) => void;
  onSendToIntruder?: (flow: FlowView) => void;
  onOpenIntercept: () => void;
}

type MessageLayout = "request" | "response" | "split";

export default function SiteMapView({ onOpenFindings, onSendToRepeater, onSendToIntruder, onOpenIntercept }: Props) {
  const [roots, setRoots] = useState<SiteMapNode[]>([]);
  const [treeError, setTreeError] = useState("");
  const [siteFilter, setSiteFilter] = useState("");
  const [selection, setSelection] = useState("");
  const [scanHost, setScanHost] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [list, setList] = useState<{ key: string; data: HistoryPage; error?: string }>();
  const [exchange, setExchange] = useState<{ node: string; id: number }>();
  const [message, setMessage] = useState<{ id: number; flow?: FlowView; error?: string }>();
  const [layout, setLayout] = useState<MessageLayout>("request");
  const [context, setContext] = useState<{ x: number; y: number; flowId: number; url: string } | null>(null);
  const { progress } = useSiteScan();

  const refresh = useCoalescedRefresh(async () => {
    try {
      setRoots(await api.getSiteMap());
      setTreeError("");
    } catch (error) {
      setTreeError(String(error));
    }
  });

  const visibleRoots = useMemo(() => {
    const term = siteFilter.trim().toLowerCase();
    return roots.filter((root) => origin(root).toLowerCase().includes(term));
  }, [roots, siteFilter]);

  const selected = useMemo(() => {
    const root = visibleRoots.find((item) => selection.startsWith(nodeKey(item)));
    return (root && findNode(root, selection)) || visibleRoots[0];
  }, [selection, visibleRoots]);

  const selectedKey = selected ? nodeKey(selected) : "";
  const descendants = !!selected?.children?.length;
  const listKey = JSON.stringify([selectedKey, descendants, page]);
  const entries = list?.key === listKey ? list.data : emptyPage;
  const listError = list?.key === listKey ? list.error : undefined;
  const flowId = exchange?.node === selectedKey ? exchange.id : undefined;
  const selectedMessage = message?.id === flowId ? message : undefined;

  useEffect(() => {
    refresh();
    const offFlow = on("proxy:flow", refresh);
    const offProject = on("project:loaded", () => {
      setSelection("");
      setPage(0);
      setExchange(undefined);
      setMessage(undefined);
      setList(undefined);
      setContext(null);
      refresh();
    });
    return () => { offFlow(); offProject(); };
  }, [refresh]);

  useEffect(() => {
    if (!selected) return;
    let current = true;
    api.getSiteMapEntries(selected.scheme, selected.host, selected.path, descendants, page * PAGE_SIZE, PAGE_SIZE)
      .then((data) => {
        if (!current) return;
        const lastPage = Math.max(0, Math.ceil(data.total / PAGE_SIZE) - 1);
        if (page > lastPage) setPage(lastPage);
        else setList({ key: listKey, data });
      })
      .catch((error) => {
        if (current) setList({ key: listKey, data: emptyPage, error: String(error) });
      });
    return () => { current = false; };
  }, [selected, descendants, page, listKey]);

  useEffect(() => {
    if (flowId === undefined) return;
    let current = true;
    api.getFlow(flowId)
      .then((flow) => { if (current) setMessage({ id: flowId, flow }); })
      .catch((error) => { if (current) setMessage({ id: flowId, error: String(error) }); });
    return () => { current = false; };
  }, [flowId]);

  const selectNode = (node: SiteMapNode) => {
    setSelection(nodeKey(node));
    setPage(0);
    setExchange(undefined);
    setMessage(undefined);
  };

  const showExchange = (entry: Entry) => {
    if (flowId === entry.id) return;
    setMessage(undefined);
    setExchange({ node: selectedKey, id: entry.id });
  };

  const armIntercept = async (id: number) => {
    try {
      await api.armInterceptForFlow(id);
      notify("The next matching live request will pause in Intercept.", "ok");
      onOpenIntercept();
    } catch (error) {
      notify(String(error), "error");
    }
  };

  const sendFlowToIntruder = async (id: number) => {
    if (!onSendToIntruder) return;
    try {
      onSendToIntruder(await api.getFlow(id));
      notify(`Exchange #${id} sent to Intruder.`, "ok");
    } catch (error) {
      notify(String(error), "error");
    }
  };

  const sendFlowToRepeater = (id: number) => {
    onSendToRepeater(id);
    notify(`Exchange #${id} sent to Repeater.`, "ok");
  };

  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.defaultPrevented) return;
      const id = flowId || selected?.flowId || entries.entries[0]?.id;
      if (!id) return;
      if (e.key.toLowerCase() === "r") {
        e.preventDefault();
        sendFlowToRepeater(id);
      } else if (e.key.toLowerCase() === "i" && onSendToIntruder) {
        e.preventDefault();
        void sendFlowToIntruder(id);
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [flowId, selected, entries, onSendToRepeater, onSendToIntruder]);

  const copyUrl = async (url: string) => {
    const copied = await copyText(url);
    notify(copied ? "URL copied." : "Copy failed.", copied ? "ok" : "error");
  };

  const changePage = (next: number) => {
    setPage(next);
    setExchange(undefined);
    setMessage(undefined);
  };
  const flow = selectedMessage?.flow;
  const request = flow && <RawMessage title="Request" value={flow.requestRaw} />;
  const response = flow && <RawMessage title="Response" value={flow.responseRaw || flow.error || ""} placeholder="No response captured." />;

  return (
    <div className="split-v sitemap-workspace">
      <ScanStatusBar onOpenFindings={onOpenFindings} />
      {scanHost && <ScanPlanPanel host={scanHost} onClose={() => setScanHost(null)} />}
      <ResizableSplit
        className="sitemap-workspace-split"
        storageKey="sitemap.origins"
        initialSize={28}
        minSize={20}
        maxSize={45}
        first={
          <aside className="split-v sitemap-sidebar" aria-label="Captured sites">
            <div className="toolbar workbench-bar">
              <b>Sites</b>
              <span className="dim" title={`${roots.length} total sites`}>{visibleRoots.length.toLocaleString()}</span>
              <span className="grow" />
              <button aria-label="Refresh sites" title="Refresh sites" onClick={refresh}><Icon name="history" size={15} /></button>
            </div>
            <div className="sitemap-site-search">
              <input type="search" aria-label="Filter sites" placeholder="Filter by host or scheme…" value={siteFilter} onChange={(e) => {
                setSiteFilter(e.target.value);
                setPage(0);
                setExchange(undefined);
                setMessage(undefined);
              }} />
            </div>
            <div className="pane">
              {treeError && <p className="pad err-text" role="alert">{treeError}</p>}
              {visibleRoots.length > 0 ? (
                <ul className="sitemap-tree">
                  {visibleRoots.map((root) => (
                    <TreeNode key={nodeKey(root)} node={root} depth={0} selectedKey={selectedKey} onSelect={selectNode} onContext={(node, x, y) => {
                      setContext({ x, y, flowId: node.flowId || 0, url: node.url || nodeKey(node) });
                    }} />
                  ))}
                </ul>
              ) : !treeError && <p className="pad dim">{roots.length ? "No sites match the filter." : "No captured sites."}</p>}
            </div>
          </aside>
        }
        second={selected ? (
          <div className="split-v">
            <header className="toolbar workbench-bar sitemap-location">
              <Icon name="sitemap" size={15} />
              <b className="mono sitemap-truncate grow" title={selectedKey}>{selectedKey}</b>
              <button onClick={() => void copyUrl(selected.url || selectedKey)}>Copy URL</button>
              <button onClick={() => setScanHost(selected.host)} disabled={!!progress}>Scan Host</button>
            </header>
            <ResizableSplit
              direction="vertical"
              storageKey="sitemap.inspector"
              initialSize={44}
              first={
                <section className="split-v" aria-label="Captured exchanges">
                  <div className="toolbar workbench-bar">
                    <b>Captured Exchanges</b>
                    <span className="dim">{entries.total.toLocaleString()}</span>
                    <span className="grow" />
                    {entries.total > PAGE_SIZE && <>
                      <span className="dim">{(page * PAGE_SIZE + 1).toLocaleString()}–{Math.min((page + 1) * PAGE_SIZE, entries.total).toLocaleString()}</span>
                      <button aria-label="Previous page" disabled={page === 0} onClick={() => changePage(page - 1)}>‹</button>
                      <button aria-label="Next page" disabled={(page + 1) * PAGE_SIZE >= entries.total} onClick={() => changePage(page + 1)}>›</button>
                    </>}
                  </div>
                  {listError ? <p className="pad err-text" role="alert">{listError}</p> : (
                    <div className="table-scroll-container">
                      <table className="hist-table sitemap-exchange-table">
                        <thead>
                          <tr><th>Method</th><th>Path</th><th>Status</th><th>Bytes</th><th>Time</th></tr>
                        </thead>
                        <tbody>
                          {entries.entries.map((entry) => (
                            <tr key={entry.id} className={flowId === entry.id ? "sel" : ""} onClick={() => showExchange(entry)}
                              onContextMenu={(e) => {
                                e.preventDefault();
                                showExchange(entry);
                                setContext({ x: e.clientX, y: e.clientY, flowId: entry.id, url: origin(entry) + entry.path });
                              }}>
                              <td className="method">{entry.method}</td>
                              <td><button className="sitemap-path-btn mono" title={entry.path} aria-current={flowId === entry.id ? "true" : undefined} onClick={(e) => { e.stopPropagation(); showExchange(entry); }}>{entry.path}</button></td>
                              <td className={statusClass(entry.statusCode)}>{entry.statusCode || "—"}</td>
                              <td className="dim">{entry.length.toLocaleString()}</td>
                              <td className="dim">{entry.durationMs.toLocaleString()} ms</td>
                            </tr>
                          ))}
                          {!entries.entries.length && (
                            <tr><td colSpan={5} className="dim">{list?.key === listKey ? "No captured exchanges." : "Loading exchanges…"}</td></tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              }
              second={flowId === undefined ? (
                <EmptyState icon="file" title="Select an exchange">Choose a row to inspect the request and response.</EmptyState>
              ) : (
                <section className="split-v" aria-label="Exchange inspector">
                  <div className="toolbar workbench-bar">
                    <nav className="workbench-views" aria-label="Message layout">
                      {([["request", "Request"], ["response", "Response"], ["split", "Side by Side"]] as const).map(([value, label]) => (
                        <button key={value} aria-pressed={layout === value} onClick={() => setLayout(value)}>{label}</button>
                      ))}
                    </nav>
                    {flow && <span className="sitemap-message-meta dim">#{flow.id} · {flow.statusCode || "—"} · {flow.respLength.toLocaleString()} B · {flow.durationMs.toLocaleString()} ms</span>}
                    <span className="grow" />
                    <button onClick={(e) => {
                      const rect = e.currentTarget.getBoundingClientRect();
                      setContext({ x: rect.right, y: rect.bottom, flowId, url: flow?.url || "" });
                    }}>Actions</button>
                  </div>
                  {selectedMessage?.error ? <p className="pad err-text" role="alert">{selectedMessage.error}</p>
                    : !flow ? <p className="pad dim" role="status">Loading exchange…</p>
                    : layout === "split" ? (
                      <div className="sitemap-message-split" key={flow.id}>{request}{response}</div>
                    ) : <div className="split-v" key={flow.id + layout}>{layout === "request" ? request : response}</div>}
                </section>
              )}
            />
          </div>
        ) : (
          <EmptyState icon="sitemap" title={roots.length ? "No matching sites" : "No captured traffic"}>
            {roots.length ? "Change the filter to see captured sites." : "Traffic recorded by the proxy will appear here."}
          </EmptyState>
        )}
      />
      {context && <ContextMenu x={context.x} y={context.y} onClose={() => setContext(null)} items={[
        { label: "Send to Repeater", icon: "repeat", hint: "Ctrl+R", disabled: !context.flowId, onClick: () => sendFlowToRepeater(context.flowId) },
        { label: "Send to Intruder", icon: "zap", hint: "Ctrl+I", disabled: !context.flowId || !onSendToIntruder, onClick: () => void sendFlowToIntruder(context.flowId) },
        { label: "Intercept next matching request", icon: "pause", disabled: !context.flowId, onClick: () => armIntercept(context.flowId) },
        { separator: true },
        { label: "Copy URL", icon: "copy", disabled: !context.url, onClick: () => void copyUrl(context.url) },
      ]} />}
    </div>
  );
}
