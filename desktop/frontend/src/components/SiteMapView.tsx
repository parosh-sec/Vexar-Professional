import { useEffect, useState } from "react";
import { api, copyText, on, SiteMapNode, Entry, FlowView, HistoryPage } from "../lib/api";
import { ScanPlanPanel, ScanStatusBar, useSiteScan } from "./SiteScan";
import { useCoalescedRefresh } from "../lib/coalesce";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon, { IconName } from "./Icon";
import { notify } from "../lib/toast";
import RawMessage from "./RawMessage";
import ContextMenu from "./ContextMenu";

function statusClass(code?: number): string {
  if (!code) return "dim";
  if (code >= 500) return "status-5";
  if (code >= 400) return "status-4";
  if (code >= 300) return "status-3";
  if (code >= 200) return "status-2";
  return "";
}

function getMethodClass(method?: string): string {
  if (!method) return "";
  const m = method.toUpperCase();
  if (m === "GET") return "tok-method-get";
  if (m === "POST") return "tok-method-post";
  if (m === "PUT") return "tok-method-put";
  if (m === "DELETE") return "tok-method-delete";
  if (m === "PATCH") return "tok-method-patch";
  return "tok-method-other";
}

function getNodeIcon(node: SiteMapNode, depth: number, hasKids: boolean, open: boolean): IconName {
  if (depth === 0) return "globe";
  if (hasKids) return open ? "folder-open" : "folder";
  const name = node.name.toLowerCase();
  if (name.endsWith(".js") || name.endsWith(".mjs") || name.endsWith(".ts")) return "code";
  if (name.endsWith(".json") || name.endsWith(".xml")) return "code";
  if (name.endsWith(".html") || name.endsWith(".htm") || name.endsWith(".php")) return "file";
  if (name.endsWith(".css")) return "file";
  return "file";
}

function TreeNode({
  node,
  depth,
  selected,
  onSelect,
  onScan,
  onContext,
}: {
  node: SiteMapNode;
  depth: number;
  selected?: SiteMapNode | null;
  onSelect: (n: SiteMapNode) => void;
  onScan?: (host: string) => void;
  onContext: (node: SiteMapNode, x: number, y: number) => void;
}) {
  const kids = node.children ?? [];
  const [open, setOpen] = useState(depth < 2);
  const hasKids = kids.length > 0;
  const isSelected = selected?.scheme === node.scheme && selected?.host === node.host && selected?.path === node.path;

  const icon = getNodeIcon(node, depth, hasKids, open);

  return (
    <div>
      <div
        className={`row tree-node-row ${isSelected ? "sel" : ""}`}
        style={{
          padding: "4px 8px",
          paddingLeft: 8 + depth * 18,
          cursor: "pointer",
          borderBottom: "1px solid var(--border-subtle)",
          alignItems: "center",
          gap: 6,
        }}
        onClick={(e) => {
          onSelect(node);
          if (hasKids && (e.target as HTMLElement).tagName !== "BUTTON") {
            setOpen(!open);
          }
        }}
        onContextMenu={(e) => { e.preventDefault(); onSelect(node); onContext(node, e.clientX, e.clientY); }}
      >
        <span
          className="dim"
          style={{ width: 12, display: "inline-block", textAlign: "center", userSelect: "none" }}
          onClick={(e) => {
            e.stopPropagation();
            if (hasKids) setOpen(!open);
          }}
        >
          {hasKids ? (open ? "▾" : "▸") : " "}
        </span>

        <span style={{ color: depth === 0 ? "var(--accent)" : hasKids ? "var(--accent-2)" : "var(--text-dim)", display: "inline-flex" }}>
          <Icon name={icon} size={14} />
        </span>

        {depth > 0 && !hasKids && node.method && (
          <span className={"method " + getMethodClass(node.method)} style={{ minWidth: 42, fontSize: 10.5, fontWeight: 700 }}>
            {node.method}
          </span>
        )}

        <span
          className="mono grow"
          title={node.url || (depth === 0 ? `${node.scheme}://${node.host}/` : node.path)}
          style={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            fontWeight: depth === 0 ? 700 : hasKids ? 600 : 400,
            color: depth === 0 ? "var(--text)" : "inherit"
          }}
        >
          {depth === 0 ? `${node.scheme}://${node.name}` : "/" + node.name}
        </span>

        {node.statusCode ? (
          <span className={"pill " + statusClass(node.statusCode)} style={{ fontSize: 10 }}>
            {node.statusCode}
          </span>
        ) : null}

        <span className="pill dim" style={{ fontSize: 10 }}>{node.count}</span>

        {depth === 0 && onScan && (
          <button
            className="scan-site"
            style={{ padding: "2px 6px", fontSize: 11 }}
            title="Actively scan every captured request with parameters on this site"
            onClick={(e) => {
              e.stopPropagation();
              onScan(node.name);
            }}
          >
            Scan site
          </button>
        )}
      </div>
      {open &&
        kids.map((c, i) => (
          <TreeNode
            key={i}
            node={c}
            depth={depth + 1}
            selected={selected}
            onSelect={onSelect}
            onScan={onScan}
            onContext={onContext}
          />
        ))}
    </div>
  );
}

interface Props {
  onOpenFindings: () => void;
  onSendToRepeater: (flowId: number) => void;
  onSendToIntruder?: (flow: FlowView) => void;
  onOpenIntercept: () => void;
}

export default function SiteMapView({ onOpenFindings, onSendToRepeater, onSendToIntruder, onOpenIntercept }: Props) {
  const [roots, setRoots] = useState<SiteMapNode[]>([]);
  const [selected, setSelected] = useState<SiteMapNode | null>(null);
  const [scanHost, setScanHost] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [entries, setEntries] = useState<HistoryPage>({ entries: [], total: 0 });
  const [selectedFlow, setSelectedFlow] = useState<FlowView | null>(null);
  const [context, setContext] = useState<{ x: number; y: number; flowId: number; url: string } | null>(null);
  const { progress } = useSiteScan();

  const refresh = useCoalescedRefresh(async () => setRoots(await api.getSiteMap()));

  useEffect(() => {
    if (!selected) return;
    const find = (node: SiteMapNode): SiteMapNode | undefined => {
      if (node.scheme === selected.scheme && node.host === selected.host && node.path === selected.path) return node;
      for (const child of node.children ?? []) {
        const match = find(child);
        if (match) return match;
      }
    };
    const next = roots.map(find).find(Boolean);
    if (!next) { setSelected(null); setSelectedFlow(null); }
    else if (next !== selected) setSelected(next);
  }, [roots]);

  const selectNode = (node: SiteMapNode) => { setSelected(node); setPage(0); setSelectedFlow(null); };
  useEffect(() => {
    if (!selected) { setEntries({ entries: [], total: 0 }); return; }
    let active = true;
    api.getSiteMapEntries(selected.scheme, selected.host, selected.path, !!selected.children?.length, page * 100, 100)
      .then((result) => { if (active) setEntries(result); }).catch(() => {});
    return () => { active = false; };
  }, [selected?.scheme, selected?.host, selected?.path, selected?.children?.length, page, roots]);

  const openExchange = (entry: Entry) => api.getFlow(entry.id).then(setSelectedFlow).catch((e) => notify(String(e?.message ?? e), "error"));
  const armIntercept = async (id: number) => {
    try { await api.armInterceptForFlow(id); notify("The next matching live request will pause in Intercept.", "ok"); onOpenIntercept(); }
    catch (e: any) { notify(String(e?.message ?? e), "error"); }
  };

  useEffect(() => {
    refresh();
    const offFlow = on("proxy:flow", () => refresh());
    const offProj = on("project:loaded", () => refresh());
    return () => {
      offFlow();
      offProj();
    };
  }, []);

  const sendFlowToIntruder = async (flowId: number) => {
    if (!onSendToIntruder || !flowId) return;
    try {
      const flow = await api.getFlow(flowId);
      onSendToIntruder(flow);
      notify(`Exchange #${flowId} sent to Intruder.`, "ok");
    } catch (e: any) {
      notify(`Could not send to Intruder: ${e?.message ?? e}`, "error");
    }
  };

  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const key = e.key.toLowerCase();
      const targetFlowId = selectedFlow?.id || selected?.flowId || (entries.entries[0]?.id);
      if (key === "r" && !e.shiftKey) {
        if (targetFlowId) {
          e.preventDefault();
          onSendToRepeater(targetFlowId);
          notify(`Exchange #${targetFlowId} queued into Repeater.`, "ok");
        }
      } else if (key === "i" && !e.shiftKey) {
        if (targetFlowId) {
          e.preventDefault();
          void sendFlowToIntruder(targetFlowId);
        }
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [selectedFlow, selected, entries, onSendToRepeater, onSendToIntruder]);

  const copyNodeUrl = async (url: string) => {
    if (await copyText(url)) {
      notify("URL copied.", "ok");
    } else {
      notify("Copy failed.", "error");
    }
  };

  return (
    <div className="split-v">
      <div className="toolbar">
        <b>Site map</b>
        <span className="dim">hierarchical tree of endpoints observed through the proxy</span>
        <span className="grow" />
        <button onClick={refresh} title="Refresh site tree">
          <Icon name="history" size={13} />
          Refresh
        </button>
      </div>
      <ScanStatusBar onOpenFindings={onOpenFindings} />
      {scanHost && <ScanPlanPanel host={scanHost} onClose={() => setScanHost(null)} />}

      {roots.length === 0 ? (
        <EmptyState icon="sitemap" title="No endpoints captured yet">
          Route your browser through VEXAR and browse a target to automatically build out its site tree structure.
        </EmptyState>
      ) : (
        <ResizableSplit
          direction="horizontal"
          storageKey="sitemap.main"
          initialSize={55}
          first={
            <div className="pane" style={{ width: "100%", height: "100%" }}>
              {roots.map((r, i) => (
                <TreeNode
                  key={i}
                  node={r}
                  depth={0}
                  selected={selected}
                  onSelect={selectNode}
                  onScan={progress ? undefined : setScanHost}
                  onContext={(node, x, y) => setContext({ x, y, flowId: node.flowId ?? 0, url: node.url ?? "" })}
                />
              ))}
            </div>
          }
          second={
            selected ? (
              <div className="pane pad col" style={{ width: "100%", height: "100%", gap: 12 }}>
                <div className="row" style={{ gap: 8, alignItems: "center" }}>
                  <Icon name={selected.children?.length ? "folder" : "file"} size={16} />
                  <h4 style={{ margin: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {selected.name}
                  </h4>
                  <span className="grow" />
                  {selected.statusCode && (
                    <span className={"pill " + statusClass(selected.statusCode)}>
                      {selected.statusCode}
                    </span>
                  )}
                </div>

                <div className="callout" style={{ fontSize: 12 }}>
                  <div className="row" style={{ marginBottom: 4 }}>
                    <span className="dim" style={{ width: 60 }}>Path:</span>
                    <span className="mono grow">{selected.path || "/" + selected.name}</span>
                  </div>
                  {selected.url && (
                    <div className="row" style={{ marginBottom: 4 }}>
                      <span className="dim" style={{ width: 60 }}>URL:</span>
                      <span className="mono grow" style={{ wordBreak: "break-all" }}>{selected.url}</span>
                    </div>
                  )}
                  {selected.method && (
                    <div className="row" style={{ marginBottom: 4 }}>
                      <span className="dim" style={{ width: 60 }}>Method:</span>
                      <span className="method">{selected.method}</span>
                    </div>
                  )}
                  <div className="row">
                    <span className="dim" style={{ width: 60 }}>Observed:</span>
                    <span>{selected.count} time{selected.count === 1 ? "" : "s"}</span>
                  </div>
                </div>

                <div className="row" style={{ gap: 8 }}>
                  {selected.url && (
                    <button onClick={() => copyNodeUrl(selected.url!)}>
                      <Icon name="copy" size={13} />
                      Copy URL
                    </button>
                  )}
                  <button
                    onClick={() => {
                      const host = selected.url ? new URL(selected.url).host : selected.name;
                      setScanHost(host);
                    }}
                    disabled={!!progress}
                  >
                    <Icon name="search" size={13} />
                    Scan host
                  </button>
                  {!!selected.flowId && <button onClick={() => onSendToRepeater(selected.flowId!)}>Send latest to Repeater</button>}
                  {!!selected.flowId && <button onClick={() => armIntercept(selected.flowId!)} title="Pause the next matching live browser request">Intercept next request</button>}
                </div>

                <div className="sitemap-exchanges">
                  <div className="row"><b>Captured exchanges ({entries.total})</b><span className="grow" />{page > 0 && <button onClick={() => setPage(page - 1)}>Previous</button>}{(page + 1) * 100 < entries.total && <button onClick={() => setPage(page + 1)}>Next</button>}</div>
                  <div className="sitemap-exchange-list">{entries.entries.length === 0 ? <span className="dim">No captured exchanges for this path.</span> : entries.entries.map((entry) => <button key={entry.id} className={selectedFlow?.id === entry.id ? "sel" : ""} onClick={() => openExchange(entry)} onContextMenu={(e) => { e.preventDefault(); setContext({ x: e.clientX, y: e.clientY, flowId: entry.id, url: `${entry.scheme}://${entry.host}${entry.path}` }); }}>
                    <span className="mono">#{entry.id}</span><span className="method">{entry.method}</span><span className="mono grow" title={entry.path}>{entry.path}</span><span className={statusClass(entry.statusCode)}>{entry.statusCode || "—"}</span><span className="dim">{entry.length} B</span>
                  </button>)}</div>
                </div>

                {selectedFlow && <div className="sitemap-flow-detail">
                  <div className="row"><b>Exchange #{selectedFlow.id}</b><span className="grow" /><button onClick={() => onSendToRepeater(selectedFlow.id)}>Send to Repeater</button><button onClick={() => armIntercept(selectedFlow.id)}>Intercept next request</button></div>
                  <div className="sitemap-flow-messages"><RawMessage title="Request" value={selectedFlow.requestRaw} /><RawMessage title="Response" value={selectedFlow.responseRaw || selectedFlow.error || "No response captured"} /></div>
                </div>}

                {selected.children && selected.children.length > 0 && (
                  <div style={{ marginTop: 8 }}>
                    <span className="dim" style={{ fontSize: 11, fontWeight: 600 }}>SUB-PATHS ({selected.children.length})</span>
                    <div style={{ marginTop: 6, display: "flex", flexDirection: "column", gap: 3 }}>
                      {selected.children.slice(0, 20).map((c, i) => (
                        <div
                          key={i}
                          className="row"
                          style={{
                            padding: "4px 8px",
                            background: "var(--bg-elev-2)",
                            borderRadius: 6,
                            cursor: "pointer",
                            fontSize: 12,
                          }}
                          onClick={() => selectNode(c)}
                        >
                          <Icon name={c.children?.length ? "folder" : "file"} size={13} />
                          <span className="mono grow">{c.name}</span>
                          <span className="dim">{c.count}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <EmptyState icon="sitemap" title="Select an endpoint">
                Click any domain or path in the site tree to inspect its URL, methods, and child endpoints.
              </EmptyState>
            )
          }
        />
      )}
      {context && <ContextMenu x={context.x} y={context.y} onClose={() => setContext(null)} items={[
        { label: "Send to Repeater", icon: "repeat", hint: "Ctrl+R", disabled: !context.flowId, onClick: () => onSendToRepeater(context.flowId) },
        { label: "Send to Intruder", icon: "zap", hint: "Ctrl+I", disabled: !context.flowId, onClick: () => void sendFlowToIntruder(context.flowId) },
        { label: "Intercept next matching request", icon: "pause", disabled: !context.flowId, onClick: () => armIntercept(context.flowId) },
        { separator: true },
        { label: "Copy URL", icon: "copy", disabled: !context.url, onClick: () => void copyNodeUrl(context.url) },
      ]} />}
    </div>
  );
}
