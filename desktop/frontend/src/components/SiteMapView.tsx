import { useEffect, useState } from "react";
import { api, copyText, on, SiteMapNode } from "../lib/api";
import { ScanPlanPanel, ScanStatusBar, useSiteScan } from "./SiteScan";
import { useCoalescedRefresh } from "../lib/coalesce";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon, { IconName } from "./Icon";
import { notify } from "../lib/toast";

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
}: {
  node: SiteMapNode;
  depth: number;
  selected?: SiteMapNode | null;
  onSelect: (n: SiteMapNode) => void;
  onScan?: (host: string) => void;
}) {
  const kids = node.children ?? [];
  const [open, setOpen] = useState(depth < 2);
  const hasKids = kids.length > 0;
  const isSelected = selected === node;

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
          title={node.url || node.path}
          style={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            fontWeight: depth === 0 ? 700 : hasKids ? 600 : 400,
            color: depth === 0 ? "var(--text)" : "inherit"
          }}
        >
          {depth === 0 ? node.name : "/" + node.name}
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
          />
        ))}
    </div>
  );
}

interface Props {
  onOpenFindings: () => void;
}

export default function SiteMapView({ onOpenFindings }: Props) {
  const [roots, setRoots] = useState<SiteMapNode[]>([]);
  const [selected, setSelected] = useState<SiteMapNode | null>(null);
  const [scanHost, setScanHost] = useState<string | null>(null);
  const { progress } = useSiteScan();

  const refresh = useCoalescedRefresh(async () => setRoots(await api.getSiteMap()));

  useEffect(() => {
    refresh();
    const offFlow = on("proxy:flow", () => refresh());
    const offProj = on("project:loaded", () => refresh());
    return () => {
      offFlow();
      offProj();
    };
  }, []);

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
                  onSelect={setSelected}
                  onScan={progress ? undefined : setScanHost}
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
                </div>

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
                          onClick={() => setSelected(c)}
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
    </div>
  );
}
