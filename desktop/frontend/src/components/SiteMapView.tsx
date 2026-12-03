import { useEffect, useMemo, useRef, useState } from "react";
import { api, AuthCompareRow, AuthRoleSpec, copyText, CrawlProgress, DiscoveryHit, DiscoveryItem, hostOf, matchesTarget, on, SiteMapNode, Entry, FlowView, HistoryPage, ScopeConfig, TaskFlowSummary } from "../lib/api";
import { ScanPlanPanel, ScanStatusBar, useSiteScan } from "./SiteScan";
import { useCoalescedRefresh } from "../lib/coalesce";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import { notify } from "../lib/toast";
import RawMessage from "./RawMessage";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import ScopeEditor from "./ScopeEditor";
import SelectMenu from "./SelectMenu";
import SecListsPicker from "./SecListsPicker";
import NumberStepper from "./NumberStepper";
import TaskResultsViewer from "./TaskResultsViewer";

const PAGE_SIZE = 200;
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
          e.stopPropagation();
          onSelect(node);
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
  isVisible?: boolean;
  focusScopeTrigger?: number;
}

type MessageLayout = "request" | "response" | "split";
type TargetTab = "sitemap" | "scope" | "discovery" | "auth";
type DiscoverySection = "crawler" | "content" | "apis" | "passive";

interface SiteMapContext {
  x: number;
  y: number;
  flowId: number;
  scheme: string;
  host: string;
  path: string;
  url: string;
}

export default function SiteMapView({ onOpenFindings, onSendToRepeater, onSendToIntruder, onOpenIntercept, isVisible = true, focusScopeTrigger }: Props) {
  const dirtyRef = useRef(false);
  const visibleRef = useRef(isVisible);
  visibleRef.current = isVisible;
  const [subTab, setSubTab] = useState<TargetTab>("sitemap");
  const [discSection, setDiscSection] = useState<DiscoverySection>("crawler");

  useEffect(() => {
    if (focusScopeTrigger) setSubTab("scope");
  }, [focusScopeTrigger]);
  const [crawlSeedUrl, setCrawlSeedUrl] = useState("https://example.com/");
  const [crawlMode, setCrawlMode] = useState<"http" | "browser" | "passive">("http");
  const [crawlDepth, setCrawlDepth] = useState(2);
  const [crawlMaxPages, setCrawlMaxPages] = useState(100);
  const [crawlConcurrency, setCrawlConcurrency] = useState(2);
  const [crawlRateLimitMs, setCrawlRateLimitMs] = useState(250);
  const [crawlAutoThrottle, setCrawlAutoThrottle] = useState(true);
  const [crawlSkipStatic, setCrawlSkipStatic] = useState(true);
  const [crawlParseRobots, setCrawlParseRobots] = useState(true);
  const [crawlExcludes, setCrawlExcludes] = useState("/logout, /signout, /delete");
  const [crawlProg, setCrawlProg] = useState<CrawlProgress | null>(null);
  const [crawlEntries, setCrawlEntries] = useState<TaskFlowSummary[]>([]);
  const [discBaseUrl, setDiscBaseUrl] = useState("https://example.com/");
  const [discPreset, setDiscPreset] = useState("common");
  const [discWordlistPath, setDiscWordlistPath] = useState("");
  const [discLoadedFileName, setDiscLoadedFileName] = useState("");
  const [discSecListsOpen, setDiscSecListsOpen] = useState(false);
  const [discConcurrency, setDiscConcurrency] = useState(4);
  const [discRateLimitMs, setDiscRateLimitMs] = useState(200);
  const [discAutoThrottle, setDiscAutoThrottle] = useState(true);
  const [discMaxRequests, setDiscMaxRequests] = useState(500);
  const [discHideStatuses, setDiscHideStatuses] = useState("404, 429");
  const [discCustomPaths, setDiscCustomPaths] = useState("");
  const [discExtensions, setDiscExtensions] = useState("");
  const [discHits, setDiscHits] = useState<DiscoveryHit[]>([]);
  const [discEntries, setDiscEntries] = useState<TaskFlowSummary[]>([]);
  const [discBusy, setDiscBusy] = useState(false);
  const [discProg, setDiscProg] = useState<{ done: number; total: number; found: number; rateLimited: number } | null>(null);
  const [discArtifactSearch, setDiscArtifactSearch] = useState("");
  const [discArtifactKind, setDiscArtifactKind] = useState("");
  const [gqlText, setGqlText] = useState("");
  const [gqlEndpoint, setGqlEndpoint] = useState("https://example.com/graphql");
  const openApiFileRef = useRef<HTMLInputElement>(null);
  const gqlFileRef = useRef<HTMLInputElement>(null);
  const discFileRef = useRef<HTMLInputElement>(null);
  const [roots, setRoots] = useState<SiteMapNode[]>([]);
  const [treeError, setTreeError] = useState("");
  const [siteFilter, setSiteFilter] = useState("");
  const [inScopeOnly, setInScopeOnly] = useState<boolean>(() => {
    try {
      return localStorage.getItem("vexar.sitemap.inScope") === "1";
    } catch {
      return false;
    }
  });
  const [scope, setScope] = useState<ScopeConfig>({ enabled: false, hosts: [], include: [], exclude: [] });
  const [selection, setSelection] = useState("");
  const [scanHost, setScanHost] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [list, setList] = useState<{ key: string; data: HistoryPage; error?: string }>();
  const [exchange, setExchange] = useState<{ node: string; id: number }>();
  const [message, setMessage] = useState<{ id: number; flow?: FlowView; error?: string }>();
  const [layout, setLayout] = useState<MessageLayout>("request");
  const [context, setContext] = useState<SiteMapContext | null>(null);
  const [discovery, setDiscovery] = useState<DiscoveryItem[]>([]);
  const [openApiText, setOpenApiText] = useState("");
  const [authRoles, setAuthRoles] = useState<AuthRoleSpec[]>([
    { name: "Unauthenticated", cookie: "", authorization: "", unauthenticated: true },
    { name: "Low-Privilege", cookie: "", authorization: "" },
  ]);
  const [authRoleHeadersText, setAuthRoleHeadersText] = useState<string[]>(["", ""]);
  const [authFlowIds, setAuthFlowIds] = useState("");
  const [authResults, setAuthResults] = useState<AuthCompareRow[]>([]);
  const [authBusy, setAuthBusy] = useState(false);
  const [authInspect, setAuthInspect] = useState<{ rowIdx: number; outIdx: number } | null>(null);
  const { progress } = useSiteScan();

  const refresh = useCoalescedRefresh(async () => {
    try {
      const data = inScopeOnly ? await api.getSiteMapInScope() : await api.getSiteMap();
      setRoots(data);
      setTreeError("");
    } catch (error) {
      setTreeError(String(error));
    }
  });

  useEffect(() => {
    const syncScope = () => api.getScope().then(setScope).catch(() => {});
    syncScope();
    const offChanged = on("scope:changed", (s: ScopeConfig) => {
      setScope(s);
      refresh();
    });
    const offLoaded = on("project:loaded", () => {
      syncScope();
      refresh();
    });
    return () => {
      offChanged();
      offLoaded();
    };
  }, [refresh]);

  useEffect(() => {
    refresh();
  }, [inScopeOnly, refresh]);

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
    const markOrRefresh = () => {
      if (visibleRef.current) refresh();
      else dirtyRef.current = true;
    };
    const offFlow = on("proxy:flow", markOrRefresh);
    const offCrawlEntry = on("crawler:entry", (entry: TaskFlowSummary) => {
      if (!entry) return;
      setCrawlEntries((prev) => [...prev.filter((e) => e.id !== entry.id), entry].slice(-5000));
    });
    const offCrawlProg = on("crawler:progress", (p: CrawlProgress) => {
      if (p) setCrawlProg(p);
    });
    const offDiscEntry = on("discovery:entry", (entry: TaskFlowSummary) => {
      if (!entry) return;
      setDiscEntries((prev) => [...prev.filter((e) => e.id !== entry.id), entry].slice(-5000));
    });
    const offDiscProg = on("discovery:progress", (p: any) => {
      if (p) setDiscProg(p);
    });
    api.getCrawlEntries().then(setCrawlEntries).catch(() => {});
    api.getDiscoveryEntries().then(setDiscEntries).catch(() => {});
    const offProject = on("project:loaded", () => {
      setSelection("");
      setPage(0);
      setExchange(undefined);
      setMessage(undefined);
      setList(undefined);
      setContext(null);
      markOrRefresh();
    });
    return () => { offFlow(); offCrawlEntry(); offCrawlProg(); offDiscEntry(); offDiscProg(); offProject(); };
  }, [refresh]);

  useEffect(() => {
    if (isVisible && dirtyRef.current) {
      dirtyRef.current = false;
      refresh();
    }
  }, [isVisible, refresh]);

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
      if (subTab !== "sitemap") return;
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
  }, [subTab, flowId, selected, entries, onSendToRepeater, onSendToIntruder]);

  const copyTextWithNotice = async (text: string, label: string) => {
    const copied = await copyText(text);
    notify(copied ? `${label} copied.` : "Copy failed.", copied ? "ok" : "error");
  };

  const addHostToScope = async (authority: string) => {
    const host = hostOf(authority);
    await api.addTarget(host);
    notify(`Added ${host} to scope.`, "ok");
  };

  const removeHostFromScope = async (authority: string) => {
    const host = hostOf(authority);
    await api.removeTarget(host);
    notify(`Removed ${host} from scope.`, "ok");
  };

  const addRuleToScope = async (exclude: boolean, rawUrl: string, label: string) => {
    await api.addScopeRule(exclude, rawUrl);
    notify(exclude ? `Excluded ${label} from scope.` : `Added ${label} to scope.`, "ok");
  };

  const changePage = (next: number) => {
    setPage(next);
    setExchange(undefined);
    setMessage(undefined);
  };

  const scopeRuleCount = (scope.include?.length || scope.hosts?.length || 0) + (scope.exclude?.length || 0);
  const flow = selectedMessage?.flow;
  const request = flow && (
    <RawMessage
      title="Request"
      messageKind="request"
      allowHeadersMode
      value={flow.requestRaw}
      rawBase64={flow.reqRawBase64}
      isBinary={flow.isBinaryReq}
      urlHint={flow.url}
      flowId={flow.id}
      hostHint={flow.host}
      schemeHint={flow.scheme}
    />
  );
  const response = flow && (
    <RawMessage
      title="Response"
      messageKind="response"
      allowHeadersMode
      allowPreviewMode
      headersMap={flow.respHeaders}
      mime={flow.mime}
      urlHint={flow.url}
      flowId={flow.id}
      value={flow.responseRaw || flow.error || ""}
      rawBase64={flow.error ? undefined : flow.respRawBase64}
      isBinary={flow.error ? false : flow.isBinaryResp}
      placeholder="No response captured."
    />
  );

  const contextItems = (): ContextMenuItem[] => {
    if (!context) return [];
    const bareHost = hostOf(context.host);
    const inHostScope = matchesTarget(bareHost, scope.hosts || []);
    const branchUrl = `${context.scheme}://${context.host}${context.path}`;
    const hasSubPath = context.path && context.path !== "/";
    const effectiveFlowId = context.flowId || entries.entries[0]?.id || 0;

    return [
      {
        label: inHostScope ? `Remove ${bareHost} from scope` : `Add ${bareHost} to scope`,
        icon: "shield",
        onClick: () => void (inHostScope ? removeHostFromScope(context.host) : addHostToScope(context.host)),
      },
      ...(hasSubPath
        ? [
            {
              label: `Include branch ${context.path}`,
              icon: "shield" as const,
              onClick: () => void addRuleToScope(false, branchUrl, `${bareHost}${context.path}`),
            },
            {
              label: `Exclude ${context.path} from scope`,
              icon: "x" as const,
              onClick: () => void addRuleToScope(true, branchUrl, context.path),
            },
          ]
        : [
            {
              label: `Exclude ${bareHost} from scope`,
              icon: "x" as const,
              onClick: () => void addRuleToScope(true, bareHost, bareHost),
            },
          ]),
      { separator: true },
      { label: `Scan host (${bareHost})`, icon: "search", disabled: !!progress, onClick: () => setScanHost(context.host) },
      { label: "Send to Repeater", icon: "repeat", hint: "Ctrl+R", disabled: !effectiveFlowId, onClick: () => sendFlowToRepeater(effectiveFlowId) },
      { label: "Send to Intruder", icon: "zap", hint: "Ctrl+I", disabled: !effectiveFlowId || !onSendToIntruder, onClick: () => void sendFlowToIntruder(effectiveFlowId) },
      { label: "Intercept next matching request", icon: "pause", disabled: !effectiveFlowId, onClick: () => void armIntercept(effectiveFlowId) },
      { separator: true },
      { label: "Copy URL", icon: "copy", disabled: !context.url, onClick: () => void copyTextWithNotice(context.url, "URL") },
      { label: "Copy Host", icon: "copy", disabled: !bareHost, onClick: () => void copyTextWithNotice(bareHost, "Host") },
    ];
  };

  return (
    <div className="split-v sitemap-workspace">
      {/* Target Workspace Sub-Navigation (Site Map, Scope, Discovery & Auth Compare) */}
      <div className="toolbar workbench-bar" style={{ gap: 10 }}>
        <nav className="workbench-views" aria-label="Target views">
          <button aria-pressed={subTab === "sitemap"} onClick={() => setSubTab("sitemap")}>
            <Icon name="sitemap" size={14} />
            Site map
          </button>
          <button aria-pressed={subTab === "scope"} onClick={() => setSubTab("scope")}>
            <Icon name="shield" size={14} />
            Scope{scopeRuleCount > 0 ? ` (${scopeRuleCount})` : ""}
          </button>
          <button
            aria-pressed={subTab === "discovery"}
            onClick={() => {
              setSubTab("discovery");
              api.extractTargetDiscovery().then(setDiscovery).catch(() => {});
            }}
          >
            <Icon name="search" size={14} />
            Discovery &amp; APIs
          </button>
          <button aria-pressed={subTab === "auth"} onClick={() => setSubTab("auth")}>
            <Icon name="key" size={14} />
            Auth Compare
          </button>
        </nav>
        <span className="grow" />
        {(scope.include?.length || scope.hosts?.length || 0) > 0 ? (
          <span className="dim" style={{ fontSize: 12 }}>
            {(scope.include?.length || scope.hosts?.length || 0)} included, {(scope.exclude?.length || 0)} excluded
            {scope.enabled ? " (Proxy recording restricted)" : ""}
          </span>
        ) : (
          <span className="dim" style={{ fontSize: 12 }}>No scope targets set</span>
        )}
      </div>

      {subTab === "scope" ? (
        <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
          <ScopeEditor />
        </div>
      ) : subTab === "discovery" ? (
        <div className="split-v" style={{ flex: 1, minHeight: 0, overflow: "hidden" }}>
          <div className="toolbar workbench-bar" style={{ gap: 8, padding: "6px 14px", borderBottom: "1px solid var(--border)", flexShrink: 0 }}>
            <div className="seg-control" role="tablist" aria-label="Discovery sections">
              <button type="button" role="tab" aria-selected={discSection === "crawler"} className={discSection === "crawler" ? "active" : ""} onClick={() => setDiscSection("crawler")}>
                Autonomous Crawler
              </button>
              <button type="button" role="tab" aria-selected={discSection === "content"} className={discSection === "content" ? "active" : ""} onClick={() => setDiscSection("content")}>
                Content Discovery{discHits.length > 0 ? ` (${discHits.length})` : ""}
              </button>
              <button type="button" role="tab" aria-selected={discSection === "apis"} className={discSection === "apis" ? "active" : ""} onClick={() => setDiscSection("apis")}>
                OpenAPI &amp; GraphQL Import
              </button>
              <button type="button" role="tab" aria-selected={discSection === "passive"} className={discSection === "passive" ? "active" : ""} onClick={() => { setDiscSection("passive"); api.extractTargetDiscovery().then(setDiscovery).catch(() => {}); }}>
                Passive Artifacts ({discovery.length})
              </button>
            </div>
          </div>

          <div className="discovery-scroll-view">
            {discSection === "crawler" && (
              <>
              <section className="discovery-card">
                <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
                  <b>Target Spider &amp; Passive Route Extractor</b>
                  <span className="dim" style={{ fontSize: 12 }}>
                    Rate-limited crawling with automatic 429 backoff, static exclusion, and zero-request passive extraction.
                  </span>
                  <span className="grow" />
                  {crawlProg?.status && (
                    <span className="pill">
                      {crawlProg.status} · {crawlProg.visited} visited · {crawlProg.found} URLs · {crawlProg.mode}
                      {crawlProg.rateLimited ? ` · ${crawlProg.rateLimited}× 429 throttled` : ""}
                    </span>
                  )}
                </div>

                <div className="row wrap" style={{ gap: 8 }}>
                  <input
                    className="mono grow"
                    value={crawlSeedUrl}
                    onChange={(e) => setCrawlSeedUrl(e.target.value)}
                    placeholder="https://target.internal/"
                  />
                  {selected && origin(selected) + "/" !== crawlSeedUrl && (
                    <button type="button" onClick={() => setCrawlSeedUrl(origin(selected) + "/")}>
                      Use Selected Site
                    </button>
                  )}
                  <div className="seg-control" role="group" aria-label="Crawl mode">
                    <button type="button" className={crawlMode === "http" ? "active" : ""} onClick={() => setCrawlMode("http")} title="Fast, rate-limited HTTP spider">
                      HTTP Spider
                    </button>
                    <button type="button" className={crawlMode === "browser" ? "active" : ""} onClick={() => setCrawlMode("browser")} title="Headless Chromium CDP spider for SPAs + DOM XSS taint">
                      Browser (CDP)
                    </button>
                    <button type="button" className={crawlMode === "passive" ? "active" : ""} onClick={() => setCrawlMode("passive")} title="0 requests sent — extracts links and JS endpoints only from captured History">
                      Passive Only (0 req)
                    </button>
                  </div>
                  <button
                    className="primary"
                    disabled={crawlProg?.status === "running" || !crawlSeedUrl.trim()}
                    onClick={async () => {
                      try {
                        setCrawlEntries([]);
                        const excludePatterns = crawlExcludes.split(",").map((s) => s.trim()).filter(Boolean);
                        await api.startCrawl({
                          seedUrl: crawlSeedUrl.trim(),
                          maxDepth: crawlDepth,
                          maxPages: crawlMaxPages,
                          concurrency: crawlConcurrency,
                          rateLimitMs: crawlRateLimitMs,
                          autoThrottle: crawlAutoThrottle,
                          skipStatic: crawlSkipStatic,
                          parseRobots: crawlParseRobots,
                          passiveOnly: crawlMode === "passive",
                          useBrowser: crawlMode === "browser",
                          excludePatterns,
                        });
                        notify(crawlMode === "passive" ? "Extracting endpoints passively from History…" : "Rate-limited crawler started.", "ok");
                        const timer = window.setInterval(async () => {
                          const p = await api.getCrawlProgress();
                          setCrawlProg(p);
                          if (p.status !== "running") {
                            window.clearInterval(timer);
                            api.getCrawlEntries().then(setCrawlEntries).catch(() => {});
                          }
                        }, 400);
                      } catch (e: any) {
                        notify(String(e?.message ?? e), "error");
                      }
                    }}
                  >
                    {crawlMode === "passive" ? "Analyze Captured Traffic" : "Start Crawl"}
                  </button>
                  {crawlProg?.status === "running" && (
                    <button className="danger" onClick={() => void api.stopCrawl()}>Stop</button>
                  )}
                </div>

                {crawlMode !== "passive" && (
                  <>
                    <div className="row wrap" style={{ gap: 10 }}>
                      <label className="field">Max Depth <NumberStepper ariaLabel="Max Depth" min={1} max={10} value={crawlDepth} onChange={setCrawlDepth} /></label>
                      <label className="field">Max Pages <NumberStepper ariaLabel="Max Pages" min={5} max={1000} step={25} value={crawlMaxPages} onChange={setCrawlMaxPages} /></label>
                      <label className="field">Concurrency <NumberStepper ariaLabel="Concurrency" min={1} max={10} value={crawlConcurrency} onChange={setCrawlConcurrency} /></label>
                      <label className="field">Delay (ms) <NumberStepper ariaLabel="Crawl delay ms" min={0} max={5000} step={50} value={crawlRateLimitMs} onChange={setCrawlRateLimitMs} /></label>
                      <label className={`check-pill ${crawlAutoThrottle ? "checked" : ""}`}>
                        <input type="checkbox" checked={crawlAutoThrottle} onChange={(e) => setCrawlAutoThrottle(e.target.checked)} />
                        <span>Auto-backoff on 429</span>
                      </label>
                      <label className={`check-pill ${crawlSkipStatic ? "checked" : ""}`}>
                        <input type="checkbox" checked={crawlSkipStatic} onChange={(e) => setCrawlSkipStatic(e.target.checked)} />
                        <span>Skip images/fonts/media</span>
                      </label>
                      <label className={`check-pill ${crawlParseRobots ? "checked" : ""}`}>
                        <input type="checkbox" checked={crawlParseRobots} onChange={(e) => setCrawlParseRobots(e.target.checked)} />
                        <span>Parse robots.txt &amp; sitemap.xml</span>
                      </label>
                    </div>
                    <label className="field" style={{ width: "100%" }}>
                      <span>Do Not Visit / Exclude URL Substrings (comma-separated)</span>
                      <input
                        className="mono"
                        value={crawlExcludes}
                        onChange={(e) => setCrawlExcludes(e.target.value)}
                        placeholder="/logout, /signout, /delete, billing"
                      />
                    </label>
                  </>
                )}
              </section>
              <TaskResultsViewer
                title="Crawler Live Requests &amp; Extracted Links"
                mode="crawler"
                entries={crawlEntries}
                loadDetail={api.getCrawlEntry}
                onClear={() => {
                  setCrawlEntries([]);
                  void api.clearCrawlLog();
                }}
                onSendToRepeater={onSendToRepeater}
              />
              </>
            )}

            {discSection === "content" && (
              <>
              <section className="discovery-card">
                <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
                  <b>Soft-404 Calibrated Content &amp; Directory Discovery</b>
                  <span className="grow" />
                  {discProg && (discBusy || discProg.total > 0) && (
                    <span className="pill mono">
                      {discProg.done}/{discProg.total} probed · {discProg.found} hits
                      {discProg.rateLimited > 0 ? ` · ${discProg.rateLimited}× 429` : ""}
                    </span>
                  )}
                </div>

                <div className="row wrap" style={{ gap: 8 }}>
                  <input
                    className="mono grow"
                    value={discBaseUrl}
                    onChange={(e) => setDiscBaseUrl(e.target.value)}
                    placeholder="Content Discovery Base URL (e.g. https://target.local/)"
                  />
                  {selected && origin(selected) + "/" !== discBaseUrl && (
                    <button type="button" onClick={() => setDiscBaseUrl(origin(selected) + "/")}>
                      Use Selected Site
                    </button>
                  )}
                  <SelectMenu
                    ariaLabel="Content discovery preset"
                    value={discPreset}
                    options={[
                      { value: "common", label: "Common Web / Config (~130)" },
                      { value: "api", label: "REST, GraphQL & OAuth APIs (~65)" },
                      { value: "admin_panels", label: "Admin Panels & DevOps UIs (~55)" },
                      { value: "actuator", label: "Spring Actuator / Metrics" },
                      { value: "files", label: "Backups, Secrets & VCS (~65)" },
                      { value: "cloud_devops", label: "Cloud, K8s & CI/CD Configs" },
                      { value: "seclists_raft_dirs_top", label: "SecLists Raft Top Directories (~165)" },
                      { value: "file", label: "Loaded File / SecLists Only" },
                    ]}
                    onChange={setDiscPreset}
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const paths = await api.loadDiscoveryWordlistFile();
                        if (paths.length > 0) {
                          setDiscCustomPaths(paths.join("\n"));
                          setDiscWordlistPath("");
                          setDiscLoadedFileName(`Uploaded (${paths.length} paths)`);
                          setDiscPreset("file");
                          notify(`Loaded ${paths.length} discovery paths.`, "ok");
                          return;
                        }
                      } catch {}
                      discFileRef.current?.click();
                    }}
                  >
                    Load .txt…
                  </button>
                  <input
                    ref={discFileRef}
                    type="file"
                    accept=".txt,.lst,.dic"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      const reader = new FileReader();
                      reader.onload = (ev) => {
                        const lines = String(ev.target?.result || "").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
                        setDiscCustomPaths(lines.join("\n"));
                        setDiscWordlistPath("");
                        setDiscLoadedFileName(`${file.name} (${lines.length})`);
                        setDiscPreset("file");
                        notify(`Loaded ${lines.length} paths from ${file.name}.`, "ok");
                      };
                      reader.readAsText(file);
                      e.target.value = "";
                    }}
                  />
                  <button type="button" className={discSecListsOpen ? "active" : ""} onClick={() => setDiscSecListsOpen((v) => !v)}>
                    SecLists Library
                  </button>
                  <button
                    className="primary"
                    disabled={discBusy || !discBaseUrl.trim()}
                    onClick={async () => {
                      setDiscBusy(true);
                      setDiscEntries([]);
                      setDiscProg({ done: 0, total: 0, found: 0, rateLimited: 0 });
                      const timer = window.setInterval(() => {
                        api.getDiscoveryProgress().then(setDiscProg).catch(() => {});
                      }, 300);
                      try {
                        const customPaths = discCustomPaths.split(/[\n,]+/).map((p) => p.trim()).filter(Boolean);
                        const extensions = discExtensions.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
                        const hideStatuses = discHideStatuses.split(/[\s,]+/).map((n) => Number(n.trim())).filter((n) => Number.isFinite(n) && n > 0);
                        const hits = await api.runContentDiscovery({
                          baseUrl: discBaseUrl.trim(),
                          preset: discPreset,
                          wordlistPath: discWordlistPath || undefined,
                          customPaths: customPaths.length ? customPaths : undefined,
                          extensions: extensions.length ? extensions : undefined,
                          hideStatuses: hideStatuses.length ? hideStatuses : undefined,
                          concurrency: discConcurrency,
                          rateLimitMs: discRateLimitMs,
                          autoThrottle: discAutoThrottle,
                          maxRequests: discMaxRequests,
                        });
                        setDiscHits(hits);
                        api.getDiscoveryEntries().then(setDiscEntries).catch(() => {});
                        notify(`Content Discovery found ${hits.length} path(s).`, hits.length > 0 ? "ok" : "info");
                      } catch (e: any) {
                        notify(String(e?.message ?? e), "error");
                      } finally {
                        window.clearInterval(timer);
                        api.getDiscoveryProgress().then(setDiscProg).catch(() => {});
                        api.getDiscoveryEntries().then(setDiscEntries).catch(() => {});
                        setDiscBusy(false);
                      }
                    }}
                  >
                    {discBusy ? "Probing…" : "Run Discovery"}
                  </button>
                  {discBusy && (
                    <button className="danger" onClick={() => void api.stopContentDiscovery()}>
                      Stop
                    </button>
                  )}
                </div>

                {(discWordlistPath || discLoadedFileName) && (
                  <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
                    <span className="pill mono">Wordlist: {discWordlistPath || discLoadedFileName}</span>
                    <button
                      type="button"
                      onClick={() => {
                        setDiscWordlistPath("");
                        setDiscLoadedFileName("");
                        if (discPreset === "file") setDiscPreset("common");
                      }}
                    >
                      Clear Wordlist
                    </button>
                  </div>
                )}

                {discSecListsOpen && (
                  <SecListsPicker
                    mode="file-path"
                    defaultFilter="Discovery"
                    onSelectPath={(path, info) => {
                      setDiscWordlistPath(path);
                      setDiscLoadedFileName(info.relPath);
                      setDiscPreset("file");
                      setDiscSecListsOpen(false);
                      notify(`Selected SecLists wordlist: ${info.relPath}`, "ok");
                    }}
                    onSelectBuiltinDiscoveryPreset={(presetKey) => {
                      setDiscPreset(presetKey);
                      setDiscWordlistPath("");
                      setDiscLoadedFileName("");
                      setDiscSecListsOpen(false);
                      notify(`Selected built-in SecLists pack: ${presetKey}`, "ok");
                    }}
                    onLoadLines={(lines, label) => {
                      setDiscCustomPaths(lines.join("\n"));
                      setDiscWordlistPath("");
                      setDiscLoadedFileName(`${label} (${lines.length})`);
                      setDiscPreset("file");
                      setDiscSecListsOpen(false);
                      notify(`Loaded ${lines.length} entries from ${label}`, "ok");
                    }}
                    onClose={() => setDiscSecListsOpen(false)}
                  />
                )}

                <div className="row wrap" style={{ gap: 10 }}>
                  <label className="field">Concurrency <NumberStepper ariaLabel="Discovery concurrency" min={1} max={16} value={discConcurrency} onChange={setDiscConcurrency} /></label>
                  <label className="field">Delay (ms) <NumberStepper ariaLabel="Discovery delay ms" min={0} max={5000} step={50} value={discRateLimitMs} onChange={setDiscRateLimitMs} /></label>
                  <label className="field">Max Requests <NumberStepper ariaLabel="Discovery max requests" min={10} max={20000} step={50} value={discMaxRequests} onChange={setDiscMaxRequests} /></label>
                  <label className={`check-pill ${discAutoThrottle ? "checked" : ""}`}>
                    <input type="checkbox" checked={discAutoThrottle} onChange={(e) => setDiscAutoThrottle(e.target.checked)} />
                    <span>Auto-backoff on 429</span>
                  </label>
                  <input
                    className="mono"
                    style={{ width: 170 }}
                    value={discExtensions}
                    onChange={(e) => setDiscExtensions(e.target.value)}
                    placeholder="Extensions (.bak, .json)"
                  />
                  <input
                    className="mono"
                    style={{ width: 150 }}
                    value={discHideStatuses}
                    onChange={(e) => setDiscHideStatuses(e.target.value)}
                    placeholder="Hide status (404, 429)"
                  />
                </div>

                <textarea
                  className="mono"
                  rows={2}
                  style={{ minHeight: 54 }}
                  value={discCustomPaths}
                  onChange={(e) => setDiscCustomPaths(e.target.value)}
                  placeholder="Extra custom paths (newline or comma-separated: admin/users, internal/metrics)"
                />
              </section>
              <TaskResultsViewer
                title="Content Discovery Live Probes &amp; Responses"
                mode="discovery"
                entries={discEntries}
                loadDetail={api.getDiscoveryEntry}
                onClear={() => {
                  setDiscEntries([]);
                  setDiscHits([]);
                  void api.clearDiscoveryLog();
                }}
                onSendToRepeater={onSendToRepeater}
              />
              </>
            )}

            {discSection === "apis" && (
              <>
                <section className="discovery-card">
                  <div className="row wrap" style={{ justifyContent: "space-between", gap: 8 }}>
                    <b>Import OpenAPI 3 / Swagger 2 Spec into Repeater</b>
                    <div className="row" style={{ gap: 8 }}>
                      <button type="button" onClick={() => openApiFileRef.current?.click()}>Load Spec File…</button>
                      <input
                        ref={openApiFileRef}
                        type="file"
                        accept=".json,.yaml,.yml"
                        style={{ display: "none" }}
                        onChange={(e) => {
                          const f = e.target.files?.[0];
                          if (!f) return;
                          const r = new FileReader();
                          r.onload = (ev) => setOpenApiText(String(ev.target?.result || ""));
                          r.readAsText(f);
                          e.target.value = "";
                        }}
                      />
                      <button
                        className="primary"
                        disabled={!openApiText.trim()}
                        onClick={async () => {
                          try {
                            const tabs = await api.importOpenAPIToRepeater(openApiText);
                            notify(`Created ${tabs.length} Repeater tabs from OpenAPI spec.`, "ok");
                          } catch (e: any) {
                            notify(`OpenAPI import failed: ${e?.message ?? e}`, "error");
                          }
                        }}
                      >
                        Import to Repeater
                      </button>
                    </div>
                  </div>
                  <textarea
                    className="mono"
                    rows={7}
                    placeholder='Paste OpenAPI JSON/YAML here (must contain "paths") or click Load Spec File…'
                    value={openApiText}
                    onChange={(e) => setOpenApiText(e.target.value)}
                  />
                </section>

                <section className="discovery-card">
                  <div className="row wrap" style={{ gap: 8 }}>
                    <b>Import GraphQL Introspection (__schema) to Repeater</b>
                    <input className="mono grow" value={gqlEndpoint} onChange={(e) => setGqlEndpoint(e.target.value)} placeholder="https://example.com/graphql" />
                    <button type="button" onClick={() => gqlFileRef.current?.click()}>Load JSON…</button>
                    <input
                      ref={gqlFileRef}
                      type="file"
                      accept=".json"
                      style={{ display: "none" }}
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (!f) return;
                        const r = new FileReader();
                        r.onload = (ev) => setGqlText(String(ev.target?.result || ""));
                        r.readAsText(f);
                        e.target.value = "";
                      }}
                    />
                    <button
                      className="primary"
                      disabled={!gqlText.trim()}
                      onClick={async () => {
                        try {
                          const tabs = await api.importGraphQLToRepeater(gqlText, gqlEndpoint);
                          notify(`Imported ${tabs.length} GraphQL operations into Repeater.`, "ok");
                        } catch (e: any) {
                          notify(String(e?.message ?? e), "error");
                        }
                      }}
                    >
                      Import GraphQL
                    </button>
                  </div>
                  <textarea
                    className="mono"
                    rows={6}
                    placeholder='Paste GraphQL introspection response JSON containing "__schema"…'
                    value={gqlText}
                    onChange={(e) => setGqlText(e.target.value)}
                  />
                </section>
              </>
            )}

            {discSection === "passive" && (
              <section className="discovery-card">
                <div className="row wrap" style={{ gap: 8 }}>
                  <b>Passively Extracted Endpoints, Secrets &amp; Comments ({discovery.length})</b>
                  <span className="grow" />
                  <input
                    className="mono"
                    style={{ width: 220 }}
                    placeholder="Filter host, category, value…"
                    value={discArtifactSearch}
                    onChange={(e) => setDiscArtifactSearch(e.target.value)}
                  />
                  <SelectMenu
                    ariaLabel="Filter artifact kind"
                    value={discArtifactKind}
                    options={[
                      { value: "", label: "All kinds" },
                      ...Array.from(new Set(discovery.map((d) => d.kind))).map((k) => ({ value: k, label: k })),
                    ]}
                    onChange={setDiscArtifactKind}
                  />
                  <button onClick={() => api.extractTargetDiscovery().then(setDiscovery)}>Refresh Discovery</button>
                </div>
                {discovery.length === 0 ? (
                  <EmptyState icon="search" title="No discovery artifacts found yet">
                    Browse captured JavaScript, JSON, or HTML pages through the proxy and click Refresh Discovery.
                  </EmptyState>
                ) : (
                  <div className="discovery-table-wrap" style={{ maxHeight: 460 }}>
                    <table className="race-table">
                      <thead>
                        <tr>
                          <th style={{ width: 90 }}>Kind</th>
                          <th style={{ width: 160 }}>Category</th>
                          <th style={{ width: 180 }}>Host</th>
                          <th>Extracted Value</th>
                          <th style={{ width: 70 }}>Flow</th>
                        </tr>
                      </thead>
                      <tbody>
                        {discovery
                          .filter((item) => (!discArtifactKind || item.kind === discArtifactKind) && (!discArtifactSearch.trim() || `${item.kind} ${item.label} ${item.host} ${item.value}`.toLowerCase().includes(discArtifactSearch.toLowerCase())))
                          .map((item, idx) => (
                            <tr key={idx}>
                              <td><span className="pill" style={{ fontSize: 10 }}>{item.kind}</span></td>
                              <td>{item.label}</td>
                              <td className="mono dim">{item.host}</td>
                              <td className="mono" style={{ wordBreak: "break-all" }}>{item.value}</td>
                              <td className="mono">
                                <button onClick={() => onSendToRepeater(item.flowId)}>#{item.flowId}</button>
                              </td>
                            </tr>
                          ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}
          </div>
        </div>
      ) : subTab === "auth" ? (
        <div className="discovery-scroll-view">
          <div className="row wrap" style={{ gap: 8, alignItems: "flex-end" }}>
            <label className="field grow">
              Flow IDs to Test (comma-separated)
              <input
                className="mono"
                placeholder="e.g. 12, 15, 19"
                value={authFlowIds}
                onChange={(e) => setAuthFlowIds(e.target.value)}
              />
            </label>
            <button
              onClick={async () => {
                try {
                  const res = await api.listHistoryPage({
                    text: "", methods: [], searchBodies: false, hideStatus: [],
                    scopeHosts: scope.hosts || [], inScopeOnly: (scope.hosts || []).length > 0,
                    minStatus: 200, maxStatus: 299, minLength: 0, maxLength: 0, maxLengthSet: false,
                    minDuration: 0, maxDuration: 0, maxDurationSet: false, mime: "", extension: "",
                    hasParameters: false, annotated: false, edited: false, listener: "", query: "",
                    offset: 0, limit: 10,
                  });
                  const ids = (res.entries || []).map((e) => e.id).join(", ");
                  if (ids) setAuthFlowIds(ids);
                  else notify("No 2xx flows captured yet to fill.", "info");
                } catch (e: any) {
                  notify(String(e?.message ?? e), "error");
                }
              }}
              title="Populate from latest 10 captured 2xx requests"
            >
              Load Recent Flows
            </button>
            <button
              onClick={() => {
                setAuthRoles((prev) => [...prev, { name: "Unauthenticated", cookie: "", authorization: "", unauthenticated: true }]);
                setAuthRoleHeadersText((prev) => [...prev, ""]);
              }}
              title="Add role that strips all standard auth headers (Cookie, Authorization, X-API-Key, tokens)"
            >
              + Unauthenticated
            </button>
            <button
              onClick={() => {
                setAuthRoles((prev) => [...prev, { name: `Role ${prev.length + 1}`, cookie: "", authorization: "" }]);
                setAuthRoleHeadersText((prev) => [...prev, ""]);
              }}
            >
              + Add Role
            </button>
            <button
              className="primary"
              disabled={authBusy || !authFlowIds.trim()}
              onClick={async () => {
                const ids = authFlowIds.split(",").map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n > 0);
                if (!ids.length) {
                  notify("Enter valid numeric Flow IDs.", "warn");
                  return;
                }
                const preparedRoles: AuthRoleSpec[] = authRoles.map((r, i) => {
                  const hdrMap: Record<string, string> = {};
                  for (const line of (authRoleHeadersText[i] || "").split(/\r?\n/)) {
                    const colon = line.indexOf(":");
                    if (colon > 0) {
                      const k = line.slice(0, colon).trim();
                      const v = line.slice(colon + 1).trim();
                      if (k) hdrMap[k] = v;
                    }
                  }
                  return {
                    ...r,
                    headers: Object.keys(hdrMap).length > 0 ? hdrMap : undefined,
                  };
                });
                setAuthBusy(true);
                setAuthInspect(null);
                try {
                  const res = await api.runAuthCompare(preparedRoles, ids);
                  setAuthResults(res);
                  notify(`Completed Auth Compare on ${res.length} flows.`, "ok");
                } catch (e: any) {
                  notify(`Auth Compare error: ${e?.message ?? e}`, "error");
                } finally {
                  setAuthBusy(false);
                }
              }}
            >
              {authBusy ? "Comparing..." : "Run Auth Matrix"}
            </button>
          </div>
          <div className="rule-list">
            {authRoles.map((role, idx) => (
              <div key={idx} className="rule-card" style={{ alignItems: "flex-start" }}>
                <div className="col" style={{ gap: 4, width: 160 }}>
                  <input
                    value={role.name}
                    placeholder="Role name"
                    onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))}
                  />
                  <label className="row" style={{ gap: 5, fontSize: 11.5 }}>
                    <input
                      type="checkbox"
                      checked={Boolean(role.unauthenticated)}
                      onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, unauthenticated: e.target.checked } : r)))}
                    />
                    Strip all auth
                  </label>
                </div>
                <div className="col grow" style={{ gap: 6 }}>
                  <div className="row" style={{ gap: 6 }}>
                    <input
                      className="mono grow"
                      disabled={Boolean(role.unauthenticated)}
                      value={role.cookie || ""}
                      placeholder="Cookie override (blank = strip Cookie)"
                      onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, cookie: e.target.value } : r)))}
                    />
                    <input
                      className="mono grow"
                      disabled={Boolean(role.unauthenticated)}
                      value={role.authorization || ""}
                      placeholder="Authorization override (blank = strip)"
                      onChange={(e) => setAuthRoles((prev) => prev.map((r, i) => (i === idx ? { ...r, authorization: e.target.value } : r)))}
                    />
                  </div>
                  {!role.unauthenticated && (
                    <textarea
                      className="mono"
                      rows={2}
                      value={authRoleHeadersText[idx] || ""}
                      placeholder="Optional custom headers (one per line, e.g. X-API-Key: user2-key)"
                      onChange={(e) => setAuthRoleHeadersText((prev) => prev.map((txt, i) => (i === idx ? e.target.value : txt)))}
                      style={{ fontSize: 11.5, padding: 6 }}
                    />
                  )}
                </div>
                {authRoles.length > 1 && (
                  <button
                    className="danger"
                    onClick={() => {
                      setAuthRoles((prev) => prev.filter((_, i) => i !== idx));
                      setAuthRoleHeadersText((prev) => prev.filter((_, i) => i !== idx));
                    }}
                  >
                    Remove
                  </button>
                )}
              </div>
            ))}
          </div>
          {authResults.length > 0 && (() => {
            const allOutcomes = authResults.flatMap((r) => r.outcomes);
            const bypassCount = allOutcomes.filter((o) => o.verdict === "SAME_ACCESS").length;
            const diffCount = allOutcomes.filter((o) => o.verdict === "DIFF").length;
            const deniedCount = allOutcomes.filter((o) => o.verdict === "DENIED").length;
            return (
              <div className="row wrap" style={{ gap: 8 }}>
                <span className="pill" style={{ color: "var(--err)", borderColor: "var(--err)" }}>{bypassCount} SAME_ACCESS (Bypass Lead)</span>
                <span className="pill" style={{ color: "var(--warn)", borderColor: "var(--warn)" }}>{diffCount} DIFF</span>
                <span className="pill" style={{ color: "var(--ok)", borderColor: "var(--ok)" }}>{deniedCount} DENIED</span>
              </div>
            );
          })()}
          {authResults.length > 0 && (
            <table className="race-table">
              <thead>
                <tr>
                  <th>Flow</th>
                  <th>Baseline</th>
                  <th>Role Outcomes &amp; Length Delta</th>
                  <th style={{ width: 90 }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {authResults.map((row, rIdx) => (
                  <tr key={row.flowId}>
                    <td className="mono">
                      <div>#{row.flowId} {row.method}</div>
                      <div className="dim" style={{ fontSize: 11 }}>{row.url}</div>
                    </td>
                    <td className="mono">{row.baselineStatus} ({row.baselineLen} B)</td>
                    <td>
                      <div className="row wrap" style={{ gap: 6 }}>
                        {row.outcomes.map((o, i) => (
                          <button
                            key={i}
                            type="button"
                            className="pill"
                            title={o.reason || "Click to inspect response preview"}
                            onClick={() => setAuthInspect({ rowIdx: rIdx, outIdx: i })}
                            style={{
                              cursor: "pointer",
                              color: o.verdict === "SAME_ACCESS" ? "var(--err)" : o.verdict === "DENIED" ? "var(--ok)" : "var(--warn)",
                              borderColor: authInspect?.rowIdx === rIdx && authInspect?.outIdx === i ? "var(--accent)" : undefined,
                            }}
                          >
                            {o.roleName}: {o.statusCode || "ERR"} · {o.length}B ({o.verdict})
                          </button>
                        ))}
                      </div>
                    </td>
                    <td>
                      <button onClick={() => onSendToRepeater(row.flowId)}>Repeater</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {authInspect && authResults[authInspect.rowIdx]?.outcomes[authInspect.outIdx] && (() => {
            const row = authResults[authInspect.rowIdx];
            const out = row.outcomes[authInspect.outIdx];
            return (
              <div className="callout" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <strong>Inspecting Flow #{row.flowId} — Role: {out.roleName} ({out.verdict})</strong>
                  <span className="dim" style={{ fontSize: 12 }}>{out.reason || out.error}</span>
                  <button onClick={() => setAuthInspect(null)}>Close</button>
                </div>
                <div className="row wrap" style={{ gap: 8 }}>
                  <div className="col grow">
                    <span className="dim" style={{ fontSize: 11 }}>Baseline ({row.baselineStatus}, {row.baselineLen} B)</span>
                    <textarea className="mono" rows={6} readOnly value={row.baselinePreview || "(empty body)"} style={{ fontSize: 11 }} />
                  </div>
                  <div className="col grow">
                    <span className="dim" style={{ fontSize: 11 }}>{out.roleName} ({out.statusCode}, {out.length} B)</span>
                    <textarea className="mono" rows={6} readOnly value={out.responsePreview || out.error || "(empty body)"} style={{ fontSize: 11 }} />
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
      ) : (
        <>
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
                  <label className="row" style={{ fontSize: 11.5, gap: 5, cursor: "pointer" }} title="Filter Site Map to configured Scope rules">
                    <input
                      type="checkbox"
                      className="hist-checkbox"
                      checked={inScopeOnly}
                      onChange={(e) => {
                        setInScopeOnly(e.target.checked);
                        try { localStorage.setItem("vexar.sitemap.inScope", e.target.checked ? "1" : "0"); } catch {}
                      }}
                    />
                    <span>In scope</span>
                  </label>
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
                        <TreeNode
                          key={nodeKey(root)}
                          node={root}
                          depth={0}
                          selectedKey={selectedKey}
                          onSelect={selectNode}
                          onContext={(node, x, y) => {
                            setContext({
                              x,
                              y,
                              flowId: node.flowId || 0,
                              scheme: node.scheme,
                              host: node.host,
                              path: node.path || "/",
                              url: node.url || nodeKey(node),
                            });
                          }}
                        />
                      ))}
                    </ul>
                  ) : !treeError && (
                    <p className="pad dim">
                      {inScopeOnly ? "No captured sites match your scope rules." : roots.length ? "No sites match the filter." : "No captured sites."}
                    </p>
                  )}
                </div>
              </aside>
            }
            second={selected ? (
              <div className="split-v">
                <header className="toolbar workbench-bar sitemap-location">
                  <Icon name="sitemap" size={15} />
                  <b className="mono sitemap-truncate grow" title={selectedKey}>{selectedKey}</b>
                  {(() => {
                    const bareHost = hostOf(selected.host);
                    const inHostScope = matchesTarget(bareHost, scope.hosts || []);
                    return (
                      <button
                        onClick={() => void (inHostScope ? removeHostFromScope(selected.host) : addHostToScope(selected.host))}
                      >
                        <Icon name="shield" size={13} />
                        {inHostScope ? "In Scope" : "Add to Scope"}
                      </button>
                    );
                  })()}
                  <button onClick={() => void copyTextWithNotice(selected.url || selectedKey, "URL")}>Copy URL</button>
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
                                    e.stopPropagation();
                                    showExchange(entry);
                                    setContext({
                                      x: e.clientX,
                                      y: e.clientY,
                                      flowId: entry.id,
                                      scheme: entry.scheme,
                                      host: entry.host,
                                      path: entry.path,
                                      url: origin(entry) + entry.path,
                                    });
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
                        {flow && (
                          <div className="sitemap-message-meta row dim" style={{ gap: 10 }}>
                            <span>#{flow.id}</span>
                            <span>Status {flow.statusCode || "—"}</span>
                            <span>{flow.respLength.toLocaleString()} B</span>
                            <span>{flow.durationMs.toLocaleString()} ms</span>
                          </div>
                        )}
                        <span className="grow" />
                        <button onClick={(e) => {
                          const rect = e.currentTarget.getBoundingClientRect();
                          setContext({
                            x: rect.right,
                            y: rect.bottom,
                            flowId,
                            scheme: flow?.scheme || selected.scheme,
                            host: flow?.host || selected.host,
                            path: flow?.path || selected.path,
                            url: flow?.url || selectedKey,
                          });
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
                {inScopeOnly
                  ? "No captured sites match your configured Target Scope. Turn off 'In scope' above or update rules in the Scope tab."
                  : roots.length ? "Change the filter to see captured sites." : "Traffic recorded by the proxy will appear here."}
              </EmptyState>
            )}
          />
        </>
      )}
      {context && <ContextMenu x={context.x} y={context.y} onClose={() => setContext(null)} items={contextItems()} />}
    </div>
  );
}
