import { useEffect, useMemo, useRef, useState } from "react";
import { api, CrawlProgress, DiscoveryHit, DiscoveryProgress, on, TaskFlowSummary } from "../../lib/api";
import { confirmDialog } from "../../lib/dialogs";
import { notify } from "../../lib/toast";
import EmptyState from "../EmptyState";
import FloatingToolWindow from "../FloatingToolWindow";
import NumberStepper from "../NumberStepper";
import SecListsPicker from "../SecListsPicker";
import SelectMenu from "../SelectMenu";
import TaskControlBar from "../TaskControlBar";
import TaskResultsViewer, { defaultTaskViewerState, TaskViewerState } from "../TaskResultsViewer";
import WorkspaceTabStrip, { WorkspaceTabItem } from "../WorkspaceTabStrip";

type DiscoveryModule = "crawler" | "discovery";

interface DiscoveryTaskSession {
  id: string;
  name: string;
  group: string;
  kind: DiscoveryModule;
  pane: "setup" | "results";
  popout: boolean;
  maximized: boolean;
  // Crawler config & state
  crawlSeedUrl: string;
  crawlMode: "http" | "browser" | "passive";
  crawlDepth: number;
  crawlMaxPages: number;
  crawlConcurrency: number;
  crawlRateLimitMs: number;
  crawlAutoThrottle: boolean;
  crawlSkipStatic: boolean;
  crawlParseRobots: boolean;
  crawlExcludes: string;
  crawlProg: CrawlProgress | null;
  // Content discovery config & state
  discBaseUrl: string;
  discPreset: string;
  discWordlistPath: string;
  discLoadedFileName: string;
  discSecListsOpen: boolean;
  discConcurrency: number;
  discRateLimitMs: number;
  discAutoThrottle: boolean;
  discFollowRedirects: boolean;
  discMaxRequests: number;
  discHideStatuses: string;
  discCustomPaths: string;
  discExtensions: string;
  discHits: DiscoveryHit[];
  discBusy: boolean;
  discProg: DiscoveryProgress | null;
  // Shared live log & viewer state
  entries: TaskFlowSummary[];
  viewer: TaskViewerState;
}

function createTaskSession(kind: DiscoveryModule, seq: number, seedOrigin?: string): DiscoveryTaskSession {
  const base = seedOrigin ? `${seedOrigin}/` : "https://example.com/";
  return {
    id: `${kind}-${seq}-${Date.now()}`,
    name: `${kind === "crawler" ? "Crawler" : "Discovery"} ${seq}`,
    group: "",
    kind,
    pane: "setup",
    popout: false,
    maximized: false,
    crawlSeedUrl: base,
    crawlMode: "http",
    crawlDepth: 2,
    crawlMaxPages: 100,
    crawlConcurrency: 2,
    crawlRateLimitMs: 250,
    crawlAutoThrottle: true,
    crawlSkipStatic: true,
    crawlParseRobots: true,
    crawlExcludes: "/logout, /signout, /delete",
    crawlProg: null,
    discBaseUrl: base,
    discPreset: "common",
    discWordlistPath: "",
    discLoadedFileName: "",
    discSecListsOpen: false,
    discConcurrency: 4,
    discRateLimitMs: 200,
    discAutoThrottle: true,
    discFollowRedirects: true,
    discMaxRequests: 500,
    discHideStatuses: "404, 429",
    discCustomPaths: "",
    discExtensions: "",
    discHits: [],
    discBusy: false,
    discProg: null,
    entries: [],
    viewer: defaultTaskViewerState(),
  };
}

interface Props {
  selectedOrigin?: string;
}

/** Unified Discovery workspace organized cleanly into separated Crawler and Content Discovery sub-modules. */
export default function DiscoveryWorkspace({ selectedOrigin }: Props) {
  const [moduleTab, setModuleTab] = useState<DiscoveryModule>("crawler");
  const crawlSeqRef = useRef(2);
  const discSeqRef = useRef(2);

  const [tasks, setTasks] = useState<DiscoveryTaskSession[]>(() => [
    createTaskSession("crawler", 1, selectedOrigin),
    createTaskSession("discovery", 1, selectedOrigin),
  ]);
  const [activeIds, setActiveIds] = useState<{ crawler: string; discovery: string }>(() => ({
    crawler: tasks[0].id,
    discovery: tasks[1].id,
  }));

  const discFileRef = useRef<HTMLInputElement>(null);

  const moduleTasks = useMemo(() => tasks.filter((t) => t.kind === moduleTab), [tasks, moduleTab]);
  const activeTask = useMemo(() => {
    const preferred = activeIds[moduleTab];
    return moduleTasks.find((t) => t.id === preferred) ?? moduleTasks[0];
  }, [moduleTasks, activeIds, moduleTab]);

  const setActiveForModule = (mod: DiscoveryModule, id: string) => {
    setActiveIds((prev) => ({ ...prev, [mod]: id }));
  };

  const updateTask = (taskId: string, fn: (cur: DiscoveryTaskSession) => DiscoveryTaskSession) => {
    setTasks((prev) => prev.map((t) => (t.id === taskId ? fn(t) : t)));
  };

  const patchActive = (patch: Partial<DiscoveryTaskSession>) => {
    if (!activeTask) return;
    updateTask(activeTask.id, (cur) => ({ ...cur, ...patch }));
  };

  useEffect(() => {
    const offCrawlEntry = on("crawler:task:entry", (ev: { taskId: string; entry: TaskFlowSummary }) => {
      if (!ev?.taskId || !ev.entry) return;
      updateTask(ev.taskId, (cur) => ({
        ...cur,
        entries: [...cur.entries.filter((e) => e.id !== ev.entry.id), ev.entry].slice(-5000),
      }));
    });
    const offCrawlProg = on("crawler:task:progress", (ev: { taskId: string; progress: CrawlProgress }) => {
      if (!ev?.taskId || !ev.progress) return;
      updateTask(ev.taskId, (cur) => ({ ...cur, crawlProg: ev.progress }));
    });
    const offDiscEntry = on("discovery:task:entry", (ev: { taskId: string; entry: TaskFlowSummary }) => {
      if (!ev?.taskId || !ev.entry) return;
      updateTask(ev.taskId, (cur) => ({
        ...cur,
        entries: [...cur.entries.filter((e) => e.id !== ev.entry.id), ev.entry].slice(-5000),
      }));
    });
    const offDiscProg = on("discovery:task:progress", (ev: { taskId: string; progress: DiscoveryProgress }) => {
      if (!ev?.taskId || !ev.progress) return;
      updateTask(ev.taskId, (cur) => ({ ...cur, discProg: ev.progress }));
    });
    const offProject = on("project:loaded", () => {
      setTasks((prev) =>
        prev.map((t) => ({
          ...t,
          entries: [],
          discHits: [],
          crawlProg: null,
          discProg: null,
          discBusy: false,
          viewer: defaultTaskViewerState(),
        }))
      );
    });
    return () => {
      offCrawlEntry();
      offCrawlProg();
      offDiscEntry();
      offDiscProg();
      offProject();
    };
  }, []);

  const startCrawlRun = async (task: DiscoveryTaskSession) => {
    try {
      updateTask(task.id, (cur) => ({
        ...cur,
        entries: [],
        pane: "results",
        crawlProg: {
          visited: 0,
          queued: 1,
          found: 0,
          current: task.crawlSeedUrl.trim(),
          status: "running",
          mode: task.crawlMode === "passive" ? "passive-history" : task.crawlMode === "browser" ? "browser-cdp" : "http-spider",
        },
        viewer: { ...cur.viewer, selectedId: null },
      }));
      const excludePatterns = task.crawlExcludes.split(",").map((s) => s.trim()).filter(Boolean);
      await api.startCrawlTask(task.id, {
        seedUrl: task.crawlSeedUrl.trim(),
        maxDepth: task.crawlDepth,
        maxPages: task.crawlMaxPages,
        concurrency: task.crawlConcurrency,
        rateLimitMs: task.crawlRateLimitMs,
        autoThrottle: task.crawlAutoThrottle,
        skipStatic: task.crawlSkipStatic,
        parseRobots: task.crawlParseRobots,
        passiveOnly: task.crawlMode === "passive",
        useBrowser: task.crawlMode === "browser",
        excludePatterns,
      });
      notify(
        task.crawlMode === "passive" ? `Analyzing captured endpoints for ${task.name}…` : `${task.name} crawler started.`,
        "ok"
      );
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
  };

  const toggleCrawlPause = async (task: DiscoveryTaskSession) => {
    const nextPaused = task.crawlProg?.status !== "paused";
    const snap = await api.pauseCrawlTask(task.id, nextPaused).catch(() => null);
    if (snap) {
      updateTask(task.id, (cur) => ({ ...cur, crawlProg: snap }));
    }
  };

  const startDiscoveryRun = async (task: DiscoveryTaskSession) => {
    updateTask(task.id, (cur) => ({
      ...cur,
      discBusy: true,
      entries: [],
      discHits: [],
      pane: "results",
      discProg: { running: true, done: 0, total: 0, found: 0, rateLimited: 0, status: "running" },
      viewer: { ...cur.viewer, selectedId: null },
    }));
    try {
      const customPaths = task.discCustomPaths.split(/[\n,]+/).map((p) => p.trim()).filter(Boolean);
      const extensions = task.discExtensions.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
      const hideStatuses = task.discHideStatuses
        .split(/[\s,]+/)
        .map((n) => Number(n.trim()))
        .filter((n) => Number.isFinite(n) && n > 0);
      const hits = await api.runContentDiscoveryTask(task.id, {
        baseUrl: task.discBaseUrl.trim(),
        preset: task.discPreset,
        wordlistPath: task.discWordlistPath || undefined,
        customPaths: customPaths.length ? customPaths : undefined,
        extensions: extensions.length ? extensions : undefined,
        hideStatuses: hideStatuses.length ? hideStatuses : undefined,
        followRedirects: task.discFollowRedirects,
        concurrency: task.discConcurrency,
        rateLimitMs: task.discRateLimitMs,
        autoThrottle: task.discAutoThrottle,
        maxRequests: task.discMaxRequests,
      });
      const entries = await api.getDiscoveryTaskEntries(task.id).catch(() => [] as TaskFlowSummary[]);
      updateTask(task.id, (cur) => ({
        ...cur,
        discHits: hits,
        entries: entries.length > cur.entries.length ? entries : cur.entries,
        discBusy: false,
      }));
      notify(`${task.name} found ${hits.length} path(s).`, hits.length > 0 ? "ok" : "info");
    } catch (e: any) {
      updateTask(task.id, (cur) => ({ ...cur, discBusy: false }));
      notify(String(e?.message ?? e), "error");
    }
  };

  const toggleDiscoveryPause = async (task: DiscoveryTaskSession) => {
    const nextPaused = task.discProg?.status !== "paused";
    const snap = await api.pauseContentDiscoveryTask(task.id, nextPaused).catch(() => null);
    if (snap) {
      updateTask(task.id, (cur) => ({ ...cur, discProg: snap }));
    }
  };

  const isTaskActive = (t: DiscoveryTaskSession) =>
    t.kind === "crawler"
      ? t.crawlProg?.status === "running" || t.crawlProg?.status === "paused"
      : t.discBusy || t.discProg?.status === "running" || t.discProg?.status === "paused";

  const isTaskPaused = (t: DiscoveryTaskSession) =>
    t.kind === "crawler" ? t.crawlProg?.status === "paused" : t.discProg?.status === "paused";

  const tabItems: WorkspaceTabItem[] = moduleTasks.map((t) => {
    const paused = isTaskPaused(t);
    const active = isTaskActive(t);
    const status = t.kind === "crawler" ? t.crawlProg?.status : t.discProg?.status;
    const badge = paused
      ? "paused"
      : t.kind === "discovery" && t.discHits.length > 0
        ? `${t.discHits.length} hits`
        : t.entries.length > 0
          ? `${t.entries.length}`
          : undefined;
    return {
      id: t.id,
      name: t.name,
      group: t.group || undefined,
      dot: active && !paused ? "live" : status === "completed" ? "completed" : status === "stopped" ? "stopped" : undefined,
      badge,
      canClose: moduleTasks.length > 1,
      title: `${t.name}`,
    };
  });

  const handleCloseTask = async (taskId: string) => {
    if (moduleTasks.length <= 1) return;
    const target = tasks.find((t) => t.id === taskId);
    if (target && isTaskActive(target)) {
      const ok = await confirmDialog(`${target.name} is still running. Stop and close tab?`, {
        title: "Stop & Close Task",
        confirmLabel: "Stop & Close",
        danger: true,
      });
      if (!ok) return;
      if (target.kind === "crawler") void api.stopCrawlTask(taskId);
      else void api.stopContentDiscoveryTask(taskId);
    }
    setTasks((prev) => {
      const next = prev.filter((t) => t.id !== taskId);
      if (activeTask?.id === taskId) {
        const replacement = next.find((t) => t.kind === moduleTab);
        if (replacement) setActiveForModule(moduleTab, replacement.id);
      }
      return next;
    });
  };

  const crawlActiveCount = tasks.filter((t) => t.kind === "crawler" && isTaskActive(t)).length;
  const discHitsTotal = tasks.filter((t) => t.kind === "discovery").reduce((sum, t) => sum + t.discHits.length, 0);

  return (
    <div className="split-v" style={{ flex: 1, minHeight: 0, overflow: "hidden" }}>
      <div
        className="toolbar workbench-bar"
        style={{ gap: 8, padding: "6px 14px", borderBottom: "1px solid var(--border)", flexShrink: 0 }}
      >
        <div className="seg-control" role="tablist" aria-label="Discovery module">
          <button
            type="button"
            role="tab"
            aria-selected={moduleTab === "crawler"}
            className={moduleTab === "crawler" ? "active" : ""}
            onClick={() => setModuleTab("crawler")}
          >
            Crawler{crawlActiveCount > 0 ? ` (${crawlActiveCount} active)` : ""}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={moduleTab === "discovery"}
            className={moduleTab === "discovery" ? "active" : ""}
            onClick={() => setModuleTab("discovery")}
          >
            Content Discovery{discHitsTotal > 0 ? ` (${discHitsTotal} hits)` : ""}
          </button>
        </div>

        <span className="grow" />

        {activeTask && (
          <div className="seg-control" role="group" aria-label="Task view mode">
            <button
              type="button"
              className={activeTask.pane === "setup" ? "active" : ""}
              onClick={() => patchActive({ pane: "setup" })}
            >
              Configure
            </button>
            <button
              type="button"
              className={activeTask.pane === "results" ? "active" : ""}
              onClick={() => patchActive({ pane: "results" })}
            >
              Results &amp; Inspector ({activeTask.entries.length})
            </button>
          </div>
        )}
      </div>

      <div
        className="toolbar workbench-bar"
        style={{ padding: "6px 14px", borderBottom: "1px solid var(--border)", gap: 8, flexShrink: 0 }}
      >
        <WorkspaceTabStrip
          tabs={tabItems}
          activeId={activeTask?.id || ""}
          onSelect={(id) => setActiveForModule(moduleTab, id)}
          addLabel={moduleTab === "crawler" ? "+ New Crawler" : "+ New Discovery"}
          addTitle={moduleTab === "crawler" ? "Create independent Crawler tab" : "Create independent Content Discovery tab"}
          onAdd={() => {
            const seq = moduleTab === "crawler" ? crawlSeqRef.current++ : discSeqRef.current++;
            const t = createTaskSession(moduleTab, seq, selectedOrigin);
            setTasks((prev) => [...prev, t]);
            setActiveForModule(moduleTab, t.id);
          }}
          onDuplicate={(id) => {
            const src = tasks.find((t) => t.id === id);
            if (!src) return;
            const seq = src.kind === "crawler" ? crawlSeqRef.current++ : discSeqRef.current++;
            const copy: DiscoveryTaskSession = {
              ...src,
              id: `${src.kind}-${seq}-${Date.now()}`,
              name: `${src.name} (Copy)`,
              pane: "setup",
              popout: false,
              entries: [],
              discHits: [],
              crawlProg: null,
              discProg: null,
              discBusy: false,
              viewer: defaultTaskViewerState(),
            };
            setTasks((prev) => [...prev, copy]);
            setActiveForModule(src.kind, copy.id);
          }}
          onRename={(id, name) => updateTask(id, (cur) => ({ ...cur, name }))}
          onSetGroup={(id, group) => updateTask(id, (cur) => ({ ...cur, group }))}
          onClose={(id) => void handleCloseTask(id)}
        />
      </div>

      {moduleTasks.map((task) => {
        const isVisible = task.id === activeTask?.id;
        const active = isTaskActive(task);
        const paused = isTaskPaused(task);
        return (
          <div
            key={task.id}
            style={{
              display: isVisible ? "flex" : "none",
              flex: 1,
              minHeight: 0,
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            {/* Configure Pane */}
            <div
              className="discovery-scroll-view"
              style={{ display: task.pane === "setup" ? "flex" : "none" }}
            >
              {task.kind === "crawler" ? (
                <section className="discovery-card">
                  <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
                    <b>Target Spider &amp; Passive Route Extractor</b>
                    <span className="grow" />
                    {task.crawlProg?.status && (
                      <span className="pill">
                        {task.crawlProg.status} · {task.crawlProg.visited} visited · {task.crawlProg.found} URLs · {task.crawlProg.mode}
                        {task.crawlProg.rateLimited ? ` · ${task.crawlProg.rateLimited}× 429` : ""}
                      </span>
                    )}
                  </div>

                  <div className="row wrap" style={{ gap: 8 }}>
                    <input
                      className="mono grow"
                      value={task.crawlSeedUrl}
                      onChange={(e) => updateTask(task.id, (c) => ({ ...c, crawlSeedUrl: e.target.value }))}
                      placeholder="https://target.internal/"
                    />
                    {selectedOrigin && `${selectedOrigin}/` !== task.crawlSeedUrl && (
                      <button
                        type="button"
                        onClick={() => updateTask(task.id, (c) => ({ ...c, crawlSeedUrl: `${selectedOrigin}/` }))}
                      >
                        Use Selected Site
                      </button>
                    )}
                    <div className="seg-control" role="group" aria-label="Crawl mode">
                      <button
                        type="button"
                        className={task.crawlMode === "http" ? "active" : ""}
                        onClick={() => updateTask(task.id, (c) => ({ ...c, crawlMode: "http" }))}
                      >
                        HTTP Spider
                      </button>
                      <button
                        type="button"
                        className={task.crawlMode === "browser" ? "active" : ""}
                        onClick={() => updateTask(task.id, (c) => ({ ...c, crawlMode: "browser" }))}
                      >
                        Browser (CDP)
                      </button>
                      <button
                        type="button"
                        className={task.crawlMode === "passive" ? "active" : ""}
                        onClick={() => updateTask(task.id, (c) => ({ ...c, crawlMode: "passive" }))}
                      >
                        Passive Only (0 req)
                      </button>
                    </div>
                    <TaskControlBar
                      active={active}
                      paused={paused}
                      startLabel={task.crawlMode === "passive" ? "Analyze" : "Start Crawl"}
                      disabledStart={!task.crawlSeedUrl.trim()}
                      onStart={() => void startCrawlRun(task)}
                      onPauseToggle={() => void toggleCrawlPause(task)}
                      onStop={() => void api.stopCrawlTask(task.id)}
                    />
                  </div>

                  {task.crawlMode !== "passive" && (
                    <>
                      <div className="row wrap" style={{ gap: 10 }}>
                        <label className="field">
                          Max Depth{" "}
                          <NumberStepper
                            ariaLabel="Max Depth"
                            min={1}
                            max={10}
                            value={task.crawlDepth}
                            onChange={(v) => updateTask(task.id, (c) => ({ ...c, crawlDepth: v }))}
                          />
                        </label>
                        <label className="field">
                          Max Pages{" "}
                          <NumberStepper
                            ariaLabel="Max Pages"
                            min={5}
                            max={1000}
                            step={25}
                            value={task.crawlMaxPages}
                            onChange={(v) => updateTask(task.id, (c) => ({ ...c, crawlMaxPages: v }))}
                          />
                        </label>
                        <label className="field">
                          Concurrency{" "}
                          <NumberStepper
                            ariaLabel="Concurrency"
                            min={1}
                            max={10}
                            value={task.crawlConcurrency}
                            onChange={(v) => updateTask(task.id, (c) => ({ ...c, crawlConcurrency: v }))}
                          />
                        </label>
                        <label className="field">
                          Delay (ms){" "}
                          <NumberStepper
                            ariaLabel="Crawl delay ms"
                            min={0}
                            max={5000}
                            step={50}
                            value={task.crawlRateLimitMs}
                            onChange={(v) => updateTask(task.id, (c) => ({ ...c, crawlRateLimitMs: v }))}
                          />
                        </label>
                        <label className={`check-pill ${task.crawlAutoThrottle ? "checked" : ""}`}>
                          <input
                            type="checkbox"
                            checked={task.crawlAutoThrottle}
                            onChange={(e) => updateTask(task.id, (c) => ({ ...c, crawlAutoThrottle: e.target.checked }))}
                          />
                          <span>Auto-backoff on 429</span>
                        </label>
                        <label className={`check-pill ${task.crawlSkipStatic ? "checked" : ""}`}>
                          <input
                            type="checkbox"
                            checked={task.crawlSkipStatic}
                            onChange={(e) => updateTask(task.id, (c) => ({ ...c, crawlSkipStatic: e.target.checked }))}
                          />
                          <span>Skip media/fonts</span>
                        </label>
                        <label className={`check-pill ${task.crawlParseRobots ? "checked" : ""}`}>
                          <input
                            type="checkbox"
                            checked={task.crawlParseRobots}
                            onChange={(e) => updateTask(task.id, (c) => ({ ...c, crawlParseRobots: e.target.checked }))}
                          />
                          <span>Parse robots/sitemap</span>
                        </label>
                      </div>
                      <label className="field" style={{ width: "100%" }}>
                        <span>Exclude URL Substrings</span>
                        <input
                          className="mono"
                          value={task.crawlExcludes}
                          onChange={(e) => updateTask(task.id, (c) => ({ ...c, crawlExcludes: e.target.value }))}
                          placeholder="/logout, /signout, /delete, billing"
                        />
                      </label>
                    </>
                  )}
                </section>
              ) : (
                <section className="discovery-card">
                  <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
                    <b>Soft-404 Calibrated Content Discovery</b>
                    <span className="grow" />
                    {task.discProg && (active || task.discProg.total > 0) && (
                      <span className="pill mono">
                        {paused ? "paused · " : ""}
                        {task.discProg.done}/{task.discProg.total} probed · {task.discProg.found} hits
                        {task.discProg.rateLimited > 0 ? ` · ${task.discProg.rateLimited}× 429` : ""}
                      </span>
                    )}
                  </div>

                  <div className="row wrap" style={{ gap: 8 }}>
                    <input
                      className="mono grow"
                      value={task.discBaseUrl}
                      onChange={(e) => updateTask(task.id, (c) => ({ ...c, discBaseUrl: e.target.value }))}
                      placeholder="https://target.local/"
                    />
                    {selectedOrigin && `${selectedOrigin}/` !== task.discBaseUrl && (
                      <button
                        type="button"
                        onClick={() => updateTask(task.id, (c) => ({ ...c, discBaseUrl: `${selectedOrigin}/` }))}
                      >
                        Use Selected Site
                      </button>
                    )}
                    <SelectMenu
                      ariaLabel="Content discovery preset"
                      value={task.discPreset}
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
                      onChange={(val) => updateTask(task.id, (c) => ({ ...c, discPreset: val }))}
                    />
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          const paths = await api.loadDiscoveryWordlistFile();
                          if (paths.length > 0) {
                            updateTask(task.id, (c) => ({
                              ...c,
                              discCustomPaths: paths.join("\n"),
                              discWordlistPath: "",
                              discLoadedFileName: `Uploaded (${paths.length} paths)`,
                              discPreset: "file",
                            }));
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
                          const lines = String(ev.target?.result || "")
                            .split(/\r?\n/)
                            .map((l) => l.trim())
                            .filter((l) => l && !l.startsWith("#"));
                          updateTask(task.id, (c) => ({
                            ...c,
                            discCustomPaths: lines.join("\n"),
                            discWordlistPath: "",
                            discLoadedFileName: `${file.name} (${lines.length})`,
                            discPreset: "file",
                          }));
                          notify(`Loaded ${lines.length} paths from ${file.name}.`, "ok");
                        };
                        reader.readAsText(file);
                        e.target.value = "";
                      }}
                    />
                    <button
                      type="button"
                      className={task.discSecListsOpen ? "active" : ""}
                      onClick={() => updateTask(task.id, (c) => ({ ...c, discSecListsOpen: !c.discSecListsOpen }))}
                    >
                      SecLists Library
                    </button>
                    <TaskControlBar
                      active={active}
                      paused={paused}
                      startLabel="Run Discovery"
                      busyLabel="Probing…"
                      disabledStart={!task.discBaseUrl.trim()}
                      onStart={() => void startDiscoveryRun(task)}
                      onPauseToggle={() => void toggleDiscoveryPause(task)}
                      onStop={() => void api.stopContentDiscoveryTask(task.id)}
                    />
                  </div>

                  {(task.discWordlistPath || task.discLoadedFileName) && (
                    <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
                      <span className="pill mono">Wordlist: {task.discWordlistPath || task.discLoadedFileName}</span>
                      <button
                        type="button"
                        onClick={() =>
                          updateTask(task.id, (c) => ({
                            ...c,
                            discWordlistPath: "",
                            discLoadedFileName: "",
                            discPreset: c.discPreset === "file" ? "common" : c.discPreset,
                          }))
                        }
                      >
                        Clear Wordlist
                      </button>
                    </div>
                  )}

                  {task.discSecListsOpen && (
                    <SecListsPicker
                      mode="file-path"
                      defaultFilter="Discovery"
                      onSelectPath={(path, info) => {
                        updateTask(task.id, (c) => ({
                          ...c,
                          discWordlistPath: path,
                          discLoadedFileName: info.relPath,
                          discPreset: "file",
                          discSecListsOpen: false,
                        }));
                        notify(`Selected SecLists wordlist: ${info.relPath}`, "ok");
                      }}
                      onSelectBuiltinDiscoveryPreset={(presetKey) => {
                        updateTask(task.id, (c) => ({
                          ...c,
                          discPreset: presetKey,
                          discWordlistPath: "",
                          discLoadedFileName: "",
                          discSecListsOpen: false,
                        }));
                        notify(`Selected built-in SecLists pack: ${presetKey}`, "ok");
                      }}
                      onLoadLines={(lines, label) => {
                        updateTask(task.id, (c) => ({
                          ...c,
                          discCustomPaths: lines.join("\n"),
                          discWordlistPath: "",
                          discLoadedFileName: `${label} (${lines.length})`,
                          discPreset: "file",
                          discSecListsOpen: false,
                        }));
                        notify(`Loaded ${lines.length} entries from ${label}`, "ok");
                      }}
                      onClose={() => updateTask(task.id, (c) => ({ ...c, discSecListsOpen: false }))}
                    />
                  )}

                  <div className="row wrap" style={{ gap: 10 }}>
                    <label className="field">
                      Concurrency{" "}
                      <NumberStepper
                        ariaLabel="Discovery concurrency"
                        min={1}
                        max={16}
                        value={task.discConcurrency}
                        onChange={(v) => updateTask(task.id, (c) => ({ ...c, discConcurrency: v }))}
                      />
                    </label>
                    <label className="field">
                      Delay (ms){" "}
                      <NumberStepper
                        ariaLabel="Discovery delay ms"
                        min={0}
                        max={5000}
                        step={50}
                        value={task.discRateLimitMs}
                        onChange={(v) => updateTask(task.id, (c) => ({ ...c, discRateLimitMs: v }))}
                      />
                    </label>
                    <label className="field">
                      Max Requests{" "}
                      <NumberStepper
                        ariaLabel="Discovery max requests"
                        min={10}
                        max={20000}
                        step={50}
                        value={task.discMaxRequests}
                        onChange={(v) => updateTask(task.id, (c) => ({ ...c, discMaxRequests: v }))}
                      />
                    </label>
                    <label className={`check-pill ${task.discAutoThrottle ? "checked" : ""}`}>
                      <input
                        type="checkbox"
                        checked={task.discAutoThrottle}
                        onChange={(e) => updateTask(task.id, (c) => ({ ...c, discAutoThrottle: e.target.checked }))}
                      />
                      <span>Auto-backoff on 429</span>
                    </label>
                    <label
                      className={`check-pill ${task.discFollowRedirects ? "checked" : ""}`}
                      title="Resolve canonical apex <-> www redirects before probing"
                    >
                      <input
                        type="checkbox"
                        checked={task.discFollowRedirects}
                        onChange={(e) => updateTask(task.id, (c) => ({ ...c, discFollowRedirects: e.target.checked }))}
                      />
                      <span>Follow same-site redirects</span>
                    </label>
                    <input
                      className="mono"
                      style={{ width: 170 }}
                      value={task.discExtensions}
                      onChange={(e) => updateTask(task.id, (c) => ({ ...c, discExtensions: e.target.value }))}
                      placeholder="Extensions (.bak, .json)"
                    />
                    <input
                      className="mono"
                      style={{ width: 150 }}
                      value={task.discHideStatuses}
                      onChange={(e) => updateTask(task.id, (c) => ({ ...c, discHideStatuses: e.target.value }))}
                      placeholder="Hide status (404, 429)"
                    />
                  </div>

                  <textarea
                    className="mono"
                    rows={2}
                    style={{ minHeight: 54 }}
                    value={task.discCustomPaths}
                    onChange={(e) => updateTask(task.id, (c) => ({ ...c, discCustomPaths: e.target.value }))}
                    placeholder="Extra custom paths (newline or comma-separated: admin/users, internal/metrics)"
                  />
                </section>
              )}
            </div>

            {/* Results Pane — single non-duplicated control bar */}
            <div
              className="split-v"
              style={{
                flex: 1,
                minHeight: 0,
                padding: 10,
                gap: 8,
                overflow: "hidden",
                display: task.pane === "results" ? "flex" : "none",
              }}
            >
              <div className="row wrap" style={{ gap: 8, alignItems: "center", flexShrink: 0 }}>
                {task.kind === "crawler" ? (
                  <>
                    <span className="pill mono">{task.crawlSeedUrl}</span>
                    {task.crawlProg?.status && (
                      <span className="pill">
                        {task.crawlProg.status} · {task.crawlProg.visited} visited · {task.crawlProg.found} URLs ·{" "}
                        {task.crawlProg.mode}
                      </span>
                    )}
                    <span className="grow" />
                    <TaskControlBar
                      active={active}
                      paused={paused}
                      startLabel={task.crawlMode === "passive" ? "Analyze" : "Start Crawl"}
                      disabledStart={!task.crawlSeedUrl.trim()}
                      onStart={() => void startCrawlRun(task)}
                      onPauseToggle={() => void toggleCrawlPause(task)}
                      onStop={() => void api.stopCrawlTask(task.id)}
                    />
                  </>
                ) : (
                  <>
                    <span className="pill mono">{task.discBaseUrl}</span>
                    {task.discProg && (active || task.discProg.total > 0) && (
                      <span className="pill mono">
                        {paused ? "paused · " : `${task.discProg.status} · `}
                        {task.discProg.done}/{task.discProg.total} probed · {task.discProg.found} hits
                      </span>
                    )}
                    <span className="grow" />
                    <TaskControlBar
                      active={active}
                      paused={paused}
                      startLabel="Run Discovery"
                      busyLabel="Probing…"
                      disabledStart={!task.discBaseUrl.trim()}
                      onStart={() => void startDiscoveryRun(task)}
                      onPauseToggle={() => void toggleDiscoveryPause(task)}
                      onStop={() => void api.stopContentDiscoveryTask(task.id)}
                    />
                  </>
                )}
              </div>

              {!task.popout ? (
                <TaskResultsViewer
                  title={`${task.name} — ${task.kind === "crawler" ? "Requests & Extracted Links" : "Probes & Responses"}`}
                  mode={task.kind}
                  entries={task.entries}
                  loadDetail={(id) =>
                    task.kind === "crawler"
                      ? api.getCrawlTaskEntry(task.id, id)
                      : api.getDiscoveryTaskEntry(task.id, id)
                  }
                  viewState={task.viewer}
                  onViewStateChange={(viewer) => updateTask(task.id, (c) => ({ ...c, viewer }))}
                  onPopoutToggle={() => updateTask(task.id, (c) => ({ ...c, popout: true }))}
                  onClear={() => {
                    updateTask(task.id, (c) => ({
                      ...c,
                      entries: [],
                      discHits: [],
                      viewer: { ...c.viewer, selectedId: null },
                    }));
                    if (task.kind === "crawler") void api.clearCrawlTaskLog(task.id);
                    else void api.clearDiscoveryTaskLog(task.id);
                  }}
                />
              ) : (
                <EmptyState icon="external-link" title={`${task.name} is undocked`}>
                  Results &amp; Request/Response inspector are displayed in the floating window.
                  <div className="row" style={{ marginTop: 10 }}>
                    <button
                      type="button"
                      className="primary"
                      onClick={() => updateTask(task.id, (c) => ({ ...c, popout: false }))}
                    >
                      Dock Back Here ↙
                    </button>
                  </div>
                </EmptyState>
              )}
            </div>

            {task.popout && (
              <FloatingToolWindow
                title={`${task.name} — ${task.kind === "crawler" ? "Crawler Results" : "Content Discovery Results"}`}
                icon="search"
                ariaLabel={`${task.name} Window`}
                maximized={task.maximized}
                onMaximizedChange={(maximized) => updateTask(task.id, (c) => ({ ...c, maximized }))}
                subtitle={
                  task.kind === "crawler" ? (
                    <>
                      <span className="pill mono">{task.crawlSeedUrl}</span>
                      {task.crawlProg?.status && (
                        <span className="pill">
                          {task.crawlProg.status} · {task.crawlProg.visited} visited
                        </span>
                      )}
                    </>
                  ) : (
                    <>
                      <span className="pill mono">{task.discBaseUrl}</span>
                      {task.discProg && (active || task.discProg.total > 0) && (
                        <span className="pill mono">
                          {paused ? "paused · " : ""}
                          {task.discProg.done}/{task.discProg.total} probed · {task.discProg.found} hits
                        </span>
                      )}
                    </>
                  )
                }
                headerActions={
                  <TaskControlBar
                    active={active}
                    paused={paused}
                    hideStart
                    onPauseToggle={() =>
                      void (task.kind === "crawler" ? toggleCrawlPause(task) : toggleDiscoveryPause(task))
                    }
                    onStop={() =>
                      void (task.kind === "crawler"
                        ? api.stopCrawlTask(task.id)
                        : api.stopContentDiscoveryTask(task.id))
                    }
                  />
                }
                onDock={() => updateTask(task.id, (c) => ({ ...c, popout: false, pane: "results" }))}
                onClose={() => updateTask(task.id, (c) => ({ ...c, popout: false }))}
              >
                <TaskResultsViewer
                  title={`${task.name} — Live Requests`}
                  mode={task.kind}
                  entries={task.entries}
                  loadDetail={(id) =>
                    task.kind === "crawler"
                      ? api.getCrawlTaskEntry(task.id, id)
                      : api.getDiscoveryTaskEntry(task.id, id)
                  }
                  viewState={task.viewer}
                  onViewStateChange={(viewer) => updateTask(task.id, (c) => ({ ...c, viewer }))}
                  isPopout
                  onClear={() => {
                    updateTask(task.id, (c) => ({
                      ...c,
                      entries: [],
                      discHits: [],
                      viewer: { ...c.viewer, selectedId: null },
                    }));
                    if (task.kind === "crawler") void api.clearCrawlTaskLog(task.id);
                    else void api.clearDiscoveryTaskLog(task.id);
                  }}
                />
              </FloatingToolWindow>
            )}
          </div>
        );
      })}
    </div>
  );
}
