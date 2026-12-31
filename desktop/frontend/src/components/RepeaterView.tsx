import WorkspaceTabBar from "./WorkspaceTabBar";
import { EDITOR_RESET_EVENT } from "../lib/editorSettings";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { api, copyText, DiffResult, FlowView, on, RedirectPolicy, RepeaterSendSummary, RepeaterTab } from "../lib/api";
import RawMessage from "./RawMessage";
import DiffLines from "./DiffLines";
import RequestInspector from "./RequestInspector";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import Tooltip from "./Tooltip";
import RepeaterRacePanel, { RaceResultItem } from "./RepeaterRacePanel";
import {
  analyzeContentLength,
  applyAutoContentLength,
  buildRequestUrl,
  convertBodyFormat,
  convertHttpMethod,
  requestToCurl,
  requestToFetch,
  requestToGo,
  requestToPython,
  setRequestHttpVersion,
} from "../lib/httpMessage";
import { notify } from "../lib/toast";
import { confirmDialog, promptDialog } from "../lib/dialogs";
import { isTypingTarget } from "../lib/shortcuts";
import { useWorkbenchActions } from "../lib/workbenchActions";

interface LocalTab {
  id: number;
  name: string;
  scheme: string;
  host: string;
  raw: string;
  rawBase64?: string;
  isBinary?: boolean;
  response: FlowView | null;
  prevResponse: FlowView | null;
  sending: boolean;
  group: string;
  notes: string;
  protocol: string;
  followRedirects: boolean;
  redirectPolicy: RedirectPolicy;
  maxRedirects: number;
  preserveCL: boolean;
}

const VALID_REDIRECT_POLICIES = new Set<RedirectPolicy>(["never", "same-site", "in-scope", "always"]);

function normalizeRedirectPolicy(policy?: string, follow?: boolean): RedirectPolicy {
  const clean = (policy || "").trim().toLowerCase() as RedirectPolicy;
  if (VALID_REDIRECT_POLICIES.has(clean)) return clean;
  return follow ? "always" : "never";
}

function splitRawBody(raw: string): string {
  const crlf = raw.indexOf("\r\n\r\n");
  if (crlf >= 0) return raw.slice(crlf + 4);
  const lf = raw.indexOf("\n\n");
  if (lf >= 0) return raw.slice(lf + 2);
  return "";
}

function findHeaderCI(headers: Record<string, string> | undefined, name: string): string {
  if (!headers) return "";
  const low = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === low) return v;
  }
  return "";
}

function isRedirectResponse(resp: FlowView | null | undefined): boolean {
  if (!resp || resp.error) return false;
  if (![301, 302, 303, 307, 308].includes(resp.statusCode)) return false;
  return findHeaderCI(resp.respHeaders, "location").trim() !== "";
}

interface Props {
  pending: (number | RepeaterTab)[];
  clearPending: () => void;
  isVisible: boolean;
  onWorkspaceChange: (tabs: RepeaterTab[]) => void;
  onSendToIntruder?: (flow: FlowView) => void;
  onSendToScanner?: (flows: FlowView | FlowView[]) => void;
}

const GROUP_COLORS: Record<string, string> = {
  Default: "var(--ctp-overlay2, #8b92a0)",
  "Race Test": "var(--ctp-peach, #e05d26)",
  "Auth Flow": "var(--ctp-blue, #0071e3)",
  Exploit: "var(--ctp-red, #dc2626)",
  Bypass: "var(--ctp-yellow, #d97706)",
  General: "var(--ctp-green, #16a34a)",
};

function getGroupColor(group: string): string {
  return GROUP_COLORS[group] || "var(--ctp-peach, #e05d26)";
}

function requestHost(raw: string): string | null {
  const match = raw.match(/^Host:\s*([^\r\n]+)/im);
  return match?.[1].trim() || null;
}

function syncRequestHostHeader(raw: string, oldTargetHost: string, nextTargetHost: string): string {
  const cleaned = nextTargetHost.trim();
  if (!cleaned) return raw;
  const currentHdr = requestHost(raw);
  // Keep Host header synced with Target when it wasn't intentionally overridden.
  if (currentHdr && oldTargetHost.trim() && currentHdr.toLowerCase() !== oldTargetHost.trim().toLowerCase()) {
    return raw;
  }
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  if (/^Host:\s*[^\r\n]*/im.test(raw)) {
    return raw.replace(/^(Host:\s*)[^\r\n]*/im, `$1${cleaned}`);
  }
  const firstBreak = raw.indexOf(eol);
  if (firstBreak < 0) return raw;
  return raw.slice(0, firstBreak) + eol + `Host: ${cleaned}` + raw.slice(firstBreak);
}

export default function RepeaterView({ pending, clearPending, isVisible, onWorkspaceChange, onSendToIntruder, onSendToScanner }: Props) {
  const actions = useWorkbenchActions();
  const [tabs, setTabs] = useState<LocalTab[]>([]);
  const [active, setActive] = useState<number | null>(null);
  const [closedTabs, setClosedTabs] = useState<LocalTab[]>([]);
  const [activeGroup, setActiveGroup] = useState<string>("All");
  const [groups, setGroups] = useState<string[]>(() => {
    try {
      const saved = localStorage.getItem("vexar.repeater.groups");
      if (saved) return JSON.parse(saved);
    } catch {}
    return ["Default", "Race Test"];
  });

  const [showPreviousResponse, setShowPreviousResponse] = useState(false);
  const [requestWrap, setRequestWrap] = useState<boolean>();
  const [responseWrap, setResponseWrap] = useState<boolean>();
  useEffect(() => {
    const resetWrap = () => {
      setRequestWrap(undefined);
      setResponseWrap(undefined);
    };
    window.addEventListener(EDITOR_RESET_EVENT, resetWrap);
    return () => window.removeEventListener(EDITOR_RESET_EVENT, resetWrap);
  }, []);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [sendSummaries, setSendSummaries] = useState<RepeaterSendSummary[]>([]);
  const [sendPageOffset, setSendPageOffset] = useState(-1);
  const [sendTotal, setSendTotal] = useState(0);
  const [sendShownOffset, setSendShownOffset] = useState(0);
  const [selectedSendIndex, setSelectedSendIndex] = useState<number | null>(null);
  const [selectedSend, setSelectedSend] = useState<FlowView | null>(null);
  const [historyVersion, setHistoryVersion] = useState(0);
  const sendSelectionSeq = useRef(0);
  const sendSelectionTab = useRef<number | null>(null);

  // Race condition testing state
  const [raceResults, setRaceResults] = useState<RaceResultItem[] | null>(null);
  const [groupResultMode, setGroupResultMode] = useState<"parallel" | "sequence" | "single_packet" | "last_byte_h1">("parallel");
  const [raceBusy, setRaceBusy] = useState(false);
  const [sendMenuOpen, setSendMenuOpen] = useState(false);
  const sendMenuRef = useRef<HTMLDivElement>(null);
  const sendBtnRef = useRef<HTMLButtonElement>(null);
  const [sendMenuPos, setSendMenuPos] = useState({ x: 0, y: 0 });
  const [actionsMenuOpen, setActionsMenuOpen] = useState(false);
  const actionsBtnRef = useRef<HTMLButtonElement>(null);
  const [actionsMenuPos, setActionsMenuPos] = useState({ x: 0, y: 0 });
  const [selectedHopIdx, setSelectedHopIdx] = useState<number | null>(null);

  // Tab & Group Context Menu state
  const tabsPicker = useRef<HTMLDialogElement>(null);
  const tabSearchInput = useRef<HTMLInputElement>(null);
  const [tabSearch, setTabSearch] = useState("");
  const [moveDestination, setMoveDestination] = useState("");
  const [markedTabs, setMarkedTabs] = useState<Set<number>>(() => new Set());
  const selectionAnchor = useRef<number | null>(null);
  const [tabCtx, setTabCtx] = useState<{ x: number; y: number; tab: LocalTab } | null>(null);
  const [groupCtx, setGroupCtx] = useState<{ x: number; y: number; group: string } | null>(null);

  // Position portals safely within viewport bounds
  const posMenu = (btn: HTMLButtonElement | null, w: number) => {
    const r = btn?.getBoundingClientRect();
    return r ? { x: Math.max(8, Math.min(r.left, window.innerWidth - w)), y: Math.min(r.bottom + 4, window.innerHeight - 280) } : null;
  };
  useLayoutEffect(() => {
    const p = sendMenuOpen ? posMenu(sendBtnRef.current, 332) : null;
    if (p) setSendMenuPos(p);
  }, [sendMenuOpen]);
  useLayoutEffect(() => {
    const p = actionsMenuOpen ? posMenu(actionsBtnRef.current, 260) : null;
    if (p) setActionsMenuPos(p);
  }, [actionsMenuOpen]);

  useEffect(() => {
    if (!sendMenuOpen) return;
    const handleClick = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (target && sendBtnRef.current?.contains(target)) {
        return;
      }
      if (sendMenuRef.current && target && !sendMenuRef.current.contains(target)) {
        setSendMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSendMenuOpen(false);
      }
    };
    const timer = setTimeout(() => {
      window.addEventListener("mousedown", handleClick);
    }, 20);
    window.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("mousedown", handleClick);
      window.removeEventListener("keydown", onKey);
    };
  }, [sendMenuOpen]);

  // Tab renaming
  const [editingTabId, setEditingTabId] = useState<number | null>(null);
  const [editingName, setEditingName] = useState("");

  const saveGroups = (g: string[]) => {
    setGroups(g);
    try {
      localStorage.setItem("vexar.repeater.groups", JSON.stringify(g));
    } catch {}
  };

  useEffect(() => {
    onWorkspaceChange(
      tabs.map(({ id, name, scheme, host, raw, group, notes, protocol, redirectPolicy, maxRedirects, preserveCL }) => ({
        id,
        name,
        scheme,
        host,
        raw,
        group,
        notes,
        protocol,
        followRedirects: redirectPolicy !== "never",
        redirectPolicy,
        maxRedirects,
        preserveCL,
      }))
    );
  }, [tabs, onWorkspaceChange]);

  const saveTabConfig = (t: LocalTab) =>
    api.repeaterUpdateConfig(t.id, t.name, t.group, t.notes, t.protocol || "auto", t.redirectPolicy, t.maxRedirects, t.preserveCL).catch(() => {});

  const lastAutosavedRef = useRef<{ id: number; key: string } | null>(null);
  const pendingTabRef = useRef<LocalTab | null>(null);
  useEffect(() => {
    const activeTab = tabs.find((t) => t.id === active);
    const prev = pendingTabRef.current;
    // Flush the previous tab's unsaved edits before switching away.
    if (prev && prev.id !== active && !prev.sending) {
      const prevKey = `${prev.scheme}|${prev.host}|${prev.raw}|${prev.name}|${prev.group}|${prev.notes}|${prev.protocol}|${prev.redirectPolicy}|${prev.maxRedirects}|${prev.preserveCL}`;
      if (!lastAutosavedRef.current || lastAutosavedRef.current.id !== prev.id || lastAutosavedRef.current.key !== prevKey) {
        if (!prev.isBinary) {
          void api.repeaterUpdate(prev.id, prev.scheme, prev.host, prev.raw).catch(() => {});
        }
        void saveTabConfig(prev);
        lastAutosavedRef.current = { id: prev.id, key: prevKey };
      }
    }
    pendingTabRef.current = activeTab ?? null;
    if (!activeTab || activeTab.sending) return;
    const key = `${activeTab.scheme}|${activeTab.host}|${activeTab.raw}|${activeTab.name}|${activeTab.group}|${activeTab.notes}|${activeTab.protocol}|${activeTab.redirectPolicy}|${activeTab.maxRedirects}|${activeTab.preserveCL}`;
    const timer = window.setTimeout(() => {
      if (!activeTab.isBinary) {
        void api.repeaterUpdate(activeTab.id, activeTab.scheme, activeTab.host, activeTab.raw).catch(() => {});
      }
      void saveTabConfig(activeTab);
      lastAutosavedRef.current = { id: activeTab.id, key };
    }, 450);
    return () => window.clearTimeout(timer);
  }, [active, tabs]);

  const toLocalTab = (t: RepeaterTab & { response?: FlowView | null; prevResponse?: FlowView | null }, fallbackGroup = "Default"): LocalTab => {
    const policy = normalizeRedirectPolicy(t.redirectPolicy, t.followRedirects);
    return {
      id: t.id,
      name: t.name,
      scheme: t.scheme,
      host: t.host,
      raw: t.raw,
      rawBase64: t.rawBase64,
      isBinary: t.isBinary,
      group: t.group || fallbackGroup,
      response: t.response ?? null,
      prevResponse: t.prevResponse ?? null,
      sending: false,
      notes: t.notes || "",
      protocol: t.protocol || "auto",
      followRedirects: policy !== "never",
      redirectPolicy: policy,
      maxRedirects: t.maxRedirects && t.maxRedirects > 0 ? t.maxRedirects : 10,
      preserveCL: Boolean(t.preserveCL),
    };
  };

  useEffect(() => {
    const loadWorkspace = () => {
    api.getRepeaterWorkspace().then((loaded) => {
      const restored: LocalTab[] = loaded.map((t) => toLocalTab(t));
      setTabs(restored);
      setSelectedSendIndex(null);
      setSelectedSend(null);
      setHistoryVersion((v) => v + 1);
      setActive(restored.length ? restored[restored.length - 1].id : null);
      setRaceResults(null);
      setGroups((prev) => {
        const next = [...new Set([...prev, ...restored.map((t) => t.group)])];
        try { localStorage.setItem("vexar.repeater.groups", JSON.stringify(next)); } catch {}
        return next;
      });
    }).catch((e) => notify(`Could not restore Repeater tabs: ${e?.message ?? e}`, "error"));
    };
    loadWorkspace();
    const offProj = on("project:loaded", loadWorkspace);
    const offWs = on("repeater:workspace-changed", loadWorkspace);
    return () => { offProj(); offWs(); };
  }, []);

  useEffect(() => on("repeater:mcp-changed", (id: number) => {
    api.getRepeaterWorkspace().then((loaded) => {
      const changed = loaded.find((t) => t.id === id);
      if (!changed) return;
      const next = toLocalTab(changed);
      setTabs((prev) => prev.some((t) => t.id === id)
        ? prev.map((t) => t.id === id ? next : t) : [...prev, next]);
      setGroups((prev) => prev.includes(next.group) ? prev : [...prev, next.group]);
    }).catch((e) => notify(`Could not refresh Repeater tab: ${e?.message ?? e}`, "error"));
  }), []);

  useEffect(() => {
    if (pending.length === 0) return;
    (async () => {
      try {
        const created: LocalTab[] = [];
        let refreshNeeded = false;
        const grp = activeGroup === "All" ? "Default" : activeGroup;
        for (const item of pending) {
          if (typeof item !== "number") {
            created.push(toLocalTab(item, grp));
            continue;
          }
          if (item <= 0) {
            refreshNeeded = true;
            continue;
          }
          const t: RepeaterTab = await api.repeaterFromFlow(item);
          created.push(toLocalTab(t, grp));
        }
        if (created.length) {
          setTabs((prev) => {
            const next = [...prev];
            for (const c of created) {
              if (!next.some((x) => x.id === c.id)) next.push(c);
            }
            return next;
          });
          setActive(created[created.length - 1].id);
        }
        if (refreshNeeded && created.length === 0) {
          const loaded = await api.getRepeaterWorkspace();
          const refreshed = loaded.map((t) => toLocalTab(t));
          setTabs(refreshed);
          if (refreshed.length) setActive(refreshed[refreshed.length - 1].id);
        }
      } catch (e: any) {
        notify(`Could not open in Repeater: ${e?.message ?? e}`, "error");
      } finally {
        clearPending();
      }
    })();
  }, [pending, clearPending, activeGroup]);

  const newTab = async (targetGroup?: string) => {
    try {
      const t = await api.repeaterNewTab(
        "https",
        "example.com",
        "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: */*\r\n\r\n"
      );
      const grp = targetGroup || (activeGroup === "All" ? "Default" : activeGroup);
      const lt = toLocalTab(t, grp);
      lt.group = grp;
      void api.repeaterUpdateConfig(lt.id, lt.name, lt.group, lt.notes, lt.protocol, lt.redirectPolicy, lt.maxRedirects, lt.preserveCL).catch(() => {});
      setTabs((prev) => [...prev, lt]);
      setActive(t.id);
    } catch (e: any) {
      notify(`Could not create tab: ${e?.message ?? e}`, "error");
    }
  };

  const patch = (id: number, p: Partial<LocalTab>) =>
    setTabs((prev) => prev.map((t) => (t.id === id ? { ...t, ...p } : t)));

  const recordClosedTabs = (closing: LocalTab[]) => {
    if (closing.length === 0) return;
    setClosedTabs((prev) => [...prev, ...closing].slice(-15));
  };

  const close = (id: number) => {
    api.repeaterAbort(id);
    api.repeaterClose(id);
    let nextActive: number | null | undefined;
    let closedItem: LocalTab | undefined;
    setTabs((prev) => {
      const idx = prev.findIndex((t) => t.id === id);
      closedItem = idx >= 0 ? prev[idx] : undefined;
      const remaining = prev.filter((t) => t.id !== id);
      if (active === id) {
        const fallback = remaining[Math.min(Math.max(idx, 0), remaining.length - 1)] ?? null;
        nextActive = fallback ? fallback.id : null;
      }
      return remaining;
    });
    if (closedItem) recordClosedTabs([closedItem]);
    if (nextActive !== undefined) setActive(nextActive);
  };

  const reopenClosedTab = async () => {
    const last = closedTabs[closedTabs.length - 1];
    if (!last) return;
    try {
      const createdRaw = await api.repeaterNewTab(last.scheme, last.host, last.raw);
      const { name, group, notes, protocol, followRedirects, redirectPolicy, maxRedirects, preserveCL, response, prevResponse } = last;
      const restored: LocalTab = { ...toLocalTab(createdRaw, group), name, group, notes, protocol, followRedirects, redirectPolicy, maxRedirects, preserveCL, response, prevResponse };
      await saveTabConfig(restored);
      setClosedTabs((prev) => prev.slice(0, -1));
      setTabs((prev) => [...prev, restored]);
      setActive(restored.id);
      notify(`Reopened tab "${restored.name}".`, "ok");
    } catch (e: any) {
      notify(`Could not reopen tab: ${e?.message ?? e}`, "error");
    }
  };

  const [showDiff, setShowDiff] = useState(false);
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [diffCaption, setDiffCaption] = useState("previous vs latest response");

  const syncHttpVersion = (id: number, scheme: string, host: string, raw: string, isBin: boolean, protoMode: string, respProto?: string) => {
    if (isBin || protoMode === "raw" || !respProto) return raw;
    const ver = protoMode === "http2" || (protoMode === "auto" && respProto.startsWith("HTTP/2")) ? "HTTP/2" : "HTTP/1.1";
    const synced = setRequestHttpVersion(raw, ver);
    if (synced !== raw) void api.repeaterUpdate(id, scheme, host, synced).catch(() => {});
    return synced;
  };

  const runTabSend = async (t: LocalTab, errLabel: string, exec: (outgoing: string) => Promise<void>) => {
    setShowPreviousResponse(false);
    setSelectedHopIdx(null);
    if (active === t.id) { sendSelectionSeq.current++; setSelectedSendIndex(null); setSelectedSend(null); }
    const outgoing = t.preserveCL ? t.raw : applyAutoContentLength(t.raw);
    if (outgoing !== t.raw) patch(t.id, { raw: outgoing });
    patch(t.id, { sending: true });
    try {
      await api.repeaterUpdate(t.id, t.scheme, t.host, outgoing);
      await saveTabConfig(t);
      await exec(outgoing);
    } catch (e: any) {
      patch(t.id, { sending: false });
      notify(`${errLabel}: ${e?.message ?? e}`, "error");
    }
  };

  const send = (t: LocalTab) =>
    runTabSend(t, "Repeater send failed", async (outgoingRaw) => {
      const resp = await api.repeaterSendConfigured(t.id, t.protocol || "auto", t.redirectPolicy, t.maxRedirects, t.preserveCL);
      const syncedRaw = syncHttpVersion(t.id, t.scheme, t.host, outgoingRaw, Boolean(t.isBinary), t.protocol || "auto", resp.proto);
      patch(t.id, { raw: syncedRaw, prevResponse: t.response, response: resp, sending: false });
    });

  const followRedirect = (t: LocalTab) =>
    runTabSend(t, "Follow redirect failed", async () => {
      const res = await api.repeaterFollowRedirect(t.id);
      const nextTabRaw = syncHttpVersion(t.id, res.tab.scheme, res.tab.host, res.tab.raw, Boolean(res.tab.isBinary), t.protocol || "auto", res.response?.proto);
      patch(t.id, {
        scheme: res.tab.scheme,
        host: res.tab.host,
        raw: nextTabRaw,
        rawBase64: res.tab.rawBase64,
        isBinary: res.tab.isBinary,
        prevResponse: t.response,
        response: res.response,
        sending: false,
      });
    });

  // Group execution: concurrent or sequential requests.
  const sendGroupMode = async (
    mode: "parallel" | "sequence" | "single_packet" | "last_byte_h1",
    targetGroupName?: string,
    forceAll = false
  ) => {
    setSendMenuOpen(false);
    let targetGroup = targetGroupName || (activeGroup !== "All" ? activeGroup : cur?.group || "Default");
    let groupTabs: LocalTab[] = [];

    if (forceAll) {
      groupTabs = [...tabs];
    } else {
      groupTabs = tabs.filter((t) => t.group === targetGroup);
      if (groupTabs.length === 0 && cur) {
        groupTabs = [cur];
      }
    }

    if (groupTabs.length === 0) {
      notify("No tabs found to send.", "warn");
      return;
    }

    setRaceBusy(true);
    const modeLabel = forceAll
      ? `Parallel Across All Tabs (${groupTabs.length})`
      : mode === "single_packet"
      ? `Single-Packet HTTP/2 Attack [${targetGroup}]`
      : mode === "last_byte_h1"
      ? `HTTP/1.1 Last-Byte Sync [${targetGroup}]`
      : mode === "parallel"
      ? `Parallel Threads [${targetGroup}]`
      : `Sequential Execution [${targetGroup}]`;

    notify(`Dispatching ${groupTabs.length} requests via ${modeLabel}…`, "ok");

    try {
      for (const t of groupTabs) {
        const outgoing = t.preserveCL ? t.raw : applyAutoContentLength(t.raw);
        if (outgoing !== t.raw) patch(t.id, { raw: outgoing });
        await api.repeaterUpdate(t.id, t.scheme, t.host, outgoing);
        await saveTabConfig(t);
        patch(t.id, { sending: true });
      }
      const ids = groupTabs.map((t) => t.id);
      const results = await api.repeaterSendGroupMode(ids, mode);

      const raceList: RaceResultItem[] = [];
      results.forEach((f, idx) => {
        const tab = groupTabs[idx];
        if (f) {
          patch(tab.id, { prevResponse: tab.response, response: f, sending: false });
          raceList.push({
            tabId: tab.id,
            tabName: tab.name,
            method: f.method,
            path: f.path,
            statusCode: f.statusCode,
            durationMs: f.durationMs,
            length: f.respLength,
            proto: f.proto,
            altSvcH3: f.altSvcH3,
            flow: f,
          });
        } else {
          patch(tab.id, { sending: false });
        }
      });

      setRaceResults(raceList);
      setGroupResultMode(mode);
      notify(`${modeLabel} completed across ${raceList.length} requests.`, "ok");
    } catch (e: any) {
      notify(`Group send failed: ${e?.message ?? e}`, "error");
      groupTabs.forEach((t) => patch(t.id, { sending: false }));
    } finally {
      setRaceBusy(false);
    }
  };

  const cloneTabConfig = async (t: LocalTab, grp: string, name: string, notes: string) => {
    const item = toLocalTab(await api.repeaterNewTab(t.scheme, t.host, t.raw), grp);
    Object.assign(item, { name, group: grp, notes, protocol: t.protocol, followRedirects: t.followRedirects, redirectPolicy: t.redirectPolicy, maxRedirects: t.maxRedirects, preserveCL: t.preserveCL });
    void api.repeaterUpdateConfig(item.id, item.name, item.group, item.notes, item.protocol, item.redirectPolicy, item.maxRedirects, item.preserveCL).catch(() => {});
    return item;
  };

  const duplicateTab = async (t: LocalTab, targetGroup?: string, count = 1) => {
    const grp = targetGroup || t.group;
    try {
      if (count <= 1) {
        const created = await cloneTabConfig(t, grp, `${t.name} (copy)`, t.notes);
        setTabs((prev) => [...prev, created]);
        setActive(created.id);
        notify(`Duplicated tab "${t.name}" into group "${grp}".`, "ok");
      } else {
        await batchDuplicateForRace(t, count);
      }
    } catch (e: any) {
      notify(`Could not duplicate tab: ${e?.message ?? e}`, "error");
    }
  };

  const duplicateTabWithPrompt = async (t: LocalTab) => {
    const input = await promptDialog("How many duplicates? (1 for single copy, or enter a number for batch)", "1", { title: "Duplicate Tab" });
    if (input === null) return;
    const n = parseInt(input.trim(), 10);
    if (!n || n < 1) return;
    await duplicateTab(t, undefined, n);
  };

  const batchDuplicateForRace = async (t: LocalTab, count: number) => {
    const raceGroup = t.group === "Default" ? "Race Test" : t.group;
    if (!groups.includes(raceGroup)) saveGroups([...groups, raceGroup]);
    if (t.group === "Default") patch(t.id, { group: raceGroup });
    const created: LocalTab[] = [];
    for (let i = 1; i <= count; i++) created.push(await cloneTabConfig(t, raceGroup, `${t.name} #${i + 1}`, ""));
    setTabs((prev) => [...prev, ...created]);
    notify(`Created ${count} duplicate tabs in group "${raceGroup}".`, "ok");
  };

  const closeOtherTabs = (keepId: number) => {
    const closing = tabs.filter((t) => t.id !== keepId);
    if (closing.length === 0) return;
    closing.forEach((t) => {
      api.repeaterAbort(t.id);
      api.repeaterClose(t.id);
    });
    recordClosedTabs(closing);
    setTabs((prev) => prev.filter((t) => t.id === keepId));
    setActive(keepId);
    notify(`Closed ${closing.length} other tabs`, "info");
  };

  const closeTabsBySide = (anchorId: number, side: "left" | "right") => {
    const anchorIdx = visibleTabs.findIndex((t) => t.id === anchorId);
    if (anchorIdx < 0) return;
    const closing = side === "left" ? visibleTabs.slice(0, anchorIdx) : visibleTabs.slice(anchorIdx + 1);
    if (closing.length === 0) return;
    const closingIds = new Set(closing.map((t) => t.id));
    closing.forEach((t) => {
      api.repeaterAbort(t.id);
      api.repeaterClose(t.id);
    });
    recordClosedTabs(closing);
    setTabs((prev) => prev.filter((t) => !closingIds.has(t.id)));
    if (active !== null && closingIds.has(active)) {
      setActive(anchorId);
    }
    notify(`Closed ${closing.length} tab${closing.length === 1 ? "" : "s"} to the ${side}.`, "info");
  };

  const moveTabsToGroup = (ids: number[], group: string) => {
    const moving = new Set(ids);
    const changed = tabs.filter((tab) => moving.has(tab.id) && tab.group !== group);
    if (!changed.length) return;
    setTabs((prev) => prev.map((tab) => moving.has(tab.id) ? { ...tab, group } : tab));
    changed.forEach((tab) => void saveTabConfig({ ...tab, group }));
    if (activeGroup !== "All") {
      setActiveGroup(group);
      if (!active || !moving.has(active)) setActive(changed[0].id);
      setShowDiff(false);
    }
    setMarkedTabs(new Set());
    selectionAnchor.current = null;
  };

  const createNewGroup = async (ids: number[] = []) => {
    const name = await promptDialog("Group name", "", { title: "New Tab Group", confirmLabel: "Create" });
    const trimmed = name?.trim();
    if (!trimmed) return;
    if (trimmed.toLowerCase() === "all") {
      notify('Choose a name other than "All", which is reserved for the tab filter.', "warn");
      return;
    }
    if (!groups.includes(trimmed)) saveGroups([...groups, trimmed]);
    if (ids.length) moveTabsToGroup(ids, trimmed);
    else {
      setActiveGroup(trimmed);
      setActive(tabs.find((tab) => tab.group === trimmed)?.id ?? null);
      setShowDiff(false);
    }
    notify(`Group "${trimmed}" ready.`, "ok");
  };

  const closeGroupTabs = async (groupName: string) => {
    const toClose = tabs.filter((t) => t.group === groupName);
    if (toClose.length === 0) return;
    if (!(await confirmDialog(`Close all ${toClose.length} tab(s) in group "${groupName}"?`, { title: "Close Group", confirmLabel: "Close Tabs", danger: true }))) {
      return;
    }
    toClose.forEach((t) => {
      api.repeaterAbort(t.id);
      api.repeaterClose(t.id);
    });
    recordClosedTabs(toClose);
    const remaining = tabs.filter((t) => t.group !== groupName);
    setTabs(remaining);
    if (cur && cur.group === groupName) {
      setActive(remaining.length > 0 ? remaining[remaining.length - 1].id : null);
    }
    notify(`Closed ${toClose.length} tabs in group "${groupName}".`, "info");
  };

  const deleteGroup = async (groupName: string) => {
    const toClose = tabs.filter((t) => t.group === groupName);
    if (!(await confirmDialog(`Delete group "${groupName}"${toClose.length > 0 ? ` and close its ${toClose.length} tab(s)` : ""}?`, { title: "Delete Group", confirmLabel: "Delete", danger: true }))) {
      return;
    }
    toClose.forEach((t) => {
      api.repeaterAbort(t.id);
      api.repeaterClose(t.id);
    });
    recordClosedTabs(toClose);
    const remaining = tabs.filter((t) => t.group !== groupName);
    setTabs(remaining);
    if (cur && cur.group === groupName) {
      setActive(remaining.length > 0 ? remaining[remaining.length - 1].id : null);
    }
    saveGroups(groups.filter((g) => g !== groupName));
    if (activeGroup === groupName) setActiveGroup("All");
    notify(`Group "${groupName}" removed.`, "info");
  };

  const abortSending = () => {
    if (!raceBusy && cur?.sending) {
      api.repeaterAbort(cur.id);
      patch(cur.id, { sending: false });
      notify(`Cancelled request in "${cur.name}".`, "warn");
      return;
    }
    setRaceBusy(false);
    api.repeaterAbortAll();
    tabs.forEach((t) => {
      if (t.sending) patch(t.id, { sending: false });
    });
    notify("Execution aborted by operator.", "warn");
  };

  const cur = tabs.find((t) => t.id === active) ?? null;
  useEffect(() => {
    sendSelectionSeq.current++;
    sendSelectionTab.current = null;
    setSelectedSendIndex(null);
    setSelectedSend(null);
    setSelectedHopIdx(null);
    setSendPageOffset(-1);
  }, [active]);
  useEffect(() => {
    if (active === null) { setSendSummaries([]); setSendTotal(0); return; }
    let live = true;
    api.getRepeaterSendPage(active, sendPageOffset, 50).then((page) => { if (live) { setSendSummaries(page.summaries); setSendTotal(page.total); setSendShownOffset(page.offset); } }).catch(() => { if (live) { setSendSummaries([]); setSendTotal(0); } });
    return () => { live = false; };
  }, [active, cur?.response?.id, historyVersion, sendPageOffset]);
  const viewingHistory = selectedSendIndex !== null && sendSelectionTab.current === cur?.id;
  const displayedResponse = (viewingHistory ? selectedSend : null) ?? (cur && showPreviousResponse && cur.prevResponse ? cur.prevResponse : cur?.response);
  const chooseSend = async (tabId: number, index: number | null) => {
    const seq = ++sendSelectionSeq.current;
    sendSelectionTab.current = index === null ? null : tabId;
    setSelectedSendIndex(index);
    setSelectedSend(null);
    if (index === null) return;
    try {
      const flow = await api.getRepeaterSend(tabId, index);
      if (seq === sendSelectionSeq.current) setSelectedSend(flow);
    } catch (e: any) {
      if (seq === sendSelectionSeq.current) {
        setSelectedSendIndex(null);
        notify(`Could not load send: ${e?.message ?? e}`, "error");
      }
    }
  };
  const previousToggle = !viewingHistory && cur?.prevResponse ? (
    <button
      type="button"
      className="msg-btn"
      aria-pressed={showPreviousResponse}
      onClick={() => {
        setSelectedHopIdx(null);
        setShowPreviousResponse((v) => !v);
      }}
      title="Switch between Latest and Previous response"
    >
      {showPreviousResponse ? "Previous" : "Latest"}
    </button>
  ) : null;
  const redirectChain = displayedResponse?.redirectChain ?? [];
  const inspectedHop =
    selectedHopIdx !== null && selectedHopIdx >= 0 && selectedHopIdx < redirectChain.length
      ? redirectChain[selectedHopIdx]
      : null;
  const effectiveProto = inspectedHop?.proto || displayedResponse?.proto || "";
  const effectiveStatus = inspectedHop ? inspectedHop.statusCode : displayedResponse?.statusCode ?? 0;
  const effectiveDuration = inspectedHop ? inspectedHop.durationMs : displayedResponse?.durationMs ?? 0;
  const effectiveRespLength = inspectedHop
    ? (inspectedHop.respRaw ? inspectedHop.respRaw.length : 0)
    : displayedResponse?.respLength ?? 0;
  const effectiveRespHeaders = inspectedHop?.respHeaders
    ? Object.fromEntries(Object.entries(inspectedHop.respHeaders).map(([k, vs]) => [k, Array.isArray(vs) ? vs.join(", ") : String(vs)]))
    : displayedResponse?.respHeaders;

  const redirectTargetUrl = isRedirectResponse(displayedResponse)
    ? findHeaderCI(displayedResponse?.respHeaders, "location")
    : "";

  const responseFooterBadge = displayedResponse ? (
    <span
      className="msg-footer-group repeater-response-summary"
      aria-label="Response status and timing"
      title={
        displayedResponse.timings
          ? `Protocol: ${effectiveProto || "HTTP/1.1"} · DNS ${displayedResponse.timings.dnsMs}ms · TCP ${displayedResponse.timings.connectMs}ms · TLS ${displayedResponse.timings.tlsMs}ms · TTFB ${displayedResponse.timings.ttfbMs}ms · Total ${displayedResponse.timings.totalMs}ms`
          : `Protocol: ${effectiveProto || "HTTP/1.1"} · Status ${effectiveStatus} · ${effectiveDuration} ms`
      }
    >
      {effectiveProto && (
        <span className="msg-proto-badge" title="Actual negotiated wire protocol">
          {effectiveProto}
          {displayedResponse.altSvcH3 ? " · H3" : ""}
        </span>
      )}
      <span
        style={{
          fontWeight: 700,
          color:
            displayedResponse.error && !inspectedHop
              ? "var(--err)"
              : effectiveStatus >= 500
                ? "var(--tok-status-5xx)"
                : effectiveStatus >= 400
                  ? "var(--tok-status-4xx)"
                  : effectiveStatus >= 300
                    ? "var(--tok-status-3xx)"
                    : effectiveStatus >= 200
                      ? "var(--tok-status-2xx)"
                      : "var(--text)",
        }}
      >
        {displayedResponse.error && !inspectedHop && !effectiveStatus ? "ERR" : effectiveStatus || "—"}
      </span>
      <span className="msg-footer-sep" aria-hidden="true">·</span>
      <span className="dim">Body {effectiveRespLength.toLocaleString()} B</span>
      <span className="msg-footer-sep" aria-hidden="true">·</span>
      <span className="dim">{effectiveDuration} ms</span>
      {!inspectedHop && displayedResponse.timings && (
        <>
          <span className="msg-footer-sep" aria-hidden="true">·</span>
          <span className="dim">
            TTFB {displayedResponse.timings.ttfbMs}ms · TLS {displayedResponse.timings.tlsMs}ms
          </span>
        </>
      )}
    </span>
  ) : (
    <span className="dim">Ready</span>
  );

  const reqWireLabel =
    cur?.protocol === "http2"
      ? "Wire: HTTP/2"
      : cur?.protocol === "http1"
        ? "Wire: HTTP/1.1"
        : cur?.protocol === "raw"
          ? "Wire: Raw"
          : displayedResponse?.proto
            ? `Wire: Auto (${displayedResponse.proto})`
            : "Wire: Auto";

  const reqHdrHost = cur ? requestHost(cur.raw) : null;
  const hostMismatch = Boolean(cur && reqHdrHost && cur.host && reqHdrHost.toLowerCase() !== cur.host.toLowerCase());

  const requestFooterPrefix = cur ? (
    <>
      <span
        className="msg-footer-item"
        title="Editor uses HTTP/1-style syntax for editing; Proto selects the wire protocol (Auto / HTTP/1.1 / HTTP/2)."
      >
        {reqWireLabel}
      </span>
      {hostMismatch && (
        <span
          className="msg-footer-item warn"
          title={`Connection connects to "${cur.host}" while Host header sends "${reqHdrHost}"`}
        >
          Host≠Target
        </span>
      )}
      <span className="msg-footer-sep" aria-hidden="true">·</span>
    </>
  ) : null;

  const requestFooterSuffix = cur ? (
    <Tooltip
      content={
        !cur.preserveCL
          ? "Auto-Update Content-Length is On (preserves CL+TE smuggling payloads untouched). Click to switch to Manual CL."
          : "Manual Content-Length mode (raw bytes preserved verbatim). Click to enable Auto CL."
      }
      placement="top"
    >
      <button
        type="button"
        className={`msg-footer-toggle${!cur.preserveCL ? " is-on" : ""}`}
        onClick={() => {
          const auto = cur.preserveCL;
          const nextRaw = auto ? applyAutoContentLength(cur.raw) : cur.raw;
          patch(cur.id, { preserveCL: !auto, raw: nextRaw });
        }}
      >
        {cur.preserveCL ? "Manual CL" : "Auto CL"}
      </button>
    </Tooltip>
  ) : null;

  const redirectChainBanner =
    redirectChain.length > 0 || (redirectTargetUrl && !viewingHistory) ? (
      <div className="repeater-redirect-bar">
        {redirectChain.length > 0 && (
          <>
            <span className="dim fs11 fw6">Redirect Chain:</span>
            {redirectChain.map((hop, idx) => {
              const isFinal = idx === redirectChain.length - 1;
              const activeChip = inspectedHop ? selectedHopIdx === idx : isFinal;
              return (
                <button
                  key={`hop-${hop.hop}-${idx}`}
                  type="button"
                  className={`repeater-hop-chip${activeChip ? " active" : ""}${hop.blockedReason ? " blocked" : ""}`}
                  onClick={() => setSelectedHopIdx(isFinal ? null : idx)}
                  title={
                    hop.blockedReason
                      ? `${hop.method} ${hop.url}\n${hop.blockedReason}`
                      : hop.location
                        ? `${hop.method} ${hop.url}\nLocation: ${hop.location}`
                        : `${hop.method} ${hop.url}`
                  }
                >
                  <span>#{hop.hop}</span>
                  <span className="mono">{hop.statusCode || "ERR"}</span>
                  {hop.blockedReason ? <span>Stopped</span> : isFinal && !hop.location ? <span>Final</span> : null}
                </button>
              );
            })}
            {redirectChain.find((h) => h.blockedReason)?.blockedReason && (
              <span className="repeater-redirect-reason">
                {redirectChain.find((h) => h.blockedReason)?.blockedReason}
              </span>
            )}
          </>
        )}
        {redirectTargetUrl && !viewingHistory && (
          <>
            <span className="dim fs11 fw6">{displayedResponse?.statusCode} →</span>
            <span className="mono repeater-redirect-loc" title={redirectTargetUrl}>
              {redirectTargetUrl}
            </span>
            <span className="grow" />
            <button
              type="button"
              className="repeater-follow-btn"
              disabled={cur?.sending || raceBusy}
              onClick={() => cur && void followRedirect(cur)}
              title={`Follow ${displayedResponse?.statusCode} redirect to ${redirectTargetUrl}`}
            >
              Follow Redirect
              <Icon name="arrow-right" size={12} />
            </button>
          </>
        )}
      </div>
    ) : null;

  const displayedResponseText = inspectedHop
    ? inspectedHop.respRaw || inspectedHop.blockedReason || ""
    : displayedResponse?.error && !displayedResponse?.responseRaw
      ? displayedResponse.error
      : displayedResponse?.responseRaw || "";
  useEffect(() => {
    setShowPreviousResponse(false);
    setSelectedHopIdx(null);
  }, [active]);

  const buildFlowFromTab = (t: LocalTab): FlowView => {
    const lines = (t.raw || "").split(/\r?\n/);
    const firstLine = lines[0] || "";
    const [method, path] = firstLine.split(/\s+/);
    return {
      id: t.response?.id && t.response.id > 0 ? t.response.id : -Date.now(),
      scheme: t.scheme || "https",
      method: method || "GET",
      host: t.host || "",
      path: path || "/",
      url: `${t.scheme || "https"}://${t.host || ""}${path || "/"}`,
      statusCode: t.response?.statusCode || 0,
      durationMs: 0,
      reqHeaders: {},
      respHeaders: {},
      requestRaw: t.raw,
      responseRaw: t.response?.responseRaw || "",
      respLength: t.response?.respLength || 0,
      mime: t.response?.mime || "",
    };
  };

  const sendCurrentToIntruder = () => {
    if (!cur || !onSendToIntruder) return;
    onSendToIntruder({ ...buildFlowFromTab(cur), id: -Date.now() });
    notify(`Repeater tab "${cur.name}" sent to Intruder.`, "ok");
  };

  // Keyboard shortcuts in Repeater:
  // - Ctrl+Space / Ctrl+Enter: Send active request
  // - Ctrl+D / Ctrl+Shift+D: Duplicate tab
  // - Ctrl+W: Close active tab
  // - Ctrl+Shift+T: Reopen recently closed tab
  // Note: Ctrl+I is dispatched globally by App.tsx as "vexar:send-to-intruder".
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (!isVisible) return;
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const key = e.key.toLowerCase();

      if (e.key === "Enter" || e.code === "Space" || e.key === " ") {
        if (cur && !cur.sending) {
          e.preventDefault();
          send(cur);
          return;
        }
      }

      if (key === "d" && !isTypingTarget(e.target)) {
        if (cur) {
          e.preventDefault();
          if (e.shiftKey) {
            duplicateTabWithPrompt(cur);
          } else {
            duplicateTab(cur);
          }
          return;
        }
      }

      if (key === "w" && !e.shiftKey && !isTypingTarget(e.target)) {
        if (cur) {
          e.preventDefault();
          close(cur.id);
          return;
        }
      }

      if (key === "t" && e.shiftKey && !isTypingTarget(e.target)) {
        if (closedTabs.length > 0) {
          e.preventDefault();
          void reopenClosedTab();
          return;
        }
      }
    };

    const handleCustomSendToIntruder = () => {
      if (isVisible && cur && onSendToIntruder) {
        sendCurrentToIntruder();
      }
    };

    window.addEventListener("keydown", handleKey);
    window.addEventListener("vexar:send-to-intruder", handleCustomSendToIntruder);
    return () => {
      window.removeEventListener("keydown", handleKey);
      window.removeEventListener("vexar:send-to-intruder", handleCustomSendToIntruder);
    };
  }, [cur, isVisible, onSendToIntruder, activeGroup, tabs, closedTabs]);

  const visibleTabs = useMemo(() => {
    if (activeGroup === "All") return tabs;
    return tabs.filter((t) => t.group === activeGroup);
  }, [tabs, activeGroup]);

  const tabSearchQuery = tabSearch.trim().toLowerCase();
  const matchingPickerTabs = visibleTabs.filter((tab) => `${tab.name} ${tab.group}`.toLowerCase().includes(tabSearchQuery));
  const selectedVisibleIds = visibleTabs.filter((tab) => markedTabs.has(tab.id)).map((tab) => tab.id);
  const markTab = (id: number, range: boolean) => {
    const anchor = visibleTabs.findIndex((tab) => tab.id === selectionAnchor.current);
    const index = visibleTabs.findIndex((tab) => tab.id === id);
    setMarkedTabs((prev) => {
      const next = new Set(prev);
      if (range && anchor >= 0 && index >= 0) {
        visibleTabs.slice(Math.min(anchor, index), Math.max(anchor, index) + 1).forEach((tab) => next.add(tab.id));
      } else if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
    if (!range || anchor < 0) selectionAnchor.current = id;
  };

  const selectTabGroup = (group: string) => {
    setActiveGroup(group);
    setMarkedTabs(new Set());
    selectionAnchor.current = null;
    if (tabs.some((tab) => tab.id === active && (group === "All" || tab.group === group))) return;
    setActive(tabs.find((tab) => group === "All" || tab.group === group)?.id ?? null);
    setShowDiff(false);
  };

  const runDiff = async (t: LocalTab) => {
    try {
      let before = t.prevResponse?.responseRaw;
      let after = t.response?.responseRaw;
      let caption = "previous vs latest response";
      if (viewingHistory && selectedSendIndex !== null && selectedSendIndex > 0 && selectedSend) {
        before = (await api.getRepeaterSend(t.id, selectedSendIndex - 1)).responseRaw;
        after = selectedSend.responseRaw;
        caption = `send #${selectedSendIndex} vs #${selectedSendIndex + 1}`;
      }
      if (!before || !after) {
        notify("Need two non-empty responses to compare.", "warn");
        return;
      }
      const d = await api.diffText(before, after);
      setDiffCaption(caption);
      setDiff(d);
      setShowDiff(true);
    } catch (e: any) {
      notify(`Response diff failed: ${e?.message ?? e}`, "error");
    }
  };

  return (
    <div className="split-v">
      {/* Top Header with Tab Groups Bar and Tabs Strip */}
      <div className="rep-header">
        {/* Tab Groups Strip */}
        <div className="rep-group-bar">
          <span className="dim rep-group-label">Groups:</span>
          <div className="rep-group-track" role="group" aria-label="Repeater tab groups">
            <button
              type="button"
              aria-pressed={activeGroup === "All"}
              className={`rep-group-chip ${activeGroup === "All" ? "active" : ""}`}
              onClick={() => selectTabGroup("All")}
            >
              All Tabs ({tabs.length})
            </button>
            {groups.map((g) => {
              const count = tabs.filter((t) => t.group === g).length;
              const color = getGroupColor(g);
              return (
                <button
                  type="button"
                  aria-pressed={activeGroup === g}
                  key={g}
                  className={`rep-group-chip ${activeGroup === g ? "active" : ""}`}
                  onClick={() => selectTabGroup(g)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setGroupCtx({ x: e.clientX, y: e.clientY, group: g });
                  }}
                >
                  <span className="rep-group-dot" style={{ background: color }} />
                  <span>{g}</span>
                  <span className="dim">({count})</span>
                </button>
              );
            })}
          </div>
          <button
            type="button"
            className="rep-group-new"
            title="Create new tab group"
            onClick={() => void createNewGroup()}
          >
            <Icon name="plus" size={12} />
            New Group
          </button>
        </div>

        {/* Tab List Strip */}
        <div className="rep-tabs">
          <WorkspaceTabBar
            label="Repeater request tabs"
            activeId={String(active ?? "")}
            options={visibleTabs.map((tab) => ({
              value: String(tab.id),
              label: activeGroup === "All" ? `${tab.name} · ${tab.group}` : tab.name,
            }))}
            onSelect={(id) => { setActive(Number(id)); setShowDiff(false); }}
            picker={<button type="button" disabled={!visibleTabs.length} aria-haspopup="dialog" onClick={() => {
              setTabSearch("");
              setMoveDestination("");
              tabsPicker.current?.showModal();
              tabSearchInput.current?.focus();
            }}>Tabs ({visibleTabs.length}){selectedVisibleIds.length > 0 ? ` · ${selectedVisibleIds.length} selected` : ""}</button>}
            actions={
              <Tooltip content="Create a new blank Repeater tab">
                <button type="button" className="rep-tab-new" aria-label="New Repeater tab" onClick={() => void newTab()}>
                  <Icon name="plus" size={12} />
                  Tab
                </button>
              </Tooltip>
            }
          >
            {visibleTabs.map((t, idx) => {
              const color = getGroupColor(t.group);
              const isSelected = active === t.id;
              return (
                <div
                  key={t.id}
                  role="tab"
                  tabIndex={isSelected || (active === null && idx === 0) ? 0 : -1}
                  aria-selected={isSelected}
                  className={"rep-tab" + (isSelected ? " active" : "") + (markedTabs.has(t.id) ? " marked" : "")}
                  onClick={(event) => {
                    if (event.ctrlKey || event.metaKey || event.shiftKey) {
                      markTab(t.id, event.shiftKey);
                      return;
                    }
                    setActive(t.id);
                    setShowDiff(false);
                  }}
                  onKeyDown={(e) => {
                    if (e.target !== e.currentTarget || editingTabId === t.id) return;
                    if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
                      e.preventDefault();
                      const rect = e.currentTarget.getBoundingClientRect();
                      setTabCtx({ x: rect.left, y: rect.bottom, tab: t });
                      return;
                    }
                    if (["ArrowRight", "ArrowLeft", "Home", "End"].includes(e.key)) {
                      e.preventDefault();
                      const dir = e.key === "ArrowRight" ? 1 : -1;
                      const nextIdx = e.key === "Home" ? 0 : e.key === "End" ? visibleTabs.length - 1 : (idx + dir + visibleTabs.length) % visibleTabs.length;
                      const nextTab = visibleTabs[nextIdx];
                      if (nextTab) {
                        setActive(nextTab.id);
                        setShowDiff(false);
                        const parent = e.currentTarget.parentElement;
                        const tabEls = parent?.querySelectorAll<HTMLElement>('[role="tab"]');
                        tabEls?.[nextIdx]?.focus();
                      }
                    } else if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      if (e.ctrlKey || e.metaKey || e.shiftKey) { markTab(t.id, e.shiftKey); return; }
                      setActive(t.id);
                      setShowDiff(false);
                    }
                  }}
                  onDoubleClick={() => {
                    setEditingTabId(t.id);
                    setEditingName(t.name);
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setTabCtx({ x: e.clientX, y: e.clientY, tab: t });
                  }}
                >
                  <span className="rep-group-dot" style={{ background: color }} title={`Group: ${t.group}`} />
                  {editingTabId === t.id ? (
                    <input
                      value={editingName}
                      autoFocus
                      style={{ padding: "1px 4px", fontSize: 11, width: 90 }}
                      onChange={(e) => setEditingName(e.target.value)}
                      onBlur={() => {
                        if (editingName.trim()) patch(t.id, { name: editingName.trim() });
                        setEditingTabId(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          if (editingName.trim()) patch(t.id, { name: editingName.trim() });
                          setEditingTabId(null);
                        } else if (e.key === "Escape") {
                          e.preventDefault();
                          setEditingTabId(null);
                        }
                      }}
                    />
                  ) : (
                    <span className="workspace-tab-name">{t.name}</span>
                  )}
                  {t.sending && (
                    <span className="dim" style={{ fontSize: 9.5, color: "var(--accent)" }}>
                      sending…
                    </span>
                  )}
                  {t.response && (
                    <span
                      className={`status-pill status-${String(t.response.statusCode || "")[0]}xx`}
                      style={{ fontSize: 9.5, padding: "0 4px" }}
                    >
                      {t.response.statusCode}
                    </span>
                  )}
                  <button
                    type="button"
                    className="ws-tab-btn"
                    onClick={(e) => {
                      e.stopPropagation();
                      if (e.shiftKey) {
                        duplicateTabWithPrompt(t);
                      } else {
                        duplicateTab(t);
                      }
                    }}
                    title="Duplicate tab (Ctrl+D, Shift+Click or right-click for batch)"
                    aria-label={`Duplicate ${t.name}`}
                  >
                    <Icon name="duplicate" size={12} />
                  </button>
                  <button
                    type="button"
                    className="ws-tab-btn close"
                    onClick={(e) => {
                      e.stopPropagation();
                      close(t.id);
                    }}
                    title="Close tab"
                    aria-label={`Close ${t.name}`}
                  >
                    <Icon name="x" size={11} />
                  </button>
                </div>
              );
            })}
          </WorkspaceTabBar>
          <dialog ref={tabsPicker} className="app-dialog repeater-tab-picker" aria-labelledby="repeater-tab-picker-title">
            <header className="repeater-tab-picker-header">
              <div>
                <h2 id="repeater-tab-picker-title">Repeater tabs</h2>
                <span className="dim">{visibleTabs.length} in {activeGroup === "All" ? "all groups" : activeGroup}</span>
              </div>
              <button type="button" className="icon-btn" aria-label="Close tab picker" title="Close"
                onClick={() => tabsPicker.current?.close()}><Icon name="x" size={16} /></button>
            </header>
            <div className="repeater-tab-picker-search">
              <input ref={tabSearchInput} type="search" aria-label="Search tabs" placeholder="Search tabs and groups…"
                value={tabSearch} onChange={(event) => setTabSearch(event.target.value)} />
            </div>
            <div className="repeater-tab-picker-selection">
              <span aria-live="polite">{selectedVisibleIds.length} selected</span>
              <button type="button" disabled={!matchingPickerTabs.length || matchingPickerTabs.every((tab) => markedTabs.has(tab.id))}
                onClick={() => setMarkedTabs((prev) => new Set([...prev, ...matchingPickerTabs.map((tab) => tab.id)]))}>
                {tabSearchQuery ? "Select matches" : "Select all"}
              </button>
              <button type="button" disabled={!selectedVisibleIds.length} onClick={() => {
                setMarkedTabs(new Set());
                selectionAnchor.current = null;
              }}>Clear selection</button>
            </div>
            <div className="repeater-tab-picker-list">
              {matchingPickerTabs.map((tab) => (
                <div key={tab.id} className="repeater-tab-picker-row" data-selected={markedTabs.has(tab.id)}>
                  <input type="checkbox" aria-label={`Select ${tab.name} from group ${tab.group}`}
                    checked={markedTabs.has(tab.id)} onChange={() => markTab(tab.id, false)} />
                  <button type="button" aria-current={active === tab.id ? "true" : undefined} onClick={() => {
                    setActive(tab.id);
                    setShowDiff(false);
                    tabsPicker.current?.close();
                  }}><span title={tab.name}>{tab.name}</span><small title={tab.group}>{tab.group}</small></button>
                </div>
              ))}
              {!matchingPickerTabs.length && <p className="dim">No tabs match your search.</p>}
            </div>
            <footer className="repeater-tab-picker-footer">
              <label htmlFor="repeater-tab-destination">Move selected tabs to</label>
              <SelectMenu
                ariaLabel="Destination group"
                value={moveDestination}
                placeholder="Choose group"
                onChange={setMoveDestination}
                options={[
                  { value: "", label: "Choose group" },
                  ...groups.map((group) => ({ value: `group:${group}`, label: group })),
                  { value: "new", label: "New group…" },
                ]}
              />
              <button type="button" className="primary" disabled={!selectedVisibleIds.length || !moveDestination} onClick={() => {
                tabsPicker.current?.close();
                if (moveDestination === "new") void createNewGroup(selectedVisibleIds);
                else moveTabsToGroup(selectedVisibleIds, moveDestination.slice(6));
              }}>Move tabs</button>
            </footer>
          </dialog>
        </div>
      </div>

      {cur ? (
        <div className="split-v">
          {/* Main Action Toolbar */}
          <div className="toolbar repeater-commandbar">
            {/* Group 1: Primary Request Action (Joined Split Send + Cancel) */}
            <div className="repeater-toolbar-group send-control-group" style={{ position: "relative" }}>
              <div className="send-split">
                <Tooltip content="Send current request (Ctrl+Space / Ctrl+Enter)">
                  <button
                    type="button"
                    className="primary send-btn"
                    onClick={() => send(cur)}
                    disabled={cur.sending || raceBusy}
                  >
                    <Icon name={cur.sending ? "zap" : "play"} size={13} />
                    <span>{cur.sending ? "Sending…" : raceBusy ? "Testing…" : "Send"}</span>
                  </button>
                </Tooltip>
                <Tooltip content="Send options & group race testing">
                  <button
                    ref={sendBtnRef}
                    type="button"
                    className={`primary send-arrow-btn${sendMenuOpen ? " is-open" : ""}`}
                    disabled={cur.sending || raceBusy}
                    onClick={(e) => {
                      e.stopPropagation();
                      setActionsMenuOpen(false);
                      if (sendMenuOpen) {
                        setSendMenuOpen(false);
                        return;
                      }
                      const rect = e.currentTarget.getBoundingClientRect();
                      setSendMenuPos({
                        x: Math.max(8, Math.min(rect.left, window.innerWidth - 332)),
                        y: Math.min(rect.bottom + 4, window.innerHeight - 280),
                      });
                      setSendMenuOpen(true);
                    }}
                    aria-label="Send options"
                    aria-expanded={sendMenuOpen}
                  >
                    <Icon name="chevron-down" size={13} />
                  </button>
                </Tooltip>
              </div>

              {(cur.sending || raceBusy) && (
                <button
                  type="button"
                  className="danger cancel-btn"
                  onClick={abortSending}
                  title="Cancel in-flight request or race execution"
                >
                  <Icon name="x" size={12} /> Cancel
                </button>
              )}
            </div>

            {sendMenuOpen &&
              createPortal(
                <div
                  ref={sendMenuRef}
                  className="export-menu send-options-menu"
                  style={{
                    position: "fixed",
                    top: sendMenuPos.y,
                    left: sendMenuPos.x,
                    minWidth: 320,
                    zIndex: 10001,
                  }}
                >
                  <div className="send-menu-header">Group send</div>
                  <button
                    className="export-menu-item"
                    onClick={() => {
                      setSendMenuOpen(false);
                      send(cur);
                    }}
                  >
                    <div className="col-g2">
                      <span className="fw6">Send current request</span>
                      <span className="dim fs105">Replay only the active tab</span>
                    </div>
                    <span className="ext">Ctrl+Enter</span>
                  </button>

                  {redirectTargetUrl && !viewingHistory && (
                    <button
                      className="export-menu-item"
                      onClick={() => {
                        setSendMenuOpen(false);
                        void followRedirect(cur);
                      }}
                    >
                      <div className="col-g2">
                        <span className="fw6">Follow {displayedResponse?.statusCode} redirect</span>
                        <span className="dim fs105">{redirectTargetUrl}</span>
                      </div>
                      <span className="ext">Hop</span>
                    </button>
                  )}

                  <div className="sep" />

                  <div className="send-menu-group-info">
                    <span>Group: <b>{cur?.group || "Default"}</b></span>
                    <span className="badge">{tabs.filter((t) => t.group === (cur?.group || "Default")).length} tabs</span>
                  </div>

                  {([
                    ["single_packet", "Send group (Single-Packet Attack)", "HTTP/2 multiplexed single packet for race condition testing", "HTTP/2 Race", false],
                    ["last_byte_h1", "Send group (HTTP/1.1 Last-Byte Sync)", "Pre-send headers/body minus last byte, flush simultaneously", "H1 Last-Byte", false],
                    ["parallel", "Send group in parallel", "Concurrent requests on separate connections", "Parallel", false],
                    ["sequence", "Send group in sequence", "Sequential execution one-by-one", "Sequence", false],
                    ...(tabs.length > 1
                      ? [["parallel", "Send all tabs in parallel", `Broadcast across all ${tabs.length} tabs regardless of group`, `All (${tabs.length})`, true] as const]
                      : []),
                  ] as const).map(([mode, title, desc, ext, all]) => (
                    <button key={ext} className="export-menu-item" onClick={() => sendGroupMode(mode, undefined, all || undefined)}>
                      <div className="col-g2">
                        <span className="fw6">{title}</span>
                        <span className="dim fs105">{desc}</span>
                      </div>
                      <span className="ext">{ext}</span>
                    </button>
                  ))}

                  <div className="sep" />

                  <div className="col g6 bg-e2" style={{ padding: "8px 14px" }}>
                    <span className="dim fs105 fw6">Quick batch duplicate:</span>
                    <div className="row g6">
                      {[2, 5, 10].map((n) => (
                        <button key={n} className="fs105" style={{ padding: "3px 8px" }} onClick={() => { setSendMenuOpen(false); batchDuplicateForRace(cur, n); }}>+{n} Tabs</button>
                      ))}
                    </div>
                  </div>
                </div>,
                document.body
              )}

            {/* Group 2: Protocol & Flexible Target Host */}
            <div className="repeater-target" aria-label="Request destination">
              <Tooltip content="Network destination (TCP/TLS). Syncs Host header unless Host is customized separately.">
                <span className="repeater-target-label">
                  Target
                </span>
              </Tooltip>
              <div className="repeater-scheme-switch" role="group" aria-label="Transport scheme">
                {(["http", "https"] as const).map((scheme) => (
                  <Tooltip key={scheme} content={`Use ${scheme.toUpperCase()} transport`}>
                    <button
                      type="button"
                      className={cur.scheme === scheme ? "active" : ""}
                      aria-pressed={cur.scheme === scheme}
                      onClick={() => patch(cur.id, { scheme })}
                    >
                      {scheme.toUpperCase()}
                    </button>
                  </Tooltip>
                ))}
              </div>
              <input
                className="repeater-target-host mono"
                aria-label="Network target host"
                title={
                  cur.host
                    ? `${cur.scheme}://${cur.host} — Network TCP/TLS destination. Syncs Host header when matched; edit Host header directly for Host-injection tests.`
                    : "Enter network target host or host:port"
                }
                value={cur.host}
                onChange={(e) => {
                  const nextHost = e.target.value;
                  const nextRaw = cur.isBinary ? cur.raw : syncRequestHostHeader(cur.raw, cur.host, nextHost);
                  patch(cur.id, { host: nextHost, raw: nextRaw });
                }}
                placeholder="Target host or host:port"
              />
            </div>

            <div className="repeater-toolbar-divider" aria-hidden="true" />

            {/* Group 3: Request Settings (Group, Protocol Version, Redirects, Auto CL) */}
            <div className="repeater-toolbar-group" aria-label="Request settings">
              <label className="repeater-group-select" title="Assign tab group">
                <span>Group</span>
                <SelectMenu
                  ariaLabel="Tab group"
                  value={cur.group}
                  options={groups.map((g) => ({ value: g, label: g }))}
                  onChange={(val) => patch(cur.id, { group: val })}
                />
              </label>

              <label className="repeater-group-select" title="HTTP wire protocol">
                <span>Proto</span>
                <SelectMenu
                  ariaLabel="HTTP wire protocol"
                  value={cur.protocol || "auto"}
                  options={[
                    { value: "auto", label: "Auto" },
                    { value: "http1", label: "HTTP/1.1" },
                    { value: "http2", label: "HTTP/2" },
                    { value: "raw", label: "Raw Wire" },
                  ]}
                  onChange={(val) => {
                    let nextRaw = cur.raw;
                    if (!cur.isBinary) {
                      if (val === "http2") {
                        nextRaw = setRequestHttpVersion(cur.raw, "HTTP/2");
                      } else if (val === "http1") {
                        nextRaw = setRequestHttpVersion(cur.raw, "HTTP/1.1");
                      } else if (val === "auto") {
                        const targetVer = cur.response?.proto?.startsWith("HTTP/2") ? "HTTP/2" : "HTTP/1.1";
                        nextRaw = setRequestHttpVersion(cur.raw, targetVer);
                      }
                    }
                    patch(cur.id, { protocol: val, raw: nextRaw });
                  }}
                />
              </label>

              <label
                className="repeater-group-select"
                title="Redirect policy (Manual shows Follow Redirect bar on 3xx responses)"
              >
                <span>Redirects</span>
                <SelectMenu
                  ariaLabel="Redirect policy"
                  value={cur.redirectPolicy}
                  options={[
                    { value: "never", label: "Manual" },
                    { value: "same-site", label: "Same-Site" },
                    { value: "in-scope", label: "In-Scope" },
                    { value: "always", label: "Always" },
                  ]}
                  onChange={(val) => {
                    const nextPolicy = val as RedirectPolicy;
                    patch(cur.id, { redirectPolicy: nextPolicy, followRedirects: nextPolicy !== "never" });
                  }}
                />
              </label>
            </div>

            <div className="repeater-toolbar-divider" aria-hidden="true" />

            {/* Group 4: Advanced Actions & Inspector */}
            <div className="repeater-toolbar-group" aria-label="Request tools">
              <Tooltip content="Request transformations, Content-Length options, copy snippets, and tool transfers">
                <button
                  ref={actionsBtnRef}
                  type="button"
                  className={`repeater-tool-btn${actionsMenuOpen ? " is-toggled" : ""}`}
                  aria-expanded={actionsMenuOpen}
                  onClick={(e) => {
                    e.stopPropagation();
                    setSendMenuOpen(false);
                    if (actionsMenuOpen) {
                      setActionsMenuOpen(false);
                      return;
                    }
                    const rect = e.currentTarget.getBoundingClientRect();
                    setActionsMenuPos({
                      x: Math.max(8, Math.min(rect.left, window.innerWidth - 260)),
                      y: Math.min(rect.bottom + 4, window.innerHeight - 280),
                    });
                    setActionsMenuOpen(true);
                  }}
                >
                  <Icon name="code" size={13} />
                  <span>Actions</span>
                  <Icon name="chevron-down" size={12} />
                </button>
              </Tooltip>

              {actionsMenuOpen && (() => {
                const clInfo = analyzeContentLength(cur.raw);
                const reqUrl = buildRequestUrl(cur.raw, `${cur.scheme}://${cur.host}`);
                const actionItems: ContextMenuItem[] = [
                  {
                    label: "Change Method (GET ↔ POST)",
                    icon: "replay",
                    disabled: viewingHistory,
                    onClick: () => patch(cur.id, { raw: convertHttpMethod(cur.raw), rawBase64: undefined, isBinary: false }),
                  },
                  {
                    label: "Convert Body Encoding",
                    icon: "code",
                    disabled: viewingHistory,
                    submenu: ([
                      ["URL-encoded (form)", "urlencoded"],
                      ["Multipart (form-data)", "multipart"],
                      ["JSON (application/json)", "json"],
                    ] as const).map(([label, fmt]) => ({
                      label,
                      onClick: () => patch(cur.id, { raw: convertBodyFormat(cur.raw, fmt), rawBase64: undefined, isBinary: false }),
                    })),
                  },
                  {
                    label: "Auto-Update Content-Length",
                    checked: !cur.preserveCL,
                    onClick: () => {
                      const auto = cur.preserveCL;
                      const nextRaw = auto ? applyAutoContentLength(cur.raw) : cur.raw;
                      patch(cur.id, { preserveCL: !auto, raw: nextRaw });
                    },
                  },
                  {
                    label: clInfo.hasConflict || clInfo.hasTransferEncoding
                      ? "Recalculate Content-Length (TE/Conflicting CL preserved)"
                      : "Recalculate Content-Length",
                    icon: "check",
                    disabled: viewingHistory || clInfo.hasConflict || clInfo.hasTransferEncoding,
                    onClick: () => patch(cur.id, { raw: applyAutoContentLength(cur.raw), rawBase64: undefined, isBinary: false }),
                  },
                  {
                    label: `Max Redirect Hops (${cur.maxRedirects})`,
                    icon: "arrow-right",
                    submenu: [3, 5, 10, 15, 25].map((limit) => ({
                      label: `${limit} hops`,
                      checked: cur.maxRedirects === limit,
                      onClick: () => patch(cur.id, { maxRedirects: limit }),
                    })),
                  },
                  { separator: true },
                  ...(reqUrl
                    ? [
                        {
                          label: "Copy Request URL",
                          icon: "copy" as const,
                          onClick: () => void copyText(reqUrl).then((ok) => ok && notify("Copied request URL.", "ok")),
                        },
                      ]
                    : []),
                  {
                    label: "Copy as cURL",
                    icon: "code",
                    onClick: () => void copyText(requestToCurl(cur.raw, reqUrl)).then((ok) => ok && notify("Copied cURL command.", "ok")),
                  },
                  {
                    label: "Copy as Code",
                    icon: "code",
                    submenu: ([
                      ["Python (requests)", requestToPython, "Python"],
                      ["JavaScript (fetch)", requestToFetch, "fetch"],
                      ["Go (net/http)", requestToGo, "Go"],
                    ] as const).map(([label, gen, tag]) => ({
                      label,
                      onClick: () => void copyText(gen(cur.raw, reqUrl)).then((ok) => ok && notify(`Copied ${tag} snippet.`, "ok")),
                    })),
                  },
                  { separator: true },
                  {
                    label: "Send to Intruder",
                    icon: "zap",
                    hint: "Ctrl+I",
                    onClick: sendCurrentToIntruder,
                  },
                  ...(onSendToScanner
                    ? [
                        {
                          label: "Send to Active Scanner…",
                          icon: "shield" as const,
                          onClick: () => {
                            onSendToScanner(buildFlowFromTab(cur));
                            notify(`Repeater tab "${cur.name}" sent to Scanner.`, "ok");
                          },
                        },
                      ]
                    : []),
                  ...(actions.sendToComparer
                    ? [
                        {
                          label: "Send Request to Comparer",
                          icon: "compare" as const,
                          submenu: [
                            { label: "Set as Item A", onClick: () => actions.sendToComparer?.(cur.raw, "a") },
                            { label: "Set as Item B", onClick: () => actions.sendToComparer?.(cur.raw, "b") },
                          ],
                        },
                      ]
                    : []),
                  ...(actions.addToOrganizer
                    ? [
                        {
                          label: "Add to Organizer",
                          icon: "folder-open" as const,
                          onClick: () =>
                            actions.addToOrganizer?.({
                              flowId: cur.response?.id && cur.response.id > 0 ? cur.response.id : undefined,
                              label: `${cur.name} (${cur.host})`,
                              raw: cur.raw,
                            }),
                        },
                      ]
                    : []),
                ];
                return (
                  <ContextMenu
                    x={actionsMenuPos.x}
                    y={actionsMenuPos.y}
                    items={actionItems}
                    anchorRef={actionsBtnRef}
                    onClose={() => setActionsMenuOpen(false)}
                  />
                );
              })()}

              <Tooltip content="Toggle structured Request Inspector (Params, Headers, Cookies, Notes)">
                <button
                  type="button"
                  className={`repeater-tool-btn${inspectorOpen ? " is-toggled" : ""}`}
                  aria-pressed={inspectorOpen}
                  onClick={() => setInspectorOpen((v) => !v)}
                >
                  Inspector
                </button>
              </Tooltip>
            </div>

            <span className="grow" />

            {/* Group 5: History Navigation & Compare */}
            <div className="repeater-toolbar-group" aria-label="Send history and comparison">
              {sendTotal > 0 && (
                <label className="repeater-history-select" title="Inspect a prior send from this tab">
                  <span>History</span>
                  <SelectMenu
                    ariaLabel="Inspect Repeater send"
                    value={viewingHistory ? String(selectedSendIndex!) : "latest"}
                    onChange={(val) => void chooseSend(cur.id, val === "latest" ? null : Number(val))}
                    options={[
                      { value: "latest", label: "Current Editor" },
                      ...(viewingHistory && !sendSummaries.some((s) => s.index === selectedSendIndex)
                        ? [{ value: String(selectedSendIndex!), label: `#${selectedSendIndex! + 1} (selected send)` }]
                        : []),
                      ...sendSummaries.map((s) => ({
                        value: String(s.index),
                        label: `#${s.index + 1}: ${s.error ? "Error" : s.statusCode}, ${s.length} B, ${s.durationMs} ms`,
                      })),
                    ]}
                  />
                </label>
              )}
              {sendTotal > 50 && (
                <div className="row" style={{ gap: 3 }}>
                  <button
                    type="button"
                    className="icon-btn"
                    title="Earlier history page"
                    aria-label="Earlier sends"
                    disabled={sendShownOffset <= 0}
                    onClick={() => setSendPageOffset(Math.max(0, sendShownOffset - 50))}
                  >
                    <Icon name="chevron-left" size={13} />
                  </button>
                  <span className="dim mono fs11">{sendShownOffset + 1}–{Math.min(sendShownOffset + 50, sendTotal)} / {sendTotal}</span>
                  <button
                    type="button"
                    className="icon-btn"
                    title="Later history page"
                    aria-label="Later sends"
                    disabled={sendShownOffset + 50 >= sendTotal}
                    onClick={() => setSendPageOffset(sendShownOffset + 50)}
                  >
                    <Icon name="chevron-right" size={13} />
                  </button>
                </div>
              )}

              <button
                type="button"
                className="repeater-compare-btn"
                onClick={() => runDiff(cur)}
                disabled={viewingHistory ? selectedSendIndex === 0 || !selectedSend : !cur.prevResponse || !cur.response}
                title={
                  (viewingHistory ? selectedSendIndex === 0 || !selectedSend : !cur.prevResponse || !cur.response)
                    ? "Send at least two requests (or select send #2+) to diff responses"
                    : "Compare this response against the previous send"
                }
              >
                <Icon name="compare" size={13} /> Compare
              </button>
            </div>
          </div>

          {/* Race Condition Results Table (when race test was executed) */}
          {raceResults && raceResults.length > 0 && (
            <RepeaterRacePanel
              results={raceResults}
              activeTabId={active}
              mode={groupResultMode}
              onSelectTab={setActive}
              onClose={() => setRaceResults(null)}
            />
          )}

          {/* Request and Response Editors */}
          {showDiff && diff ? (
            <div className="split-v">
              <DiffLines diff={diff} caption={diffCaption} onClose={() => setShowDiff(false)} />
            </div>
          ) : (() => {
            const activeReqRaw = viewingHistory && selectedSend ? selectedSend.requestRaw : cur.raw;
            const reqUrlHint = buildRequestUrl(activeReqRaw, `${cur.scheme}://${cur.host}`);
            const reqResSplit = (
              <ResizableSplit
                direction="horizontal"
                storageKey="repeater.reqres"
                initialSize={50}
                first={
                  <RawMessage
                    title="Request"
                    wrapOverride={requestWrap}
                    onWrapChange={setRequestWrap}
                    messageKind="request"
                    allowHeadersMode
                    urlHint={reqUrlHint}
                    hostHint={cur.host}
                    schemeHint={cur.scheme}
                    footerPrefix={requestFooterPrefix}
                    footerSuffix={requestFooterSuffix}
                    onInspectNotes={() => setInspectorOpen(true)}
                    value={activeReqRaw}
                    rawBase64={viewingHistory && selectedSend ? selectedSend.reqRawBase64 : cur.rawBase64}
                    isBinary={viewingHistory && selectedSend ? selectedSend.isBinaryReq : cur.isBinary}
                    editable={!viewingHistory}
                    onChange={!viewingHistory ? (v) => {
                      const oldHost = requestHost(cur.raw);
                      const bodyChanged = splitRawBody(v) !== splitRawBody(cur.raw);
                      const nextRaw = !cur.preserveCL && bodyChanged ? applyAutoContentLength(v) : v;
                      const nextHost = requestHost(nextRaw);
                      patch(cur.id, {
                        raw: nextRaw,
                        rawBase64: undefined,
                        isBinary: false,
                        host: (!oldHost || cur.host === oldHost) && nextHost ? nextHost : cur.host,
                      });
                    } : undefined}
                  />
                }
                second={
                  <RawMessage
                    title="Response"
                    wrapOverride={responseWrap}
                    onWrapChange={setResponseWrap}
                    messageKind="response"
                    allowHeadersMode
                    allowPreviewMode
                    headersMap={effectiveRespHeaders}
                    mime={displayedResponse?.mime}
                    previewNote={inspectedHop ? undefined : displayedResponse?.previewNote}
                    urlHint={inspectedHop?.url || displayedResponse?.url || `${cur.scheme}://${cur.host}`}
                    flowId={displayedResponse?.id && displayedResponse.id > 0 ? displayedResponse.id : undefined}
                    toolbarPrefix={previousToggle}
                    footerSuffix={responseFooterBadge}
                    banner={redirectChainBanner}
                    value={displayedResponseText}
                    rawBase64={inspectedHop ? undefined : displayedResponse?.respRawBase64}
                    isBinary={inspectedHop ? false : displayedResponse?.isBinaryResp}
                    placeholder="Send the request to see the response."
                  />
                }
              />
            );
            if (!inspectorOpen) return reqResSplit;
            return (
              <ResizableSplit
                direction="horizontal"
                storageKey="repeater.inspector"
                initialSize={74}
                first={reqResSplit}
                second={
                  <RequestInspector
                    raw={activeReqRaw}
                    readOnly={viewingHistory}
                    notes={cur.notes}
                    onNotesChange={(notes) => patch(cur.id, { notes })}
                    urlHint={`${cur.scheme}://${cur.host}`}
                    onChange={(nextRaw) => {
                      const oldHost = requestHost(cur.raw);
                      const bodyChanged = splitRawBody(nextRaw) !== splitRawBody(cur.raw);
                      const finalRaw = !cur.preserveCL && bodyChanged ? applyAutoContentLength(nextRaw) : nextRaw;
                      const nextHost = requestHost(finalRaw);
                      patch(cur.id, {
                        raw: finalRaw,
                        rawBase64: undefined,
                        isBinary: false,
                        host: (!oldHost || cur.host === oldHost) && nextHost ? nextHost : cur.host,
                      });
                    }}
                  />
                }
              />
            );
          })()}
        </div>
      ) : (
        <EmptyState icon="repeat" title="No Repeater Tab Open">
          Open a request from Proxy History with “Send to Repeater”, or click “+ Tab” to craft a custom request from scratch.
        </EmptyState>
      )}

      {/* Tab Context Menu (strictly tab-management actions) */}
      {tabCtx && (() => {
        const ctxIdx = visibleTabs.findIndex((t) => t.id === tabCtx.tab.id);
        const hasLeft = ctxIdx > 0;
        const hasRight = ctxIdx >= 0 && ctxIdx < visibleTabs.length - 1;
        const hasOthers = tabs.length > 1;
        const moveIds = selectedVisibleIds.includes(tabCtx.tab.id) ? selectedVisibleIds : [tabCtx.tab.id];
        return (
          <ContextMenu
            x={tabCtx.x}
            y={tabCtx.y}
            items={[
              {
                label: "Rename Tab",
                icon: "code",
                onClick: () => {
                  setEditingTabId(tabCtx.tab.id);
                  setEditingName(tabCtx.tab.name);
                },
              },
              {
                label: "Duplicate Tab",
                icon: "duplicate",
                hint: "Ctrl+D",
                onClick: () => void duplicateTab(tabCtx.tab),
              },
              {
                label: "Duplicate Multiple Tabs…",
                icon: "duplicate",
                hint: "Ctrl+Shift+D",
                onClick: () => void duplicateTabWithPrompt(tabCtx.tab),
              },
              {
                label: moveIds.length > 1 ? `Move ${moveIds.length} Tabs to Group` : "Move to Group",
                icon: "folder-open",
                submenu: [
                  ...groups.map((g) => ({
                    label: g,
                    checked: g === tabCtx.tab.group,
                    disabled: moveIds.every((id) => tabs.find((tab) => tab.id === id)?.group === g),
                    onClick: () => moveTabsToGroup(moveIds, g),
                  })),
                  { separator: true },
                  {
                    label: "New Group…",
                    icon: "plus" as const,
                    onClick: () => void createNewGroup(moveIds),
                  },
                ],
              },
              { separator: true },
              {
                label: "Close Tab",
                danger: true,
                hint: "Ctrl+W",
                onClick: () => close(tabCtx.tab.id),
              },
              {
                label: "Close Other Tabs",
                danger: true,
                disabled: !hasOthers,
                onClick: () => closeOtherTabs(tabCtx.tab.id),
              },
              {
                label: "Close Tabs to the Left",
                danger: true,
                disabled: !hasLeft,
                onClick: () => closeTabsBySide(tabCtx.tab.id, "left"),
              },
              {
                label: "Close Tabs to the Right",
                danger: true,
                disabled: !hasRight,
                onClick: () => closeTabsBySide(tabCtx.tab.id, "right"),
              },
              {
                label: `Close Group "${tabCtx.tab.group}" (${tabs.filter((t) => t.group === tabCtx.tab.group).length})`,
                danger: true,
                onClick: () => void closeGroupTabs(tabCtx.tab.group),
              },
              ...(closedTabs.length > 0
                ? [
                    { separator: true } as const,
                    {
                      label: `Reopen Closed Tab (${closedTabs[closedTabs.length - 1].name})`,
                      icon: "replay" as const,
                      hint: "Ctrl+Shift+T",
                      onClick: () => void reopenClosedTab(),
                    },
                  ]
                : []),
            ]}
            onClose={() => setTabCtx(null)}
          />
        );
      })()}

      {/* Group Context Menu */}
      {groupCtx && (
        <ContextMenu
          x={groupCtx.x}
          y={groupCtx.y}
          items={[
            ...([
              ["Send group (Single-Packet Attack)", "single_packet"],
              ["Send group (HTTP/1.1 Last-Byte Sync)", "last_byte_h1"],
              ["Send group in parallel", "parallel"],
              ["Send group in sequence", "sequence"],
            ] as const).map(([lbl, m]) => ({
              label: `${lbl} [${groupCtx.group}]`,
              onClick: () => sendGroupMode(m, groupCtx.group),
            })),
            { separator: true },
            {
              label: `Close Group "${groupCtx.group}" (${tabs.filter((t) => t.group === groupCtx.group).length} tabs)`,
              danger: true,
              onClick: () => void closeGroupTabs(groupCtx.group),
            },
            ...(groupCtx.group !== "Default"
              ? [
                  {
                    label: `Delete Group "${groupCtx.group}"`,
                    danger: true,
                    onClick: () => void deleteGroup(groupCtx.group),
                  },
                ]
              : []),
          ]}
          onClose={() => setGroupCtx(null)}
        />
      )}
    </div>
  );
}
