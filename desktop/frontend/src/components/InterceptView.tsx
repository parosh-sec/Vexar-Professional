import { useEffect, useMemo, useRef, useState } from "react";
import { api, on, HeldView, ArmedIntercept, InterceptRule, ProxyStatus, FlowView, RepeaterTab } from "../lib/api";
import { applyAutoContentLength } from "../lib/httpMessage";
import RawMessage from "./RawMessage";
import RequestInspector from "./RequestInspector";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import CheckPill from "./CheckPill";
import SelectMenu from "./SelectMenu";
import { confirmDialog } from "../lib/dialogs";
import { notify, runToast } from "../lib/toast";

interface RuleTestSample {
  direction: "request" | "response";
  method: string;
  url: string;
  status: string;
  mime: string;
  header: string;
  body: string;
}

const DEFAULT_RULE_TEST: RuleTestSample = {
  direction: "request",
  method: "GET",
  url: "https://api.example.com/static/app.js",
  status: "200",
  mime: "application/javascript",
  header: "",
  body: "",
};

const INTERCEPT_PRESETS: { label: string; rule: Omit<InterceptRule, "id" | "enabled"> }[] = [
  {
    label: "Bypass Static Assets",
    rule: {
      name: "Bypass static assets",
      direction: "request",
      field: "ext",
      operator: "static_assets",
      value: "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map",
      action: "pass",
    },
  },
  {
    label: "Mutating Methods Only",
    rule: {
      name: "Mutating methods",
      direction: "request",
      field: "method",
      operator: "regex",
      value: "^(POST|PUT|PATCH|DELETE)$",
      action: "intercept",
    },
  },
  {
    label: "4xx / 5xx Responses",
    rule: {
      name: "Error responses",
      direction: "response",
      field: "status",
      operator: "regex",
      value: "^[45][0-9]{2}$",
      action: "intercept",
    },
  },
  {
    label: "Skip Telemetry / Analytics",
    rule: {
      name: "Skip analytics",
      direction: "both",
      field: "host",
      operator: "regex",
      value: "(google-analytics|googletagmanager|sentry|datadoghq|segment)\\.",
      action: "pass",
    },
  },
  {
    label: "API Endpoints Only",
    rule: {
      name: "API paths",
      direction: "request",
      field: "path",
      operator: "contains",
      value: "/api/",
      action: "intercept",
    },
  },
];

function ruleMatchesSample(r: InterceptRule, s: RuleTestSample): boolean {
  if (!r.enabled) return false;
  if (r.direction !== "both" && r.direction !== s.direction) return false;
  let host = "";
  let path = s.url;
  try {
    const parsed = new URL(s.url);
    host = parsed.host;
    path = parsed.pathname + parsed.search;
  } catch {
    host = s.url;
  }
  const cleanPath = path.split("?")[0];
  const dot = cleanPath.lastIndexOf(".");
  const ext = dot >= 0 ? cleanPath.slice(dot + 1).toLowerCase() : "";

  if (r.operator === "static_assets" || r.field === "ext") {
    const list = (r.value || "")
      .split(",")
      .map((x) => x.trim().toLowerCase().replace(/^\./, ""))
      .filter(Boolean);
    if (r.operator === "static_assets" || r.operator === "equals") {
      return Boolean(ext) && list.includes(ext);
    }
    if (r.operator === "not_contains") {
      return !ext || !list.includes(ext);
    }
  }

  let candidate = "";
  switch (r.field) {
    case "host": candidate = host; break;
    case "path": candidate = path; break;
    case "method": candidate = s.method; break;
    case "url": candidate = s.url; break;
    case "ext": candidate = ext; break;
    case "header": candidate = s.header; break;
    case "body": candidate = s.body; break;
    case "status": candidate = s.status; break;
    case "mime": candidate = s.mime; break;
    default: candidate = s.url;
  }
  const val = r.value || "";
  if (r.operator === "equals") return candidate.toLowerCase() === val.toLowerCase();
  if (r.operator === "not_contains") return !candidate.toLowerCase().includes(val.toLowerCase());
  if (r.operator === "regex") {
    try {
      return new RegExp(val, "i").test(candidate);
    } catch {
      return false;
    }
  }
  return candidate.toLowerCase().includes(val.toLowerCase());
}

function evaluateInterceptSample(rules: InterceptRule[], s: RuleTestSample): {
  outcome: "pass" | "intercept" | "default";
  rule?: InterceptRule;
} {
  const passHit = rules.find((r) => r.action === "pass" && ruleMatchesSample(r, s));
  if (passHit) return { outcome: "pass", rule: passHit };
  const intHit = rules.find((r) => r.action === "intercept" && ruleMatchesSample(r, s));
  if (intHit) return { outcome: "intercept", rule: intHit };
  return { outcome: "default" };
}

function MiniArrow({ dir }: { dir: "up" | "down" }) {
  return (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {dir === "up" ? <path d="M12 19V5M5 12l7-7 7 7" /> : <path d="M12 5v14M19 12l-7 7-7-7" />}
    </svg>
  );
}

interface Props {
  intercepting: boolean;
  setIntercepting: (v: boolean) => void;
  onQueueChange: (n: number) => void;
  onSendToRepeater?: (flowId: number) => void;
  onOpenRepeaterTab?: (tab: RepeaterTab) => void;
  onSendToIntruder?: (flow: FlowView) => void;
  isVisible?: boolean;
}

const itemKey = (h: Pick<HeldView, "id" | "direction">) => `${h.direction}:${h.id}`;

export default function InterceptView({
  intercepting,
  setIntercepting,
  onQueueChange,
  onSendToRepeater,
  onOpenRepeaterTab,
  onSendToIntruder,
  isVisible = true,
}: Props) {
  const visibleRef = useRef(isVisible);
  visibleRef.current = isVisible;
  const [queue, setQueue] = useState<HeldView[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [queueOpen, setQueueOpen] = useState(false);
  const [interceptResponses, setInterceptResponses] = useState(false);
  const [draft, setDraft] = useState("");
  const [holdThisResponse, setHoldThisResponse] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [armed, setArmed] = useState<ArmedIntercept[]>([]);
  const [rulesOpen, setRulesOpen] = useState(false);
  const [rules, setRules] = useState<InterceptRule[]>([]);
  const [respMaxKB, setRespMaxKB] = useState(2048);
  const [respSkipMimes, setRespSkipMimes] = useState("image/, video/, audio/, font/, application/octet-stream");
  const [testerOpen, setTesterOpen] = useState(false);
  const [testSample, setTestSample] = useState<RuleTestSample>(DEFAULT_RULE_TEST);
  const rulesDirtyRef = useRef(false);

  const setQueueSynced = (updater: (prev: HeldView[]) => HeldView[]) => {
    setQueue((prev) => {
      const next = updater(prev);
      onQueueChange(next.length);
      return next;
    });
  };

  useEffect(() => {
    const refreshArmed = () => api.getArmedIntercepts().then(setArmed).catch(() => {});
    refreshArmed();
    const off = on("intercept:hold", (h: HeldView) => {
      refreshArmed();
      setQueueSynced((q) => (q.some((item) => itemKey(item) === itemKey(h)) ? q : [...q, h]));
    });
    api
      .getPendingHeld()
      .then((pending) =>
        setQueueSynced((q) => [
          ...pending,
          ...q.filter((item) => !pending.some((h) => itemKey(h) === itemKey(item))),
        ])
      )
      .catch(() => {});
    api.getInterceptResponses().then(setInterceptResponses).catch(() => {});
    api.getInterceptRules().then(setRules).catch(() => {});
    api.getResponseHoldPolicy().then((p) => {
      if (!p) return;
      setRespMaxKB(Math.round((p.maxBytes || 0) / 1024));
      setRespSkipMimes((p.skipMimePrefixes || []).join(", "));
    }).catch(() => {});
    const offArmed = on("intercept:armed", refreshArmed);
    const offChanged = on("intercept:changed", () => {
      refreshArmed();
      if (!rulesDirtyRef.current) {
        api.getInterceptRules().then(setRules).catch(() => {});
      }
    });
    const offProxy = on("proxy:status", (status: ProxyStatus) => {
      if (!status.running) {
        setArmed([]);
        setQueueSynced(() => []);
        setSelectedKey(null);
      } else {
        refreshArmed();
      }
    });
    return () => {
      off();
      offArmed();
      offChanged();
      offProxy();
    };
  }, [onQueueChange]);

  const current = useMemo(
    () => (selectedKey ? queue.find((h) => itemKey(h) === selectedKey) ?? queue[0] : queue[0]),
    [queue, selectedKey]
  );

  useEffect(() => {
    if (current) {
      setSelectedKey(itemKey(current));
      setDraft(current.raw);
    } else {
      setSelectedKey(null);
      setDraft("");
    }
    setHoldThisResponse(false);
  }, [current?.id, current?.direction]);

  const removeItem = (target: HeldView) => {
    const key = itemKey(target);
    setQueueSynced((q) => q.filter((item) => itemKey(item) !== key));
  };

  const persistRules = async (next: InterceptRule[], quiet = false) => {
    try {
      await api.setInterceptRules(next);
      setRules(next);
      rulesDirtyRef.current = false;
    } catch (e: unknown) {
      notify(`Failed to save rules: ${e instanceof Error ? e.message : String(e)}`, "error");
    }
    if (!quiet) return;
  };

  const flushRulesIfDirty = () => {
    if (rulesDirtyRef.current) {
      void persistRules(rules, true);
    }
  };

  const forward = () => {
    if (!current) return;
    const target = current;
    return runToast(async () => {
      const changed = draft !== target.raw ? draft : "";
      await (target.direction === "request" && holdThisResponse
        ? api.forwardHeldWithResponseIntercept(target.id, changed)
        : api.forwardHeld(target.id, changed));
      removeItem(target);
    });
  };

  const drop = () => {
    if (!current) return;
    const target = current;
    return runToast(async () => {
      await api.dropHeld(target.id);
      removeItem(target);
    });
  };

  const forwardAll = () =>
    runToast(async () => {
      await api.forwardAll();
      setQueueSynced(() => []);
      setSelectedKey(null);
    }, "Forwarded all held items.");

  const dropAll = () => {
    if (queue.length === 0) return;
    const snapshot = [...queue];
    return runToast(async () => {
      for (const item of snapshot) {
        await api.dropHeld(item.id);
      }
      setQueueSynced(() => []);
      setSelectedKey(null);
    }, `Dropped ${snapshot.length} held item(s).`);
  };

  const toggle = (v: boolean) =>
    runToast(async () => {
      await api.setIntercept(v);
      setIntercepting(v);
    });

  const bypassHost = (host: string) => {
    const bare = host.trim();
    if (!bare) return;
    const next: InterceptRule[] = [
      ...rules,
      {
        id: `rule-${Date.now()}`,
        enabled: true,
        direction: "both",
        field: "host",
        operator: "equals",
        value: bare,
        action: "pass",
      },
    ];
    void runToast(async () => {
      await api.setInterceptRules(next);
      setRules(next);
      rulesDirtyRef.current = false;
    }, `Added "Do Not Intercept" rule for ${bare}.`);
  };

  const sendHeldToRepeater = () => {
    if (!current) return;
    if (!onOpenRepeaterTab) {
      notify("Repeater hand-off unavailable.", "error");
      return;
    }
    return runToast(async () => {
      const created = await api.repeaterNewTab(
        current.url.startsWith("http://") ? "http" : "https",
        current.host,
        draft || current.raw
      );
      onOpenRepeaterTab(created);
    }, `Intercepted request to ${current.host} sent to Repeater.`);
  };

  const sendHeldToIntruder = () => {
    if (!current || !onSendToIntruder) return;
    const scheme = current.url.startsWith("http://") ? "http" : "https";
    const path = current.url.replace(/^https?:\/\/[^/]+/, "") || "/";
    const flow: FlowView = {
      id: -Date.now(),
      scheme,
      method: current.method,
      host: current.host,
      path,
      url: current.url,
      statusCode: 0,
      durationMs: 0,
      reqHeaders: {},
      respHeaders: {},
      requestRaw: draft || current.raw,
      responseRaw: "",
      respLength: 0,
      mime: "",
    };
    onSendToIntruder(flow);
    notify(`Intercepted request to ${current.host} sent to Intruder.`, "ok");
  };

  const isModified = Boolean(current && draft !== current.raw);
  const draftByteLen = useMemo(() => new TextEncoder().encode(draft).length, [draft]);

  // Global keyboard shortcuts (active Intercept tab only)
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (!visibleRef.current || e.defaultPrevented || !current || !(e.ctrlKey || e.metaKey)) return;
      const key = e.key.toLowerCase();
      const act =
        e.code === "Space" || e.key === " "
          ? () => void forward()
          : (key === "d" && e.shiftKey) || (e.altKey && key === "d")
            ? () => void drop()
            : key === "r" && !e.shiftKey && current.direction === "request"
              ? () => void sendHeldToRepeater()
              : key === "i" && !e.shiftKey && current.direction === "request"
                ? sendHeldToIntruder
                : null;
      if (act) {
        e.preventDefault();
        act();
      }
    };

    const handleInterceptForward = () => {
      if (visibleRef.current && current) void forward();
    };

    window.addEventListener("keydown", handleKey, true);
    window.addEventListener("vexar:intercept-forward", handleInterceptForward);
    return () => {
      window.removeEventListener("keydown", handleKey, true);
      window.removeEventListener("vexar:intercept-forward", handleInterceptForward);
    };
  }, [current, draft, holdThisResponse, intercepting, onSendToRepeater, onOpenRepeaterTab, onSendToIntruder]);

  const addPresetRule = (partial: Omit<InterceptRule, "id" | "enabled">) => {
    const next: InterceptRule[] = [
      ...rules,
      { id: `rule-${Date.now()}-${Math.floor(Math.random() * 1000)}`, enabled: true, ...partial },
    ];
    void persistRules(next);
  };

  const moveRule = (idx: number, dir: -1 | 1) => {
    const j = idx + dir;
    if (j < 0 || j >= rules.length) return;
    const next = [...rules];
    [next[idx], next[j]] = [next[j], next[idx]];
    void persistRules(next);
  };

  const duplicateRule = (idx: number) => {
    const src = rules[idx];
    if (!src) return;
    const copy: InterceptRule = {
      ...src,
      id: `rule-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      name: src.name ? `${src.name} (copy)` : "Copied rule",
    };
    const next = [...rules];
    next.splice(idx + 1, 0, copy);
    void persistRules(next);
  };

  const resetDefaultRules = async () => {
    if (
      !(await confirmDialog("Reset interception rules to the default static-asset bypass rule?", {
        title: "Reset Interception Rules",
        confirmLabel: "Reset",
        danger: true,
      }))
    ) {
      return;
    }
    const defaults: InterceptRule[] = [
      {
        id: "skip-static-assets",
        name: "Bypass static assets",
        enabled: true,
        direction: "request",
        field: "ext",
        operator: "static_assets",
        value: "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map",
        action: "pass",
      },
    ];
    void persistRules(defaults);
  };

  const testResult = useMemo(
    () => evaluateInterceptSample(rules, testSample),
    [rules, testSample]
  );

  return (
    <div className="split-v">
      <div className="toolbar">
        <button
          type="button"
          className={intercepting ? "intercept-toggle-on" : ""}
          onClick={() => void toggle(!intercepting)}
          title="Toggle request interception (Ctrl+T)"
          aria-pressed={intercepting}
        >
          <Icon name={intercepting ? "play" : "pause"} size={13} />
          {intercepting ? "Stop intercepting" : "Intercept requests"}
        </button>

        <span className="dim" role="status">{intercepting ? "Interception on" : "Interception off"}</span>

        <div className="toolbar-action-group" role="group" aria-label="Held request actions">
          <button
            type="button"
            className="primary"
            onClick={() => void forward()}
            disabled={!current}
            title="Forward this message to the server (Ctrl+Space)"
          >
            <Icon name="check" size={13} />
            Forward
          </button>

          <button
            type="button"
            className="danger"
            onClick={() => void drop()}
            disabled={!current}
            title="Drop this message without forwarding (Ctrl+Shift+D)"
          >
            <Icon name="trash" size={13} />
            Drop
          </button>

          <button type="button" onClick={() => void forwardAll()} disabled={queue.length === 0} title="Forward all held messages">
            Forward All ({queue.length})
          </button>

          <button type="button" className="danger" onClick={() => void dropAll()} disabled={queue.length === 0} title="Drop all held messages">
            Drop All ({queue.length})
          </button>
        </div>

        <button
          type="button"
          className={rulesOpen ? "intercept-rules-btn-open" : ""}
          aria-pressed={rulesOpen}
          onClick={() => {
            if (rulesOpen) flushRulesIfDirty();
            setRulesOpen((v) => !v);
          }}
          title="Configure conditional match / bypass rules for interception"
        >
          <Icon name="filter" size={13} /> Rules ({rules.filter((r) => r.enabled).length})
        </button>

        {queue.length > 1 && (
          <button
            type="button"
            className={queueOpen ? "primary" : ""}
            onClick={() => setQueueOpen((v) => !v)}
            title="Inspect and pick from all queued held items"
          >
            Queue ({queue.length})
          </button>
        )}

        {current?.direction === "request" && (
          <CheckPill
            label="Hold this response"
            title="Pause only this request's response after forwarding"
            checked={holdThisResponse}
            onChange={setHoldThisResponse}
          />
        )}

        <span className="spacer grow" />

        <CheckPill
          label="Intercept responses"
          title="Pause responses globally matching rules"
          checked={interceptResponses}
          onChange={(v) =>
            void runToast(async () => {
              await api.setInterceptResponses(v);
              setInterceptResponses(v);
            })
          }
        />
      </div>

      {rulesOpen && (
        <div className="rule-drawer">
          <div className="rule-drawer-header">
            <div className="rule-drawer-title row g8">
              <strong className="fs12">Conditional Interception Rules</strong>
              <span className="pill fs11 dim">Bypass overrides Intercept · Top-to-bottom within group</span>
            </div>
            <div className="row wrap g6">
              <SelectMenu
                ariaLabel="Add interception rule preset"
                value=""
                placeholder="Add preset…"
                options={INTERCEPT_PRESETS.map((p) => ({ value: p.label, label: p.label }))}
                onChange={(label) => {
                  const hit = INTERCEPT_PRESETS.find((p) => p.label === label);
                  if (hit) addPresetRule(hit.rule);
                }}
              />
              <button
                type="button"
                aria-pressed={testerOpen}
                onClick={() => setTesterOpen((o) => !o)}
              >
                <Icon name="search" size={12} /> Test Rules
              </button>
              {rules.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    const allEnabled = rules.every((r) => r.enabled);
                    void persistRules(rules.map((r) => ({ ...r, enabled: !allEnabled })));
                  }}
                >
                  {rules.every((r) => r.enabled) ? "Disable All" : "Enable All"}
                </button>
              )}
              <button type="button" onClick={() => void resetDefaultRules()}>
                Reset Defaults
              </button>
              <button
                type="button"
                className="primary"
                onClick={() =>
                  addPresetRule({
                    name: "New rule",
                    direction: "request",
                    field: "path",
                    operator: "contains",
                    value: "/api/",
                    action: "intercept",
                  })
                }
              >
                <Icon name="plus" size={12} /> Add Rule
              </button>
              <button
                type="button"
                onClick={() => {
                  flushRulesIfDirty();
                  setRulesOpen(false);
                }}
              >
                Close
              </button>
            </div>
          </div>

          {testerOpen && (
            <div className="intercept-rule-tester col g6">
              <div className="row wrap g6">
                <strong className="fs115">Rule Match Tester</strong>
                <span className={`pill fs11 ${testResult.outcome === "pass" ? "sc-ok" : testResult.outcome === "intercept" ? "sc-warn" : "dim"}`}>
                  {testResult.outcome === "pass"
                    ? `BYPASSED by "${testResult.rule?.name || testResult.rule?.value || "rule"}"`
                    : testResult.outcome === "intercept"
                      ? `INTERCEPTED by "${testResult.rule?.name || testResult.rule?.value || "rule"}"`
                      : "DEFAULT (follows Intercept toggle)"}
                </span>
              </div>
              <div className="row wrap g6">
                <SelectMenu
                  ariaLabel="Test direction"
                  value={testSample.direction}
                  options={[
                    { value: "request", label: "Request" },
                    { value: "response", label: "Response" },
                  ]}
                  onChange={(v) => setTestSample((s) => ({ ...s, direction: v as "request" | "response" }))}
                />
                <input
                  className="mono"
                  style={{ width: 72 }}
                  aria-label="Test method"
                  placeholder="GET"
                  value={testSample.method}
                  onChange={(e) => setTestSample((s) => ({ ...s, method: e.target.value }))}
                />
                <input
                  className="mono grow"
                  style={{ minWidth: 200 }}
                  aria-label="Test URL"
                  placeholder="https://api.example.com/v1/users"
                  value={testSample.url}
                  onChange={(e) => setTestSample((s) => ({ ...s, url: e.target.value }))}
                />
                {testSample.direction === "response" && (
                  <>
                    <input
                      className="mono"
                      style={{ width: 64 }}
                      aria-label="Test status"
                      placeholder="200"
                      value={testSample.status}
                      onChange={(e) => setTestSample((s) => ({ ...s, status: e.target.value }))}
                    />
                    <input
                      className="mono"
                      style={{ width: 150 }}
                      aria-label="Test MIME"
                      placeholder="application/json"
                      value={testSample.mime}
                      onChange={(e) => setTestSample((s) => ({ ...s, mime: e.target.value }))}
                    />
                  </>
                )}
                <input
                  className="mono"
                  style={{ width: 160 }}
                  aria-label="Test header snippet"
                  placeholder="Header snippet…"
                  value={testSample.header}
                  onChange={(e) => setTestSample((s) => ({ ...s, header: e.target.value }))}
                />
                <input
                  className="mono"
                  style={{ width: 150 }}
                  aria-label="Test body snippet"
                  placeholder="Body snippet…"
                  value={testSample.body}
                  onChange={(e) => setTestSample((s) => ({ ...s, body: e.target.value }))}
                />
              </div>
            </div>
          )}

          <div className="row wrap g8 intercept-rule-tester" style={{ alignItems: "center" }}>
            <span className="fw6 fs115 nw">Response Auto-Skip</span>
            <label className="row g4 fs115 dim">
              <span>Max hold (KB, 0 = off)</span>
              <input
                type="number"
                min={0}
                className="mono"
                style={{ width: 88 }}
                value={respMaxKB}
                onChange={(e) => setRespMaxKB(Math.max(0, Number(e.target.value) || 0))}
                onBlur={() =>
                  void api.setResponseHoldPolicy({
                    maxBytes: respMaxKB * 1024,
                    skipMimePrefixes: respSkipMimes.split(",").map((x) => x.trim()).filter(Boolean),
                  }).catch(() => {})
                }
              />
            </label>
            <label className="row g4 fs115 dim grow" style={{ minWidth: 220 }}>
              <span className="nw">Skip MIME prefixes</span>
              <input
                className="mono grow"
                value={respSkipMimes}
                placeholder="image/, video/, audio/, font/"
                onChange={(e) => setRespSkipMimes(e.target.value)}
                onBlur={() =>
                  void api.setResponseHoldPolicy({
                    maxBytes: respMaxKB * 1024,
                    skipMimePrefixes: respSkipMimes.split(",").map((x) => x.trim()).filter(Boolean),
                  }).catch(() => {})
                }
              />
            </label>
          </div>

          <div className="rule-list">
            {rules.map((r, idx) => (
              <div key={r.id} className={`rule-card intercept-rule-row ${!r.enabled ? "disabled-rule" : ""}`}>
                <input
                  type="checkbox"
                  checked={r.enabled}
                  aria-label="Enable rule"
                  onChange={(e) => {
                    const next = rules.map((x, i) => (i === idx ? { ...x, enabled: e.target.checked } : x));
                    void persistRules(next);
                  }}
                />
                <div className="seg-control" role="group" aria-label="Rule action">
                  <button
                    type="button"
                    className={r.action === "intercept" ? "active" : ""}
                    onClick={() => {
                      const next = rules.map((x, i) => (i === idx ? { ...x, action: "intercept" as const } : x));
                      void persistRules(next);
                    }}
                  >
                    Intercept
                  </button>
                  <button
                    type="button"
                    className={r.action === "pass" ? "active seg-ok" : ""}
                    onClick={() => {
                      const next = rules.map((x, i) => (i === idx ? { ...x, action: "pass" as const } : x));
                      void persistRules(next);
                    }}
                  >
                    Bypass
                  </button>
                </div>
                <div className="seg-control" role="group" aria-label="Message direction">
                  {([
                    ["request", "Req"],
                    ["response", "Resp"],
                    ["both", "Both"],
                  ] as const).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={r.direction === val ? "active" : ""}
                      onClick={() => {
                        const next = rules.map((x, i) => (i === idx ? { ...x, direction: val } : x));
                        void persistRules(next);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <input
                  aria-label="Rule name"
                  placeholder="Rule name"
                  title={r.name ?? ""}
                  value={r.name ?? ""}
                  onChange={(e) => {
                    rulesDirtyRef.current = true;
                    setRules(rules.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)));
                  }}
                  onBlur={() => void persistRules(rules, true)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") e.currentTarget.blur();
                  }}
                />
                <SelectMenu
                  ariaLabel="Rule field"
                  value={r.field}
                  options={[
                    { value: "host", label: "Host" },
                    { value: "path", label: "Path" },
                    { value: "method", label: "Method" },
                    { value: "url", label: "Full URL" },
                    { value: "ext", label: "Extension" },
                    { value: "header", label: "Headers" },
                    { value: "body", label: "Body" },
                    { value: "status", label: "Status" },
                    { value: "mime", label: "Content-Type" },
                  ]}
                  onChange={(val) => {
                    const next = rules.map((x, i) => (i === idx ? { ...x, field: val as InterceptRule["field"] } : x));
                    void persistRules(next);
                  }}
                />
                <SelectMenu
                  ariaLabel="Rule operator"
                  value={r.operator}
                  options={[
                    { value: "contains", label: "Contains" },
                    { value: "not_contains", label: "Not contains" },
                    { value: "equals", label: "Equals" },
                    { value: "regex", label: "Regex" },
                    { value: "static_assets", label: "Static assets" },
                  ]}
                  onChange={(val) => {
                    const next = rules.map((x, i) => (i === idx ? { ...x, operator: val as InterceptRule["operator"] } : x));
                    void persistRules(next);
                  }}
                />
                <input
                  className="mono"
                  aria-label="Rule match value"
                  value={r.value}
                  onChange={(e) => {
                    rulesDirtyRef.current = true;
                    setRules(rules.map((x, i) => (i === idx ? { ...x, value: e.target.value } : x)));
                  }}
                  onBlur={() => void persistRules(rules, true)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.currentTarget.blur();
                    }
                  }}
                  placeholder="Match pattern or comma-separated extensions…"
                />
                <div className="row g4" role="group" aria-label={`Rule ${idx + 1} actions`}>
                  <button type="button" className="icon-btn" title="Move rule up" aria-label="Move rule up" disabled={idx === 0} onClick={() => moveRule(idx, -1)}>
                    <MiniArrow dir="up" />
                  </button>
                  <button type="button" className="icon-btn" title="Move rule down" aria-label="Move rule down" disabled={idx === rules.length - 1} onClick={() => moveRule(idx, 1)}>
                    <MiniArrow dir="down" />
                  </button>
                  <button type="button" className="icon-btn" title="Duplicate rule" aria-label="Duplicate rule" onClick={() => duplicateRule(idx)}>
                    <Icon name="duplicate" size={12} />
                  </button>
                  <button
                    type="button"
                    className="icon-btn danger"
                    title="Remove rule"
                    aria-label="Remove rule"
                    onClick={() => {
                      const next = rules.filter((_, i) => i !== idx);
                      void persistRules(next);
                    }}
                  >
                    <Icon name="trash" size={12} />
                  </button>
                </div>
              </div>
            ))}
            {rules.length === 0 && (
              <div className="dim fs12" style={{ padding: "4px 2px" }}>
                No interception rules configured. Add a rule or pick a preset above.
              </div>
            )}
          </div>
        </div>
      )}

      {queueOpen && queue.length > 1 && (
        <div className="intercept-queue-drawer">
          <table className="results-table w100" style={{ tableLayout: "fixed" }}>
            <thead>
              <tr>
                <th style={{ width: 78 }}>Dir</th>
                <th style={{ width: 76 }}>Method</th>
                <th style={{ width: 180 }}>Host</th>
                <th>URL</th>
                <th style={{ width: 150 }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {queue.map((h) => {
                const k = itemKey(h);
                return (
                  <tr
                    key={k}
                    className={`cp${current && itemKey(current) === k ? " sel" : ""}`}
                    onClick={() => setSelectedKey(k)}
                  >
                    <td className="mono fs11">{h.direction.toUpperCase()}</td>
                    <td className="method">{h.method}</td>
                    <td className="trunc mono">{h.host}</td>
                    <td className="trunc mono dim" title={h.url}>{h.url}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="row g4">
                        <button
                          type="button"
                          onClick={() =>
                            void runToast(async () => {
                              await api.forwardHeld(h.id, "");
                              removeItem(h);
                            })
                          }
                        >
                          Fwd
                        </button>
                        <button
                          type="button"
                          className="danger"
                          onClick={() =>
                            void runToast(async () => {
                              await api.dropHeld(h.id);
                              removeItem(h);
                            })
                          }
                        >
                          Drop
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {armed.length > 0 && (
        <div className="intercept-armed">
          <b>Waiting for next request</b>
          {armed.map((item) => (
            <div className="row" key={`${item.host} ${item.path}`}>
              <span className="mono grow" title={`${item.host}${item.path}`}>
                {item.host}
                {item.path}
              </span>
              {item.count > 1 && <span className="dim">×{item.count}</span>}
              <button
                type="button"
                onClick={() =>
                  void runToast(async () => {
                    await api.cancelArmedIntercept(item.host, item.path);
                    setArmed(await api.getArmedIntercepts());
                  })
                }
              >
                Cancel
              </button>
            </div>
          ))}
        </div>
      )}

      {current ? (
        <div className="split-v" style={{ flex: 1 }}>
          <div className="toolbar" style={{ background: "var(--bg-elev-2)", borderBottom: "1px solid var(--border)" }}>
            <span className="pill" style={{ fontWeight: 700, background: "var(--accent-subtle)", color: "var(--accent)" }}>
              {current.direction === "request" ? "REQUEST" : "RESPONSE"}
            </span>
            <span className="method">{current.method}</span>
            <span className="mono grow trunc" title={current.url}>
              {current.url}
            </span>
            {isModified && <span className="pill" style={{ color: "var(--warn)" }}>Modified</span>}
            <span className="dim mono fs115">{draftByteLen.toLocaleString()} bytes</span>
            {isModified && (
              <button type="button" onClick={() => setDraft(current.raw)} title="Discard edits and restore original message">
                Revert
              </button>
            )}
            {current.direction === "request" && (
              <>
                <button
                  type="button"
                  onClick={() => setDraft((d) => applyAutoContentLength(d))}
                  title="Recalculate Content-Length header to match edited body"
                >
                  Fix CL
                </button>
                <button type="button" onClick={() => bypassHost(current.host)} title={`Add a Do Not Intercept rule for ${current.host}`}>
                  Bypass Host
                </button>
                <button type="button" onClick={() => void sendHeldToRepeater()} title="Send to Repeater (Ctrl+R)">
                  <Icon name="repeat" size={13} />
                  Repeater
                </button>
                <button type="button" onClick={sendHeldToIntruder} title="Send to Intruder (Ctrl+I)">
                  <Icon name="crosshair" size={13} />
                  Intruder
                </button>
                <button
                  type="button"
                  className={inspectorOpen ? "primary" : ""}
                  aria-pressed={inspectorOpen}
                  onClick={() => setInspectorOpen((v) => !v)}
                >
                  Inspector
                </button>
              </>
            )}
          </div>

          <div className="grow" style={{ minHeight: 0, display: "flex", flexDirection: "column" }}>
            {(() => {
              const editorPane = (
                <RawMessage
                  title={current.direction === "request" ? "Held Request (Editable)" : "Held Response (Editable)"}
                  messageKind={current.direction === "request" ? "request" : "response"}
                  allowHeadersMode
                  allowPreviewMode={current.direction === "response"}
                  urlHint={current.url}
                  hostHint={current.host}
                  value={draft}
                  editable
                  onChange={setDraft}
                  extraContextItems={
                    current.direction === "request"
                      ? [
                          { label: "Forward Request", icon: "play", hint: "Ctrl+Space", onClick: () => void forward() },
                          { label: "Drop Request", icon: "trash", hint: "Ctrl+Shift+D", danger: true, onClick: () => void drop() },
                          { label: "Send Held Request to Repeater", icon: "repeat", hint: "Ctrl+R", onClick: () => void sendHeldToRepeater() },
                          { label: "Send Held Request to Intruder", icon: "crosshair", hint: "Ctrl+I", onClick: sendHeldToIntruder },
                          { label: `Bypass Host (${current.host})`, icon: "filter", onClick: () => bypassHost(current.host) },
                          {
                            label: "Do intercept: response to this request",
                            icon: "pause",
                            checked: holdThisResponse,
                            onClick: () => setHoldThisResponse((v) => !v),
                          },
                        ]
                      : [
                          { label: "Forward Response", icon: "play", hint: "Ctrl+Space", onClick: () => void forward() },
                          { label: "Drop Response", icon: "trash", hint: "Ctrl+Shift+D", danger: true, onClick: () => void drop() },
                          { label: `Bypass Host (${current.host})`, icon: "filter", onClick: () => bypassHost(current.host) },
                        ]
                  }
                />
              );
              if (inspectorOpen && current.direction === "request") {
                return (
                  <ResizableSplit
                    direction="horizontal"
                    storageKey="intercept.inspector"
                    initialSize={68}
                    minSize={42}
                    maxSize={82}
                    separatorLabel="Resize held message editor and inspector"
                    first={editorPane}
                    second={<RequestInspector raw={draft} onChange={setDraft} urlHint={current.url} />}
                  />
                );
              }
              return editorPane;
            })()}
          </div>
        </div>
      ) : (
        <EmptyState icon="pause" title={intercepting || armed.length ? "Waiting for traffic…" : "Request interception is OFF"}>
          {armed.length
            ? "The next request matching an armed URL will pause here. You can then choose to hold its response before forwarding."
            : intercepting
              ? "Waiting for browser requests… traffic pauses here for inspection and editing before forwarding."
              : "Traffic passes straight through without stopping. Toggle Intercept ON above to hold requests for modification."}
        </EmptyState>
      )}
    </div>
  );
}
