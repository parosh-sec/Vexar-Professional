import { createPortal } from "react-dom";
import type { RefObject } from "react";
import SelectMenu from "../SelectMenu";
import Icon from "../Icon";
import { BambdaRule } from "../../lib/api";

export interface HistoryPresetItem {
  name: string;
}

export interface HistoryFilterBarProps {
  filtersOpen: boolean;
  setFiltersOpen: (open: boolean) => void;
  filterPopoverPanel: RefObject<HTMLDivElement>;
  filterPos: { top: number; left: number; maxHeight: number };
  filter: string;
  setFilter: (v: string) => void;
  hostFilter: string;
  setHostFilter: (v: string) => void;
  pathFilter: string;
  setPathFilter: (v: string) => void;
  searchBodies: boolean;
  setSearchBodies: (v: boolean) => void;
  method: string;
  setMethod: (v: string) => void;
  methods: string[];
  statusMin: string;
  setStatusMin: (v: string) => void;
  statusMax: string;
  setStatusMax: (v: string) => void;
  hideStatus: string;
  setHideStatus: (v: string) => void;
  lengthMin: string;
  setLengthMin: (v: string) => void;
  lengthMax: string;
  setLengthMax: (v: string) => void;
  durationMin: string;
  setDurationMin: (v: string) => void;
  durationMax: string;
  setDurationMax: (v: string) => void;
  mime: string;
  setMime: (v: string) => void;
  extension: string;
  setExtension: (v: string) => void;
  hasParameters: boolean;
  setHasParameters: (v: boolean) => void;
  annotated: boolean;
  setAnnotated: (v: boolean) => void;
  edited: boolean;
  setEdited: (v: boolean) => void;
  listener: string;
  setListener: (v: string) => void;
  inScopeOnly: boolean;
  setInScopeOnly: (v: boolean) => void;
  targetHosts: string[];
  presets: HistoryPresetItem[];
  applyPreset: (p: any) => void;
  savePreset: () => void | Promise<void>;
  deletePreset: (name: string) => void;
  httpqlOpen: boolean;
  httpql: string;
  setHttpql: (v: string) => void;
  httpqlErr: string;
  bambdaOpen: boolean;
  bambda: string;
  setBambda: (v: string) => void;
  customColScript: string;
  setCustomColScript: (v: string) => void;
  bambdaErr: string;
  bambdaAutoOpen: boolean;
  onToggleBambdaAuto: () => void;
  bambdaRules: BambdaRule[];
  setBambdaRules: (fn: (prev: BambdaRule[]) => BambdaRule[]) => void;
  bambdaRuleErr: string;
  onSaveBambdaRules: () => void | Promise<void>;
}

export function HistoryFilterPopover(props: HistoryFilterBarProps) {
  if (!props.filtersOpen) return null;
  const numField = (label: string, val: string, set: (v: string) => void, min = "0", max?: string, placeholder = "Any") => (
    <label key={label} className="history-filter-field">
      {label}
      <input type="number" min={min} max={max} placeholder={placeholder} value={val} onChange={(e) => set(e.target.value)} />
    </label>
  );
  const textField = (label: string, val: string, set: (v: string) => void, placeholder: string, mono = false) => (
    <label key={label} className="history-filter-field">
      {label}
      <input className={mono ? "mono" : undefined} placeholder={placeholder} value={val} onChange={(e) => set(e.target.value)} />
    </label>
  );
  return createPortal(
    <>
      <div className="popover-scrim" aria-hidden="true" onClick={() => props.setFiltersOpen(false)} />
      <div
        ref={props.filterPopoverPanel}
        id="history-filters"
        className="history-filter-popover"
        role="dialog"
        aria-label="Proxy History filters"
        style={{ top: props.filterPos.top, left: props.filterPos.left, maxHeight: props.filterPos.maxHeight }}
      >
        <div className="history-filter-heading">
          <div>
            <strong>Filter History</strong>
            <span>Results update as you change options.</span>
          </div>
          <button type="button" className="icon-btn" aria-label="Close filters" onClick={() => props.setFiltersOpen(false)}>
            <Icon name="x" size={14} />
          </button>
        </div>
        <div className="history-filter-content">
          <section className="history-filter-section col g6">
            <h4>Search &amp; Scope</h4>
            {textField("Host, Path, Method, or Body Text", props.filter, props.setFilter, "Enter a host, path, method, or text…")}
            <div className="history-filter-range">
              {textField("Host Filter", props.hostFilter, props.setHostFilter, "api.example.com", true)}
              {textField("Path Filter", props.pathFilter, props.setPathFilter, "/api/v1/users", true)}
            </div>
            <label className="history-filter-option">
              <input type="checkbox" checked={props.searchBodies} onChange={(e) => props.setSearchBodies(e.target.checked)} />
              Include Request and Response Bodies
            </label>
            <label className="history-filter-option">
              <input
                type="checkbox"
                checked={props.inScopeOnly}
                disabled={props.targetHosts.length === 0}
                onChange={(e) => {
                  props.setInScopeOnly(e.target.checked);
                  try {
                    localStorage.setItem("vexar.history.inScope", e.target.checked ? "1" : "0");
                  } catch {}
                }}
              />
              In Scope Only {props.targetHosts.length > 0 ? `(${props.targetHosts.length} hosts)` : ""}
            </label>
            {props.targetHosts.length === 0 && (
              <span className="history-filter-hint">Add hosts in Scope settings to enable this filter.</span>
            )}
            {textField("Proxy Listener", props.listener, props.setListener, "Example: 127.0.0.1:8080")}
          </section>
          <section className="history-filter-section col g8">
            <div>
              <h4>Request Method</h4>
              <div className="history-method-options" role="group" aria-label="Request method">
                {["", ...props.methods].map((m) => (
                  <button key={m || "all"} type="button" className={props.method === m ? "active" : ""} aria-pressed={props.method === m} onClick={() => props.setMethod(m)}>
                    {m || "All"}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <h4>Response Status</h4>
              <div className="history-filter-range">
                {numField("Min Status", props.statusMin, props.setStatusMin, "100", "599", "100")}
                {numField("Max Status", props.statusMax, props.setStatusMax, "100", "599", "599")}
              </div>
              {textField("Hide Status Codes", props.hideStatus, props.setHideStatus, "Example: 304, 404")}
              <span className="history-filter-hint">Separate codes with commas.</span>
            </div>
          </section>
          <section className="history-filter-section col g6">
            <h4>Response Size, Time &amp; Flags</h4>
            <div className="history-filter-range">
              {numField("Min Body (B)", props.lengthMin, props.setLengthMin)}
              {numField("Max Body (B)", props.lengthMax, props.setLengthMax)}
              {numField("Min Time (ms)", props.durationMin, props.setDurationMin)}
              {numField("Max Time (ms)", props.durationMax, props.setDurationMax)}
            </div>
            <div className="history-filter-range">
              {textField("MIME Type", props.mime, props.setMime, "application/json")}
              {textField("Extension", props.extension, props.setExtension, "js or .json")}
            </div>
            {([
              [props.hasParameters, props.setHasParameters, "Requests With Parameters"],
              [props.annotated, props.setAnnotated, "Highlighted or Commented"],
              [props.edited, props.setEdited, "Edited by Intercept or Match/Replace"],
            ] as const).map(([checked, set, label]) => (
              <label key={label} className="history-filter-option">
                <input type="checkbox" checked={checked} onChange={(e) => set(e.target.checked)} /> {label}
              </label>
            ))}
          </section>
          <section className="history-filter-section history-filter-section-wide">
            <h4>Saved Filters</h4>
            <div className="history-filter-presets">
              <SelectMenu
                ariaLabel="Apply saved filter"
                value=""
                placeholder="Select a saved filter…"
                options={props.presets.map((p) => ({ value: p.name, label: p.name }))}
                onChange={(val) => {
                  const preset = props.presets.find((p) => p.name === val);
                  if (preset) props.applyPreset(preset);
                }}
              />
              <button type="button" onClick={() => void props.savePreset()}>
                Save Current
              </button>
            </div>
            {props.presets.length > 0 && (
              <div className="history-saved-filter-list">
                {props.presets.map((p) => (
                  <span key={p.name} className="pill">
                    {p.name}
                    <button
                      type="button"
                      title={`Delete ${p.name}`}
                      aria-label={`Delete ${p.name}`}
                      onClick={() => props.deletePreset(p.name)}
                    >
                      <Icon name="x" size={11} />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </section>
        </div>
        <div className="history-filter-footer">
          <button
            type="button"
            onClick={() => {
              for (const fn of [
                props.setFilter, props.setHostFilter, props.setPathFilter, props.setMethod,
                props.setHideStatus, props.setStatusMin, props.setStatusMax, props.setLengthMin,
                props.setLengthMax, props.setDurationMin, props.setDurationMax, props.setMime,
                props.setExtension, props.setListener,
              ]) fn("");
              for (const fn of [
                props.setSearchBodies, props.setInScopeOnly, props.setHasParameters,
                props.setAnnotated, props.setEdited,
              ]) fn(false);
              try {
                localStorage.setItem("vexar.history.inScope", "0");
              } catch {}
            }}
          >
            Reset Filters
          </button>
          <button type="button" className="primary" onClick={() => props.setFiltersOpen(false)}>
            Done
          </button>
        </div>
      </div>
    </>,
    document.body
  );
}

export function HistoryQueryBars(props: HistoryFilterBarProps) {
  return (
    <>
      {props.httpqlOpen && (
        <div className="row wrap w100 g6 bt" style={{ paddingTop: 6 }}>
          <input
            className="mono grow fs12"
            placeholder='HTTPQL query, e.g. req.method:POST AND resp.code>=400 AND -req.ext:.js'
            value={props.httpql}
            onChange={(e) => props.setHttpql(e.target.value)}
          />
          {props.httpqlErr && <span className="err-text fs11">{props.httpqlErr}</span>}
          {([
            ["Hide Assets", "-req.ext:.css -req.ext:.js -req.ext:.png -req.ext:.svg -req.ext:.woff2"],
            ["JSON", "resp.mime:json"],
            ["Errors", "resp.code>=400"],
            ["Mutating", "(req.method:POST OR req.method:PUT OR req.method:PATCH)"],
          ] as const).map(([label, q]) => (
            <button key={label} type="button" onClick={() => props.setHttpql(q)}>{label}</button>
          ))}
          {props.httpql && <button type="button" onClick={() => props.setHttpql("")}>Clear</button>}
        </div>
      )}
      {props.bambdaOpen && (
        <div className="history-bambda-bar row wrap">
          <label className="field" style={{ flex: "2 1 320px" }}>
            <span className="fw6 fs12">Bambda Filter JS</span>
            <input
              className="mono"
              style={{ borderColor: props.bambdaErr ? "var(--err)" : undefined }}
              placeholder='e.statusCode >= 500 || e.path.includes("admin")'
              spellCheck={false}
              value={props.bambda}
              onChange={(e) => props.setBambda(e.target.value)}
            />
          </label>
          <label className="field" style={{ flex: "1 1 240px" }}>
            <span className="fw6 fs12">Custom Column JS</span>
            <input
              className="mono"
              style={{ borderColor: props.bambdaErr ? "var(--err)" : undefined }}
              placeholder='e.reqHeader("X-Request-Id")'
              spellCheck={false}
              value={props.customColScript}
              onChange={(e) => props.setCustomColScript(e.target.value)}
            />
          </label>
          {props.bambdaErr && <span className="err-text fs115 as-fe" style={{ paddingBottom: 6 }}>{props.bambdaErr}</span>}
          {(props.bambda || props.customColScript) && (
            <button className="as-fe" onClick={() => { props.setBambda(""); props.setCustomColScript(""); }}>Clear</button>
          )}
          <button
            className="as-fe"
            onClick={props.onToggleBambdaAuto}
            title="Manage passive Bambda JavaScript rules that automatically highlight & comment incoming traffic"
          >
            Auto-Tag Rules ({props.bambdaRules.filter((r) => r.enabled).length})
          </button>
          {props.bambdaAutoOpen && (
            <div className="split-v" style={{ width: "100%", marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--border)", gap: 6 }}>
              <div className="row">
                <b style={{ fontSize: 12 }}>Passive Bambda Auto-Tag Rules</b>
                <span className="dim fs115">Auto-highlight and tag new flows as they arrive.</span>
                <span className="grow" />
                <button
                  type="button"
                  onClick={() =>
                    props.setBambdaRules((prev) => [
                      ...prev,
                      { id: `b-${Date.now()}`, name: "New Auto-Tag", enabled: true, script: "flow.statusCode >= 500", highlight: "red", comment: "5xx error" },
                    ])
                  }
                >
                  <Icon name="plus" size={12} /> Rule
                </button>
                <button className="primary" onClick={() => void props.onSaveBambdaRules()}>
                  Save Auto-Tags
                </button>
              </div>
              {props.bambdaRuleErr && <div className="err-text fs115">{props.bambdaRuleErr}</div>}
              {props.bambdaRules.map((rule, idx) => (
                <div key={rule.id || idx} className="row wrap g6">
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={(e) => props.setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, enabled: e.target.checked } : r)))}
                  />
                  <input
                    value={rule.name}
                    placeholder="Rule name"
                    style={{ width: 130 }}
                    onChange={(e) => props.setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))}
                  />
                  <input
                    className="mono grow"
                    value={rule.script}
                    placeholder='flow.statusCode >= 500 && flow.path.includes("/api/")'
                    onChange={(e) => props.setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, script: e.target.value } : r)))}
                  />
                  <SelectMenu
                    ariaLabel="Rule highlight color"
                    value={rule.highlight || ""}
                    onChange={(val) => props.setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, highlight: val } : r)))}
                    options={[
                      { value: "", label: "No color" },
                      { value: "red", label: "Red" },
                      { value: "orange", label: "Orange" },
                      { value: "yellow", label: "Yellow" },
                      { value: "green", label: "Green" },
                      { value: "blue", label: "Blue" },
                      { value: "purple", label: "Purple" },
                    ]}
                  />
                  <input
                    value={rule.comment || ""}
                    placeholder="Auto note"
                    style={{ width: 130 }}
                    onChange={(e) => props.setBambdaRules((prev) => prev.map((r, i) => (i === idx ? { ...r, comment: e.target.value } : r)))}
                  />
                  <button type="button" className="danger icon-btn" aria-label="Remove rule" onClick={() => props.setBambdaRules((prev) => prev.filter((_, i) => i !== idx))}>
                    <Icon name="x" size={12} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  );
}
