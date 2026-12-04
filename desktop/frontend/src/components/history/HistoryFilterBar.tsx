import { createPortal } from "react-dom";
import type { RefObject } from "react";
import SelectMenu from "../SelectMenu";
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
          <button type="button" aria-label="Close filters" onClick={() => props.setFiltersOpen(false)}>
            ×
          </button>
        </div>
        <div className="history-filter-content">
          <section className="history-filter-section">
            <h4>Search</h4>
            <label className="history-filter-field">
              Host, Path, Method, or Body Text
              <input
                placeholder="Enter a host, path, method, or text…"
                value={props.filter}
                onChange={(e) => props.setFilter(e.target.value)}
              />
            </label>
            <div className="history-filter-range">
              <label className="history-filter-field">
                Host Filter
                <input
                  className="mono"
                  placeholder="api.example.com"
                  value={props.hostFilter}
                  onChange={(e) => props.setHostFilter(e.target.value)}
                />
              </label>
              <label className="history-filter-field">
                Path Filter
                <input
                  className="mono"
                  placeholder="/api/v1/users"
                  value={props.pathFilter}
                  onChange={(e) => props.setPathFilter(e.target.value)}
                />
              </label>
            </div>
            <label className="history-filter-option">
              <input
                type="checkbox"
                checked={props.searchBodies}
                onChange={(e) => props.setSearchBodies(e.target.checked)}
              />
              Include Request and Response Bodies
            </label>
          </section>
          <section className="history-filter-section">
            <h4>Request Method</h4>
            <div className="history-method-options" role="group" aria-label="Request method">
              {["", ...props.methods].map((m) => (
                <button
                  key={m || "all"}
                  type="button"
                  className={props.method === m ? "active" : ""}
                  aria-pressed={props.method === m}
                  onClick={() => props.setMethod(m)}
                >
                  {m || "All Methods"}
                </button>
              ))}
            </div>
          </section>
          <section className="history-filter-section">
            <h4>Response Status</h4>
            <div className="history-filter-range">
              <label className="history-filter-field">
                Minimum Status
                <input
                  type="number"
                  min="100"
                  max="599"
                  placeholder="100"
                  value={props.statusMin}
                  onChange={(e) => props.setStatusMin(e.target.value)}
                />
              </label>
              <label className="history-filter-field">
                Maximum Status
                <input
                  type="number"
                  min="100"
                  max="599"
                  placeholder="599"
                  value={props.statusMax}
                  onChange={(e) => props.setStatusMax(e.target.value)}
                />
              </label>
            </div>
            <label className="history-filter-field">
              Hide Status Codes
              <input
                placeholder="Example: 304, 404"
                value={props.hideStatus}
                onChange={(e) => props.setHideStatus(e.target.value)}
              />
            </label>
            <span className="history-filter-hint">Separate codes with commas.</span>
          </section>
          <section className="history-filter-section">
            <h4>Response Size and Time</h4>
            <div className="history-filter-range">
              <label className="history-filter-field">
                Minimum Wire Body (bytes)
                <input
                  type="number"
                  min="0"
                  placeholder="Any"
                  value={props.lengthMin}
                  onChange={(e) => props.setLengthMin(e.target.value)}
                />
              </label>
              <label className="history-filter-field">
                Maximum Wire Body (bytes)
                <input
                  type="number"
                  min="0"
                  placeholder="Any"
                  value={props.lengthMax}
                  onChange={(e) => props.setLengthMax(e.target.value)}
                />
              </label>
              <label className="history-filter-field">
                Minimum Time (ms)
                <input
                  type="number"
                  min="0"
                  placeholder="Any"
                  value={props.durationMin}
                  onChange={(e) => props.setDurationMin(e.target.value)}
                />
              </label>
              <label className="history-filter-field">
                Maximum Time (ms)
                <input
                  type="number"
                  min="0"
                  placeholder="Any"
                  value={props.durationMax}
                  onChange={(e) => props.setDurationMax(e.target.value)}
                />
              </label>
            </div>
            <label className="history-filter-field">
              MIME Type
              <input
                placeholder="Example: application/json"
                value={props.mime}
                onChange={(e) => props.setMime(e.target.value)}
              />
            </label>
            <label className="history-filter-field">
              Path Extension
              <input
                placeholder="Example: js or .json"
                value={props.extension}
                onChange={(e) => props.setExtension(e.target.value)}
              />
            </label>
            <label className="history-filter-option">
              <input
                type="checkbox"
                checked={props.hasParameters}
                onChange={(e) => props.setHasParameters(e.target.checked)}
              />{" "}
              Requests With Parameters
            </label>
            <label className="history-filter-option">
              <input
                type="checkbox"
                checked={props.annotated}
                onChange={(e) => props.setAnnotated(e.target.checked)}
              />{" "}
              Highlighted or Commented
            </label>
            <label className="history-filter-option">
              <input
                type="checkbox"
                checked={props.edited}
                onChange={(e) => props.setEdited(e.target.checked)}
              />{" "}
              Edited by Intercept or Match/Replace
            </label>
            <label className="history-filter-field">
              Proxy Listener
              <input
                placeholder="Example: 127.0.0.1:8080"
                value={props.listener}
                onChange={(e) => props.setListener(e.target.value)}
              />
            </label>
          </section>
          <section className="history-filter-section">
            <h4>Scope</h4>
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
          </section>
          <section className="history-filter-section">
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
                      ×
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
              props.setFilter("");
              props.setHostFilter("");
              props.setPathFilter("");
              props.setMethod("");
              props.setHideStatus("");
              props.setSearchBodies(false);
              props.setInScopeOnly(false);
              props.setStatusMin("");
              props.setStatusMax("");
              props.setLengthMin("");
              props.setLengthMax("");
              props.setDurationMin("");
              props.setDurationMax("");
              props.setMime("");
              props.setExtension("");
              props.setHasParameters(false);
              props.setAnnotated(false);
              props.setEdited(false);
              props.setListener("");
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
        <div className="row wrap" style={{ width: "100%", gap: 6, paddingTop: 6, borderTop: "1px solid var(--border)" }}>
          <input
            className="mono grow"
            placeholder='HTTPQL query, e.g. req.method:POST AND resp.code>=400 AND -req.ext:.js'
            value={props.httpql}
            onChange={(e) => props.setHttpql(e.target.value)}
            style={{ fontSize: 12, padding: "4px 8px" }}
          />
          {props.httpqlErr && <span className="err-text" style={{ fontSize: 11 }}>{props.httpqlErr}</span>}
          <button style={{ fontSize: 11 }} onClick={() => props.setHttpql("-req.ext:.css -req.ext:.js -req.ext:.png -req.ext:.svg -req.ext:.woff2")}>
            Hide Assets
          </button>
          <button style={{ fontSize: 11 }} onClick={() => props.setHttpql("resp.mime:json")}>
            JSON
          </button>
          <button style={{ fontSize: 11 }} onClick={() => props.setHttpql("resp.code>=400")}>
            Errors
          </button>
          <button style={{ fontSize: 11 }} onClick={() => props.setHttpql("(req.method:POST OR req.method:PUT OR req.method:PATCH)")}>
            Mutating
          </button>
          {props.httpql && <button style={{ fontSize: 11 }} onClick={() => props.setHttpql("")}>Clear</button>}
        </div>
      )}
      {props.bambdaOpen && (
        <div className="history-bambda-bar row wrap">
          <label className="field" style={{ flex: "2 1 320px" }}>
            <span style={{ fontWeight: 600, fontSize: 12 }}>Bambda Filter JS</span>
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
            <span style={{ fontWeight: 600, fontSize: 12 }}>Custom Column JS</span>
            <input
              className="mono"
              style={{ borderColor: props.bambdaErr ? "var(--err)" : undefined }}
              placeholder='e.reqHeader("X-Request-Id")'
              spellCheck={false}
              value={props.customColScript}
              onChange={(e) => props.setCustomColScript(e.target.value)}
            />
          </label>
          {props.bambdaErr && (
            <span className="err-text" style={{ fontSize: 11.5, alignSelf: "flex-end", paddingBottom: 6 }}>
              {props.bambdaErr}
            </span>
          )}
          {(props.bambda || props.customColScript) && (
            <button
              style={{ alignSelf: "flex-end" }}
              onClick={() => {
                props.setBambda("");
                props.setCustomColScript("");
              }}
            >
              Clear
            </button>
          )}
          <button
            style={{ alignSelf: "flex-end" }}
            onClick={props.onToggleBambdaAuto}
            title="Manage passive Bambda JavaScript rules that automatically highlight & comment incoming traffic"
          >
            Auto-Tag Rules ({props.bambdaRules.filter((r) => r.enabled).length})
          </button>
          {props.bambdaAutoOpen && (
            <div className="split-v" style={{ width: "100%", marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--border)", gap: 6 }}>
              <div className="row" style={{ gap: 8 }}>
                <b style={{ fontSize: 12 }}>Passive Bambda Auto-Tag Rules</b>
                <span className="dim" style={{ fontSize: 11.5 }}>Auto-highlight and tag new flows as they arrive.</span>
                <span className="grow" />
                <button
                  onClick={() =>
                    props.setBambdaRules((prev) => [
                      ...prev,
                      { id: `b-${Date.now()}`, name: "New Auto-Tag", enabled: true, script: "flow.statusCode >= 500", highlight: "red", comment: "5xx error" },
                    ])
                  }
                >
                  + Rule
                </button>
                <button className="primary" onClick={() => void props.onSaveBambdaRules()}>
                  Save Auto-Tags
                </button>
              </div>
              {props.bambdaRuleErr && <div className="err-text" style={{ fontSize: 11.5 }}>{props.bambdaRuleErr}</div>}
              {props.bambdaRules.map((rule, idx) => (
                <div key={rule.id || idx} className="row wrap" style={{ gap: 6 }}>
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
                  <button className="danger" onClick={() => props.setBambdaRules((prev) => prev.filter((_, i) => i !== idx))}>
                    ✕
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
