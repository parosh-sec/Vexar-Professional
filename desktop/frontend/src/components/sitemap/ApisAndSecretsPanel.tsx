import { useRef, useState } from "react";
import { api, APISchemaSeed, copyText, DiscoveryItem } from "../../lib/api";
import { buildHttpFlowMenu } from "../../lib/flowMenu";
import { notify } from "../../lib/toast";
import { useWorkbenchActions } from "../../lib/workbenchActions";
import ContextMenu from "../ContextMenu";
import EmptyState from "../EmptyState";
import SelectMenu from "../SelectMenu";

interface Props {
  selectedOrigin?: string;
  discovery: DiscoveryItem[];
  onRefreshPassive: () => void;
  onSendToRepeater: (flowId: number) => void;
}

/** Separated Target workspace for OpenAPI/GraphQL schema imports and passive traffic artifacts. */
export default function ApisAndSecretsPanel({
  selectedOrigin,
  discovery,
  onRefreshPassive,
  onSendToRepeater,
}: Props) {
  const actions = useWorkbenchActions();
  const [section, setSection] = useState<"apis" | "artifacts">("apis");
  const [openApiText, setOpenApiText] = useState("");
  const [gqlText, setGqlText] = useState("");
  const [gqlEndpoint, setGqlEndpoint] = useState(() =>
    selectedOrigin ? `${selectedOrigin}/graphql` : "https://example.com/graphql"
  );
  const [schemaPreview, setSchemaPreview] = useState<{ seeds: APISchemaSeed[]; isGraphQL: boolean; raw: string; endpoint: string } | null>(null);
  const [schemaBusy, setSchemaBusy] = useState(false);
  const openApiFileRef = useRef<HTMLInputElement>(null);
  const gqlFileRef = useRef<HTMLInputElement>(null);

  const inspectSchema = async (raw: string, isGraphQL: boolean, endpoint = "") => {
    setSchemaBusy(true);
    try {
      const seeds = await api.previewAPISchema(raw, isGraphQL, endpoint);
      setSchemaPreview({ seeds, isGraphQL, raw, endpoint });
      notify(`Discovered ${seeds.length} endpoint(s) from schema.`, "ok");
    } catch (e: any) {
      notify(`Schema parse failed: ${e?.message ?? e}`, "error");
    } finally {
      setSchemaBusy(false);
    }
  };

  const seedOrScanSchema = async (scan: boolean) => {
    if (!schemaPreview) return;
    setSchemaBusy(true);
    try {
      if (scan) {
        const defaults = await api.getScanDefaults();
        const count = await api.siteScanFromSchema(schemaPreview.raw, schemaPreview.isGraphQL, schemaPreview.endpoint, {
          includeUnsafe: false,
          includeDelete: false,
          aggressive: defaults.aggressive,
          plus: defaults.plus,
          skipQuery: defaults.skipQuery,
          skipBody: defaults.skipBody,
          skipJson: defaults.skipJson,
          rateLimitMs: defaults.rateLimitMs,
          maxRequests: defaults.maxRequests,
          enabledChecks: defaults.enabledChecks,
        });
        notify(`Seeded ${count} endpoint(s) and started authorized Site Scan.`, "ok");
      } else {
        const count = await api.seedSiteMapFromSchema(schemaPreview.raw, schemaPreview.isGraphQL, schemaPreview.endpoint);
        notify(`Added ${count} endpoint(s) to Site Map.`, "ok");
      }
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    } finally {
      setSchemaBusy(false);
    }
  };

  const [artifactSearch, setArtifactSearch] = useState("");
  const [artifactKind, setArtifactKind] = useState("");
  const [artifactCtx, setArtifactCtx] = useState<{ x: number; y: number; item: DiscoveryItem } | null>(null);

  const filteredArtifacts = discovery.filter(
    (item) =>
      (!artifactKind || item.kind === artifactKind) &&
      (!artifactSearch.trim() ||
        `${item.kind} ${item.label} ${item.host} ${item.value}`.toLowerCase().includes(artifactSearch.toLowerCase()))
  );

  return (
    <div className="split-v" style={{ flex: 1, minHeight: 0, overflow: "hidden" }}>
      <div
        className="toolbar workbench-bar"
        style={{ gap: 8, padding: "6px 14px", borderBottom: "1px solid var(--border)", flexShrink: 0 }}
      >
        <div className="seg-control" role="tablist" aria-label="API and Artifact tools">
          <button
            type="button"
            role="tab"
            aria-selected={section === "apis"}
            className={section === "apis" ? "active" : ""}
            onClick={() => setSection("apis")}
          >
            OpenAPI &amp; GraphQL Import
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={section === "artifacts"}
            className={section === "artifacts" ? "active" : ""}
            onClick={() => {
              setSection("artifacts");
              onRefreshPassive();
            }}
          >
            Passive Artifacts ({discovery.length})
          </button>
        </div>
      </div>

      {/* API Schema Import */}
      <div className="discovery-scroll-view" style={{ display: section === "apis" ? "flex" : "none" }}>
        <section className="discovery-card">
          <div className="row wrap row-bet">
            <b>Import OpenAPI 3 / Swagger 2 Spec into Repeater</b>
            <div className="row">
              <button type="button" onClick={() => openApiFileRef.current?.click()}>
                Load Spec File…
              </button>
              <input
                ref={openApiFileRef}
                type="file"
                accept=".json,.yaml,.yml"
                hidden
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (!f) return;
                  const r = new FileReader();
                  r.onload = (ev) => setOpenApiText(String(ev.target?.result || ""));
                  r.readAsText(f);
                  e.target.value = "";
                }}
              />
              <button type="button" disabled={!openApiText.trim() || schemaBusy} onClick={() => void inspectSchema(openApiText, false)}>
                Inspect Endpoints
              </button>
              <button
                className="primary"
                disabled={!openApiText.trim()}
                onClick={async () => {
                  try {
                    const tabs = await api.importOpenAPIToRepeater(openApiText);
                    if (tabs.length > 0) actions.openRepeaterTabs?.(tabs);
                    notify(`Created ${tabs.length} Repeater tab(s) from OpenAPI spec.`, "ok");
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
          <div className="row wrap">
            <b>Import GraphQL Introspection (__schema) to Repeater</b>
            <input
              className="mono grow"
              value={gqlEndpoint}
              onChange={(e) => setGqlEndpoint(e.target.value)}
              placeholder="https://example.com/graphql"
            />
            {selectedOrigin && `${selectedOrigin}/graphql` !== gqlEndpoint && (
              <button type="button" onClick={() => setGqlEndpoint(`${selectedOrigin}/graphql`)}>
                Use Selected Site
              </button>
            )}
            <button type="button" onClick={() => gqlFileRef.current?.click()}>
              Load JSON…
            </button>
            <input
              ref={gqlFileRef}
              type="file"
              accept=".json"
              hidden
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                const r = new FileReader();
                r.onload = (ev) => setGqlText(String(ev.target?.result || ""));
                r.readAsText(f);
                e.target.value = "";
              }}
            />
            <button type="button" disabled={!gqlText.trim() || schemaBusy} onClick={() => void inspectSchema(gqlText, true, gqlEndpoint)}>
              Inspect Ops
            </button>
            <button
              className="primary"
              disabled={!gqlText.trim()}
              onClick={async () => {
                try {
                  const tabs = await api.importGraphQLToRepeater(gqlText, gqlEndpoint);
                  if (tabs.length > 0) actions.openRepeaterTabs?.(tabs);
                  notify(`Imported ${tabs.length} GraphQL operation(s) into Repeater.`, "ok");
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

        {schemaPreview && (
          <section className="discovery-card">
            <div className="row wrap row-bet">
              <b>Discovered Endpoints ({schemaPreview.seeds.length})</b>
              <div className="row g6">
                <button type="button" disabled={schemaBusy || schemaPreview.seeds.length === 0} onClick={() => void seedOrScanSchema(false)}>
                  Add to Site Map
                </button>
                <button type="button" className="primary" disabled={schemaBusy || schemaPreview.seeds.length === 0} onClick={() => void seedOrScanSchema(true)}>
                  Scan Authorized Target
                </button>
                <button type="button" onClick={() => setSchemaPreview(null)}>Close</button>
              </div>
            </div>
            <div className="discovery-table-wrap">
              <table className="hist-table mw0">
                <thead><tr><th style={{ width: 80 }}>Method</th><th>URL</th><th>Name</th></tr></thead>
                <tbody>
                  {schemaPreview.seeds.map((s, i) => (
                    <tr key={i}><td className="method">{s.method}</td><td className="mono">{s.url}</td><td className="dim">{s.name}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>

      {/* Passive Extracted Artifacts */}
      <div className="discovery-scroll-view" style={{ display: section === "artifacts" ? "flex" : "none" }}>
        <section className="discovery-card">
          <div className="row wrap">
            <b>Passively Extracted Endpoints, Secrets &amp; Comments ({filteredArtifacts.length})</b>
            <span className="grow" />
            <input
              className="mono"
              style={{ width: 220 }}
              placeholder="Filter host, category, value…"
              value={artifactSearch}
              onChange={(e) => setArtifactSearch(e.target.value)}
            />
            <SelectMenu
              ariaLabel="Filter artifact kind"
              value={artifactKind}
              options={[
                { value: "", label: "All kinds" },
                ...Array.from(new Set(discovery.map((d) => d.kind))).map((k) => ({ value: k, label: k })),
              ]}
              onChange={setArtifactKind}
            />
            <button type="button" onClick={onRefreshPassive}>
              Refresh Artifacts
            </button>
          </div>

          {discovery.length === 0 ? (
            <EmptyState icon="search" title="No passive artifacts extracted yet">
              Capture HTML, JavaScript, or JSON responses through the proxy or Crawler, then click Refresh Artifacts.
            </EmptyState>
          ) : (
            <div className="discovery-table-wrap" style={{ maxHeight: 520 }}>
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
                  {filteredArtifacts.map((item, idx) => (
                    <tr
                      key={idx}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        setArtifactCtx({ x: e.clientX, y: e.clientY, item });
                      }}
                    >
                      <td><span className="pill fs10">{item.kind}</span></td>
                      <td>{item.label}</td>
                      <td className="mono dim">{item.host}</td>
                      <td className="mono wb-all">{item.value}</td>
                      <td className="mono">
                        <button type="button" onClick={() => onSendToRepeater(item.flowId)}>
                          #{item.flowId}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {artifactCtx && (
        <ContextMenu
          x={artifactCtx.x}
          y={artifactCtx.y}
          onClose={() => setArtifactCtx(null)}
          items={buildHttpFlowMenu({
            target: {
              flowId: artifactCtx.item.flowId,
              host: artifactCtx.item.host,
              path: artifactCtx.item.value.startsWith("/") ? artifactCtx.item.value : undefined,
              url: artifactCtx.item.value.startsWith("http")
                ? artifactCtx.item.value
                : `https://${artifactCtx.item.host}/`,
            },
            actions,
            onSendToRepeater:
              artifactCtx.item.flowId > 0 ? () => onSendToRepeater(artifactCtx.item.flowId) : undefined,
            extraCopyItems: [
              {
                label: "Copy Extracted Value",
                onClick: () =>
                  void copyText(artifactCtx.item.value).then((ok) =>
                    notify(ok ? "Value copied." : "Copy failed.", ok ? "ok" : "error")
                  ),
              },
            ],
          })}
        />
      )}
    </div>
  );
}
