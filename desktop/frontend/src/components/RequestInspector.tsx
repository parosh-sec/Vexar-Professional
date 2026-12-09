import { useMemo, useState } from "react";
import { applySyncTransform } from "../lib/codec";
import { LARGE_BODY_BYTES } from "../lib/httpEditorUtils";
import { applyInspectorEdits, HttpPair, parseRawHttp } from "../lib/httpMessage";
import { notify } from "../lib/toast";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";

interface Props {
  raw: string;
  onChange: (nextRaw: string) => void;
  notes?: string;
  onNotesChange?: (notes: string) => void;
  urlHint?: string;
  readOnly?: boolean;
}

type InspectorSection = "query" | "body" | "cookies" | "headers" | "notes";

function PairTable({
  title,
  pairs,
  readOnly,
  onSave,
}: {
  title: string;
  pairs: HttpPair[];
  readOnly?: boolean;
  onSave: (next: HttpPair[]) => void;
}) {
  const [addingKey, setAddingKey] = useState("");
  const [addingVal, setAddingVal] = useState("");
  const [decodedIdx, setDecodedIdx] = useState<number | null>(null);
  const [decodeOp, setDecodeOp] = useState("url_decode");

  const updateRow = (idx: number, key: "name" | "value", v: string) => {
    const next = pairs.map((p, i) => (i === idx ? { ...p, [key]: v } : p));
    onSave(next);
  };

  const removeRow = (idx: number) => {
    onSave(pairs.filter((_, i) => i !== idx));
  };

  const transformVal = (idx: number, op: string) => {
    try {
      const nextVal = applySyncTransform(op, pairs[idx].value);
      updateRow(idx, "value", nextVal);
    } catch (e: any) {
      notify(`Transform failed: ${e?.message ?? e}`, "error");
    }
  };

  return (
    <div className="split-v g6">
      <div className="row row-bet">
        <span className="fw6 fs115">{title} ({pairs.length})</span>
      </div>
      {pairs.length === 0 ? (
        <div className="dim fs11" style={{ padding: "4px 0" }}>No entries</div>
      ) : (
        <div className="split-v g4">
          {pairs.map((p, idx) => (
            <div key={idx} className="pane col g4 bdr" style={{ padding: 5, borderRadius: 5 }}>
              <div className="row g4">
                <input
                  className="mono fs11"
                  style={{ width: "38%", padding: "2px 5px" }}
                  value={p.name}
                  readOnly={readOnly}
                  placeholder="name"
                  onChange={(e) => updateRow(idx, "name", e.target.value)}
                />
                <input
                  className="mono grow fs11"
                  style={{ padding: "2px 5px" }}
                  value={p.value}
                  readOnly={readOnly}
                  placeholder="value"
                  onChange={(e) => updateRow(idx, "value", e.target.value)}
                />
                {!readOnly && (
                  <>
                    <button className="icon-btn" title="Inline decode / encode value" onClick={() => setDecodedIdx(decodedIdx === idx ? null : idx)} style={{ padding: "2px 4px" }}>
                      <Icon name="code" size={11} />
                    </button>
                    <button className="icon-btn c-err" title="Remove item" onClick={() => removeRow(idx)} style={{ padding: "2px 4px" }}>
                      ✕
                    </button>
                  </>
                )}
              </div>
              {decodedIdx === idx && !readOnly && (
                <div className="row wrap g4" style={{ paddingTop: 2 }}>
                  <SelectMenu
                    ariaLabel="Value transformation"
                    value={decodeOp}
                    onChange={setDecodeOp}
                    options={[
                      { value: "url_decode", label: "URL Decode" },
                      { value: "url_encode", label: "URL Encode" },
                      { value: "base64_decode", label: "Base64 Decode" },
                      { value: "base64_encode", label: "Base64 Encode" },
                      { value: "hex_decode", label: "Hex Decode" },
                      { value: "hex_encode", label: "Hex Encode" },
                      { value: "html_decode", label: "HTML Decode" },
                      { value: "html_encode", label: "HTML Encode" },
                    ]}
                  />
                  <button className="btn-xs" onClick={() => transformVal(idx, decodeOp)}>Apply</button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
      {!readOnly && (
        <div className="row g4" style={{ marginTop: 2 }}>
          <input className="mono fs11" style={{ width: "38%", padding: "2px 5px" }} placeholder="New key" value={addingKey} onChange={(e) => setAddingKey(e.target.value)} />
          <input
            className="mono grow fs11"
            style={{ padding: "2px 5px" }}
            placeholder="Value"
            value={addingVal}
            onChange={(e) => setAddingVal(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && addingKey.trim()) {
                onSave([...pairs, { name: addingKey.trim(), value: addingVal }]);
                setAddingKey(""); setAddingVal("");
              }
            }}
          />
          <button
            className="btn-xs"
            disabled={!addingKey.trim()}
            onClick={() => {
              onSave([...pairs, { name: addingKey.trim(), value: addingVal }]);
              setAddingKey(""); setAddingVal("");
            }}
          >
            Add
          </button>
        </div>
      )}
    </div>
  );
}

export default function RequestInspector({ raw, onChange, notes = "", onNotesChange, urlHint, readOnly }: Props) {
  const [section, setSection] = useState<InspectorSection>("query");
  const isLargeRaw = raw.length > LARGE_BODY_BYTES;
  const parsed = useMemo(
    () => (isLargeRaw ? parseRawHttp(raw.slice(0, LARGE_BODY_BYTES), urlHint) : parseRawHttp(raw, urlHint)),
    [raw, isLargeRaw, urlHint]
  );

  return (
    <div className="split-v pane wh100" style={{ borderLeft: "1px solid var(--border)" }}>
      <div className="msg-head row row-bet" style={{ padding: "6px 10px" }}>
        <span className="msg-head-title">Request Inspector</span>
        <span className="pill fs10">{parsed.bodyFormat}</span>
      </div>

      <div className="row wrap g4 bb bg-e2" style={{ padding: "6px 8px" }}>
        {(
          [
            ["query", `Query (${parsed.queryParams.length})`],
            ["body", `Body (${parsed.bodyParams.length})`],
            ["cookies", `Cookies (${parsed.cookies.length})`],
            ["headers", `Headers (${parsed.headers.length})`],
            ["notes", "Notes"],
          ] as [InspectorSection, string][]
        ).map(([id, label]) => (
          <button key={id} className={section === id ? "primary" : ""} style={{ fontSize: 10.5, padding: "3px 7px" }} onClick={() => setSection(id)}>
            {label}
          </button>
        ))}
      </div>

      <div className="pane pad f1 ovy col g10">
        {section === "query" && (
          <PairTable
            title="Query Parameters"
            pairs={parsed.queryParams}
            readOnly={readOnly}
            onSave={(queryParams) => onChange(applyInspectorEdits(raw, { queryParams }))}
          />
        )}
        {section === "body" && (
          <PairTable
            title={`Body Parameters (${parsed.bodyFormat})`}
            pairs={parsed.bodyParams}
            readOnly={
              readOnly ||
              isLargeRaw ||
              (parsed.bodyFormat !== "urlencoded" &&
                parsed.bodyFormat !== "json" &&
                parsed.bodyFormat !== "multipart" &&
                parsed.bodyFormat !== "empty")
            }
            onSave={(bodyParams) => onChange(applyInspectorEdits(raw, { bodyParams }))}
          />
        )}
        {section === "cookies" && (
          <PairTable
            title="Cookies"
            pairs={parsed.cookies}
            readOnly={readOnly}
            onSave={(cookies) => onChange(applyInspectorEdits(raw, { cookies }))}
          />
        )}
        {section === "headers" && (
          <PairTable
            title="HTTP Headers"
            pairs={parsed.headers}
            readOnly={readOnly}
            onSave={(headers) => onChange(applyInspectorEdits(raw, { headers }))}
          />
        )}
        {section === "notes" && (
          <div className="split-v f1 g6">
            <span className="fw6 fs115">Tab Notes</span>
            <textarea
              className="pane mono f1 p8 fs12"
              style={{ minHeight: 160, resize: "vertical" }}
              placeholder="Record observations, bypass ideas, or authorization notes for this request..."
              value={notes}
              onChange={(e) => onNotesChange?.(e.target.value)}
            />
          </div>
        )}
      </div>
    </div>
  );
}
