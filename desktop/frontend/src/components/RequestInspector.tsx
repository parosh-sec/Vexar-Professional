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
    <div className="split-v" style={{ gap: 6 }}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <span style={{ fontWeight: 600, fontSize: 11.5 }}>{title} ({pairs.length})</span>
      </div>
      {pairs.length === 0 ? (
        <div className="dim" style={{ fontSize: 11, padding: "4px 0" }}>No entries</div>
      ) : (
        <div className="split-v" style={{ gap: 4 }}>
          {pairs.map((p, idx) => (
            <div key={idx} className="pane" style={{ padding: 5, border: "1px solid var(--border)", borderRadius: 5, gap: 4, display: "flex", flexDirection: "column" }}>
              <div className="row" style={{ gap: 4 }}>
                <input
                  className="mono"
                  style={{ width: "38%", fontSize: 11, padding: "2px 5px" }}
                  value={p.name}
                  readOnly={readOnly}
                  placeholder="name"
                  onChange={(e) => updateRow(idx, "name", e.target.value)}
                />
                <input
                  className="mono grow"
                  style={{ fontSize: 11, padding: "2px 5px" }}
                  value={p.value}
                  readOnly={readOnly}
                  placeholder="value"
                  onChange={(e) => updateRow(idx, "value", e.target.value)}
                />
                {!readOnly && (
                  <>
                    <button
                      className="icon-btn"
                      title="Inline decode / encode value"
                      onClick={() => setDecodedIdx(decodedIdx === idx ? null : idx)}
                      style={{ padding: "2px 4px" }}
                    >
                      <Icon name="code" size={11} />
                    </button>
                    <button
                      className="icon-btn"
                      title="Remove item"
                      onClick={() => removeRow(idx)}
                      style={{ padding: "2px 4px", color: "var(--err)" }}
                    >
                      ✕
                    </button>
                  </>
                )}
              </div>
              {decodedIdx === idx && !readOnly && (
                <div className="row wrap" style={{ gap: 4, paddingTop: 2 }}>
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
                  <button style={{ fontSize: 10.5, padding: "2px 8px" }} onClick={() => transformVal(idx, decodeOp)}>
                    Apply
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
      {!readOnly && (
        <div className="row" style={{ gap: 4, marginTop: 2 }}>
          <input
            className="mono"
            style={{ width: "38%", fontSize: 11, padding: "2px 5px" }}
            placeholder="New key"
            value={addingKey}
            onChange={(e) => setAddingKey(e.target.value)}
          />
          <input
            className="mono grow"
            style={{ fontSize: 11, padding: "2px 5px" }}
            placeholder="Value"
            value={addingVal}
            onChange={(e) => setAddingVal(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && addingKey.trim()) {
                onSave([...pairs, { name: addingKey.trim(), value: addingVal }]);
                setAddingKey("");
                setAddingVal("");
              }
            }}
          />
          <button
            style={{ fontSize: 11, padding: "2px 8px" }}
            disabled={!addingKey.trim()}
            onClick={() => {
              onSave([...pairs, { name: addingKey.trim(), value: addingVal }]);
              setAddingKey("");
              setAddingVal("");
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
    <div className="split-v pane" style={{ width: "100%", height: "100%", borderLeft: "1px solid var(--border)" }}>
      <div className="msg-head row" style={{ justifyContent: "space-between", padding: "6px 10px" }}>
        <span className="msg-head-title">Request Inspector</span>
        <span className="pill" style={{ fontSize: 10 }}>{parsed.bodyFormat}</span>
      </div>

      <div className="row wrap" style={{ gap: 4, padding: "6px 8px", borderBottom: "1px solid var(--border)", background: "var(--bg-elev-2)" }}>
        {(
          [
            ["query", `Query (${parsed.queryParams.length})`],
            ["body", `Body (${parsed.bodyParams.length})`],
            ["cookies", `Cookies (${parsed.cookies.length})`],
            ["headers", `Headers (${parsed.headers.length})`],
            ["notes", "Notes"],
          ] as [InspectorSection, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            className={section === id ? "primary" : ""}
            style={{ fontSize: 10.5, padding: "3px 7px" }}
            onClick={() => setSection(id)}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="pane pad" style={{ flex: 1, overflowY: "auto", gap: 10, display: "flex", flexDirection: "column" }}>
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
          <div className="split-v" style={{ flex: 1, gap: 6 }}>
            <span style={{ fontWeight: 600, fontSize: 11.5 }}>Tab Notes</span>
            <textarea
              className="pane mono"
              style={{ flex: 1, minHeight: 160, resize: "vertical", padding: 8, fontSize: 12 }}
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
