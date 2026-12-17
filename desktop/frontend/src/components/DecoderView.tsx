import EditorPaneHeader from "./EditorPaneHeader";
import { useEffect, useMemo, useState } from "react";
import { copyText } from "../lib/api";
import {
  applyTransform as codecApply,
  b64UrlDecode,
  b64UrlEncode,
  base64Decode,
  base64Encode,
  decodeHtmlEntities,
  doubleUrlDecode,
  doubleUrlEncode,
  encodeHtmlEntities,
  fromBinary,
  gzipCompressB64,
  gzipDecompressB64,
  hexDecode,
  hexEncode,
  md5,
  rot13,
  subtleHash,
  toBinary,
  toHexDump,
  unicodeEscape,
  unicodeUnescape,
  urlDecode,
  urlEncode,
} from "../lib/codec";
import { notify } from "../lib/toast";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";
import { useWorkbenchActions } from "../lib/workbenchActions";

interface Step {
  id: string;
  name: string;
  fn: (input: string) => Promise<string> | string;
  output: string;
}

type OpEntry = readonly [value: string, label: string, name: string, fn: (s: string) => Promise<string> | string];

const B32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const base32Encode = (s: string) => {
  const bytes = new TextEncoder().encode(s);
  let bits = 0, val = 0, out = "";
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32_ALPHA[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32_ALPHA[(val << (5 - bits)) & 31];
  while (out.length % 8) out += "=";
  return out;
};
const base32Decode = (s: string) => {
  const clean = s.trim().replace(/=+$/, "").toUpperCase();
  let bits = 0, val = 0;
  const out: number[] = [];
  for (const c of clean) {
    const idx = B32_ALPHA.indexOf(c);
    if (idx < 0) throw new Error("Invalid Base32 character");
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new TextDecoder().decode(new Uint8Array(out));
};
const urlEncodeAllBytes = (s: string) => [...new TextEncoder().encode(s)].map((b) => "%" + b.toString(16).toUpperCase().padStart(2, "0")).join("");
const htmlDecEncode = (s: string) => [...s].map((c) => `&#${c.codePointAt(0)};`).join("");
const htmlHexEncode = (s: string) => [...s].map((c) => `&#x${c.codePointAt(0)!.toString(16)};`).join("");
const pctUEncode = (s: string) => [...s].map((c) => `%u${c.codePointAt(0)!.toString(16).padStart(4, "0")}`).join("");
const pctUDecode = (s: string) => s.replace(/%u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
const hexEscapeEncode = (s: string) => [...new TextEncoder().encode(s)].map((b) => "\\x" + b.toString(16).padStart(2, "0")).join("");
const hexEscapeDecode = (s: string) => s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
const octalEncode = (s: string) => [...new TextEncoder().encode(s)].map((b) => "\\" + b.toString(8).padStart(3, "0")).join("");
const octalDecode = (s: string) => s.replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));

const ENCODE_OPS: OpEntry[] = [
  ["url", "URL Encode", "URL Encode", urlEncode],
  ["url_all", "URL Encode (All Bytes %XX)", "URL Encode All", urlEncodeAllBytes],
  ["double_url", "Double URL Encode", "Double URL Encode", doubleUrlEncode],
  ["base64", "Base64", "Base64 Encode", base64Encode],
  ["base64url", "Base64URL", "Base64URL", b64UrlEncode],
  ["base32", "Base32", "Base32 Encode", base32Encode],
  ["hex", "Hex", "Hex Encode", hexEncode],
  ["hex_esc", "Hex Escape (\\xXX)", "Hex Escape (\\xXX)", hexEscapeEncode],
  ["octal", "Octal (\\OOO)", "Octal Encode", octalEncode],
  ["html", "HTML Entities (Named)", "HTML Entities", encodeHtmlEntities],
  ["html_dec", "HTML Entities (Decimal &#123;)", "HTML Decimal", htmlDecEncode],
  ["html_hex", "HTML Entities (Hex &#x7b;)", "HTML Hex", htmlHexEncode],
  ["unicode", "Unicode Escape (\\uXXXX)", "Unicode Escape", unicodeEscape],
  ["pct_u", "IIS Unicode (%uXXXX)", "IIS %uXXXX", pctUEncode],
  ["binary", "Binary", "Binary Encode", toBinary],
  ["rot13", "ROT13", "ROT13", rot13],
  ["gzip", "Gzip (Base64)", "Gzip (Base64)", gzipCompressB64],
  ["json_stringify", "JSON Stringify", "JSON Stringify", (s) => JSON.stringify(s)],
  ["sql_char", "SQL CHAR(...)", "SQL CHAR()", (s) => codecApply("sql-char", s)],
  ["js_char", "JS String.fromCharCode(...)", "JS String.fromCharCode", (s) => codecApply("js-char", s)],
];

const DECODE_OPS: OpEntry[] = [
  ["url", "URL Decode", "URL Decode", urlDecode],
  ["double_url", "Double URL Decode", "Double URL Decode", doubleUrlDecode],
  ["base64", "Base64 Decode", "Base64 Decode", base64Decode],
  ["base64url", "Base64URL Decode", "Base64URL Decode", b64UrlDecode],
  ["base32", "Base32 Decode", "Base32 Decode", base32Decode],
  ["hex", "Hex Decode", "Hex Decode", hexDecode],
  ["hex_esc", "Hex Escape Decode (\\xXX)", "Hex Unescape", hexEscapeDecode],
  ["octal", "Octal Decode (\\OOO)", "Octal Decode", octalDecode],
  ["html", "HTML Decode", "HTML Decode", decodeHtmlEntities],
  ["unicode", "Unicode Unescape (\\uXXXX)", "Unicode Unescape", unicodeUnescape],
  ["pct_u", "IIS Unicode Decode (%uXXXX)", "IIS %uXXXX Decode", pctUDecode],
  ["binary", "Binary Decode", "Binary Decode", fromBinary],
  ["rot13", "ROT13 Decode", "ROT13", rot13],
  ["gzip", "Gunzip (Base64)", "Gunzip (Base64)", gzipDecompressB64],
  ["jwt", "JWT (Header + Payload)", "JWT Decode", (s) => codecApply("jwt-decode", s)],
  ["timestamp", "Timestamp (Unix / FILETIME / UUIDv1)", "Timestamp Decode", (s) => codecApply("timestamp-decode", s)],
  ["sse", "SSE (Event Stream)", "Parse SSE Stream", (s) => codecApply("sse-parse", s)],
  ["protobuf", "Protobuf / gRPC Wire", "Decode Protobuf / gRPC", (s) => codecApply("protobuf-decode", s)],
];

const HASH_OPS: OpEntry[] = [
  ["md5", "MD5", "MD5 Hash", md5],
  ["sha1", "SHA-1", "SHA-1 Hash", (s) => subtleHash("SHA-1", s)],
  ["sha256", "SHA-256", "SHA-256 Hash", (s) => subtleHash("SHA-256", s)],
  ["sha512", "SHA-512", "SHA-512 Hash", (s) => subtleHash("SHA-512", s)],
  ["hexdump", "Hexdump View", "Hex Dump", (s) => toHexDump(s)],
];

const mkStep = (name: string, fn: (s: string) => Promise<string> | string, output: string): Step => ({
  id: Math.random().toString(36).slice(2),
  name,
  fn,
  output,
});

interface Props {
  seed?: { seq: number; text: string } | null;
  clearSeed?: () => void;
}

export default function DecoderView({ seed, clearSeed }: Props) {
  const actions = useWorkbenchActions();
  const [input, setInput] = useState("");
  const [pipeline, setPipeline] = useState<Step[]>([]);
  const [activeStepIdx, setActiveStepIdx] = useState<number | null>(null);
  const [lastOp, setLastOp] = useState<string>("");
  const [hashes, setHashes] = useState({ md5: "", sha1: "", sha256: "" });

  useEffect(() => {
    if (!seed) return;
    setInput(seed.text);
    setPipeline([]);
    setActiveStepIdx(null);
    setLastOp("");
    clearSeed?.();
  }, [seed, clearSeed]);

  const finalOutput = useMemo(() => {
    if (activeStepIdx !== null && pipeline[activeStepIdx]) {
      return pipeline[activeStepIdx].output;
    }
    return pipeline.length > 0 ? pipeline[pipeline.length - 1].output : input;
  }, [pipeline, activeStepIdx, input]);

  useEffect(() => {
    const textToHash = finalOutput || "";
    if (!textToHash) {
      setHashes({ md5: "", sha1: "", sha256: "" });
      return;
    }
    try {
      const m = md5(textToHash);
      subtleHash("SHA-1", textToHash).then((s1) => {
        subtleHash("SHA-256", textToHash).then((s256) => {
          setHashes({ md5: m, sha1: s1, sha256: s256 });
        });
      });
    } catch {}
  }, [finalOutput]);

  const applyStep = async (name: string, fn: (str: string) => Promise<string> | string) => {
    const base = pipeline.length > 0 ? pipeline[pipeline.length - 1].output : input;
    if (!base && name !== "Clear") {
      notify("Please provide input text first.", "warn");
      return;
    }
    try {
      const res = await Promise.resolve(fn(base));
      setPipeline((prev) => [...prev, mkStep(name, fn, res)]);
      setActiveStepIdx(null);
      setLastOp(name);
      notify(`Applied ${name}`, "ok");
    } catch (e: any) {
      notify(`Failed to apply ${name}: ${e?.message || e}`, "error");
    }
  };

  const removeStep = async (idx: number) => {
    const remaining = pipeline.filter((_, i) => i !== idx);
    if (remaining.length === 0) {
      setPipeline([]);
      setActiveStepIdx(null);
      setLastOp("");
      return;
    }
    let cur = input;
    const recomputed: Step[] = [];
    for (const s of remaining) {
      try {
        cur = await Promise.resolve(s.fn(cur));
        recomputed.push({ ...s, output: cur });
      } catch {
        break;
      }
    }
    setPipeline(recomputed);
    setActiveStepIdx(null);
    setLastOp(recomputed.length > 0 ? recomputed[recomputed.length - 1].name : "");
  };

  const copyOut = async (text: string, label = "Result") => {
    if (await copyText(text)) notify(`${label} copied to clipboard.`, "ok");
    else notify("Copy failed.", "error");
  };

  const smartDecode = async () => {
    if (!input.trim()) {
      notify("Input is empty.", "warn");
      return;
    }
    let cur = input;
    const steps: Step[] = [];
    let unwrapped = true;
    let iterations = 0;

    while (unwrapped && iterations < 8) {
      iterations++;
      unwrapped = false;
      const tryStep = (cond: boolean, name: string, fn: (s: string) => string, asciiOnly = false) => {
        if (!cond) return false;
        try {
          const dec = fn(cur);
          if (dec && dec !== cur && (!asciiOnly || /^[\x20-\x7E\r\n\t]+$/.test(dec))) {
            cur = dec;
            steps.push(mkStep(name, fn, cur));
            unwrapped = true;
            return true;
          }
        } catch {}
        return false;
      };
      if (tryStep(/%u[0-9a-fA-F]{4}/.test(cur), "IIS %uXXXX Decode", pctUDecode)) continue;
      if (tryStep(/%[0-9a-fA-F]{2}/.test(cur), "URL Decode", urlDecode)) continue;
      if (tryStep(/\\u[0-9a-fA-F]{4}/.test(cur), "Unicode Unescape", unicodeUnescape)) continue;
      if (tryStep(/\\x[0-9a-fA-F]{2}/.test(cur), "Hex Unescape", hexEscapeDecode)) continue;
      if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(cur)) {
        try {
          cur = await codecApply("jwt-decode", cur);
          steps.push(mkStep("JWT Decode", (s) => codecApply("jwt-decode", s), cur));
          unwrapped = true;
          break;
        } catch {}
      }
      if (tryStep(/^[A-Za-z0-9+/=]+$/.test(cur) && cur.length >= 4 && cur.length % 4 === 0, "Base64 Decode", base64Decode, true)) continue;
      if (tryStep(/^[A-Za-z0-9_-]+$/.test(cur) && cur.length >= 8 && /[-_]/.test(cur), "Base64URL Decode", b64UrlDecode, true)) continue;
      if (tryStep(/^[0-9a-fA-F]+$/.test(cur) && cur.length >= 4 && cur.length % 2 === 0, "Hex Decode", hexDecode, true)) continue;
      if (tryStep(/&[a-zA-Z0-9#]+;/.test(cur), "HTML Decode", decodeHtmlEntities)) continue;
    }

    if (steps.length > 0) {
      setPipeline(steps);
      setActiveStepIdx(null);
      setLastOp(steps[steps.length - 1].name);
      notify(`Smart Decode completed (${steps.length} layers unwrapped).`, "ok");
    } else {
      notify("No recognizable encoded patterns found. Choose a specific decoder option.", "info");
    }
  };

    const runOp = (ops: OpEntry[], val: string) => {
    const item = ops.find(([v]) => v === val);
    if (item) void applyStep(item[2], item[3]);
  };

  return (
    <div className="split-v pad g8 h100">
      <div className="row wrap">
        <b>Decoder / Encoder Workbench</b>
        <span className="dim">Chainable transformations, smart unwrap, and instant hashing</span>
        <span className="grow" />
        <button onClick={smartDecode} className="primary" title="Automatically detect and recursively decode nested encodings">
          <Icon name="zap" size={13} />
          Smart Decode
        </button>
        <button
          onClick={() => {
            if (finalOutput) {
              setInput(finalOutput);
              setPipeline([]);
              setActiveStepIdx(null);
              setLastOp("Fed to input");
              notify("Output copied to input.", "ok");
            }
          }}
          disabled={!finalOutput}
          title="Feed final output back into input for new operations"
        >
          <Icon name="repeat" size={13} />
          Feed to Input
        </button>
        {actions.sendToComparer && (
          <button
            onClick={() => finalOutput && actions.sendToComparer?.(finalOutput, "a")}
            disabled={!finalOutput}
            title="Send decoded/encoded output to Comparer (Item A)"
          >
            <Icon name="compare" size={13} />
            Comparer
          </button>
        )}
        <button
          onClick={() => {
            setInput("");
            setPipeline([]);
            setActiveStepIdx(null);
            setLastOp("");
          }}
          title="Clear all"
        >
          <Icon name="trash" size={13} />
          Clear
        </button>
      </div>

      <div className="decoder-controls-bar">
        {([
          ["Encode as", "Choose an encoding format", "Encode as…", ENCODE_OPS],
          ["Decode as", "Choose a decoding format", "Decode as…", DECODE_OPS],
          ["Hash or view as", "Calculate hash or inspect hex", "Hash / View as…", HASH_OPS],
        ] as const).map(([aria, title, placeholder, ops]) => (
          <SelectMenu
            key={aria}
            ariaLabel={aria}
            title={title}
            value=""
            placeholder={placeholder}
            options={ops.map(([value, label]) => ({ value, label }))}
            onChange={(v) => runOp(ops, v)}
          />
        ))}

        <span className="history-toolbar-divider" aria-hidden="true" />
        {([
          ["URL Encode", urlEncode, "URL"],
          ["URL Decode", urlDecode, "URL Dec"],
          ["Base64 Encode", base64Encode, "Base64"],
          ["Base64 Decode", base64Decode, "B64 Dec"],
          ["Hex Encode", hexEncode, "Hex"],
          ["Hex Decode", hexDecode, "Hex Dec"],
        ] as const).map(([name, fn, lbl]) => (
          <button key={name} onClick={() => void applyStep(name, fn)} title={`Quick ${name}`}>{lbl}</button>
        ))}
      </div>

      {pipeline.length > 0 && (
        <div className="decoder-pipeline-bar">
          <span className="dim fw6 mr4">Pipeline:</span>
          <span
            className={`pipeline-step-pill ${activeStepIdx === null ? "active" : ""}`}
            onClick={() => setActiveStepIdx(null)}
            title="View final output"
          >
            Final ({pipeline.length} steps)
          </span>
          {pipeline.map((step, idx) => (
            <span
              key={step.id}
              className={`pipeline-step-pill ${activeStepIdx === idx ? "active" : ""}`}
              onClick={() => setActiveStepIdx(idx)}
              title="Click to inspect this intermediate step"
            >
              <span>{idx + 1}. {step.name}</span>
              <span
                className="step-del"
                onClick={(e) => {
                  e.stopPropagation();
                  void removeStep(idx);
                }}
                title="Remove this transformation layer"
              >
                ✕
              </span>
            </span>
          ))}
          <span className="grow" />
          <button
            className="icon-btn"
            style={{ padding: "2px 6px", fontSize: 10.5 }}
            onClick={() => void removeStep(pipeline.length - 1)}
            title="Undo last transformation"
          >
            Undo Step
          </button>
        </div>
      )}

      <ResizableSplit
        direction="horizontal"
        storageKey="decoder.split"
        initialSize={50}
        first={
          <div className="split-v msg wh100">
            <EditorPaneHeader title="Input" meta={`${input.length} characters`} />
            <LazyCodeEditor
              value={input}
              language="http"
              editable
              editLineEndings="lf"
              wordWrap
              placeholder="Paste or type text to decode, encode or hash…"
              ariaLabel="Decoder input"
              onChange={(val) => {
                setInput(val);
                setPipeline([]);
                setActiveStepIdx(null);
                setLastOp("");
              }}
            />
          </div>
        }
        second={
          <div className="split-v msg wh100">
            <EditorPaneHeader title="Output" meta={`${finalOutput.length} characters`}
              controls={lastOp && <span className="pill">{lastOp}</span>}>
              <button onClick={() => copyOut(finalOutput)} disabled={!finalOutput} title="Copy result to clipboard">
                <Icon name="copy" size={13} /> Copy
              </button>
            </EditorPaneHeader>
            <LazyCodeEditor
              value={finalOutput}
              language="http"
              wordWrap
              placeholder="Result will appear here…"
              ariaLabel="Decoder output"
            />
            {hashes.md5 && (
              <div className="hash-inspector-card">
                <div className="hash-row-item">
                  <span className="hash-name">MD5</span>
                  <span className="hash-val" title={hashes.md5}>{hashes.md5}</span>
                  <button className="icon-btn" onClick={() => copyOut(hashes.md5, "MD5")} title="Copy MD5"><Icon name="copy" size={11} /></button>
                </div>
                <div className="hash-row-item">
                  <span className="hash-name">SHA-1</span>
                  <span className="hash-val" title={hashes.sha1}>{hashes.sha1}</span>
                  <button className="icon-btn" onClick={() => copyOut(hashes.sha1, "SHA-1")} title="Copy SHA-1"><Icon name="copy" size={11} /></button>
                </div>
                <div className="hash-row-item">
                  <span className="hash-name">SHA-256</span>
                  <span className="hash-val" title={hashes.sha256}>{hashes.sha256}</span>
                  <button className="icon-btn" onClick={() => copyOut(hashes.sha256, "SHA-256")} title="Copy SHA-256"><Icon name="copy" size={11} /></button>
                </div>
              </div>
            )}
          </div>
        }
      />
    </div>
  );
}
