import { useEffect, useMemo, useRef, useState } from "react";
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
import { confirmDialog } from "../lib/dialogs";
import { notify } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import EditorPaneHeader from "./EditorPaneHeader";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

interface Step {
  id: string;
  name: string;
  fn: (input: string) => Promise<string> | string;
  output: string;
}

type OpEntry = readonly [
  value: string,
  label: string,
  name: string,
  fn: (s: string) => Promise<string> | string,
];

type EditorLang = "http" | "json" | "html" | "xml" | "javascript" | "plain";

const HASH_MAX_BYTES = 2 * 1024 * 1024;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });
const UTF8_DECODER_FATAL = new TextDecoder("utf-8", { fatal: true });
const B32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const base32Encode = (s: string) => {
  const bytes = new TextEncoder().encode(s);
  let bits = 0;
  let val = 0;
  let out = "";
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHA[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHA[(val << (5 - bits)) & 31];
  while (out.length % 8) out += "=";
  return out;
};

const base32Decode = (s: string) => {
  const clean = s.trim().replace(/=+$/, "").toUpperCase();
  let bits = 0;
  let val = 0;
  const out: number[] = [];
  for (const c of clean) {
    const idx = B32_ALPHA.indexOf(c);
    if (idx < 0) throw new Error("Invalid Base32 character");
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return UTF8_DECODER.decode(new Uint8Array(out));
};

const urlEncodeAllBytes = (s: string) =>
  [...new TextEncoder().encode(s)]
    .map((b) => "%" + b.toString(16).toUpperCase().padStart(2, "0"))
    .join("");

const htmlDecEncode = (s: string) =>
  [...s].map((c) => `&#${c.codePointAt(0)};`).join("");

const htmlHexEncode = (s: string) =>
  [...s].map((c) => `&#x${c.codePointAt(0)!.toString(16)};`).join("");

// Emit UTF-16 %uXXXX units so surrogate pairs round-trip cleanly with pctUDecode.
const pctUEncode = (s: string) => {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    out += `%u${s.charCodeAt(i).toString(16).padStart(4, "0")}`;
  }
  return out;
};

const pctUDecode = (s: string) =>
  s.replace(/%u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));

const hexEscapeEncode = (s: string) =>
  [...new TextEncoder().encode(s)]
    .map((b) => "\\x" + b.toString(16).padStart(2, "0"))
    .join("");

// Decode contiguous \xXX runs together as UTF-8 so multi-byte characters stay intact.
const hexEscapeDecode = (s: string) =>
  s.replace(/((?:\\x[0-9a-fA-F]{2})+)/g, (run) => {
    const bytes: number[] = [];
    for (let i = 0; i < run.length; i += 4) {
      bytes.push(parseInt(run.slice(i + 2, i + 4), 16));
    }
    return UTF8_DECODER.decode(new Uint8Array(bytes));
  });

const octalEncode = (s: string) =>
  [...new TextEncoder().encode(s)]
    .map((b) => "\\" + b.toString(8).padStart(3, "0"))
    .join("");

// Decode contiguous \OOO runs together as UTF-8 so multi-byte characters stay intact.
const octalDecode = (s: string) =>
  s.replace(/((?:\\[0-3][0-7]{2})+)/g, (run) => {
    const bytes: number[] = [];
    for (let i = 0; i < run.length; i += 4) {
      bytes.push(parseInt(run.slice(i + 1, i + 4), 8));
    }
    return UTF8_DECODER.decode(new Uint8Array(bytes));
  });

function detectEditorLang(text: string): EditorLang {
  const t = text.trim();
  if (!t) return "plain";
  if (
    /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP\/[12]/i.test(t) ||
    /^HTTP\/[12](?:\.\d)?\s+\d{3}\b/i.test(t)
  ) {
    return "http";
  }
  if ((t.startsWith("{") && t.endsWith("}")) || (t.startsWith("[") && t.endsWith("]"))) {
    return "json";
  }
  if (/^<!doctype\s+html/i.test(t) || /^<(?:html|body|head|div|span|script|svg)\b/i.test(t)) {
    return "html";
  }
  if (/^<\?xml\b/i.test(t) || /^<[A-Za-z_][\w:.-]*[\s>]/.test(t)) {
    return "xml";
  }
  if (/^(?:function\b|const\s|let\s|var\s|\(\)\s*=>|document\.)/.test(t)) {
    return "javascript";
  }
  return "plain";
}

function isReadableDecoded(text: string): boolean {
  if (!text || text.includes("\uFFFD")) return false;
  let bad = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f) {
      bad++;
    }
  }
  return bad === 0;
}

function isValidUtf8BytesFromString(text: string): boolean {
  try {
    UTF8_DECODER_FATAL.decode(new TextEncoder().encode(text));
    return isReadableDecoded(text);
  } catch {
    return false;
  }
}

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

let stepSeq = 1;
const mkStep = (
  name: string,
  fn: (s: string) => Promise<string> | string,
  output: string
): Step => ({
  id: `dec-step-${stepSeq++}`,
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
  const [hashes, setHashes] = useState({ md5: "", sha1: "", sha256: "", sha512: "" });
  const [hashSkipped, setHashSkipped] = useState(false);
  const hashTimerRef = useRef<number | null>(null);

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

  const inputLang = useMemo(() => detectEditorLang(input), [input]);
  const outputLang = useMemo(() => detectEditorLang(finalOutput), [finalOutput]);

  useEffect(() => {
    const textToHash = finalOutput || "";
    if (!textToHash) {
      setHashes({ md5: "", sha1: "", sha256: "", sha512: "" });
      setHashSkipped(false);
      return;
    }
    if (textToHash.length > HASH_MAX_BYTES) {
      setHashes({ md5: "", sha1: "", sha256: "", sha512: "" });
      setHashSkipped(true);
      return;
    }
    setHashSkipped(false);
    let alive = true;
    if (hashTimerRef.current) window.clearTimeout(hashTimerRef.current);
    hashTimerRef.current = window.setTimeout(() => {
      try {
        const m = md5(textToHash);
        Promise.all([
          subtleHash("SHA-1", textToHash),
          subtleHash("SHA-256", textToHash),
          subtleHash("SHA-512", textToHash),
        ])
          .then(([s1, s256, s512]) => {
            if (!alive) return;
            setHashes({ md5: m, sha1: s1, sha256: s256, sha512: s512 });
          })
          .catch(() => {
            if (!alive) return;
            setHashes({ md5: m, sha1: "", sha256: "", sha512: "" });
          });
      } catch {
        if (!alive) return;
        setHashes({ md5: "", sha1: "", sha256: "", sha512: "" });
      }
    }, 120);
    return () => {
      alive = false;
      if (hashTimerRef.current) window.clearTimeout(hashTimerRef.current);
    };
  }, [finalOutput]);

  // Branch from the currently viewed step when activeStepIdx is selected.
  const applyStep = async (name: string, fn: (str: string) => Promise<string> | string) => {
    const basePipeline =
      activeStepIdx !== null && pipeline[activeStepIdx]
        ? pipeline.slice(0, activeStepIdx + 1)
        : pipeline;
    const base = basePipeline.length > 0 ? basePipeline[basePipeline.length - 1].output : input;
    if (!base && name !== "Clear") {
      notify("Please provide input text first.", "warn");
      return;
    }
    try {
      const res = await Promise.resolve(fn(base));
      setPipeline([...basePipeline, mkStep(name, fn, res)]);
      setActiveStepIdx(null);
      setLastOp(name);
      notify(`Applied ${name}`, "ok");
    } catch (e: unknown) {
      notify(`Failed to apply ${name}: ${e instanceof Error ? e.message : String(e)}`, "error");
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
    for (let i = 0; i < remaining.length; i++) {
      const s = remaining[i];
      try {
        cur = await Promise.resolve(s.fn(cur));
        recomputed.push({ ...s, output: cur });
      } catch (e: unknown) {
        const dropped = remaining.length - i;
        notify(
          `Removed step; dropped ${dropped} downstream step(s) because "${s.name}" failed: ${
            e instanceof Error ? e.message : String(e)
          }`,
          "warn"
        );
        break;
      }
    }
    setPipeline(recomputed);
    setActiveStepIdx(null);
    setLastOp(recomputed.length > 0 ? recomputed[recomputed.length - 1].name : "");
  };

  const copyOut = async (text: string, label = "Result") => {
    if (await copyText(text)) notify(`${label} copied to clipboard.`, "ok");
    else notify("Clipboard unavailable.", "error");
  };

  const handleClear = async () => {
    if (pipeline.length >= 2) {
      const ok = await confirmDialog(
        `Clear input and all ${pipeline.length} decoder pipeline steps?`,
        { confirmLabel: "Clear", danger: true }
      );
      if (!ok) return;
    }
    setInput("");
    setPipeline([]);
    setActiveStepIdx(null);
    setLastOp("");
  };

  const smartDecode = async () => {
    const basePipeline =
      activeStepIdx !== null && pipeline[activeStepIdx]
        ? pipeline.slice(0, activeStepIdx + 1)
        : pipeline;
    let cur = basePipeline.length > 0 ? basePipeline[basePipeline.length - 1].output : input;
    if (!cur.trim()) {
      notify("Input is empty.", "warn");
      return;
    }
    const added: Step[] = [];
    let unwrapped = true;
    let iterations = 0;

    while (unwrapped && iterations < 8) {
      iterations++;
      unwrapped = false;
      const trimmed = cur.trim();
      const tryStep = (
        cond: boolean,
        name: string,
        fn: (s: string) => string,
        readableOnly = false
      ) => {
        if (!cond) return false;
        try {
          const dec = fn(cur);
          if (dec && dec !== cur && (!readableOnly || isValidUtf8BytesFromString(dec))) {
            cur = dec;
            added.push(mkStep(name, fn, cur));
            unwrapped = true;
            return true;
          }
        } catch {
          // try next detector
        }
        return false;
      };

      if (trimmed.startsWith("H4sI") && /^[A-Za-z0-9+/=]+$/.test(trimmed)) {
        try {
          const dec = await gzipDecompressB64(trimmed);
          if (dec && dec !== cur && isValidUtf8BytesFromString(dec)) {
            cur = dec;
            added.push(mkStep("Gunzip (Base64)", gzipDecompressB64, cur));
            unwrapped = true;
            continue;
          }
        } catch {
          // not valid gzip
        }
      }
      if (tryStep(/%u[0-9a-fA-F]{4}/.test(cur), "IIS %uXXXX Decode", pctUDecode)) continue;
      if (tryStep(/%[0-9a-fA-F]{2}/.test(cur), "URL Decode", urlDecode)) continue;
      if (tryStep(/\\u[0-9a-fA-F]{4}/.test(cur), "Unicode Unescape", unicodeUnescape)) continue;
      if (tryStep(/\\x[0-9a-fA-F]{2}/.test(cur), "Hex Unescape", hexEscapeDecode)) continue;
      if (tryStep(/\\[0-3][0-7]{2}/.test(cur), "Octal Decode", octalDecode)) continue;
      if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(trimmed)) {
        try {
          cur = await codecApply("jwt-decode", trimmed);
          added.push(mkStep("JWT Decode", (s) => codecApply("jwt-decode", s), cur));
          unwrapped = true;
          break;
        } catch {
          // not a JWT
        }
      }
      if (
        tryStep(
          /^[A-Za-z0-9+/=]+$/.test(trimmed) &&
            trimmed.length % 4 === 0 &&
            (trimmed.length >= 8 || trimmed.endsWith("=")),
          "Base64 Decode",
          (s) => base64Decode(s.trim()),
          true
        )
      ) {
        continue;
      }
      if (
        tryStep(
          /^[A-Za-z0-9_-]+$/.test(trimmed) && trimmed.length >= 8 && /[-_]/.test(trimmed),
          "Base64URL Decode",
          (s) => b64UrlDecode(s.trim()),
          true
        )
      ) {
        continue;
      }
      if (
        tryStep(
          /^[A-Z2-7]+=*$/i.test(trimmed) &&
            trimmed.length % 8 === 0 &&
            (trimmed.includes("=") || trimmed.length >= 16),
          "Base32 Decode",
          base32Decode,
          true
        )
      ) {
        continue;
      }
      if (
        tryStep(
          /^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length >= 6 && trimmed.length % 2 === 0,
          "Hex Decode",
          (s) => hexDecode(s.trim()),
          true
        )
      ) {
        continue;
      }
      if (tryStep(/&[a-zA-Z0-9#]+;/.test(cur), "HTML Decode", decodeHtmlEntities)) continue;
    }

    if (added.length > 0) {
      setPipeline([...basePipeline, ...added]);
      setActiveStepIdx(null);
      setLastOp(added[added.length - 1].name);
      notify(`Smart Decode completed (${added.length} layer(s) unwrapped).`, "ok");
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
        <button
          type="button"
          onClick={() => void smartDecode()}
          className="primary"
          title="Automatically detect and recursively decode nested encodings from current output"
        >
          <Icon name="zap" size={13} />
          Smart Decode
        </button>
        <button
          type="button"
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
          <>
            <button
              type="button"
              onClick={() => finalOutput && actions.sendToComparer?.(finalOutput, "a")}
              disabled={!finalOutput}
              title="Send output to Comparer (Item A)"
            >
              <Icon name="compare" size={13} />
              Comparer A
            </button>
            <button
              type="button"
              onClick={() => finalOutput && actions.sendToComparer?.(finalOutput, "b")}
              disabled={!finalOutput}
              title="Send output to Comparer (Item B)"
            >
              <Icon name="compare" size={13} />
              Comparer B
            </button>
          </>
        )}
        <button type="button" onClick={() => void handleClear()} title="Clear all">
          <Icon name="trash" size={13} />
          Clear
        </button>
      </div>

      <div className="decoder-controls-bar">
        {(
          [
            ["Encode as", "Choose an encoding format", "Encode as…", ENCODE_OPS],
            ["Decode as", "Choose a decoding format", "Decode as…", DECODE_OPS],
            ["Hash or view as", "Calculate hash or inspect hex", "Hash / View as…", HASH_OPS],
          ] as const
        ).map(([aria, title, placeholder, ops]) => (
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
        {(
          [
            ["URL Encode", urlEncode, "URL"],
            ["URL Decode", urlDecode, "URL Dec"],
            ["Base64 Encode", base64Encode, "Base64"],
            ["Base64 Decode", base64Decode, "B64 Dec"],
            ["Hex Encode", hexEncode, "Hex"],
            ["Hex Decode", hexDecode, "Hex Dec"],
          ] as const
        ).map(([name, fn, lbl]) => (
          <button
            key={name}
            type="button"
            onClick={() => void applyStep(name, fn)}
            title={`Quick ${name}`}
          >
            {lbl}
          </button>
        ))}
      </div>

      {pipeline.length > 0 && (
        <div className="decoder-pipeline-bar">
          <span className="dim fw6 mr4">Pipeline:</span>
          <button
            type="button"
            className={`pipeline-step-pill ${activeStepIdx === null ? "active" : ""}`}
            aria-pressed={activeStepIdx === null}
            onClick={() => setActiveStepIdx(null)}
            title="View final output"
          >
            Final ({pipeline.length} steps)
          </button>
          {pipeline.map((step, idx) => (
            <span
              key={step.id}
              className={`pipeline-step-pill ${activeStepIdx === idx ? "active" : ""}`}
            >
              <button
                type="button"
                className="btn-xs"
                aria-pressed={activeStepIdx === idx}
                onClick={() => setActiveStepIdx(idx)}
                title="Inspect this step (subsequent actions branch from here)"
              >
                {idx + 1}. {step.name}
              </button>
              <button
                type="button"
                className="btn-xs step-del"
                aria-label={`Remove ${step.name}`}
                onClick={() => void removeStep(idx)}
                title="Remove this transformation layer"
              >
                <Icon name="x" size={10} />
              </button>
            </span>
          ))}
          <span className="grow" />
          <button
            type="button"
            className="btn-xs"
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
            <EditorPaneHeader title="Input" meta={`${input.length} characters · ${inputLang}`} />
            <LazyCodeEditor
              value={input}
              language={inputLang}
              editable
              editLineEndings="lf"
              wordWrap
              placeholder="Paste or type text to decode, encode or hash…"
              ariaLabel="Decoder input"
              onChange={(val) => {
                setInput(val);
                if (pipeline.length > 0) {
                  setPipeline([]);
                  setActiveStepIdx(null);
                  setLastOp("");
                }
              }}
            />
          </div>
        }
        second={
          <div className="split-v msg wh100">
            <EditorPaneHeader
              title="Output"
              meta={`${finalOutput.length} characters · ${outputLang}`}
              controls={lastOp && <span className="pill">{lastOp}</span>}
            >
              <button
                type="button"
                onClick={() => void copyOut(finalOutput)}
                disabled={!finalOutput}
                title="Copy result to clipboard"
              >
                <Icon name="copy" size={13} /> Copy
              </button>
            </EditorPaneHeader>
            <LazyCodeEditor
              value={finalOutput}
              language={outputLang}
              wordWrap
              placeholder="Result will appear here…"
              ariaLabel="Decoder output"
            />
            {hashSkipped ? (
              <div className="hash-inspector-card dim fs11">
                Live hashes paused for payloads over 2 MiB (use Hash dropdown to compute manually).
              </div>
            ) : (
              hashes.md5 && (
                <div className="hash-inspector-card">
                  {(
                    [
                      ["MD5", hashes.md5],
                      ["SHA-1", hashes.sha1],
                      ["SHA-256", hashes.sha256],
                      ["SHA-512", hashes.sha512],
                    ] as const
                  ).map(([label, val]) =>
                    val ? (
                      <div key={label} className="hash-row-item">
                        <span className="hash-name">{label}</span>
                        <span className="hash-val" title={val}>
                          {val}
                        </span>
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() => void copyOut(val, label)}
                          title={`Copy ${label}`}
                        >
                          <Icon name="copy" size={11} />
                        </button>
                      </div>
                    ) : null
                  )}
                </div>
              )
            )}
          </div>
        }
      />
    </div>
  );
}
