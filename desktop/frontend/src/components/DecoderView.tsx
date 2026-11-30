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

interface Step {
  id: string;
  name: string;
  fn: (input: string) => Promise<string> | string;
  output: string;
}

interface Props {
  seed?: { seq: number; text: string } | null;
  clearSeed?: () => void;
}

export default function DecoderView({ seed, clearSeed }: Props) {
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
      const step: Step = {
        id: Math.random().toString(36).slice(2),
        name,
        fn,
        output: res,
      };
      setPipeline((prev) => [...prev, step]);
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

      if (/%[0-9a-fA-F]{2}/.test(cur)) {
        try {
          const dec = urlDecode(cur);
          if (dec && dec !== cur) {
            cur = dec;
            steps.push({ id: Math.random().toString(36).slice(2), name: "URL Decode", fn: urlDecode, output: cur });
            unwrapped = true;
            continue;
          }
        } catch {}
      }

      if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(cur)) {
        try {
          const jwtOut = await codecApply("jwt-decode", cur);
          cur = jwtOut;
          steps.push({
            id: Math.random().toString(36).slice(2),
            name: "JWT Decode",
            fn: (s) => codecApply("jwt-decode", s),
            output: cur,
          });
          unwrapped = true;
          break;
        } catch {}
      }

      if (/^[A-Za-z0-9+/=]+$/.test(cur) && cur.length >= 4 && cur.length % 4 === 0) {
        try {
          const dec = base64Decode(cur);
          if (dec && dec !== cur && /^[\x20-\x7E\r\n\t]+$/.test(dec)) {
            cur = dec;
            steps.push({ id: Math.random().toString(36).slice(2), name: "Base64 Decode", fn: base64Decode, output: cur });
            unwrapped = true;
            continue;
          }
        } catch {}
      }

      if (/^[0-9a-fA-F]+$/.test(cur) && cur.length >= 4 && cur.length % 2 === 0) {
        try {
          const dec = hexDecode(cur);
          if (dec && /^[\x20-\x7E\r\n\t]+$/.test(dec)) {
            cur = dec;
            steps.push({ id: Math.random().toString(36).slice(2), name: "Hex Decode", fn: hexDecode, output: cur });
            unwrapped = true;
            continue;
          }
        } catch {}
      }

      if (/&[a-zA-Z0-9#]+;/.test(cur)) {
        const dec = decodeHtmlEntities(cur);
        if (dec !== cur) {
          cur = dec;
          steps.push({ id: Math.random().toString(36).slice(2), name: "HTML Decode", fn: decodeHtmlEntities, output: cur });
          unwrapped = true;
          continue;
        }
      }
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

  const handleSelectEncode = (val: string) => {
    if (!val) return;
    const map: Record<string, [string, (s: string) => Promise<string> | string]> = {
      url: ["URL Encode", urlEncode],
      double_url: ["Double URL Encode", doubleUrlEncode],
      base64: ["Base64 Encode", base64Encode],
      base64url: ["Base64URL", b64UrlEncode],
      hex: ["Hex Encode", hexEncode],
      html: ["HTML Entities", encodeHtmlEntities],
      unicode: ["Unicode Escape", unicodeEscape],
      binary: ["Binary Encode", toBinary],
      rot13: ["ROT13", rot13],
      gzip: ["Gzip (Base64)", gzipCompressB64],
      json_stringify: ["JSON Stringify", (s) => JSON.stringify(s)],
      sql_char: ["SQL CHAR()", (s) => codecApply("sql-char", s)],
      js_char: ["JS String.fromCharCode", (s) => codecApply("js-char", s)],
    };
    const item = map[val];
    if (item) void applyStep(item[0], item[1]);
  };

  const handleSelectDecode = (val: string) => {
    if (!val) return;
    const map: Record<string, [string, (s: string) => Promise<string> | string]> = {
      url: ["URL Decode", urlDecode],
      double_url: ["Double URL Decode", doubleUrlDecode],
      base64: ["Base64 Decode", base64Decode],
      base64url: ["Base64URL Decode", b64UrlDecode],
      hex: ["Hex Decode", hexDecode],
      html: ["HTML Decode", decodeHtmlEntities],
      unicode: ["Unicode Unescape", unicodeUnescape],
      binary: ["Binary Decode", fromBinary],
      rot13: ["ROT13", rot13],
      gzip: ["Gunzip (Base64)", gzipDecompressB64],
      jwt: ["JWT Decode", (s) => codecApply("jwt-decode", s)],
      timestamp: ["Timestamp Decode", (s) => codecApply("timestamp-decode", s)],
      sse: ["Parse SSE Stream", (s) => codecApply("sse-parse", s)],
      protobuf: ["Decode Protobuf / gRPC", (s) => codecApply("protobuf-decode", s)],
    };
    const item = map[val];
    if (item) void applyStep(item[0], item[1]);
  };

  const handleSelectHash = (val: string) => {
    if (!val) return;
    const map: Record<string, [string, (s: string) => Promise<string> | string]> = {
      md5: ["MD5 Hash", md5],
      sha1: ["SHA-1 Hash", (s) => subtleHash("SHA-1", s)],
      sha256: ["SHA-256 Hash", (s) => subtleHash("SHA-256", s)],
      sha512: ["SHA-512 Hash", (s) => subtleHash("SHA-512", s)],
      hexdump: ["Hex Dump", (s) => toHexDump(s)],
    };
    const item = map[val];
    if (item) void applyStep(item[0], item[1]);
  };

  return (
    <div className="split-v pad" style={{ gap: 8, height: "100%" }}>
      <div className="row wrap" style={{ gap: 8, alignItems: "center" }}>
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
        <SelectMenu
          ariaLabel="Encode as"
          title="Choose an encoding format"
          value=""
          placeholder="Encode as…"
          options={[
            { value: "url", label: "URL Encode" },
            { value: "double_url", label: "Double URL Encode" },
            { value: "base64", label: "Base64" },
            { value: "base64url", label: "Base64URL" },
            { value: "hex", label: "Hex" },
            { value: "html", label: "HTML Entities" },
            { value: "unicode", label: "Unicode Escape (\\uXXXX)" },
            { value: "binary", label: "Binary" },
            { value: "rot13", label: "ROT13" },
            { value: "gzip", label: "Gzip (Base64)" },
            { value: "json_stringify", label: "JSON Stringify" },
            { value: "sql_char", label: "SQL CHAR(...)" },
            { value: "js_char", label: "JS String.fromCharCode(...)" },
          ]}
          onChange={handleSelectEncode}
        />

        <SelectMenu
          ariaLabel="Decode as"
          title="Choose a decoding format"
          value=""
          placeholder="Decode as…"
          options={[
            { value: "url", label: "URL Decode" },
            { value: "double_url", label: "Double URL Decode" },
            { value: "base64", label: "Base64 Decode" },
            { value: "base64url", label: "Base64URL Decode" },
            { value: "hex", label: "Hex Decode" },
            { value: "html", label: "HTML Decode" },
            { value: "unicode", label: "Unicode Unescape" },
            { value: "binary", label: "Binary Decode" },
            { value: "rot13", label: "ROT13 Decode" },
            { value: "gzip", label: "Gunzip (Base64)" },
            { value: "jwt", label: "JWT (Header + Payload)" },
            { value: "timestamp", label: "Timestamp (Unix / FILETIME / UUIDv1)" },
            { value: "sse", label: "SSE (Event Stream)" },
            { value: "protobuf", label: "Protobuf / gRPC Wire" },
          ]}
          onChange={handleSelectDecode}
        />

        <SelectMenu
          ariaLabel="Hash or view as"
          title="Calculate hash or inspect hex"
          value=""
          placeholder="Hash / View as…"
          options={[
            { value: "md5", label: "MD5" },
            { value: "sha1", label: "SHA-1" },
            { value: "sha256", label: "SHA-256" },
            { value: "sha512", label: "SHA-512" },
            { value: "hexdump", label: "Hexdump View" },
          ]}
          onChange={handleSelectHash}
        />

        <div style={{ width: 1, height: 16, background: "var(--border)", margin: "0 3px" }} />

        <button onClick={() => void applyStep("URL Encode", urlEncode)} title="Quick URL Encode">URL</button>
        <button onClick={() => void applyStep("URL Decode", urlDecode)} title="Quick URL Decode">URL Dec</button>
        <button onClick={() => void applyStep("Base64 Encode", base64Encode)} title="Quick Base64 Encode">Base64</button>
        <button onClick={() => void applyStep("Base64 Decode", base64Decode)} title="Quick Base64 Decode">B64 Dec</button>
        <button onClick={() => void applyStep("Hex Encode", hexEncode)} title="Quick Hex Encode">Hex</button>
        <button onClick={() => void applyStep("Hex Decode", hexDecode)} title="Quick Hex Decode">Hex Dec</button>
      </div>

      {pipeline.length > 0 && (
        <div className="decoder-pipeline-bar">
          <span className="dim" style={{ fontWeight: 600, marginRight: 4 }}>Pipeline:</span>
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
          <div className="split-v msg" style={{ width: "100%", height: "100%" }}>
            <div className="msg-head row">
              <span style={{ fontWeight: 600 }}>Input</span>
              <span className="grow" />
              <span className="dim">{input.length} characters</span>
            </div>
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
          <div className="split-v msg" style={{ width: "100%", height: "100%" }}>
            <div className="msg-head row">
              <span style={{ fontWeight: 600 }}>
                Output {lastOp && <span className="pill" style={{ marginLeft: 6, background: "var(--accent-subtle)", color: "var(--accent)" }}>{lastOp}</span>}
              </span>
              <span className="grow" />
              <span className="dim" style={{ marginRight: 8 }}>{finalOutput.length} characters</span>
              <button className="icon-btn" onClick={() => copyOut(finalOutput)} disabled={!finalOutput} title="Copy result to clipboard">
                <Icon name="copy" size={13} />
              </button>
            </div>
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
