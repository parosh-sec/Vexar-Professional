import { useEffect, useMemo, useState } from "react";
import { copyText } from "../lib/api";
import { notify } from "../lib/toast";
import Icon from "./Icon";
import ResizableSplit from "./ResizableSplit";

// Pure JS MD5 implementation for client-side quick hashing
function md5(str: string): string {
  function safeAdd(x: number, y: number): number {
    const lsw = (x & 0xffff) + (y & 0xffff);
    const msw = (x >> 16) + (y >> 16) + (lsw >> 16);
    return (msw << 16) | (lsw & 0xffff);
  }
  function bitRol(num: number, cnt: number): number {
    return (num << cnt) | (num >>> (32 - cnt));
  }
  function md5cmn(q: number, a: number, b: number, x: number, s: number, t: number): number {
    return safeAdd(bitRol(safeAdd(safeAdd(a, q), safeAdd(x, t)), s), b);
  }
  function md5ff(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return md5cmn((b & c) | (~b & d), a, b, x, s, t);
  }
  function md5gg(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return md5cmn((b & d) | (c & ~d), a, b, x, s, t);
  }
  function md5hh(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return md5cmn(b ^ c ^ d, a, b, x, s, t);
  }
  function md5ii(a: number, b: number, c: number, d: number, x: number, s: number, t: number): number {
    return md5cmn(c ^ (b | ~d), a, b, x, s, t);
  }

  function strToWords(str: string): number[] {
    const bin: number[] = [];
    const mask = (1 << 8) - 1;
    for (let i = 0; i < str.length * 8; i += 8) {
      bin[i >> 5] |= (str.charCodeAt(i / 8) & mask) << i % 32;
    }
    return bin;
  }

  function wordsToHex(words: number[]): string {
    const hexChars = "0123456789abcdef";
    let hex = "";
    for (let i = 0; i < words.length * 4; i++) {
      hex +=
        hexChars.charAt((words[i >> 2] >> ((i % 4) * 8 + 4)) & 0x0f) +
        hexChars.charAt((words[i >> 2] >> ((i % 4) * 8)) & 0x0f);
    }
    return hex;
  }

  const utf8 = unescape(encodeURIComponent(str));
  const x = strToWords(utf8);
  const len = utf8.length * 8;

  x[len >> 5] |= 0x80 << len % 32;
  x[(((len + 64) >>> 9) << 4) + 14] = len;

  let a = 1732584193;
  let b = -271733879;
  let c = -1732584194;
  let d = 271733878;

  for (let i = 0; i < x.length; i += 16) {
    const olda = a;
    const oldb = b;
    const oldc = c;
    const oldd = d;

    a = md5ff(a, b, c, d, x[i + 0], 7, -680876936);
    d = md5ff(d, a, b, c, x[i + 1], 12, -389564586);
    c = md5ff(c, d, a, b, x[i + 2], 17, 606105819);
    b = md5ff(b, c, d, a, x[i + 3], 22, -1044525330);
    a = md5ff(a, b, c, d, x[i + 4], 7, -176418897);
    d = md5ff(d, a, b, c, x[i + 5], 12, 1200080426);
    c = md5ff(c, d, a, b, x[i + 6], 17, -1473231341);
    b = md5ff(b, c, d, a, x[i + 7], 22, -45705983);
    a = md5ff(a, b, c, d, x[i + 8], 7, 1770035416);
    d = md5ff(d, a, b, c, x[i + 9], 12, -1958414417);
    c = md5ff(c, d, a, b, x[i + 10], 17, -42063);
    b = md5ff(b, c, d, a, x[i + 11], 22, -1990404162);
    a = md5ff(a, b, c, d, x[i + 12], 7, 1804603682);
    d = md5ff(d, a, b, c, x[i + 13], 12, -40341101);
    c = md5ff(c, d, a, b, x[i + 14], 17, -1502002290);
    b = md5ff(b, c, d, a, x[i + 15], 22, 1236535329);

    a = md5gg(a, b, c, d, x[i + 1], 5, -165796510);
    d = md5gg(d, a, b, c, x[i + 6], 9, -1069501632);
    c = md5gg(c, d, a, b, x[i + 11], 14, 643717713);
    b = md5gg(b, c, d, a, x[i + 0], 20, -373897302);
    a = md5gg(a, b, c, d, x[i + 5], 5, -701558691);
    d = md5gg(d, a, b, c, x[i + 10], 9, 38016083);
    c = md5gg(c, d, a, b, x[i + 15], 14, -660478335);
    b = md5gg(b, c, d, a, x[i + 4], 20, -405537848);
    a = md5gg(a, b, c, d, x[i + 9], 5, 568446438);
    d = md5gg(d, a, b, c, x[i + 14], 9, -1019803690);
    c = md5gg(c, d, a, b, x[i + 3], 14, -187363961);
    b = md5gg(b, c, d, a, x[i + 8], 20, 1163531501);
    a = md5gg(a, b, c, d, x[i + 13], 5, -1444681467);
    d = md5gg(d, a, b, c, x[i + 2], 9, -51403784);
    c = md5gg(c, d, a, b, x[i + 7], 14, 1735328473);
    b = md5gg(b, c, d, a, x[i + 12], 20, -1926607734);

    a = md5hh(a, b, c, d, x[i + 5], 4, -378558);
    d = md5hh(d, a, b, c, x[i + 8], 11, -2022574463);
    c = md5hh(c, d, a, b, x[i + 11], 16, 1839030562);
    b = md5hh(b, c, d, a, x[i + 14], 23, -35309556);
    a = md5hh(a, b, c, d, x[i + 1], 4, -1530992060);
    d = md5hh(d, a, b, c, x[i + 4], 11, 1272893353);
    c = md5hh(c, d, a, b, x[i + 7], 16, -155497632);
    b = md5hh(b, c, d, a, x[i + 10], 23, -1094730640);
    a = md5hh(a, b, c, d, x[i + 13], 4, 681279174);
    d = md5hh(d, a, b, c, x[i + 0], 11, -358537222);
    c = md5hh(c, d, a, b, x[i + 3], 16, -722521979);
    b = md5hh(b, c, d, a, x[i + 6], 23, 76029189);
    a = md5hh(a, b, c, d, x[i + 9], 4, -640364487);
    d = md5hh(d, a, b, c, x[i + 12], 11, -421815835);
    c = md5hh(c, d, a, b, x[i + 15], 16, 530742520);
    b = md5hh(b, c, d, a, x[i + 2], 23, -995338651);

    a = md5ii(a, b, c, d, x[i + 0], 6, -198630844);
    d = md5ii(d, a, b, c, x[i + 7], 10, 1126891415);
    c = md5ii(c, d, a, b, x[i + 14], 15, -1416354905);
    b = md5ii(b, c, d, a, x[i + 5], 21, -57434055);
    a = md5ii(a, b, c, d, x[i + 12], 6, 1700485571);
    d = md5ii(d, a, b, c, x[i + 3], 10, -1894986606);
    c = md5ii(c, d, a, b, x[i + 10], 15, -1051523);
    b = md5ii(b, c, d, a, x[i + 1], 21, -2054922799);
    a = md5ii(a, b, c, d, x[i + 8], 6, 1873313359);
    d = md5ii(d, a, b, c, x[i + 15], 10, -30611744);
    c = md5ii(c, d, a, b, x[i + 6], 15, -1560198380);
    b = md5ii(b, c, d, a, x[i + 13], 21, 1309151649);
    a = md5ii(a, b, c, d, x[i + 4], 6, -145523070);
    d = md5ii(d, a, b, c, x[i + 11], 10, -1120210379);
    c = md5ii(c, d, a, b, x[i + 2], 15, 718787259);
    b = md5ii(b, c, d, a, x[i + 9], 21, -343485551);

    a = safeAdd(a, olda);
    b = safeAdd(b, oldb);
    c = safeAdd(c, oldc);
    d = safeAdd(d, oldd);
  }
  return wordsToHex([a, b, c, d]);
}

async function subtleHash(algo: string, str: string): Promise<string> {
  const enc = new TextEncoder();
  const data = enc.encode(str);
  const hash = await crypto.subtle.digest(algo, data);
  const arr = Array.from(new Uint8Array(hash));
  return arr.map((b) => b.toString(16).padStart(2, "0")).join("");
}

function rot13(str: string): string {
  return str.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function toBinary(str: string): string {
  return Array.from(new TextEncoder().encode(str))
    .map((b) => b.toString(2).padStart(8, "0"))
    .join(" ");
}

function fromBinary(binStr: string): string {
  const clean = binStr.replace(/[^01]/g, "");
  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 8) {
    const chunk = clean.slice(i, i + 8);
    if (chunk) bytes.push(parseInt(chunk, 2));
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

function toHexDump(str: string): string {
  const bytes = new TextEncoder().encode(str);
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    const hex = Array.from(chunk)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    const ascii = Array.from(chunk)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "."))
      .join("");
    const offset = i.toString(16).padStart(8, "0");
    lines.push(`${offset}  ${hex.padEnd(48, " ")}  |${ascii}|`);
  }
  return lines.join("\n");
}

interface Step {
  id: string;
  name: string;
  fn: (input: string) => Promise<string> | string;
  output: string;
}

export default function DecoderView() {
  const [input, setInput] = useState("");
  const [pipeline, setPipeline] = useState<Step[]>([]);
  const [activeStepIdx, setActiveStepIdx] = useState<number | null>(null);
  const [lastOp, setLastOp] = useState<string>("");

  // Live hashes
  const [hashes, setHashes] = useState({ md5: "", sha1: "", sha256: "" });

  const finalOutput = useMemo(() => {
    if (activeStepIdx !== null && pipeline[activeStepIdx]) {
      return pipeline[activeStepIdx].output;
    }
    return pipeline.length > 0 ? pipeline[pipeline.length - 1].output : input;
  }, [pipeline, activeStepIdx, input]);

  // Update live hashes of the current output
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

  const applyTransform = async (
    name: string,
    fn: (str: string) => Promise<string> | string
  ) => {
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

    // Recompute pipeline from input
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
    if (await copyText(text)) {
      notify(`${label} copied to clipboard.`, "ok");
    } else {
      notify("Copy failed.", "error");
    }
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

      // 1. URL encoding
      if (/%[0-9a-fA-F]{2}/.test(cur)) {
        try {
          const dec = decodeURIComponent(cur.replace(/\+/g, " "));
          if (dec && dec !== cur) {
            cur = dec;
            steps.push({
              id: Math.random().toString(36).slice(2),
              name: "URL Decode",
              fn: (s) => decodeURIComponent(s.replace(/\+/g, " ")),
              output: cur,
            });
            unwrapped = true;
            continue;
          }
        } catch {}
      }

      // 2. JWT token
      if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(cur)) {
        try {
          const parts = cur.split(".");
          const h = atob(parts[0].replace(/-/g, "+").replace(/_/g, "/"));
          const p = atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"));
          cur = `JWT Header:\n${JSON.stringify(JSON.parse(h), null, 2)}\n\nJWT Payload:\n${JSON.stringify(JSON.parse(p), null, 2)}`;
          steps.push({
            id: Math.random().toString(36).slice(2),
            name: "JWT Decode",
            fn: (s) => s,
            output: cur,
          });
          unwrapped = true;
          break;
        } catch {}
      }

      // 3. Base64
      if (/^[A-Za-z0-9+/=]+$/.test(cur) && cur.length >= 4 && cur.length % 4 === 0) {
        try {
          const dec = decodeURIComponent(escape(atob(cur)));
          if (dec && dec !== cur && /^[\x20-\x7E\r\n\t]+$/.test(dec)) {
            cur = dec;
            steps.push({
              id: Math.random().toString(36).slice(2),
              name: "Base64 Decode",
              fn: (s) => decodeURIComponent(escape(atob(s))),
              output: cur,
            });
            unwrapped = true;
            continue;
          }
        } catch {}
      }

      // 4. Hex string
      if (/^[0-9a-fA-F]+$/.test(cur) && cur.length >= 4 && cur.length % 2 === 0) {
        try {
          const clean = cur.replace(/\s+/g, "");
          const bytes = new Uint8Array(clean.length / 2);
          for (let i = 0; i < clean.length; i += 2) {
            bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
          }
          const dec = new TextDecoder().decode(bytes);
          if (dec && /^[\x20-\x7E\r\n\t]+$/.test(dec)) {
            cur = dec;
            steps.push({
              id: Math.random().toString(36).slice(2),
              name: "Hex Decode",
              fn: (s) => {
                const c = s.replace(/\s+/g, "");
                const b = new Uint8Array(c.length / 2);
                for (let i = 0; i < c.length; i += 2) b[i / 2] = parseInt(c.slice(i, i + 2), 16);
                return new TextDecoder().decode(b);
              },
              output: cur,
            });
            unwrapped = true;
            continue;
          }
        } catch {}
      }

      // 5. HTML Entities
      if (/&[a-zA-Z0-9#]+;/.test(cur)) {
        const el = document.createElement("div");
        el.innerHTML = cur;
        const dec = el.textContent || el.innerText || "";
        if (dec !== cur) {
          cur = dec;
          steps.push({
            id: Math.random().toString(36).slice(2),
            name: "HTML Decode",
            fn: (s) => {
              const d = document.createElement("div");
              d.innerHTML = s;
              return d.textContent || d.innerText || "";
            },
            output: cur,
          });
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

  // Pre-configured transformation handlers
  const handleSelectEncode = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value;
    e.target.value = "";
    if (!val) return;

    switch (val) {
      case "url":
        applyTransform("URL Encode", (s) => encodeURIComponent(s));
        break;
      case "double_url":
        applyTransform("Double URL Encode", (s) => encodeURIComponent(encodeURIComponent(s)));
        break;
      case "base64":
        applyTransform("Base64 Encode", (s) => btoa(unescape(encodeURIComponent(s))));
        break;
      case "base64url":
        applyTransform("Base64URL", (s) =>
          btoa(unescape(encodeURIComponent(s))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
        );
        break;
      case "hex":
        applyTransform("Hex Encode", (s) =>
          Array.from(new TextEncoder().encode(s))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("")
        );
        break;
      case "html":
        applyTransform("HTML Entities", (s) =>
          s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;")
        );
        break;
      case "unicode":
        applyTransform("Unicode Escape", (s) =>
          Array.from(s)
            .map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"))
            .join("")
        );
        break;
      case "binary":
        applyTransform("Binary Encode", (s) => toBinary(s));
        break;
      case "rot13":
        applyTransform("ROT13", (s) => rot13(s));
        break;
      case "json_stringify":
        applyTransform("JSON Stringify", (s) => JSON.stringify(s));
        break;
    }
  };

  const handleSelectDecode = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value;
    e.target.value = "";
    if (!val) return;

    switch (val) {
      case "url":
        applyTransform("URL Decode", (s) => decodeURIComponent(s.replace(/\+/g, " ")));
        break;
      case "double_url":
        applyTransform("Double URL Decode", (s) =>
          decodeURIComponent(decodeURIComponent(s.replace(/\+/g, " ")))
        );
        break;
      case "base64":
        applyTransform("Base64 Decode", (s) => decodeURIComponent(escape(atob(s))));
        break;
      case "base64url":
        applyTransform("Base64URL Decode", (s) => {
          let b64 = s.replace(/-/g, "+").replace(/_/g, "/");
          while (b64.length % 4) b64 += "=";
          return decodeURIComponent(escape(atob(b64)));
        });
        break;
      case "hex":
        applyTransform("Hex Decode", (s) => {
          const clean = s.replace(/\s+/g, "");
          const bytes = new Uint8Array(clean.length / 2);
          for (let i = 0; i < clean.length; i += 2) bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
          return new TextDecoder().decode(bytes);
        });
        break;
      case "html":
        applyTransform("HTML Decode", (s) => {
          const el = document.createElement("div");
          el.innerHTML = s;
          return el.textContent || el.innerText || "";
        });
        break;
      case "unicode":
        applyTransform("Unicode Unescape", (s) =>
          s.replace(/\\u([0-9a-fA-F]{4})/g, (_, g) => String.fromCharCode(parseInt(g, 16)))
        );
        break;
      case "binary":
        applyTransform("Binary Decode", (s) => fromBinary(s));
        break;
      case "rot13":
        applyTransform("ROT13", (s) => rot13(s));
        break;
      case "jwt":
        applyTransform("JWT Decode", (s) => {
          const parts = s.trim().split(".");
          if (parts.length < 2) return s;
          const h = atob(parts[0].replace(/-/g, "+").replace(/_/g, "/"));
          const p = atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"));
          return `Header:\n${JSON.stringify(JSON.parse(h), null, 2)}\n\nPayload:\n${JSON.stringify(JSON.parse(p), null, 2)}`;
        });
        break;
    }
  };

  const handleSelectHash = async (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value;
    e.target.value = "";
    if (!val) return;

    switch (val) {
      case "md5":
        applyTransform("MD5 Hash", (s) => md5(s));
        break;
      case "sha1":
        applyTransform("SHA-1 Hash", (s) => subtleHash("SHA-1", s));
        break;
      case "sha256":
        applyTransform("SHA-256 Hash", (s) => subtleHash("SHA-256", s));
        break;
      case "sha512":
        applyTransform("SHA-512 Hash", (s) => subtleHash("SHA-512", s));
        break;
      case "hexdump":
        applyTransform("Hex Dump", (s) => toHexDump(s));
        break;
    }
  };

  return (
    <div className="split-v pad" style={{ gap: 8, height: "100%" }}>
      {/* Top Header & Global Actions */}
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

      {/* Structured Transformation Toolbar */}
      <div className="decoder-controls-bar">
        {/* Encode Dropdown */}
        <select onChange={handleSelectEncode} defaultValue="" title="Choose an encoding format">
          <option value="" disabled>Encode as…</option>
          <option value="url">URL Encode</option>
          <option value="double_url">Double URL Encode</option>
          <option value="base64">Base64</option>
          <option value="base64url">Base64URL</option>
          <option value="hex">Hex</option>
          <option value="html">HTML Entities</option>
          <option value="unicode">Unicode Escape (\uXXXX)</option>
          <option value="binary">Binary</option>
          <option value="rot13">ROT13</option>
          <option value="json_stringify">JSON Stringify</option>
        </select>

        {/* Decode Dropdown */}
        <select onChange={handleSelectDecode} defaultValue="" title="Choose a decoding format">
          <option value="" disabled>Decode as…</option>
          <option value="url">URL Decode</option>
          <option value="double_url">Double URL Decode</option>
          <option value="base64">Base64 Decode</option>
          <option value="base64url">Base64URL Decode</option>
          <option value="hex">Hex Decode</option>
          <option value="html">HTML Decode</option>
          <option value="unicode">Unicode Unescape</option>
          <option value="binary">Binary Decode</option>
          <option value="rot13">ROT13 Decode</option>
          <option value="jwt">JWT (Header + Payload)</option>
        </select>

        {/* Hash / View Dropdown */}
        <select onChange={handleSelectHash} defaultValue="" title="Calculate hash or inspect hex">
          <option value="" disabled>Hash / View as…</option>
          <option value="md5">MD5</option>
          <option value="sha1">SHA-1</option>
          <option value="sha256">SHA-256</option>
          <option value="sha512">SHA-512</option>
          <option value="hexdump">Hexdump View</option>
        </select>

        <div style={{ width: 1, height: 18, background: "var(--border)", margin: "0 4px" }} />

        {/* Quick One-Click Buttons */}
        <button onClick={() => applyTransform("URL", (s) => encodeURIComponent(s))} title="Quick URL Encode">
          URL
        </button>
        <button onClick={() => applyTransform("URL Decode", (s) => decodeURIComponent(s.replace(/\+/g, " ")))} title="Quick URL Decode">
          URL Dec
        </button>
        <button onClick={() => applyTransform("Base64", (s) => btoa(unescape(encodeURIComponent(s))))} title="Quick Base64 Encode">
          Base64
        </button>
        <button onClick={() => applyTransform("Base64 Decode", (s) => decodeURIComponent(escape(atob(s))))} title="Quick Base64 Decode">
          B64 Dec
        </button>
        <button onClick={() => applyTransform("Hex", (s) => Array.from(new TextEncoder().encode(s)).map((b) => b.toString(16).padStart(2, "0")).join(""))} title="Quick Hex Encode">
          Hex
        </button>
        <button onClick={() => applyTransform("Hex Decode", (s) => {
          const c = s.replace(/\s+/g, "");
          const b = new Uint8Array(c.length / 2);
          for (let i = 0; i < c.length; i += 2) b[i / 2] = parseInt(c.slice(i, i + 2), 16);
          return new TextDecoder().decode(b);
        })} title="Quick Hex Decode">
          Hex Dec
        </button>
      </div>

      {/* Interactive Transformation Pipeline Breadcrumbs */}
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
                  removeStep(idx);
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
            onClick={() => removeStep(pipeline.length - 1)}
            title="Undo last transformation"
          >
            Undo Step
          </button>
        </div>
      )}

      {/* Split Input / Output Panes */}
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
            <textarea
              className="pane mono"
              placeholder="Paste or type text to decode, encode or hash…"
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                setPipeline([]);
                setActiveStepIdx(null);
                setLastOp("");
              }}
              spellCheck={false}
              style={{ resize: "none", padding: 12 }}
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
              <button
                className="icon-btn"
                onClick={() => copyOut(finalOutput)}
                disabled={!finalOutput}
                title="Copy result to clipboard"
              >
                <Icon name="copy" size={13} />
              </button>
            </div>
            <textarea
              className="pane mono"
              readOnly
              placeholder="Result will appear here…"
              value={finalOutput}
              spellCheck={false}
              style={{ resize: "none", padding: 12, flex: 1 }}
            />

            {/* Live Instant Hash Inspector Card (Never overflows window) */}
            {hashes.md5 && (
              <div className="hash-inspector-card">
                <div className="hash-row-item">
                  <span className="hash-name">MD5</span>
                  <span className="hash-val" title={hashes.md5}>{hashes.md5}</span>
                  <button className="icon-btn" onClick={() => copyOut(hashes.md5, "MD5")} title="Copy MD5">
                    <Icon name="copy" size={11} />
                  </button>
                </div>
                <div className="hash-row-item">
                  <span className="hash-name">SHA-1</span>
                  <span className="hash-val" title={hashes.sha1}>{hashes.sha1}</span>
                  <button className="icon-btn" onClick={() => copyOut(hashes.sha1, "SHA-1")} title="Copy SHA-1">
                    <Icon name="copy" size={11} />
                  </button>
                </div>
                <div className="hash-row-item">
                  <span className="hash-name">SHA-256</span>
                  <span className="hash-val" title={hashes.sha256}>{hashes.sha256}</span>
                  <button className="icon-btn" onClick={() => copyOut(hashes.sha256, "SHA-256")} title="Copy SHA-256">
                    <Icon name="copy" size={11} />
                  </button>
                </div>
              </div>
            )}
          </div>
        }
      />
    </div>
  );
}
