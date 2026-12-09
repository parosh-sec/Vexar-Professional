export const LARGE_BODY_BYTES = 384 * 1024;

export function statusClass(code, err) {
  if (err) return "status-5";
  return code >= 100 && code < 600 ? "status-" + Math.floor(code / 100) : "dim";
}

export function toCsv(columns, rows) {
  const quote = (value) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  return [columns.join(","), ...rows.map((r) => r.map(quote).join(","))].join("\n");
}

export function splitRawHeadersBody(raw) {
  if (!raw) return { headersRaw: "", body: "", sep: "", headerLines: [] };
  const crlfIdx = raw.indexOf("\r\n\r\n");
  const lfIdx = raw.indexOf("\n\n");
  let sepIdx = -1;
  let sep = "";
  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx <= lfIdx)) {
    sepIdx = crlfIdx;
    sep = "\r\n\r\n";
  } else if (lfIdx !== -1) {
    sepIdx = lfIdx;
    sep = "\n\n";
  }
  if (sepIdx === -1) {
    return {
      headersRaw: raw,
      body: "",
      sep: "",
      headerLines: raw.split(/\r?\n/),
    };
  }
  const headersRaw = raw.slice(0, sepIdx);
  const body = raw.slice(sepIdx + sep.length);
  return {
    headersRaw,
    body,
    sep,
    headerLines: headersRaw.split(/\r?\n/),
  };
}

export function detectBodyLanguage(headersRaw, body) {
  if (!body || body.length > LARGE_BODY_BYTES) return "plain";
  const ctMatch = (headersRaw || "").match(/^content-type\s*:\s*([^\r\n;]+)/im);
  const ct = ctMatch ? ctMatch[1].trim().toLowerCase() : "";
  if (ct.includes("json") || ct.endsWith("+json")) return "json";
  if (ct.includes("html") || ct.includes("xhtml")) return "html";
  if (ct.includes("xml") || ct.endsWith("+xml") || ct.includes("svg")) return "xml";
  if (ct.includes("javascript") || ct.includes("ecmascript")) return "javascript";

  const trimmed = body.trimStart();
  if (
    (trimmed.startsWith("{") && trimmed.trimEnd().endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.trimEnd().endsWith("]"))
  ) {
    return "json";
  }
  if (/^<!doctype\s+html|^<html[\s>]/i.test(trimmed)) return "html";
  if (/^<\?xml[\s?]/i.test(trimmed)) return "xml";
  return "plain";
}

export function toEditorLF(raw) {
  if (!raw) return "";
  return raw.replace(/\r\n?|\n/g, "\n");
}

export function fromEditorLF(docLF, editLineEndings = "crlf") {
  if (!docLF) return "";
  if (editLineEndings === "lf") return docLF;
  return docLF.replace(/\r\n?|\n/g, "\r\n");
}

export function decodeBase64ToUint8Array(b64) {
  if (!b64) return new Uint8Array(0);
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function base64ToHexDump(b64, maxBytes = 16384) {
  const bytes = decodeBase64ToUint8Array(b64);
  if (!bytes.length) return "";
  const limit = Math.min(bytes.length, maxBytes);
  const lines = [];
  for (let i = 0; i < limit; i += 16) {
    const offset = i.toString(16).padStart(8, "0");
    let hexPart = "";
    let asciiPart = "";
    for (let j = 0; j < 16; j++) {
      if (j === 8) hexPart += " ";
      if (i + j < limit) {
        const b = bytes[i + j];
        hexPart += b.toString(16).padStart(2, "0") + " ";
        asciiPart += b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
      } else {
        hexPart += "   ";
      }
    }
    lines.push(`${offset}  ${hexPart} |${asciiPart}|`);
  }
  if (bytes.length > maxBytes) {
    lines.push(`... (${bytes.length - maxBytes} more bytes not shown; copy/download raw base64) ...`);
  }
  return lines.join("\n");
}

export function containsBinaryBytes(str) {
  if (!str) return false;
  for (let i = 0; i < Math.min(str.length, 4096); i++) {
    const c = str.charCodeAt(i);
    if (c === 0xfffd) return true;
    if (c < 32 && c !== 9 && c !== 10 && c !== 13) return true;
  }
  return false;
}

/**
 * Compute minimal single-span replacement (common prefix/suffix) and remap
 * CodeMirror selection offsets across the change so cursor positions never drift
 * right or jump to stale coordinates after programmatic edits.
 */
export function computeMinimalDiffAndMapSelection(prevText, nextText, anchor, head) {
  const prevLen = prevText.length;
  const nextLen = nextText.length;
  const minLen = Math.min(prevLen, nextLen);
  let prefix = 0;
  while (prefix < minLen && prevText.charCodeAt(prefix) === nextText.charCodeAt(prefix)) {
    prefix++;
  }
  let suffix = 0;
  const maxSuffix = minLen - prefix;
  while (
    suffix < maxSuffix &&
    prevText.charCodeAt(prevLen - 1 - suffix) === nextText.charCodeAt(nextLen - 1 - suffix)
  ) {
    suffix++;
  }
  const from = prefix;
  const to = prevLen - suffix;
  const insert = nextText.slice(prefix, nextLen - suffix);
  const delta = insert.length - (to - from);

  const mapPos = (pos) => {
    const clamped = Math.max(0, Math.min(pos, prevLen));
    if (clamped <= from) return clamped;
    if (clamped >= to) return clamped + delta;
    return Math.min(from + insert.length, clamped);
  };

  return {
    from,
    to,
    insert,
    anchor: Math.max(0, Math.min(mapPos(anchor), nextLen)),
    head: Math.max(0, Math.min(mapPos(head), nextLen)),
  };
}
