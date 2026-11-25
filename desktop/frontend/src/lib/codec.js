// Pure JS codecs, hashing, hex dump, and selection transforms shared across
// Decoder, Repeater, RawMessage, and Intruder.

function utf8Bytes(str) {
  return new TextEncoder().encode(str);
}

function bytesToUtf8(bytes) {
  return new TextDecoder().decode(bytes);
}

export function rot13(s) {
  return s.replace(/[a-zA-Z]/g, (c) =>
    String.fromCharCode((c <= "Z" ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26)
  );
}

export function toBinary(s) {
  return Array.from(utf8Bytes(s))
    .map((b) => b.toString(2).padStart(8, "0"))
    .join(" ");
}

export function fromBinary(s) {
  const cleaned = s.trim().replace(/\s+/g, "");
  if (!cleaned) return "";
  if (cleaned.length % 8 !== 0 || /[^01]/.test(cleaned)) {
    throw new Error("Invalid binary string (must be groups of 8 bits)");
  }
  const bytes = new Uint8Array(cleaned.length / 8);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(cleaned.slice(i * 8, i * 8 + 8), 2);
  }
  return bytesToUtf8(bytes);
}

export function encodeHtmlEntities(s) {
  return s.replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c] || c));
}

export function decodeHtmlEntities(s) {
  return s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (full, entity) => {
    const low = String(entity).toLowerCase();
    const map = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };
    if (map[low]) return map[low];
    if (low.startsWith("#x")) {
      const n = parseInt(low.slice(2), 16);
      return Number.isFinite(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : full;
    }
    if (low.startsWith("#")) {
      const n = parseInt(low.slice(1), 10);
      return Number.isFinite(n) && n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : full;
    }
    return full;
  });
}

export function md5(str) {
  const bytes = utf8Bytes(str);
  const words = [];
  for (let i = 0; i < bytes.length; i++) {
    words[i >> 2] = (words[i >> 2] || 0) | (bytes[i] << ((i % 4) * 8));
  }
  const bitLen = bytes.length * 8;
  words[bytes.length >> 2] = (words[bytes.length >> 2] || 0) | (0x80 << ((bytes.length % 4) * 8));
  const paddedLen = (((bytes.length + 8) >> 6) + 1) * 16;
  while (words.length < paddedLen) words.push(0);
  words[paddedLen - 2] = bitLen >>> 0;
  words[paddedLen - 1] = Math.floor(bitLen / 0x100000000) >>> 0;

  let a = 0x67452301;
  let b = 0xefcdab89;
  let c = 0x98badcfe;
  let d = 0x10325476;

  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) {
    K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000);
  }

  for (let i = 0; i < paddedLen; i += 16) {
    let aa = a, bb = b, cc = c, dd = d;
    for (let j = 0; j < 64; j++) {
      let f = 0, g = 0;
      if (j < 16) {
        f = (b & c) | (~b & d);
        g = j;
      } else if (j < 32) {
        f = (d & b) | (~d & c);
        g = (5 * j + 1) % 16;
      } else if (j < 48) {
        f = b ^ c ^ d;
        g = (3 * j + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * j) % 16;
      }
      const temp = d;
      d = c;
      c = b;
      const sum = (a + f + K[j] + (words[i + g] || 0)) >>> 0;
      const rot = (sum << S[j]) | (sum >>> (32 - S[j]));
      b = (b + rot) >>> 0;
      a = temp;
    }
    a = (a + aa) >>> 0;
    b = (b + bb) >>> 0;
    c = (c + cc) >>> 0;
    d = (d + dd) >>> 0;
  }

  const hex = (n) => {
    let s = "";
    for (let i = 0; i < 4; i++) {
      s += ((n >>> (i * 8)) & 0xff).toString(16).padStart(2, "0");
    }
    return s;
  };
  return hex(a) + hex(b) + hex(c) + hex(d);
}

export async function subtleHash(alg, text) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto subtle digest unavailable");
  }
  const buf = await globalThis.crypto.subtle.digest(alg, utf8Bytes(text));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function base64Encode(s) {
  const bytes = utf8Bytes(s);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function base64Decode(s) {
  const bin = atob(s.trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytesToUtf8(bytes);
}

export function b64UrlEncode(s) {
  return base64Encode(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64UrlDecode(s) {
  const b64 = s.trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64 + "===".slice((b64.length + 3) % 4);
  return base64Decode(pad);
}

export function hexEncode(s) {
  return Array.from(utf8Bytes(s))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexDecode(s) {
  const clean = s.replace(/\s+/g, "").replace(/^0x/i, "");
  if (!clean) return "";
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return bytesToUtf8(bytes);
}

export function urlEncode(s) {
  return encodeURIComponent(s);
}

export function urlDecode(s) {
  return decodeURIComponent(s.replace(/\+/g, " "));
}

export function doubleUrlEncode(s) {
  return encodeURIComponent(encodeURIComponent(s));
}

export function doubleUrlDecode(s) {
  return urlDecode(urlDecode(s));
}

export function unicodeEscape(s) {
  return Array.from(s)
    .map((ch) => {
      const code = ch.codePointAt(0);
      if (code <= 0xffff) return "\\u" + code.toString(16).padStart(4, "0");
      return "\\u{" + code.toString(16) + "}";
    })
    .join("");
}

export function unicodeUnescape(s) {
  return s
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

export async function gzipCompressB64(s) {
  if (typeof CompressionStream === "undefined") {
    throw new Error("CompressionStream unavailable");
  }
  const cs = new CompressionStream("gzip");
  const writer = cs.writable.getWriter();
  writer.write(utf8Bytes(s));
  writer.close();
  const buf = new Uint8Array(await new Response(cs.readable).arrayBuffer());
  let bin = "";
  for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
  return btoa(bin);
}

export async function gzipDecompressB64(s) {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream unavailable");
  }
  const bin = atob(s.trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const out = new Uint8Array(await new Response(ds.readable).arrayBuffer());
  return bytesToUtf8(out);
}

export function toHexDump(str, maxLen = 16384) {
  if (!str) return "";
  const bytes = utf8Bytes(str.slice(0, maxLen));
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const offset = i.toString(16).padStart(8, "0");
    let hexPart = "";
    let asciiPart = "";
    for (let j = 0; j < 16; j++) {
      if (j === 8) hexPart += " ";
      if (i + j < bytes.length) {
        const b = bytes[i + j];
        hexPart += b.toString(16).padStart(2, "0") + " ";
        asciiPart += b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
      } else {
        hexPart += "   ";
      }
    }
    lines.push(`${offset}  ${hexPart} |${asciiPart}|`);
  }
  if (str.length > maxLen) {
    lines.push(`... (truncated beyond ${maxLen} chars) ...`);
  }
  return lines.join("\n");
}

export const SELECTION_TRANSFORMS = [
  { id: "url_encode", label: "URL Encode" },
  { id: "url_decode", label: "URL Decode" },
  { id: "double_url_encode", label: "Double URL Encode" },
  { id: "base64_encode", label: "Base64 Encode" },
  { id: "base64_decode", label: "Base64 Decode" },
  { id: "base64url_encode", label: "Base64URL Encode" },
  { id: "base64url_decode", label: "Base64URL Decode" },
  { id: "hex_encode", label: "Hex Encode" },
  { id: "hex_decode", label: "Hex Decode" },
  { id: "html_encode", label: "HTML Encode" },
  { id: "html_decode", label: "HTML Decode" },
  { id: "unicode_escape", label: "Unicode Escape" },
  { id: "unicode_unescape", label: "Unicode Unescape" },
  { id: "rot13", label: "ROT13" },
  { id: "md5", label: "MD5 Hash" },
];

export function applySyncTransform(op, val) {
  switch (op) {
    case "url_encode":
    case "url-encode":
      return urlEncode(val);
    case "url_decode":
    case "url-decode":
      return urlDecode(val);
    case "double_url_encode":
      return doubleUrlEncode(val);
    case "double_url_decode":
      return doubleUrlDecode(val);
    case "base64_encode":
    case "b64-encode":
      return base64Encode(val);
    case "base64_decode":
    case "b64-decode":
      return base64Decode(val);
    case "base64url_encode":
    case "b64url-encode":
      return b64UrlEncode(val);
    case "base64url_decode":
    case "b64url-decode":
      return b64UrlDecode(val);
    case "hex_encode":
    case "hex-encode":
      return hexEncode(val);
    case "hex_decode":
    case "hex-decode":
      return hexDecode(val);
    case "html_encode":
    case "html-encode":
      return encodeHtmlEntities(val);
    case "html_decode":
    case "html-decode":
      return decodeHtmlEntities(val);
    case "unicode_escape":
      return unicodeEscape(val);
    case "unicode_unescape":
      return unicodeUnescape(val);
    case "rot13":
      return rot13(val);
    case "binary_encode":
    case "bin-encode":
      return toBinary(val);
    case "binary_decode":
    case "bin-decode":
      return fromBinary(val);
    case "md5":
      return md5(val);
    case "json-pretty":
      return JSON.stringify(JSON.parse(val), null, 2);
    case "json-minify":
      return JSON.stringify(JSON.parse(val));
    case "jwt-decode": {
      const parts = val.trim().split(".");
      if (parts.length < 2) throw new Error("Not a valid JWT (needs at least 2 parts)");
      const hdr = JSON.parse(b64UrlDecode(parts[0]));
      const pay = JSON.parse(b64UrlDecode(parts[1]));
      return JSON.stringify({ header: hdr, payload: pay }, null, 2);
    }
    case "sql-char":
      return encodeCharCodeSQL(val);
    case "js-char":
      return encodeCharCodeJS(val);
    case "timestamp-decode":
      return decodeTimestamps(val);
    case "sse-parse":
      return JSON.stringify(parseSSEStream(val), null, 2);
    case "protobuf-decode":
      return decodeProtobufWire(val);
    default:
      throw new Error(`Unknown transform: ${op}`);
  }
}

export function encodeCharCodeSQL(s) {
  const bytes = utf8Bytes(s);
  return `CHAR(${Array.from(bytes).join(",")})`;
}

export function encodeCharCodeJS(s) {
  const codes = Array.from(s).map((ch) => ch.charCodeAt(0));
  return `String.fromCharCode(${codes.join(",")})`;
}

export function decodeTimestamps(raw) {
  const t = String(raw || "").trim();
  const out = [];
  if (/^\d{10}$/.test(t)) {
    out.push(`Unix Seconds: ${new Date(Number(t) * 1000).toISOString()}`);
  } else if (/^\d{13}$/.test(t)) {
    out.push(`Unix Milliseconds: ${new Date(Number(t)).toISOString()}`);
  } else if (/^\d{17,18}$/.test(t)) {
    // Windows FILETIME: 100ns ticks since 1601-01-01
    const ms = Number(BigInt(t) / 10000n - 11644473600000n);
    out.push(`Windows FILETIME: ${new Date(ms).toISOString()}`);
  }
  const uuidMatch = t.match(/^([0-9a-f]{8})-([0-9a-f]{4})-(1[0-9a-f]{3})-/i);
  if (uuidMatch) {
    const timeHex = uuidMatch[3].slice(1) + uuidMatch[2] + uuidMatch[1];
    const ticks = BigInt("0x" + timeHex);
    const ms = Number((ticks - 122192928000000000n) / 10000n);
    out.push(`UUIDv1 Timestamp: ${new Date(ms).toISOString()}`);
  }
  return out.length ? out.join("\n") : "No recognized timestamp format (Unix 10/13 digits, FILETIME, or UUIDv1)";
}

export function parseSSEStream(bodyText) {
  const blocks = String(bodyText || "").replace(/\r\n/g, "\n").split(/\n\n+/);
  const events = [];
  for (const b of blocks) {
    if (!b.trim()) continue;
    const ev = { event: "message", data: [] };
    for (const line of b.split("\n")) {
      if (line.startsWith(":")) continue;
      const colon = line.indexOf(":");
      const k = colon >= 0 ? line.slice(0, colon) : line;
      let v = colon >= 0 ? line.slice(colon + 1) : "";
      if (v.startsWith(" ")) v = v.slice(1);
      if (k === "event") ev.event = v;
      else if (k === "id") ev.id = v;
      else if (k === "retry") ev.retry = Number(v);
      else if (k === "data") ev.data.push(v);
    }
    if (ev.data.length > 0 || ev.id || ev.event !== "message") {
      events.push({ ...ev, data: ev.data.join("\n") });
    }
  }
  return events;
}

export function decodeProtobufWire(input) {
  const trimmed = String(input || "").trim();
  let bytes;
  if (/^[A-Za-z0-9+/=\s_-]+$/.test(trimmed) && trimmed.length >= 4 && trimmed.length % 4 === 0) {
    try {
      const norm = trimmed.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
      const bin = atob(norm);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    } catch {
      bytes = utf8Bytes(input);
    }
  } else {
    bytes = utf8Bytes(input);
  }
  // Skip 5-byte gRPC frame envelope ([compressed(1B), uint32BE len(4B)]) when header length fits buffer
  let offset = 0;
  if (bytes.length >= 5 && (bytes[0] === 0 || bytes[0] === 1)) {
    const frameLen = (bytes[1] << 24) | (bytes[2] << 16) | (bytes[3] << 8) | bytes[4];
    if (frameLen > 0 && frameLen + 5 === bytes.length) {
      offset = 5;
    }
  }
  const readVarint = (pos) => {
    let val = 0n;
    let shift = 0n;
    let p = pos;
    while (p < bytes.length && shift < 70n) {
      const b = bytes[p++];
      val |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return [val, p];
      shift += 7n;
    }
    throw new Error("truncated varint");
  };
  const walk = (start, end, indent = 0) => {
    const lines = [];
    let p = start;
    const pad = "  ".repeat(indent);
    while (p < end) {
      const [tag, next] = readVarint(p);
      p = next;
      const fieldNum = Number(tag >> 3n);
      const wireType = Number(tag & 7n);
      if (wireType === 0) {
        const [v, np] = readVarint(p);
        p = np;
        lines.push(`${pad}field ${fieldNum} (varint): ${v.toString()}`);
      } else if (wireType === 1) {
        p += 8;
        lines.push(`${pad}field ${fieldNum} (fixed64): 8 bytes`);
      } else if (wireType === 2) {
        const [lenBig, np] = readVarint(p);
        const len = Number(lenBig);
        p = np;
        if (p + len > end) throw new Error("truncated len field");
        const slice = bytes.subarray(p, p + len);
        p += len;
        let printable = true;
        for (const ch of slice) {
          if (ch < 9 || (ch > 13 && ch < 32) || ch === 127) { printable = false; break; }
        }
        if (printable && len > 0) {
          lines.push(`${pad}field ${fieldNum} (string/bytes[${len}]): "${bytesToUtf8(slice)}"`);
        } else {
          lines.push(`${pad}field ${fieldNum} (bytes[${len}]): hex(${Array.from(slice).map((b) => b.toString(16).padStart(2, "0")).join("")})`);
        }
      } else if (wireType === 5) {
        p += 4;
        lines.push(`${pad}field ${fieldNum} (fixed32): 4 bytes`);
      } else {
        throw new Error(`unsupported wireType ${wireType}`);
      }
    }
    return lines;
  };
  return walk(offset, bytes.length).join("\n");
}

export async function applyTransform(op, val) {
  switch (op) {
    case "sha1":
      return subtleHash("SHA-1", val);
    case "sha256":
      return subtleHash("SHA-256", val);
    case "sha512":
      return subtleHash("SHA-512", val);
    case "gzip-compress":
      return gzipCompressB64(val);
    case "gzip-decompress":
      return gzipDecompressB64(val);
    default:
      return applySyncTransform(op, val);
  }
}
