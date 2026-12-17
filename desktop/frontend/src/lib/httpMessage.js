// Raw HTTP message parsing, serialization, Content-Length recalculation,
// method/body conversion, and multi-language snippet generation.

const TEXT_ENCODER = new TextEncoder();

function splitRawMessage(raw) {
  const crlfIdx = raw.indexOf("\r\n\r\n");
  const lfIdx = raw.indexOf("\n\n");
  const useCRLF = crlfIdx >= 0 && (lfIdx < 0 || crlfIdx <= lfIdx);
  const lineEnding = useCRLF ? "\r\n" : raw.includes("\r\n") ? "\r\n" : "\n";
  let sepIdx = useCRLF ? crlfIdx : lfIdx;
  let sepLen = useCRLF ? 4 : 2;
  if (sepIdx < 0) {
    return { headRaw: raw, body: "", lineEnding };
  }
  return {
    headRaw: raw.slice(0, sepIdx),
    body: raw.slice(sepIdx + sepLen),
    lineEnding,
  };
}

function splitTarget(target) {
  const qIdx = target.indexOf("?");
  if (qIdx < 0) return { path: target || "/", query: "" };
  return { path: target.slice(0, qIdx) || "/", query: target.slice(qIdx + 1) };
}

function parseQueryString(qs) {
  if (!qs) return [];
  return qs.split("&").filter((p) => p.length > 0).map((part) => {
    const eq = part.indexOf("=");
    if (eq < 0) return { name: safeDecodeURIComponent(part), value: "" };
    return {
      name: safeDecodeURIComponent(part.slice(0, eq)),
      value: safeDecodeURIComponent(part.slice(eq + 1)),
    };
  });
}

function encodeQueryParams(params) {
  return params
    .filter((p) => p.name !== "" || p.value !== "")
    .map((p) => `${encodeURIComponent(p.name)}=${encodeURIComponent(p.value)}`)
    .join("&");
}

function safeDecodeURIComponent(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

function extractMultipartBoundary(ctHeader) {
  if (!ctHeader) return "";
  const m = ctHeader.match(/boundary=(?:"([^"]+)"|([^\s;]+))/i);
  return m ? (m[1] || m[2] || "").trim() : "";
}

function parseMultipartBody(body, ctHeader, eol = "\r\n") {
  const boundary = extractMultipartBoundary(ctHeader);
  if (!boundary || !body) return { boundary: "", parts: [] };
  const delim = `--${boundary}`;
  const rawChunks = body.split(delim);
  const parts = [];
  for (let i = 1; i < rawChunks.length; i++) {
    let chunk = rawChunks[i];
    if (chunk.startsWith("--")) break;
    if (chunk.startsWith("\r\n")) chunk = chunk.slice(2);
    else if (chunk.startsWith("\n")) chunk = chunk.slice(1);
    if (chunk.endsWith("\r\n")) chunk = chunk.slice(0, -2);
    else if (chunk.endsWith("\n")) chunk = chunk.slice(0, -1);

    const crlfSep = chunk.indexOf("\r\n\r\n");
    const lfSep = chunk.indexOf("\n\n");
    const hasCRLF = crlfSep >= 0 && (lfSep < 0 || crlfSep <= lfSep);
    const sepIdx = hasCRLF ? crlfSep : lfSep;
    const sepLen = hasCRLF ? 4 : 2;
    if (sepIdx < 0) continue;

    const headerBlock = chunk.slice(0, sepIdx);
    const value = chunk.slice(sepIdx + sepLen);
    const dispMatch = headerBlock.match(/content-disposition\s*:[^\r\n]*\bname="([^"]*)"/i);
    const fileMatch = headerBlock.match(/content-disposition\s*:[^\r\n]*\bfilename="([^"]*)"/i);
    const name = dispMatch ? dispMatch[1] : `part_${parts.length + 1}`;
    parts.push({
      name,
      value,
      filename: fileMatch ? fileMatch[1] : undefined,
      headerBlock,
      eol,
    });
  }
  return { boundary, parts };
}

function serializeMultipartBody(parts, boundary, eol = "\r\n") {
  const b = boundary || `----VEXARBoundary${Math.random().toString(36).slice(2, 12)}`;
  const chunks = (parts || []).map((p) => {
    const headerBlock = p.headerBlock
      ? p.headerBlock.replace(/\bname="[^"]*"/i, `name="${String(p.name || "").replace(/"/g, '\\"')}"`)
      : `Content-Disposition: form-data; name="${String(p.name || "").replace(/"/g, '\\"')}"` +
        (p.filename !== undefined ? `; filename="${String(p.filename).replace(/"/g, '\\"')}"` : "");
    return `--${b}${eol}${headerBlock}${eol}${eol}${p.value ?? ""}${eol}`;
  });
  return {
    boundary: b,
    body: `${chunks.join("")}--${b}--${eol}`,
  };
}

export function parseRawHttp(raw, fallbackUrl = "") {
  const { headRaw, body, lineEnding } = splitRawMessage(raw || "");
  const lines = headRaw.split(/\r?\n/);
  const startLine = lines[0] || "";
  const reqMatch = startLine.match(/^(\S+)\s+(\S+)(?:\s+(HTTP\/\S+))?$/);
  let isRequest = true;
  let method = "GET";
  let target = "/";
  let version = "HTTP/1.1";
  let statusCode = 0;
  let reason = "";

  const respMatch = startLine.match(/^(HTTP\/\S+)\s+(\d{3})\s*(.*)$/i);
  if (respMatch) {
    isRequest = false;
    version = respMatch[1];
    statusCode = Number(respMatch[2]);
    reason = respMatch[3] || "";
  } else if (reqMatch) {
    method = reqMatch[1];
    target = reqMatch[2];
    version = reqMatch[3] || "HTTP/1.1";
  }

  const headers = [];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon > 0) {
      headers.push({
        name: line.slice(0, colon).trim(),
        value: line.slice(colon + 1).trim(),
      });
    }
  }

  const { path, query } = splitTarget(target);
  const queryParams = parseQueryString(query);

  const cookies = [];
  for (const h of headers) {
    if (h.name.toLowerCase() === "cookie") {
      for (const pair of h.value.split(";")) {
        const trimmed = pair.trim();
        if (!trimmed) continue;
        const eq = trimmed.indexOf("=");
        if (eq < 0) cookies.push({ name: trimmed, value: "" });
        else cookies.push({ name: trimmed.slice(0, eq).trim(), value: trimmed.slice(eq + 1).trim() });
      }
    }
  }

  const ctHeader = headers.find((h) => h.name.toLowerCase() === "content-type")?.value || "";
  const ctLower = ctHeader.toLowerCase();
  let bodyFormat = "raw";
  let bodyParams = [];
  let multipartBoundary = "";
  let multipartParts = [];
  const trimmedBody = body.trim();
  if (!body) {
    bodyFormat = "empty";
  } else if (ctLower.includes("multipart/form-data")) {
    const mp = parseMultipartBody(body, ctHeader, lineEnding);
    if (mp.parts.length > 0 || mp.boundary) {
      bodyFormat = "multipart";
      multipartBoundary = mp.boundary;
      multipartParts = mp.parts;
      bodyParams = mp.parts.map((p) => ({ name: p.name, value: p.value }));
    }
  } else if (ctLower.includes("application/x-www-form-urlencoded")) {
    bodyFormat = "urlencoded";
    bodyParams = parseQueryString(trimmedBody);
  } else if (
    ctLower.includes("application/json") ||
    trimmedBody.startsWith("{") ||
    trimmedBody.startsWith("[")
  ) {
    try {
      const parsed = JSON.parse(trimmedBody);
      bodyFormat = "json";
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        bodyParams = Object.entries(parsed).map(([k, v]) => ({
          name: k,
          value: typeof v === "string" ? v : JSON.stringify(v),
        }));
      }
    } catch {
      bodyFormat = "raw";
    }
  }

  const hostHdr = headers.find((h) => h.name.toLowerCase() === "host")?.value || "";
  let url = fallbackUrl;
  if (!url && hostHdr) {
    url = target.startsWith("http://") || target.startsWith("https://")
      ? target
      : `https://${hostHdr}${target}`;
  }

  return {
    isRequest,
    method,
    target,
    path,
    query,
    version,
    statusCode,
    reason,
    headers,
    cookies,
    queryParams,
    bodyParams,
    body,
    bodyFormat,
    multipartBoundary,
    multipartParts,
    lineEnding,
    url,
  };
}

export function buildRequestUrl(raw, fallbackUrl = "") {
  const msg = parseRawHttp(raw, fallbackUrl);
  return msg.url || (msg.target ? `https://example.com${msg.target}` : "");
}

export function serializeRawHttp(msg, opts = {}) {
  const eol = opts.lineEnding || msg.lineEnding || "\r\n";
  const body = msg.body ?? "";
  let target = msg.target;
  if (!target || opts.rebuildTarget) {
    const qs = encodeQueryParams(msg.queryParams || []);
    target = (msg.path || "/") + (qs ? `?${qs}` : "");
  }

  let startLine = "";
  if (msg.isRequest !== false) {
    startLine = `${msg.method || "GET"} ${target || "/"} ${msg.version || "HTTP/1.1"}`;
  } else {
    startLine = `${msg.version || "HTTP/1.1"} ${msg.statusCode || 200}${msg.reason ? " " + msg.reason : ""}`;
  }

  const headers = (msg.headers || []).map((h) => ({ name: h.name, value: h.value }));
  const clIndices = [];
  let hasTE = false;
  headers.forEach((h, idx) => {
    const low = h.name.toLowerCase();
    if (low === "content-length") clIndices.push(idx);
    else if (low === "transfer-encoding") hasTE = true;
  });
  const hasConflict = clIndices.length > 1 || (clIndices.length >= 1 && hasTE);

  if (!opts.preserveContentLength && !hasConflict && !hasTE) {
    const byteLen = TEXT_ENCODER.encode(body).length;
    const clIdx = clIndices.length === 1 ? clIndices[0] : -1;
    const methodUpper = (msg.method || "").toUpperCase();
    if (byteLen > 0) {
      if (clIdx >= 0) headers[clIdx] = { name: headers[clIdx].name, value: String(byteLen) };
      else headers.push({ name: "Content-Length", value: String(byteLen) });
    } else if (clIdx >= 0 && (methodUpper === "GET" || methodUpper === "HEAD")) {
      headers.splice(clIdx, 1);
    } else if (clIdx >= 0) {
      headers[clIdx] = { name: headers[clIdx].name, value: "0" };
    }
  }

  const lines = [startLine, ...headers.map((h) => `${h.name}: ${h.value}`)];
  return lines.join(eol) + eol + eol + body;
}

function splitRawMessageParts(raw) {
  const src = String(raw ?? "");
  const crlfIdx = src.indexOf("\r\n\r\n");
  const lfIdx = src.indexOf("\n\n");
  let sepIdx = -1;
  let sepLen = 0;
  let eol = "\r\n";
  if (crlfIdx >= 0 && (lfIdx < 0 || crlfIdx < lfIdx)) {
    sepIdx = crlfIdx;
    sepLen = 4;
    eol = "\r\n";
  } else if (lfIdx >= 0) {
    sepIdx = lfIdx;
    sepLen = 2;
    eol = "\n";
  } else {
    eol = src.includes("\r\n") ? "\r\n" : "\n";
  }
  const headText = sepIdx >= 0 ? src.slice(0, sepIdx) : src;
  const body = sepIdx >= 0 ? src.slice(sepIdx + sepLen) : "";
  const hasBlankSep = sepIdx >= 0;
  const rawLines = headText.split(/\r\n|\n/);
  return { src, eol, hasBlankSep, headLines: rawLines, body };
}

export function analyzeContentLength(raw) {
  const { src, eol, headLines, body } = splitRawMessageParts(raw);
  const startLine = headLines[0] || "";
  const methodMatch = /^([A-Za-z!#$%&'*+.^_`|~-]+)\s+/.exec(startLine);
  const method = methodMatch ? methodMatch[1].toUpperCase() : "GET";
  const clLines = [];
  let hasTransferEncoding = false;
  for (let i = 1; i < headLines.length; i++) {
    const line = headLines[i];
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (name === "content-length") clLines.push({ lineIdx: i, value });
    else if (name === "transfer-encoding") hasTransferEncoding = true;
  }
  const bodyBytes = TEXT_ENCODER.encode(body).length;
  const totalBytes = TEXT_ENCODER.encode(src).length;
  const hasConflict = clLines.length > 1 || (clLines.length >= 1 && hasTransferEncoding);
  const declared = clLines.length === 1 ? clLines[0].value : null;
  const mismatch =
    clLines.length === 1 &&
    !hasConflict &&
    (!/^\d+$/.test(declared || "") || Number(declared) !== bodyBytes);
  return {
    method,
    clCount: clLines.length,
    hasTransferEncoding,
    hasConflict,
    bodyBytes,
    totalBytes,
    lineEnding: eol === "\n" ? "LF" : "CRLF",
    declared,
    mismatch,
  };
}

export function applyAutoContentLength(raw) {
  const src = String(raw ?? "");
  if (!src.trim()) return src;
  const { eol, hasBlankSep, headLines, body } = splitRawMessageParts(src);
  if (headLines.length === 0) return src;
  const info = analyzeContentLength(src);
  if (info.hasConflict || info.hasTransferEncoding) {
    return src;
  }

  let nextHeadLines = [...headLines];
  const clLineIndex = nextHeadLines.findIndex(
    (line, idx) => idx > 0 && line.toLowerCase().startsWith("content-length:"),
  );

  if (info.bodyBytes > 0) {
    if (clLineIndex >= 0) {
      const colon = nextHeadLines[clLineIndex].indexOf(":");
      const origName = nextHeadLines[clLineIndex].slice(0, colon);
      nextHeadLines[clLineIndex] = `${origName}: ${info.bodyBytes}`;
    } else {
      nextHeadLines.push(`Content-Length: ${info.bodyBytes}`);
    }
  } else {
    if (clLineIndex >= 0) {
      if (info.method === "GET" || info.method === "HEAD") {
        nextHeadLines.splice(clLineIndex, 1);
      } else {
        const colon = nextHeadLines[clLineIndex].indexOf(":");
        const origName = nextHeadLines[clLineIndex].slice(0, colon);
        nextHeadLines[clLineIndex] = `${origName}: 0`;
      }
    } else {
      return src;
    }
  }

  const headOut = nextHeadLines.join(eol);
  if (!hasBlankSep && body === "") {
    return headOut + eol + eol;
  }
  return headOut + eol + eol + body;
}

export function applyInspectorEdits(raw, edits) {
  const msg = parseRawHttp(raw);
  if (edits.method !== undefined) msg.method = edits.method;
  if (edits.path !== undefined) msg.path = edits.path || "/";
  if (edits.queryParams !== undefined) {
    msg.queryParams = edits.queryParams;
  }
  if (edits.headers !== undefined) {
    msg.headers = edits.headers;
  }
  if (edits.cookies !== undefined) {
    const filtered = msg.headers.filter((h) => h.name.toLowerCase() !== "cookie");
    const cookieVal = edits.cookies
      .filter((c) => c.name.trim() !== "")
      .map((c) => `${c.name.trim()}=${c.value}`)
      .join("; ");
    if (cookieVal) {
      filtered.push({ name: "Cookie", value: cookieVal });
    }
    msg.headers = filtered;
  }
  if (edits.body !== undefined) {
    msg.body = edits.body;
  } else if (edits.bodyParams !== undefined) {
    if (msg.bodyFormat === "json") {
      const obj = {};
      for (const p of edits.bodyParams) {
        if (!p.name) continue;
        try {
          obj[p.name] = JSON.parse(p.value);
        } catch {
          obj[p.name] = p.value;
        }
      }
      msg.body = JSON.stringify(obj, null, 2);
    } else if (msg.bodyFormat === "multipart") {
      const updatedParts = edits.bodyParams.map((p, idx) => {
        const orig = (msg.multipartParts || [])[idx];
        return orig && orig.name === p.name
          ? { ...orig, value: p.value }
          : { name: p.name, value: p.value };
      });
      const serialized = serializeMultipartBody(updatedParts, msg.multipartBoundary, msg.lineEnding);
      msg.body = serialized.body;
      setOrReplaceHeader(msg.headers, "Content-Type", `multipart/form-data; boundary=${serialized.boundary}`);
    } else {
      msg.body = encodeQueryParams(edits.bodyParams);
    }
  }
  return serializeRawHttp(msg, { rebuildTarget: edits.queryParams !== undefined || edits.path !== undefined });
}

export function updateRawContentLength(raw) {
  return applyAutoContentLength(raw);
}

export function setRequestHttpVersion(raw, nextVersion) {
  const src = String(raw ?? "");
  if (!src) return src;
  const ver = String(nextVersion || "HTTP/1.1").trim();
  const crlf = src.indexOf("\r\n");
  const lf = src.indexOf("\n");
  const eolIdx = crlf >= 0 && (lf < 0 || crlf < lf) ? crlf : lf;
  const firstLine = eolIdx >= 0 ? src.slice(0, eolIdx) : src;
  const rest = eolIdx >= 0 ? src.slice(eolIdx) : "";
  // Do not alter response status lines (e.g. HTTP/1.1 200 OK).
  if (/^\s*HTTP\//i.test(firstLine)) return src;
  const match = /^(\s*\S+\s+\S+\s+)HTTP\/\S+(\s*)$/i.exec(firstLine);
  if (match) {
    return `${match[1]}${ver}${match[2]}${rest}`;
  }
  const twoPart = /^(\s*\S+\s+\S+)(\s*)$/.exec(firstLine);
  if (twoPart) {
    return `${twoPart[1]} ${ver}${twoPart[2]}${rest}`;
  }
  return src;
}

export function convertHttpMethod(raw) {
  const msg = parseRawHttp(raw);
  const current = msg.method.toUpperCase();
  if (current === "GET") {
    msg.method = "POST";
    const qs = msg.query;
    msg.query = "";
    msg.queryParams = [];
    msg.target = msg.path;
    if (qs && !msg.body) {
      msg.body = qs;
    }
    if (!msg.headers.some((h) => h.name.toLowerCase() === "content-type")) {
      msg.headers.push({ name: "Content-Type", value: "application/x-www-form-urlencoded" });
    }
    return serializeRawHttp(msg, { rebuildTarget: true });
  }
  msg.method = "GET";
  let extraPairs = [];
  if (msg.body.trim()) {
    if (msg.bodyFormat === "urlencoded" || msg.bodyFormat === "multipart") {
      extraPairs = msg.bodyParams;
    } else if (msg.bodyFormat === "json") {
      try {
        const parsed = JSON.parse(msg.body.trim());
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          extraPairs = Object.entries(parsed).map(([k, v]) => ({
            name: k,
            value: typeof v === "string" ? v : JSON.stringify(v),
          }));
        }
      } catch {
        extraPairs = msg.bodyParams;
      }
    }
  }
  if (extraPairs.length > 0) {
    msg.queryParams = [...msg.queryParams, ...extraPairs];
  }
  msg.body = "";
  msg.headers = msg.headers.filter((h) => {
    const k = h.name.toLowerCase();
    return k !== "content-length" && k !== "content-type";
  });
  return serializeRawHttp(msg, { rebuildTarget: true });
}

export function setHttpMethod(raw, targetMethod) {
  const next = String(targetMethod || "").trim().toUpperCase();
  if (!next) return raw;
  const msg = parseRawHttp(raw);
  const cur = msg.method.toUpperCase();
  if (cur === next) return raw;
  if ((cur === "GET" || cur === "HEAD") && ["POST", "PUT", "PATCH"].includes(next)) {
    const converted = parseRawHttp(convertHttpMethod(raw));
    converted.method = next;
    return serializeRawHttp(converted);
  }
  if ((next === "GET" || next === "HEAD") && msg.body.trim()) {
    const converted = parseRawHttp(convertHttpMethod(raw));
    converted.method = next;
    return serializeRawHttp(converted, { rebuildTarget: true });
  }
  msg.method = next;
  return serializeRawHttp(msg);
}

export function convertBodyFormat(raw, targetFormat) {
  const msg = parseRawHttp(raw);
  const next = targetFormat || (msg.bodyFormat === "json" ? "urlencoded" : "json");
  const extractPairs = () => {
    if (msg.bodyFormat === "json") {
      try {
        const parsed = JSON.parse(msg.body);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          return Object.entries(parsed).map(([k, v]) => ({
            name: k,
            value: typeof v === "string" ? v : JSON.stringify(v),
          }));
        }
      } catch {
        return msg.bodyParams;
      }
    }
    if (msg.bodyFormat === "urlencoded" || msg.bodyFormat === "multipart") {
      return msg.bodyParams;
    }
    return parseQueryString(msg.body.trim());
  };

  if (next === "json") {
    const obj = {};
    for (const p of extractPairs()) {
      if (!p.name) continue;
      const trimmedVal = String(p.value ?? "").trim();
      if (trimmedVal === "true") obj[p.name] = true;
      else if (trimmedVal === "false") obj[p.name] = false;
      else if (trimmedVal !== "" && /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(trimmedVal) && !Number.isNaN(Number(trimmedVal))) {
        obj[p.name] = Number(trimmedVal);
      } else {
        obj[p.name] = p.value;
      }
    }
    msg.body = JSON.stringify(obj, null, 2);
    setOrReplaceHeader(msg.headers, "Content-Type", "application/json");
  } else if (next === "multipart") {
    const pairs = extractPairs();
    const serialized = serializeMultipartBody(pairs, msg.multipartBoundary, msg.lineEnding);
    msg.body = serialized.body;
    setOrReplaceHeader(msg.headers, "Content-Type", `multipart/form-data; boundary=${serialized.boundary}`);
  } else if (next === "xml") {
    const pairs = extractPairs();
    const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const tag = (n) => String(n).replace(/[^a-zA-Z0-9_-]/g, "_") || "param";
    const body = pairs.map((p) => `  <${tag(p.name)}>${esc(p.value)}</${tag(p.name)}>`).join("\n");
    msg.body = `<?xml version="1.0" encoding="UTF-8"?>\n<request>\n${body}\n</request>`;
    setOrReplaceHeader(msg.headers, "Content-Type", "application/xml");
  } else if (next === "graphql") {
    const vars = {};
    for (const p of extractPairs()) {
      if (p.name) vars[p.name] = p.value;
    }
    msg.body = JSON.stringify({ query: "query { __typename }", variables: vars }, null, 2);
    setOrReplaceHeader(msg.headers, "Content-Type", "application/json");
  } else if (next === "plain") {
    const pairs = extractPairs();
    msg.body = pairs.length ? pairs.map((p) => `${p.name}=${p.value}`).join("\n") : msg.body;
    setOrReplaceHeader(msg.headers, "Content-Type", "text/plain");
  } else {
    msg.body = encodeQueryParams(extractPairs());
    setOrReplaceHeader(msg.headers, "Content-Type", "application/x-www-form-urlencoded");
  }
  return serializeRawHttp(msg, { rebuildTarget: false });
}

function setOrReplaceHeader(headers, name, value) {
  const idx = headers.findIndex((h) => h.name.toLowerCase() === name.toLowerCase());
  if (idx >= 0) headers[idx] = { name: headers[idx].name, value };
  else headers.push({ name, value });
}

function resolveRequestDetails(raw, urlOverride = "") {
  const msg = parseRawHttp(raw, urlOverride);
  const url = urlOverride || msg.url || `https://example.com${msg.target}`;
  const filteredHeaders = msg.headers.filter((h) => {
    const k = h.name.toLowerCase();
    return k !== "host" && k !== "content-length";
  });
  return { method: msg.method || "GET", url, headers: filteredHeaders, body: msg.body };
}

export function requestToCurl(raw, urlOverride = "") {
  const { method, url, headers, body } = resolveRequestDetails(raw, urlOverride);
  const sh = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
  const parts = ["curl", "-i", "-k"];
  if (method !== "GET") parts.push("-X", sh(method));
  for (const h of headers) {
    parts.push("-H", sh(`${h.name}: ${h.value}`));
  }
  if (body) parts.push("--data-binary", sh(body));
  parts.push(sh(url));
  return parts.join(" ");
}

export function exportFlowsToCurl(flows) {
  return flows
    .map((f) => `# Request #${f.id} (${f.method} ${f.url})\n${requestToCurl(f.requestRaw, f.url)}`)
    .join("\n\n");
}

export function requestToPython(raw, urlOverride = "") {
  const { method, url, headers, body } = resolveRequestDetails(raw, urlOverride);
  const hdrObj = Object.fromEntries(headers.map((h) => [h.name, h.value]));
  const lines = [
    "import requests",
    "",
    `url = ${JSON.stringify(url)}`,
    `headers = ${JSON.stringify(hdrObj, null, 2)}`,
  ];
  if (body) {
    lines.push(`data = ${JSON.stringify(body)}`);
    lines.push(`resp = requests.request(${JSON.stringify(method)}, url, headers=headers, data=data, verify=False)`);
  } else {
    lines.push(`resp = requests.request(${JSON.stringify(method)}, url, headers=headers, verify=False)`);
  }
  lines.push("print(resp.status_code, resp.text)");
  return lines.join("\n");
}

export function requestToFetch(raw, urlOverride = "") {
  const { method, url, headers, body } = resolveRequestDetails(raw, urlOverride);
  const hdrObj = Object.fromEntries(headers.map((h) => [h.name, h.value]));
  const opts = { method, headers: hdrObj };
  if (body && method !== "GET" && method !== "HEAD") {
    opts.body = body;
  }
  return `const res = await fetch(${JSON.stringify(url)}, ${JSON.stringify(opts, null, 2)});\nconsole.log(res.status, await res.text());`;
}

export function requestToGo(raw, urlOverride = "") {
  const { method, url, headers, body } = resolveRequestDetails(raw, urlOverride);
  const lines = [
    "package main",
    "",
    'import ("fmt"; "io"; "net/http"; "strings")',
    "",
    "func main() {",
    body
      ? `\treq, _ := http.NewRequest(${JSON.stringify(method)}, ${JSON.stringify(url)}, strings.NewReader(${JSON.stringify(body)}))`
      : `\treq, _ := http.NewRequest(${JSON.stringify(method)}, ${JSON.stringify(url)}, nil)`,
  ];
  for (const h of headers) {
    lines.push(`\treq.Header.Set(${JSON.stringify(h.name)}, ${JSON.stringify(h.value)})`);
  }
  lines.push("\tresp, _ := http.DefaultClient.Do(req)");
  lines.push("\tdefer resp.Body.Close()");
  lines.push("\tb, _ := io.ReadAll(resp.Body)");
  lines.push("\tfmt.Println(resp.StatusCode, string(b))");
  lines.push("}");
  return lines.join("\n");
}
