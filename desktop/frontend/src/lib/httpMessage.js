// Raw HTTP message parsing, serialization, Content-Length recalculation,
// method/body conversion, and multi-language snippet generation.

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

  const ctHeader = headers.find((h) => h.name.toLowerCase() === "content-type")?.value.toLowerCase() || "";
  let bodyFormat = "raw";
  let bodyParams = [];
  const trimmedBody = body.trim();
  if (!body) {
    bodyFormat = "empty";
  } else if (ctHeader.includes("application/x-www-form-urlencoded")) {
    bodyFormat = "urlencoded";
    bodyParams = parseQueryString(trimmedBody);
  } else if (
    ctHeader.includes("application/json") ||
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
    lineEnding,
    url,
  };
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
  if (!opts.preserveContentLength) {
    const byteLen = new TextEncoder().encode(body).length;
    const clIdx = headers.findIndex((h) => h.name.toLowerCase() === "content-length");
    if (byteLen > 0) {
      if (clIdx >= 0) headers[clIdx] = { name: headers[clIdx].name, value: String(byteLen) };
      else headers.push({ name: "Content-Length", value: String(byteLen) });
    } else if (clIdx >= 0 && (msg.method || "").toUpperCase() === "GET") {
      headers.splice(clIdx, 1);
    } else if (clIdx >= 0) {
      headers[clIdx] = { name: headers[clIdx].name, value: "0" };
    }
  }

  const lines = [startLine, ...headers.map((h) => `${h.name}: ${h.value}`)];
  return lines.join(eol) + eol + eol + body;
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
    } else {
      msg.body = encodeQueryParams(edits.bodyParams);
    }
  }
  return serializeRawHttp(msg, { rebuildTarget: edits.queryParams !== undefined || edits.path !== undefined });
}

export function updateRawContentLength(raw) {
  const msg = parseRawHttp(raw);
  return serializeRawHttp(msg, { preserveContentLength: false, rebuildTarget: false });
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
  if (msg.body.trim() && msg.bodyFormat === "urlencoded") {
    const bodyQS = msg.body.trim();
    msg.query = msg.query ? `${msg.query}&${bodyQS}` : bodyQS;
    msg.queryParams = parseQueryString(msg.query);
  }
  msg.body = "";
  msg.headers = msg.headers.filter((h) => {
    const k = h.name.toLowerCase();
    return k !== "content-length" && k !== "content-type";
  });
  return serializeRawHttp(msg, { rebuildTarget: true });
}

export function convertBodyFormat(raw, targetFormat) {
  const msg = parseRawHttp(raw);
  const next = targetFormat || (msg.bodyFormat === "json" ? "urlencoded" : "json");
  if (next === "json") {
    const obj = {};
    const params = msg.bodyFormat === "urlencoded" ? msg.bodyParams : parseQueryString(msg.body.trim());
    for (const p of params) {
      if (!p.name) continue;
      if (p.value === "true") obj[p.name] = true;
      else if (p.value === "false") obj[p.name] = false;
      else if (p.value !== "" && !Number.isNaN(Number(p.value))) obj[p.name] = Number(p.value);
      else obj[p.name] = p.value;
    }
    msg.body = JSON.stringify(obj, null, 2);
    setOrReplaceHeader(msg.headers, "Content-Type", "application/json");
  } else {
    let pairs = [];
    if (msg.bodyFormat === "json") {
      try {
        const parsed = JSON.parse(msg.body);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          pairs = Object.entries(parsed).map(([k, v]) => ({
            name: k,
            value: typeof v === "string" ? v : JSON.stringify(v),
          }));
        }
      } catch {
        pairs = msg.bodyParams;
      }
    } else {
      pairs = msg.bodyParams;
    }
    msg.body = encodeQueryParams(pairs);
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
