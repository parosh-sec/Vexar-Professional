// Resolve a single connection authority from the request headers. Keep the
// original spelling and any explicit port when handing the request to Go.
export function resolveIntruderRequest(template, marker) {
  const lines = template.split(/\r?\n/);
  const activeMarker = marker === "§" && !template.includes(marker) ? "FUZZ" : marker;

  // Validate request line structure while allowing whitespace inside payload positions
  // (e.g. "GET /§a b§ HTTP/1.1" or "GET /§ § HTTP/1.1") that will be substituted on attack.
  let line0ForCheck = lines[0] ?? "";
  if (activeMarker) {
    const escaped = activeMarker.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    line0ForCheck = activeMarker === "FUZZ"
      ? line0ForCheck
      : line0ForCheck.replace(new RegExp(`${escaped}[^\\r\\n${escaped}]*${escaped}`, "g"), "VEXAR_POS");
  }
  const checkMatch = /^(\S+[ \t]+)(\S+)([ \t]+HTTP\/\d(?:\.\d)?[ \t]*)$/.exec(line0ForCheck);
  if (!checkMatch) return { error: "Enter a valid HTTP request line." };

  const rawMatch = /^(\S+[ \t]+)(.+?)([ \t]+HTTP\/\d(?:\.\d)?[ \t]*)$/.exec(lines[0] ?? "");
  const match = rawMatch || checkMatch;

  const hosts = [];
  for (const line of lines.slice(1)) {
    if (!line) break;
    const header = /^host:(.*)$/i.exec(line);
    if (header) hosts.push(header[1].trim());
  }
  if (hosts.length !== 1 || !hosts[0]) return { error: "Enter exactly one Host header." };

  const host = hosts[0];
  if (activeMarker && host.includes(activeMarker)) return { error: "Enter a fixed Host without payload markers." };
  const authority = /^(\[[0-9a-f:.]+\]|[\p{L}\p{N}._-]+)(?::([0-9]+))?$/iu.exec(host);
  if (!authority || (authority[2] && (Number(authority[2]) < 1 || Number(authority[2]) > 65535))) {
    return { error: "Enter a valid Host, including the port if required." };
  }
  try {
    new URL("http://" + host);
  } catch {
    return { error: "Enter a valid Host, including the port if required." };
  }

  // Convert absolute-form to origin-form without changing the path or query.
  // The Host header and the selected scheme then control the connection.
  const target = match[2];
  const absolute = /^https?:\/\/([^/?#]+)([/?][^#]*)?$/i.exec(target);
  if (absolute) {
    if (activeMarker && absolute[1].includes(activeMarker)) return { error: "Enter a fixed host in the request URL." };
    const path = absolute[2] || "/";
    const rest = template.slice(lines[0].length);
    const origin = path.startsWith("?") ? "/" + path : path;
    return { host, raw: match[1] + origin + match[3] + rest };
  }
  if (!target.startsWith("/") && target !== "*") return { error: "Use an HTTP path or an HTTP/HTTPS URL in the request line." };
  return { host, raw: template };
}

/**
 * Strip all occurrences of `marker` from `text` while accurately remapping
 * `[selStart, selEnd]` so the cursor stays on the exact logical character
 * instead of shifting right after marker removal.
 */
export function stripIntruderMarkersWithSelection(text, marker = "§", selStart = 0, selEnd = 0) {
  if (!marker || !text || !text.includes(marker)) {
    return { text, start: selStart, end: selEnd };
  }
  const mLen = marker.length;
  let out = "";
  let i = 0;
  let deltaStart = 0;
  let deltaEnd = 0;
  while (i < text.length) {
    if (text.startsWith(marker, i)) {
      const mEnd = i + mLen;
      if (mEnd <= selStart) {
        deltaStart += mLen;
      } else if (i < selStart) {
        deltaStart += selStart - i;
      }
      if (mEnd <= selEnd) {
        deltaEnd += mLen;
      } else if (i < selEnd) {
        deltaEnd += selEnd - i;
      }
      i = mEnd;
    } else {
      out += text[i];
      i++;
    }
  }
  return {
    text: out,
    start: Math.max(0, Math.min(selStart - deltaStart, out.length)),
    end: Math.max(0, Math.min(selEnd - deltaEnd, out.length)),
  };
}

/**
 * Return the paired marker span enclosing `pos` on the current line, if any.
 */
export function findEnclosingMarkerRange(text, pos, marker = "§") {
  if (!text || !marker || marker === "FUZZ") return null;
  const lineStart = text.lastIndexOf("\n", Math.max(0, pos - 1)) + 1;
  const nlIdx = text.indexOf("\n", pos);
  const lineEnd = nlIdx === -1 ? text.length : nlIdx;
  const line = text.slice(lineStart, lineEnd);
  const relPos = pos - lineStart;

  let search = 0;
  while (search < line.length) {
    const open = line.indexOf(marker, search);
    if (open === -1) break;
    const innerStart = open + marker.length;
    const close = line.indexOf(marker, innerStart);
    if (close === -1) break;
    const closeEnd = close + marker.length;
    if (relPos >= open && relPos <= closeEnd) {
      return {
        openStart: lineStart + open,
        innerStart: lineStart + innerStart,
        innerEnd: lineStart + close,
        closeEnd: lineStart + closeEnd,
      };
    }
    search = closeEnd;
  }
  return null;
}

function getLineInfos(text) {
  const lines = [];
  let idx = 0;
  while (idx <= text.length) {
    const nl = text.indexOf("\n", idx);
    const endWithCr = nl === -1 ? text.length : nl;
    const end = endWithCr > idx && text[endWithCr - 1] === "\r" ? endWithCr - 1 : endWithCr;
    lines.push({ start: idx, end, text: text.slice(idx, end) });
    if (nl === -1) break;
    idx = nl + 1;
  }
  return lines;
}

function findHeaderBodySplitOffset(text) {
  const crlf = text.indexOf("\r\n\r\n");
  const lf = text.indexOf("\n\n");
  if (crlf !== -1 && (lf === -1 || crlf <= lf)) {
    return { headerEnd: crlf, bodyStart: crlf + 4 };
  }
  if (lf !== -1) {
    return { headerEnd: lf, bodyStart: lf + 2 };
  }
  return { headerEnd: text.length, bodyStart: -1 };
}

function collectJsonScalarSpans(body, bodyOffset) {
  const spans = [];
  let i = 0;
  const n = body.length;
  while (i < n) {
    const ch = body[i];
    if (ch === '"') {
      const strStart = i;
      i++;
      while (i < n) {
        if (body[i] === "\\") {
          i += 2;
          continue;
        }
        if (body[i] === '"') break;
        i++;
      }
      const strEnd = i;
      i++;
      // Look ahead for ':' — if followed by ':', this string is a JSON object key, not a value.
      let j = i;
      while (j < n && (body[j] === " " || body[j] === "\t" || body[j] === "\r" || body[j] === "\n")) j++;
      if (body[j] !== ":") {
        spans.push({ start: bodyOffset + strStart + 1, end: bodyOffset + strEnd, kind: "json-string" });
      }
      continue;
    }
    if (ch === ":") {
      let j = i + 1;
      while (j < n && (body[j] === " " || body[j] === "\t" || body[j] === "\r" || body[j] === "\n")) j++;
      if (j < n && body[j] !== '"' && body[j] !== "{" && body[j] !== "[") {
        const valStart = j;
        while (j < n && !",}]\r\n \t".includes(body[j])) j++;
        if (j > valStart) {
          const lit = body.slice(valStart, j);
          if (/^(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false)$/.test(lit)) {
            spans.push({ start: bodyOffset + valStart, end: bodyOffset + j, kind: "json-scalar" });
          }
          i = j;
          continue;
        }
      }
    }
    i++;
  }
  return spans;
}

/**
 * Automatically detect the injectable value/parameter surrounding cursor offset `pos`
 * when the user clicks anywhere in an HTTP request and triggers `Add §` without dragging.
 */
export function detectValueRangeAtCursor(text, pos) {
  if (!text || pos < 0 || pos > text.length) return null;
  const { headerEnd, bodyStart } = findHeaderBodySplitOffset(text);
  const lines = getLineInfos(text);
  const line = lines.find((l) => pos >= l.start && pos <= l.end);
  if (!line) return null;

  // 1. Request line (line 0)
  if (line === lines[0]) {
    const reqMatch = /^(\S+[ \t]+)(.+?)([ \t]+HTTP\/\d(?:\.\d)?[ \t]*)$/.exec(line.text);
    if (!reqMatch) return null;
    const urlStart = line.start + reqMatch[1].length;
    const urlStr = reqMatch[2];
    const urlEnd = urlStart + urlStr.length;
    if (pos < urlStart || pos > urlEnd) return null;

    const qIdx = urlStr.indexOf("?");
    if (qIdx !== -1 && pos >= urlStart + qIdx + 1) {
      const qOffset = urlStart + qIdx + 1;
      const queryStr = urlStr.slice(qIdx + 1);
      let cur = 0;
      for (const part of queryStr.split("&")) {
        const partStart = qOffset + cur;
        const partEnd = partStart + part.length;
        cur += part.length + 1;
        if (pos >= partStart && pos <= partEnd) {
          const eq = part.indexOf("=");
          if (eq !== -1) {
            const valStart = partStart + eq + 1;
            const valEnd = partEnd;
            if (pos >= valStart - 1) {
              return { start: valStart, end: valEnd, kind: "query" };
            }
            // Clicked on parameter name — still prefer its value if non-empty
            if (valEnd > valStart) {
              return { start: valStart, end: valEnd, kind: "query" };
            }
          }
          return { start: partStart, end: partEnd, kind: "query" };
        }
      }
    }

    // Path segment under cursor
    const pathPart = qIdx === -1 ? urlStr : urlStr.slice(0, qIdx);
    const rel = pos - urlStart;
    if (rel >= 0 && rel <= pathPart.length) {
      let segStart = pathPart.lastIndexOf("/", rel) + 1;
      let segEnd = pathPart.indexOf("/", rel);
      if (segEnd === -1) segEnd = pathPart.length;
      if (segEnd === rel && rel > 0 && pathPart[rel] === "/") {
        // cursor right before '/'
      }
      if (segEnd > segStart) {
        return { start: urlStart + segStart, end: urlStart + segEnd, kind: "path" };
      }
    }
    return null;
  }

  // 2. Headers
  if (line.start < headerEnd) {
    const colon = line.text.indexOf(":");
    if (colon <= 0) return null;
    const headerName = line.text.slice(0, colon).trim().toLowerCase();
    if (headerName === "host" || headerName === "content-length") return null;
    const rawValStart = line.start + colon + 1;
    let valStart = rawValStart;
    while (valStart < line.end && (text[valStart] === " " || text[valStart] === "\t")) valStart++;
    let valEnd = line.end;
    while (valEnd > valStart && (text[valEnd - 1] === " " || text[valEnd - 1] === "\t")) valEnd--;
    if (pos < valStart - 1) return null;

    if (headerName === "cookie") {
      const cookieStr = text.slice(valStart, valEnd);
      let cur = 0;
      for (const pair of cookieStr.split(";")) {
        const pStart = valStart + cur;
        const pEnd = pStart + pair.length;
        cur += pair.length + 1;
        if (pos >= pStart && pos <= pEnd) {
          const eq = pair.indexOf("=");
          if (eq !== -1) {
            let vStart = pStart + eq + 1;
            let vEnd = pEnd;
            while (vStart < vEnd && text[vStart] === " ") vStart++;
            while (vEnd > vStart && text[vEnd - 1] === " ") vEnd--;
            return { start: vStart, end: vEnd, kind: "cookie" };
          }
        }
      }
    }

    if (headerName === "authorization") {
      const authVal = text.slice(valStart, valEnd);
      const sp = authVal.indexOf(" ");
      if (sp !== -1 && sp + 1 < authVal.length && pos >= valStart + sp) {
        return { start: valStart + sp + 1, end: valEnd, kind: "auth" };
      }
    }

    if (valEnd > valStart) {
      return { start: valStart, end: valEnd, kind: "header" };
    }
    return null;
  }

  // 3. Body
  if (bodyStart !== -1 && pos >= bodyStart) {
    const body = text.slice(bodyStart);
    const trimmed = body.trimStart();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      const spans = collectJsonScalarSpans(body, bodyStart);
      const hit = spans.find((sp) => pos >= sp.start && pos <= sp.end);
      if (hit) return hit;
    }

    // URL-encoded form line
    if (line.text.includes("=") && !line.text.includes("<")) {
      let cur = 0;
      for (const part of line.text.split("&")) {
        const pStart = line.start + cur;
        const pEnd = pStart + part.length;
        cur += part.length + 1;
        if (pos >= pStart && pos <= pEnd) {
          const eq = part.indexOf("=");
          if (eq !== -1) {
            return { start: pStart + eq + 1, end: pEnd, kind: "form" };
          }
        }
      }
    }

    // XML inner text <tag>value</tag>
    const rel = pos - line.start;
    const gt = line.text.lastIndexOf(">", rel);
    const lt = line.text.indexOf("<", rel);
    if (gt !== -1 && lt !== -1 && gt < lt && rel > gt) {
      return { start: line.start + gt + 1, end: line.start + lt, kind: "xml" };
    }

    // Fallback contiguous value token
    const isDelim = (ch) => !ch || /[\s=&:"',;{}[\]<>]/.test(ch);
    let s = pos;
    let e = pos;
    while (s > line.start && !isDelim(text[s - 1])) s--;
    while (e < line.end && !isDelim(text[e])) e++;
    if (e > s) return { start: s, end: e, kind: "token" };
  }
  return null;
}

const SKIP_AUTO_HEADERS = new Set([
  "host",
  "content-length",
  "content-type",
  "connection",
  "keep-alive",
  "upgrade",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "user-agent",
  "accept",
  "accept-encoding",
  "accept-language",
  "accept-charset",
  "cache-control",
  "pragma",
  "origin",
  "referer",
  "priority",
  "upgrade-insecure-requests",
  "dnt",
  "expect",
  "if-match",
  "if-none-match",
  "if-modified-since",
  "if-unmodified-since",
  "x-requested-with",
]);

/**
 * Automatically detect and wrap injectable parameter values in an HTTP request
 * (Burp Suite Intruder Auto-§ style): query parameters, dynamic path IDs,
 * cookies, auth/custom headers, and URL-encoded / JSON / multipart / XML bodies.
 */
export function autoMarkIntruderTemplate(template, marker = "§") {
  if (!template || !marker || marker === "FUZZ") return { raw: template, count: 0 };
  const stripped = stripIntruderMarkersWithSelection(template, marker, 0, 0).text;
  const { headerEnd, bodyStart } = findHeaderBodySplitOffset(stripped);
  const lines = getLineInfos(stripped);
  const spans = [];
  const addSpan = (start, end, kind) => {
    if (start < 0 || end < start || end > stripped.length) return;
    if (start === end && kind !== "query" && kind !== "form") return;
    for (const ex of spans) {
      if (!(end <= ex.start || start >= ex.end)) return;
    }
    spans.push({ start, end, kind });
  };

  // 1. Request line
  let fallbackLeafPathSpan = null;
  if (lines.length > 0) {
    const line0 = lines[0];
    const reqMatch = /^(\S+[ \t]+)(.+?)([ \t]+HTTP\/\d(?:\.\d)?[ \t]*)$/.exec(line0.text);
    if (reqMatch) {
      const urlStart = line0.start + reqMatch[1].length;
      const urlStr = reqMatch[2];
      const qIdx = urlStr.indexOf("?");
      const pathPart = qIdx === -1 ? urlStr : urlStr.slice(0, qIdx);

      // Query parameter values
      if (qIdx !== -1) {
        const qOffset = urlStart + qIdx + 1;
        const queryStr = urlStr.slice(qIdx + 1);
        let cur = 0;
        for (const part of queryStr.split("&")) {
          const eq = part.indexOf("=");
          if (eq !== -1) {
            addSpan(qOffset + cur + eq + 1, qOffset + cur + part.length, "query");
          }
          cur += part.length + 1;
        }
      }

      // Dynamic REST path IDs (numeric IDs, UUIDs, 24-hex ObjectIds)
      let segCur = 0;
      const cleanPath = pathPart.replace(/^https?:\/\/[^/?#]+/i, (m) => {
        segCur = m.length;
        return "";
      });
      const segments = cleanPath.split("/");
      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        const segStart = urlStart + segCur;
        const segEnd = segStart + seg.length;
        segCur += seg.length + 1;
        if (!seg) continue;
        if (/^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})$/i.test(seg)) {
          addSpan(segStart, segEnd, "path-id");
        } else if (i === segments.length - 1 && !seg.includes(".")) {
          fallbackLeafPathSpan = { start: segStart, end: segEnd, kind: "path-leaf" };
        }
      }
    }
  }

  // 2. Headers (Cookies, Authorization token, and non-standard custom headers)
  let contentType = "";
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.start >= headerEnd) break;
    const colon = line.text.indexOf(":");
    if (colon <= 0) continue;
    const rawName = line.text.slice(0, colon).trim();
    const headerName = rawName.toLowerCase();
    let valStart = line.start + colon + 1;
    while (valStart < line.end && (stripped[valStart] === " " || stripped[valStart] === "\t")) valStart++;
    let valEnd = line.end;
    while (valEnd > valStart && (stripped[valEnd - 1] === " " || stripped[valEnd - 1] === "\t")) valEnd--;
    if (headerName === "content-type") {
      contentType = stripped.slice(valStart, valEnd).toLowerCase();
      continue;
    }
    if (SKIP_AUTO_HEADERS.has(headerName) || headerName.startsWith("sec-") || headerName.startsWith("x-forwarded-")) {
      continue;
    }
    if (headerName === "cookie") {
      const cookieStr = stripped.slice(valStart, valEnd);
      let cur = 0;
      for (const pair of cookieStr.split(";")) {
        const eq = pair.indexOf("=");
        if (eq !== -1) {
          let vStart = valStart + cur + eq + 1;
          let vEnd = valStart + cur + pair.length;
          while (vStart < vEnd && stripped[vStart] === " ") vStart++;
          while (vEnd > vStart && stripped[vEnd - 1] === " ") vEnd--;
          if (vEnd > vStart) addSpan(vStart, vEnd, "cookie");
        }
        cur += pair.length + 1;
      }
      continue;
    }
    if (headerName === "authorization") {
      const authVal = stripped.slice(valStart, valEnd);
      const sp = authVal.indexOf(" ");
      if (sp !== -1 && sp + 1 < authVal.length) {
        addSpan(valStart + sp + 1, valEnd, "auth");
      } else if (valEnd > valStart) {
        addSpan(valStart, valEnd, "auth");
      }
      continue;
    }
    if (valEnd > valStart && (headerName.startsWith("x-") || headerName.includes("token") || headerName.includes("key"))) {
      addSpan(valStart, valEnd, "header");
    }
  }

  // 3. Body (JSON, URL-encoded form, Multipart form-data, XML)
  if (bodyStart !== -1 && bodyStart < stripped.length) {
    const body = stripped.slice(bodyStart);
    const trimmed = body.trim();
    if (
      contentType.includes("json") ||
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      for (const sp of collectJsonScalarSpans(body, bodyStart)) {
        addSpan(sp.start, sp.end, sp.kind);
      }
    } else if (contentType.includes("multipart/form-data") || /^--[^\r\n]+/.test(trimmed)) {
      const partRx = /Content-Disposition:\s*form-data;\s*name="[^"]+"(?![^\r\n]*filename=)[^\r\n]*(?:\r?\n[^\r\n:]+:[^\r\n]*)*\r?\n\r?\n([\s\S]*?)\r?\n--/gi;
      let pm;
      while ((pm = partRx.exec(body)) !== null) {
        const val = pm[1];
        const valIdx = pm.index + pm[0].indexOf(val);
        if (val.length > 0 && valIdx >= 0) {
          addSpan(bodyStart + valIdx, bodyStart + valIdx + val.length, "multipart");
        }
      }
    } else if (
      contentType.includes("x-www-form-urlencoded") ||
      (!trimmed.includes("<") && !trimmed.includes("\n") && trimmed.includes("="))
    ) {
      let cur = 0;
      for (const part of body.split("&")) {
        const eq = part.indexOf("=");
        if (eq !== -1) {
          addSpan(bodyStart + cur + eq + 1, bodyStart + cur + part.length, "form");
        }
        cur += part.length + 1;
      }
    } else if (trimmed.startsWith("<") && trimmed.includes("</")) {
      const xmlRx = />([^<\r\n]+)</g;
      let xm;
      while ((xm = xmlRx.exec(body)) !== null) {
        if (xm[1].trim()) {
          const rawLead = xm[1].length - xm[1].trimStart().length;
          const rawTrail = xm[1].length - xm[1].trimEnd().length;
          addSpan(bodyStart + xm.index + 1 + rawLead, bodyStart + xm.index + 1 + xm[1].length - rawTrail, "xml");
        }
      }
    }
  }

  // Fallback: if nothing else found (e.g. GET /api/profile HTTP/1.1 with no query/cookies), mark leaf path segment.
  if (spans.length === 0 && fallbackLeafPathSpan) {
    addSpan(fallbackLeafPathSpan.start, fallbackLeafPathSpan.end, fallbackLeafPathSpan.kind);
  }

  if (spans.length === 0) return { raw: stripped, count: 0 };

  spans.sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const sp of spans) {
    out += stripped.slice(cursor, sp.start) + marker + stripped.slice(sp.start, sp.end) + marker;
    cursor = sp.end;
  }
  out += stripped.slice(cursor);
  return { raw: out, count: spans.length };
}
