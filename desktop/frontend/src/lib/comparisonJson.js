/**
 * Lossless JSON canonicalizer that preserves exact numeric literals (64-bit IDs)
 * and keeps duplicate object keys instead of coercing/overwriting via JSON.parse.
 */
export function canonicalizeJsonText(src) {
  return formatJson(src, true);
}

export function prettyJsonText(src) {
  return formatJson(src, false);
}

function formatJson(src, canonical) {
  let pos = 0;
  const len = src.length;

  function skipWS() {
    while (pos < len) {
      const ch = src.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) pos++;
      else break;
    }
  }

  function parseStringToken() {
    const start = pos;
    if (src[pos] !== '"') throw new Error("Expected string");
    pos++;
    while (pos < len) {
      const ch = src[pos];
      if (ch === "\\") {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos++;
        const raw = src.slice(start, pos);
        // Validate JSON string escapes via JSON.parse of a single string literal.
        JSON.parse(raw);
        return raw;
      }
      if (ch.charCodeAt(0) < 0x20) throw new Error("Invalid control character in string");
      pos++;
    }
    throw new Error("Unterminated string");
  }

  const NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
  function parsePrimitiveToken() {
    const start = pos;
    if (src.startsWith("true", pos)) {
      pos += 4;
      return "true";
    }
    if (src.startsWith("false", pos)) {
      pos += 5;
      return "false";
    }
    if (src.startsWith("null", pos)) {
      pos += 4;
      return "null";
    }
    NUMBER_RE.lastIndex = pos;
    const m = NUMBER_RE.exec(src);
    if (m) {
      pos = NUMBER_RE.lastIndex;
      return m[0];
    }
    throw new Error(`Unexpected token at ${start}`);
  }

  function parseValue() {
    skipWS();
    if (pos >= len) throw new Error("Unexpected end of JSON");
    const ch = src[pos];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return { type: "string", raw: parseStringToken() };
    return { type: "literal", raw: parsePrimitiveToken() };
  }

  function parseArray() {
    pos++; // '['
    skipWS();
    const items = [];
    if (src[pos] === "]") {
      pos++;
      return { type: "array", items };
    }
    while (true) {
      items.push(parseValue());
      skipWS();
      if (src[pos] === ",") {
        pos++;
        continue;
      }
      if (src[pos] === "]") {
        pos++;
        return { type: "array", items };
      }
      throw new Error("Expected ',' or ']'");
    }
  }

  function parseObject() {
    pos++; // '{'
    skipWS();
    const entries = [];
    if (src[pos] === "}") {
      pos++;
      return { type: "object", entries };
    }
    while (true) {
      skipWS();
      const rawKey = parseStringToken();
      const keyName = JSON.parse(rawKey);
      skipWS();
      if (src[pos] !== ":") throw new Error("Expected ':'");
      pos++;
      const val = parseValue();
      entries.push({ key: keyName, rawKey, val, index: entries.length });
      skipWS();
      if (src[pos] === ",") {
        pos++;
        continue;
      }
      if (src[pos] === "}") {
        pos++;
        return { type: "object", entries };
      }
      throw new Error("Expected ',' or '}'");
    }
  }

  const ast = parseValue();
  skipWS();
  if (pos !== len) throw new Error("Trailing characters after JSON");

  function format(node, depth) {
    if (!canonical && depth > 64) throw new Error("JSON nesting exceeds preview limit");
    const pad = "  ".repeat(depth);
    const childPad = "  ".repeat(depth + 1);
    if (node.type === "string" || node.type === "literal") return node.raw;
    if (node.type === "array") {
      if (node.items.length === 0) return "[]";
      return "[\n" + node.items.map((it) => childPad + format(it, depth + 1)).join(",\n") + "\n" + pad + "]";
    }
    if (node.entries.length === 0) return "{}";
    const sorted = canonical ? [...node.entries].sort((a, b) => a.key.localeCompare(b.key) || a.index - b.index) : node.entries;
    const seenCounts = new Map();
    return (
      "{\n" +
      sorted
        .map((e) => {
          const cnt = (seenCounts.get(e.key) || 0) + 1;
          seenCounts.set(e.key, cnt);
          const dupNote = canonical && cnt > 1 ? " /* duplicate key */" : "";
          return `${childPad}${e.rawKey}${dupNote}: ${format(e.val, depth + 1)}`;
        })
        .join(",\n") +
      "\n" +
      pad +
      "}"
    );
  }

  return format(ast, 0);
}
