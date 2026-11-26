import test from "node:test";
import assert from "node:assert/strict";
import {
  LARGE_BODY_BYTES,
  splitRawHeadersBody,
  detectBodyLanguage,
  toEditorLF,
  fromEditorLF,
  base64ToHexDump,
  containsBinaryBytes,
  computeMinimalDiffAndMapSelection,
} from "./httpEditorUtils.js";

test("CRLF line-ending roundtrip preserves HTTP separators", () => {
  const original = "POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 13\r\n\r\n{\"user\":\"a\"}";
  const lf = toEditorLF(original);
  assert.equal(lf.includes("\r"), false);
  const restored = fromEditorLF(lf, "crlf");
  assert.equal(restored, original);
});

test("LF mode keeps unix line endings for intruder templates", () => {
  const src = "GET /?a=1 HTTP/1.1\nHost: example.com\n\n";
  assert.equal(fromEditorLF(toEditorLF(src), "lf"), src);
});

test("detectBodyLanguage classifies content-type and respects 384 KiB guard", () => {
  assert.equal(detectBodyLanguage("Content-Type: application/json", '{"a":1}'), "json");
  assert.equal(detectBodyLanguage("Content-Type: text/html; charset=utf-8", "<h1>Hi</h1>"), "html");
  assert.equal(detectBodyLanguage("Content-Type: application/xml", "<root/>"), "xml");
  assert.equal(detectBodyLanguage("Content-Type: application/javascript", "const x = 1;"), "javascript");
  assert.equal(detectBodyLanguage("Content-Type: application/json", "a".repeat(LARGE_BODY_BYTES + 1)), "plain");
});

test("splitRawHeadersBody splits CRLF and LF headers", () => {
  const res = splitRawHeadersBody("HTTP/1.1 200 OK\r\nX-Test: 1\r\n\r\nhello");
  assert.equal(res.headerLines.length, 2);
  assert.equal(res.body, "hello");
});

test("base64ToHexDump formats raw binary bytes accurately without UTF-8 loss", () => {
  const rawBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff]);
  const dump = base64ToHexDump(rawBytes.toString("base64"));
  assert.match(dump, /^00000000  89 50 4e 47 0d 0a 1a 0a  00 ff/);
  assert.match(dump, /\|\.PNG\.\.\.\.\.\.\|/);
});

test("containsBinaryBytes detects replacement char and control bytes", () => {
  assert.equal(containsBinaryBytes("hello\x00world"), true);
  assert.equal(containsBinaryBytes("bad\uFFFDdata"), true);
  assert.equal(containsBinaryBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), false);
});

test("computeMinimalDiffAndMapSelection shifts trailing cursor without right-drift", () => {
  const before = "GET /?q=§1§ HTTP/1.1\nHost: example.com\n\n";
  const after = "GET /?q=1 HTTP/1.1\nHost: example.com\n\n";
  // Cursor right after closing '§' (before ' HTTP/1.1')
  const pos = before.indexOf(" HTTP/1.1");
  const mapped = computeMinimalDiffAndMapSelection(before, after, pos, pos);
  assert.equal(after.slice(mapped.anchor, mapped.anchor + 9), " HTTP/1.1");
  // Prefix cursor stays untouched
  const prefixMapped = computeMinimalDiffAndMapSelection(before, after, 4, 4);
  assert.equal(prefixMapped.anchor, 4);
});
