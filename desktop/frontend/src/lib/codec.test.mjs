import test from "node:test";
import assert from "node:assert/strict";
import {
  md5,
  rot13,
  toBinary,
  fromBinary,
  encodeHtmlEntities,
  decodeHtmlEntities,
  base64Encode,
  base64Decode,
  b64UrlEncode,
  b64UrlDecode,
  hexEncode,
  hexDecode,
  doubleUrlEncode,
  doubleUrlDecode,
  unicodeEscape,
  unicodeUnescape,
  toHexDump,
  encodeCharCodeSQL,
  encodeCharCodeJS,
  decodeTimestamps,
  parseSSEStream,
  decodeProtobufWire,
  applySyncTransform,
  applyTransform,
} from "./codec.js";

test("codec hashes, protobuf, sse, and encodings round-trip cleanly", async () => {
  assert.equal(md5("hello"), "5d41402abc4b2a76b9719d911017c592");
  assert.equal(encodeCharCodeSQL("AB"), "CHAR(65,66)");
  assert.equal(encodeCharCodeJS("AB"), "String.fromCharCode(65,66)");
  assert.match(decodeTimestamps("1700000000"), /2023-11-14/);
  const evs = parseSSEStream("event: ping\nid: 7\ndata: hello\n\n");
  assert.equal(evs.length, 1);
  assert.equal(evs[0].data, "hello");
  const pb = decodeProtobufWire("CJYBEgJoaQ==");
  assert.match(pb, /field 1 \(varint\): 150/);
  assert.match(pb, /field 2 \(string\/bytes\[2\]\): "hi"/);
  assert.equal(rot13("Vexar Pro 123"), "Irkne Ceb 123");
  assert.equal(fromBinary(toBinary("Hi!")), "Hi!");
  assert.equal(decodeHtmlEntities(encodeHtmlEntities('<a href="x">&\'')), '<a href="x">&\'');
  assert.equal(base64Decode(base64Encode("utf8: ✓")), "utf8: ✓");
  assert.equal(b64UrlDecode(b64UrlEncode('{"alg":"HS256"}')), '{"alg":"HS256"}');
  assert.equal(hexDecode(hexEncode("test\n")), "test\n");
  assert.equal(doubleUrlDecode(doubleUrlEncode("a b/c?d=1")), "a b/c?d=1");
  assert.equal(unicodeUnescape(unicodeEscape("Hi✓")), "Hi✓");

  const sha = await applyTransform("sha256", "hello");
  assert.equal(sha, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
  assert.equal(applySyncTransform("json-minify", '{\n  "a": 1\n}'), '{"a":1}');
  assert.match(toHexDump("ABC"), /^00000000  41 42 43/);
});
