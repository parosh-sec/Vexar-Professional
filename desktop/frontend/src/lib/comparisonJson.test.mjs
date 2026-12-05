import test from "node:test";
import assert from "node:assert/strict";
import { canonicalizeJsonText } from "./comparisonJson.js";

test("canonicalizeJsonText preserves 64-bit integer precision cleanly", () => {
  const a = canonicalizeJsonText('{"id":9007199254740992}');
  const b = canonicalizeJsonText('{"id":9007199254740993}');
  assert.notEqual(a, b);
  assert.match(a, /9007199254740992/);
  assert.match(b, /9007199254740993/);
});

test("canonicalizeJsonText retains and flags duplicate object keys", () => {
  const out = canonicalizeJsonText('{"role":"user","role":"admin"}');
  assert.match(out, /"role": "user"/);
  assert.match(out, /"role" \/\* duplicate key \*\/: "admin"/);
});

test("Pretty JSON preserves literal spelling, duplicate keys and capture order", async () => {
  const { prettyJsonText } = await import("./comparisonJson.js");
  const src = '{"z":9007199254740993,"a":1.00,"z":1e+2}';
  const result = prettyJsonText(src);
  assert.equal(result.replace(/\s/g, ""), src);
  assert.doesNotThrow(() => JSON.parse(result));
});
