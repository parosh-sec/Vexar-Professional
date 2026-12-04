import test from "node:test";
import assert from "node:assert/strict";
import {
  applyResourcePreset,
  cleanPayloadLines,
  createIntruderSession,
  duplicateIntruderSession,
} from "./intruderSessions.js";

test("duplicating an Intruder attack tab isolates template, payloadSets, and runId", () => {
  const a1 = createIntruderSession(1, {
    template: "GET /a?id=§1§ HTTP/1.1\r\nHost: one.local\r\n\r\n",
    runId: 12345,
    subView: "results",
  });
  a1.payloadSets[0].list = "1\n2";
  a1.payloadSets[0].processors.push("url");

  const a2 = duplicateIntruderSession(a1, 2);
  assert.equal(a2.name, "Attack 1 (Copy)");
  assert.equal(a2.runId, undefined);
  assert.equal(a2.subView, "setup");

  a2.template = "POST /b HTTP/1.1\r\nHost: two.local\r\n\r\n";
  a2.payloadSets[0].list = "x\ny";
  a2.payloadSets[0].processors.push("base64");

  assert.equal(a1.template, "GET /a?id=§1§ HTTP/1.1\r\nHost: one.local\r\n\r\n");
  assert.equal(a1.payloadSets[0].list, "1\n2");
  assert.deepEqual(a1.payloadSets[0].processors, ["url"]);
});

test("applyResourcePreset sets coherent concurrency, delay, and retry defaults", () => {
  const s = createIntruderSession(1);
  const lowNoise = applyResourcePreset(s, "low-noise");
  assert.equal(lowNoise.resourceMode, "low-noise");
  assert.equal(lowNoise.threads, 2);
  assert.equal(lowNoise.delayMs, 500);
  assert.equal(lowNoise.retryRateLimit, true);

  const burst = applyResourcePreset(lowNoise, "burst");
  assert.equal(burst.resourceMode, "burst");
  assert.equal(burst.threads, 30);
  assert.equal(burst.delayMs, 0);
});

test("cleanPayloadLines trims, deduplicates, and optionally sorts payload lists", () => {
  const cleaned = cleanPayloadLines(" admin \n\nroot\nadmin\ntest\n", {
    trim: true,
    dedupe: true,
    sort: true,
  });
  assert.equal(cleaned, "admin\nroot\ntest");
});
