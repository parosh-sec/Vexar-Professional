import test from "node:test";
import assert from "node:assert/strict";
import { scanDocumentSinks } from "../lib/dom-canary.js";

test("scanDocumentSinks detects canary and DOM sinks", () => {
  const html = `<script>window.addEventListener("message", (e) => { el.innerHTML = e.data; });</script><!-- vexar_canary_probe -->`;
  const hits = scanDocumentSinks(html);
  const kinds = hits.map((h) => h.kind);
  assert.ok(kinds.includes("canary_reflection"));
  assert.ok(kinds.includes("postmessage_listener"));
  assert.ok(kinds.includes("innerhtml_sink"));
});
