import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import ts from "typescript";

const source = await readFile(new URL("./api.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { api, exportFlowsToCSV, redactedCSVBatch } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("Wails null slices become empty frontend lists", async () => {
  globalThis.window = { go: { main: { App: {
    GetPendingHeld: async () => null,
    GetArmedIntercepts: async () => null,
    GetFindings: async () => null,
    GetSiteMap: async () => null,
    GetSiteMapEntries: async () => ({ entries: null, total: 0 }),
  } } } };
  assert.deepEqual(await api.getPendingHeld(), []);
  assert.deepEqual(await api.getArmedIntercepts(), []);
  assert.deepEqual(await api.getFindings(), []);
  assert.deepEqual(await api.getSiteMap(), []);
  assert.deepEqual(await api.getSiteMapEntries("https", "example.test", "/", true, 0, 100), { entries: [], total: 0 });
  delete globalThis.window;
});

test("tamperGetScript preserves full TamperState object from Wails", async () => {
  const sample = "// tamper script\nfunction onRequest(req) { return req; }";
  globalThis.window = { go: { main: { App: {
    TamperGetScript: async () => ({ script: sample, enabled: true }),
  } } } };
  assert.deepEqual(await api.tamperGetScript(), { script: sample, enabled: true });
  delete globalThis.window;
});

test("History CSV optionally includes both messages and quotes multiline content", () => {
  const entry = { id: 42, method: "GET", host: "example.test", path: "/", statusCode: 200 };
  const flow = { id: 42, requestRaw: "GET / HTTP/1.1\r\nHost: example.test", responseRaw: 'HTTP/1.1 200 OK\r\n\r\n"hello"', respRawBase64: "aGVsbG8=" };
  assert.doesNotMatch(exportFlowsToCSV([entry]), /Request Base64/);
  const csv = exportFlowsToCSV([entry], [flow]);
  assert.match(csv, /Request,Response,Request Base64,Response Base64,Capture Note/);
  assert.ok(csv.includes('"GET / HTTP/1.1\r\nHost: example.test"'));
  assert.ok(csv.includes('"HTTP/1.1 200 OK\r\n\r\n""hello""",,aGVsbG8='));
});

test("redacted batches have one header and no free text", () => {
  const entry = { id: 1, host: "private", statusCode: 200, length: 48, durationMs: 1.5, comment: "private" };
  const csv = redactedCSVBatch([entry], true) + redactedCSVBatch([{ ...entry, id: 2, length: "private" }], false);
  assert.equal(csv, "ID,Status,Bytes,Duration(ms)\r\n1,200,48,1.5\r\n2,200,,1.5\r\n");
});

test("streamed CSV keeps multiline fields in order without repeated headers", () => {
  const rows = [{ id: 7, comment: "a\r\nb" }, { id: 2, comment: "c,d" }];
  const batches = rows.map((row, index) => exportFlowsToCSV([row], undefined, index === 0));
  assert.equal(batches.join("\r\n"), exportFlowsToCSV(rows));
});
