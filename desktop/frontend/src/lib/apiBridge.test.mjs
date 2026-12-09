import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import ts from "typescript";

const source = await readFile(new URL("./api.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { api } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("Wails null slices become empty frontend lists", async () => {
  globalThis.window = { go: { main: { App: {
    GetPendingHeld: async () => null,
    GetArmedIntercepts: async () => null,
    GetScanActivity: async () => null,
    GetSiteMap: async () => null,
    GetSiteMapEntries: async () => ({ entries: null, total: 0 }),
  } } } };
  assert.deepEqual(await api.getPendingHeld(), []);
  assert.deepEqual(await api.getArmedIntercepts(), []);
  assert.deepEqual(await api.getScanActivity(), []);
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
