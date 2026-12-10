import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";

const source = await readFile(new URL("./theme.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { getFontSize, getCustomFontSize, applyFontSize } =
  await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("custom interface size survives switching presets and restoring preferences", (t) => {
  const storage = new Map();
  globalThis.localStorage = { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) };
  const style = { setProperty() {} };
  globalThis.document = { documentElement: { style } };
  t.after(() => {
    delete globalThis.localStorage;
    delete globalThis.document;
  });
  applyFontSize("custom", 17.5);
  assert.equal(style.fontSize, "17.5px");
  assert.equal(getFontSize(), "custom");
  applyFontSize("medium");
  assert.equal(style.fontSize, "12.5px");
  assert.equal(getCustomFontSize(), 17.5);
  applyFontSize("custom");
  assert.equal(style.fontSize, "17.5px");
  applyFontSize("custom", 100);
  assert.equal(style.fontSize, "24px");
});
