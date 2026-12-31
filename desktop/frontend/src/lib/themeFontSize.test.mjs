import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";

const source = await readFile(new URL("./theme.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { getFontSize, getCustomFontSize, applyFontSize, applyAppearanceSettings, DEFAULT_APPEARANCE } =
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
  storage.set("vexar.customFontSize", "");
  assert.equal(getCustomFontSize(), 13);
});

test("ui font scale normalizes at 12.5px and switching to catppuccin clears inline on-accent", (t) => {
  const storage = new Map();
  const props = new Map();
  const root = {
    dataset: {},
    style: { setProperty: (k, v) => props.set(k, v), removeProperty: (k) => props.delete(k) },
    getAttribute: () => "dark",
    removeAttribute() {},
  };
  globalThis.localStorage = { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) };
  globalThis.document = {
    documentElement: root,
    getElementById: () => null,
    createElement: () => ({ id: "", rel: "", href: "", setAttribute() {} }),
    head: { appendChild() {} },
  };
  globalThis.window = { dispatchEvent() {} };
  t.after(() => {
    delete globalThis.localStorage;
    delete globalThis.document;
    delete globalThis.window;
  });
  applyFontSize("medium");
  assert.equal(props.get("--ui-font-scale"), "1");
  applyFontSize("custom", 12.5);
  assert.equal(props.get("--ui-font-scale"), "1");
  applyAppearanceSettings({ ...DEFAULT_APPEARANCE, interfaceStyle: "solid", accent: "yellow" });
  assert.equal(props.get("--on-accent"), "#111");
  applyAppearanceSettings({ ...DEFAULT_APPEARANCE, interfaceStyle: "catppuccin" });
  assert.equal(props.has("--on-accent"), false);
  assert.equal(props.has("--action-fill"), false);
  assert.equal(props.has("--action-ink"), false);
});

test("density changes leave the scalable control height to CSS", (t) => {
  const props = new Map();
  const root = {
    dataset: {},
    style: { setProperty: (k, v) => props.set(k, v), removeProperty: k => props.delete(k) },
    getAttribute: () => "dark",
    removeAttribute() {},
  };
  globalThis.document = { documentElement: root, getElementById: () => null };
  globalThis.window = { dispatchEvent() {} };
  t.after(() => {
    delete globalThis.document;
    delete globalThis.window;
  });
  for (const [density, height] of Object.entries({ compact: "26px", standard: "30px", comfortable: "34px" })) {
    applyAppearanceSettings({ ...DEFAULT_APPEARANCE, density });
    assert.equal(props.get("--ui-density-h"), height);
    assert.equal(props.has("--ui-control-h"), false);
    assert.equal(props.get("--radius"), "6px");
    assert.equal(props.get("--radius-sm"), "4px");
  }
});
