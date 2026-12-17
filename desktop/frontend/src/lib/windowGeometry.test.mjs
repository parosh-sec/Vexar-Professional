import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";

const source = await readFile(new URL("./windowGeometry.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { clampRect, getDefaultFloatingRect } =
  await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("new, dragged and restored windows stay inside the viewport", (t) => {
  t.after(() => { delete globalThis.window; });
  for (const [innerWidth, innerHeight] of [[320, 240], [480, 320], [960, 600], [1280, 800], [1920, 1080]]) {
    globalThis.window = { innerWidth, innerHeight };
    const check = rect => {
      assert.ok(rect.x >= 0 && rect.y >= 0 && rect.w > 0 && rect.h > 0);
      assert.ok(rect.x + rect.w <= innerWidth && rect.y + rect.h <= innerHeight);
      assert.deepEqual(clampRect(rect), rect);
    };
    for (let i = 0; i < 5; i++) check(getDefaultFloatingRect(i));
    for (const x of [-500, 24, 2200]) for (const y of [-500, 40, 1600]) {
      for (const [w, h] of [[1, 1], [540, 340], [2500, 1600]]) check(clampRect({ x, y, w, h }));
    }
  }
});
