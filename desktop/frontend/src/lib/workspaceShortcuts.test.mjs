import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";

const source = await readFile(new URL("./shortcuts.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
const { workspaceShortcut } =
  await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("workspace shortcuts keep their documented order even if navigation changes", () => {
  const keys = Array.from({ length: 9 }, (_, i) => workspaceShortcut(i + 1));
  assert.equal(new Set(keys).size, 9);
  assert.deepEqual(keys, [
    "history", "intercept", "websocket", "sitemap", "repeater", "intruder", "findings", "oast", "settings",
  ]);
  assert.equal(workspaceShortcut(0), undefined);
  assert.equal(workspaceShortcut(10), undefined);
});
