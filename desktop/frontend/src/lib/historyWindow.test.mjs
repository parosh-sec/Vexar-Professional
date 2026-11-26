import test from "node:test";
import assert from "node:assert/strict";
import {
  getRowFromBlocks,
  mergeAndPruneBlocks,
  missingBlocksForRange,
} from "./historyWindow.js";

test("missingBlocksForRange identifies unloaded 500-row blocks", () => {
  const cache = new Map([[0, [{ id: 1 }]], [2, [{ id: 1001 }]]]);
  const missing = missingBlocksForRange(450, 1100, 100000, cache, 500);
  assert.deepEqual(missing, [1]);
});

test("mergeAndPruneBlocks caps memory to MAX_RETAINED_BLOCKS keeping nearest to viewport", () => {
  let cache = new Map();
  for (let b = 0; b < 10; b++) {
    cache = mergeAndPruneBlocks(cache, b, [{ id: b * 500 }], b, 6);
  }
  assert.equal(cache.size, 6);
  assert.equal(cache.has(0), false);
  assert.equal(cache.has(9), true);
  assert.deepEqual(getRowFromBlocks(cache, 4500, 500), { id: 4500 });
  assert.equal(getRowFromBlocks(cache, 10, 500), undefined);
});
