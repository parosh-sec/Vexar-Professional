export const VIRTUAL_BLOCK_SIZE = 500;
export const MAX_RETAINED_BLOCKS = 6; // Keep at most ~3,000 materialized Entry rows in RAM

/**
 * Computes which blocks need fetching for a visible [startIdx, endIdx] range.
 */
export function missingBlocksForRange(startIdx, endIdx, total, blockMap, blockSize = VIRTUAL_BLOCK_SIZE) {
  if (total <= 0 || endIdx < startIdx) return [];
  const clampedStart = Math.max(0, startIdx);
  const clampedEnd = Math.min(total - 1, endIdx);
  const firstBlock = Math.floor(clampedStart / blockSize);
  const lastBlock = Math.floor(clampedEnd / blockSize);
  const missing = [];
  for (let b = firstBlock; b <= lastBlock; b++) {
    if (!blockMap.has(b)) missing.push(b);
  }
  return missing;
}

/**
 * Merges a fetched block into the block cache and prunes blocks farthest from anchorBlock
 * whenever cache size exceeds maxBlocks so browser RAM remains strictly bounded at 100k+ flows.
 */
export function mergeAndPruneBlocks(prevMap, blockIdx, entries, anchorBlock, maxBlocks = MAX_RETAINED_BLOCKS) {
  const next = new Map(prevMap);
  next.set(blockIdx, entries);
  if (next.size <= maxBlocks) return next;

  const sortedKeys = Array.from(next.keys()).sort(
    (a, b) => Math.abs(b - anchorBlock) - Math.abs(a - anchorBlock)
  );
  while (next.size > maxBlocks && sortedKeys.length > 0) {
    const dropKey = sortedKeys.shift();
    if (dropKey !== blockIdx) next.delete(dropKey);
  }
  return next;
}

/**
 * Looks up a materialized row at global index from cached 500-row blocks, or undefined if unloading/fetching.
 */
export function getRowFromBlocks(blockMap, index, blockSize = VIRTUAL_BLOCK_SIZE) {
  const block = Math.floor(index / blockSize);
  const list = blockMap.get(block);
  if (!list) return undefined;
  return list[index - block * blockSize];
}
